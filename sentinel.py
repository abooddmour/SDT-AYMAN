"""SDT (Security Decision Tracer) local application and command line entry point."""

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import stat
import time
import uuid
from datetime import datetime, timezone
from functools import wraps
from getpass import getpass
from pathlib import Path

import click
from assurance import comparison
from flask import (
    Flask, Response, abort, flash, g, jsonify, redirect, render_template,
    request, session, url_for,
)
from werkzeug.exceptions import SecurityError
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.serving import run_simple

ROOT = Path(__file__).resolve().parent
RULES = {
    "access.denied": ("DET-01", "Access boundary enforced"),
    "csrf.denied": ("DET-02", "Request integrity enforced"),
    "auth.throttled": ("DET-03", "Sign-in throttle activated"),
}
WATCH = (
    ("authorization", "access.denied", "Object and role authorization"),
    ("request integrity", "csrf.denied", "CSRF enforcement"),
    ("authentication", "auth.throttled", "Repeated failed sign-in throttled"),
)
ROLES = ("analyst", "administrator")
STATES = ("Open", "In review", "Resolved")
SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('analyst','administrator')),
    active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1))
);
CREATE TABLE IF NOT EXISTS sessions (
    digest TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS records (
    id INTEGER PRIMARY KEY, owner INTEGER NOT NULL REFERENCES users(id),
    title TEXT NOT NULL, summary TEXT NOT NULL, state TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
    id TEXT PRIMARY KEY, occurred TEXT NOT NULL, request_id TEXT NOT NULL,
    event TEXT NOT NULL, actor INTEGER REFERENCES users(id), resource TEXT NOT NULL,
    outcome TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_event_time ON audit(event, occurred);
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY, audit_id TEXT NOT NULL UNIQUE REFERENCES audit(id),
    rule TEXT NOT NULL, title TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'New' CHECK(state IN ('New','Reviewed'))
);
"""


def utc():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def create_app(config=None):
    app = Flask(__name__)
    app.config.from_mapping(
        DATA_DIR=Path(os.environ.get("SDT_DATA_DIR", ROOT / "instance")),
        EVIDENCE_DIR=Path(os.environ.get("SDT_EVIDENCE_DIR", ROOT / "evidence")),
        SECRET_KEY=os.environ.get("SDT_SECRET"),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_NAME="sdt_session",
        TRUSTED_HOSTS=["127.0.0.1", "localhost"],
        MAX_CONTENT_LENGTH=16_384,
        MAX_FORM_MEMORY_SIZE=16_384,
    )
    if config:
        app.config.update(config)
    data = Path(app.config["DATA_DIR"])
    data.mkdir(exist_ok=True, parents=True)
    if app.config["SECRET_KEY"] is None:
        # The directory is local user data. The key is never part of the package.
        key = data / "session.key"
        try:
            fd = os.open(key, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            pass
        else:
            with os.fdopen(fd, "w", encoding="ascii") as stream:
                stream.write(secrets.token_hex(32))
        app.config["SECRET_KEY"] = key.read_text(encoding="ascii").strip()
    if len(app.config["SECRET_KEY"]) < 32:
        raise RuntimeError("SDT_SECRET must contain at least 32 characters")

    def db():
        if "db" not in g:
            g.db = sqlite3.connect(data / "sentinel.sqlite3", timeout=10)
            g.db.row_factory = sqlite3.Row
            g.db.execute("PRAGMA foreign_keys = ON")
        return g.db

    with app.app_context():
        db().executescript(SCHEMA)
        db().close()
        g.pop("db")

    @app.teardown_appcontext
    def close_db(_error):
        connection = g.pop("db", None)
        if connection is not None:
            connection.close()

    def audit(event, outcome, resource="-"):
        audit_id = uuid.uuid4().hex
        db().execute(
            "INSERT INTO audit VALUES (?, ?, ?, ?, ?, ?, ?)",
            (audit_id, utc(), g.get("request_id", uuid.uuid4().hex), event,
             g.user["id"] if g.get("user") else None, resource, outcome),
        )
        rule = RULES.get(event)
        if rule:
            db().execute(
                "INSERT INTO incidents (audit_id, rule, title) VALUES (?, ?, ?)",
                (audit_id, *rule),
            )
        return audit_id

    def deny(event, resource):
        with db():
            audit(event, "denied", resource)
        abort(403)

    def csrf_token():
        if "csrf" not in session:
            session["csrf"] = secrets.token_hex(32)
        return session["csrf"]

    app.jinja_env.globals["csrf_token"] = csrf_token

    @app.before_request
    def prepare_request():
        g.request_id = uuid.uuid4().hex
        g.user = None
        if request.remote_addr != "127.0.0.1":
            abort(403)
        if "sid" in session:
            g.user = db().execute(
                """SELECT u.id, u.username, u.role FROM sessions s JOIN users u ON u.id = s.user_id
                   WHERE s.digest = ? AND s.expires > ? AND u.active = 1""",
                (digest(session["sid"]), int(time.time())),
            ).fetchone()
            if g.user is None:
                session.clear()
        if request.method == "POST" and request.endpoint:
            supplied = request.form.get("_csrf", "").encode("utf-8")
            expected = session.get("csrf", "").encode("ascii")
            if not expected or not hmac.compare_digest(expected, supplied):
                deny("csrf.denied", request.endpoint)

    @app.after_request
    def headers(response):
        response.headers["X-Request-ID"] = g.get("request_id", uuid.uuid4().hex)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; "
            "frame-ancestors 'none'; base-uri 'none'"
        )
        return response

    def require(role=None):
        def decorator(view):
            @wraps(view)
            def guarded(*args, **kwargs):
                if g.user is None:
                    return redirect(url_for("login"))
                if role and g.user["role"] != role:
                    deny("access.denied", request.endpoint)
                return view(*args, **kwargs)
            return guarded
        return decorator

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(413)
    def error_page(error):
        return render_template("error.html", code=error.code, name=error.name), error.code

    @app.errorhandler(SecurityError)
    def route_security_error(_error):
        # Host validation can fail before Flask has a URL adapter.
        return Response("Bad Request\n", status=400, mimetype="text/plain")

    @app.get("/health")
    def health():
        db().execute("SELECT 1").fetchone()
        return jsonify(service="sdt", status="ok", scope="loopback")

    dummy_hash = generate_password_hash(secrets.token_hex(32))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if g.user:
            return redirect(url_for("dashboard"))
        if request.method == "GET":
            return render_template("login.html")
        username = request.form.get("username", "").strip().lower()[:64]
        password = request.form.get("password", "")
        cutoff = datetime.fromtimestamp(time.time() - 60, timezone.utc).isoformat(timespec="milliseconds")
        connection = db()
        with connection:
            # Serialize attempts so that concurrent requests obey the same budget.
            connection.execute("BEGIN IMMEDIATE")
            failures = connection.execute(
                "SELECT COUNT(*) FROM audit WHERE event = 'auth.failed' AND occurred >= ?", (cutoff,)
            ).fetchone()[0]
            if failures >= 5:
                audit("auth.throttled", "denied", "login")
                return render_template("login.html", error="Wait one minute and try again."), 429
            user = connection.execute(
                "SELECT * FROM users WHERE username = ?", (username,)
            ).fetchone()
            valid = (
                len(password) <= 128
                and check_password_hash(user["password_hash"] if user else dummy_hash, password)
            )
            if not valid or not user or not user["active"]:
                audit("auth.failed", "denied", "login")
                return render_template("login.html", error="Sign-in failed."), 401
            token = secrets.token_hex(32)
            connection.execute("DELETE FROM sessions WHERE expires <= ?", (int(time.time()),))
            connection.execute(
                "INSERT INTO sessions VALUES (?, ?, ?)",
                (digest(token), user["id"], int(time.time()) + 1800),
            )
            g.user = user
            audit("auth.succeeded", "allowed", "login")
        session.clear()
        session["sid"] = token
        return redirect(url_for("dashboard"), code=303)

    @app.post("/logout")
    @require()
    def logout():
        with db():
            db().execute("DELETE FROM sessions WHERE digest = ?", (digest(session["sid"]),))
            audit("auth.signed_out", "allowed", "logout")
        session.clear()
        return redirect(url_for("login"), code=303)

    @app.get("/")
    @require()
    def dashboard():
        evidence = load_evidence(app.config["EVIDENCE_DIR"])
        count_records = db().execute(
            "SELECT COUNT(*) FROM records WHERE owner = ? OR ? = 'administrator'",
            (g.user["id"], g.user["role"]),
        ).fetchone()[0]
        open_incidents = None
        recent = []
        if g.user["role"] == "administrator":
            open_incidents = db().execute(
                "SELECT COUNT(*) FROM incidents WHERE state = 'New'"
            ).fetchone()[0]
            recent = db().execute("SELECT * FROM audit ORDER BY rowid DESC LIMIT 6").fetchall()
        return render_template("dashboard.html", evidence=evidence, records=count_records,
                               open_incidents=open_incidents, recent=recent)

    @app.get("/records")
    @require()
    def records():
        query = request.args.get("q", "").strip()[:100]
        rows = db().execute(
            """SELECT r.*, u.username FROM records r JOIN users u ON u.id = r.owner
               WHERE (r.owner = ? OR ? = 'administrator')
                   AND (instr(lower(r.title), lower(?)) > 0 OR instr(lower(r.summary), lower(?)) > 0
                        OR ? = '')
               ORDER BY r.id DESC LIMIT 100""",
            (g.user["id"], g.user["role"], query, query, query),
        ).fetchall()
        return render_template("records.html", rows=rows, query=query)

    @app.route("/records/new", methods=["GET", "POST"])
    @app.route("/records/<int:record_id>", methods=["GET", "POST"])
    @require()
    def record(record_id=None):
        item = None
        if record_id is not None:
            if record_id > 2**63 - 1:
                abort(404)
            item = db().execute("SELECT * FROM records WHERE id = ?", (record_id,)).fetchone()
            if item is None:
                abort(404)
            if item["owner"] != g.user["id"] and g.user["role"] != "administrator":
                deny("access.denied", "record")
        if request.method == "GET":
            return render_template("record.html", item=item, states=STATES)
        title = request.form.get("title", "").strip()
        summary = request.form.get("summary", "").strip()
        state = request.form.get("state", "Open")
        if not (1 <= len(title) <= 120 and 1 <= len(summary) <= 1000 and state in STATES):
            return render_template("record.html", item=dict(title=title, summary=summary, state=state),
                                   states=STATES, invalid=True, new=record_id is None), 400
        with db():
            if item is None:
                cursor = db().execute(
                    "INSERT INTO records (owner,title,summary,state,updated_at) VALUES (?,?,?,?,?)",
                    (g.user["id"], title, summary, state, utc()),
                )
                record_id = cursor.lastrowid
                audit("record.created", "allowed", f"record:{record_id}")
            else:
                db().execute(
                    "UPDATE records SET title=?, summary=?, state=?, updated_at=? WHERE id=?",
                    (title, summary, state, utc(), record_id),
                )
                audit("record.updated", "allowed", f"record:{record_id}")
        flash("Record saved.")
        return redirect(url_for("record", record_id=record_id), code=303)

    @app.route("/users", methods=["GET", "POST"])
    @require("administrator")
    def users():
        status = 200
        message = ""
        if request.method == "POST":
            try:
                with db():
                    new_user(request.form.get("username", ""), request.form.get("password", ""),
                             request.form.get("role", ""))
                    audit("user.created", "allowed", "users")
                flash("User created.")
                return redirect(url_for("users"), code=303)
            except (ValueError, sqlite3.IntegrityError) as error:
                message = str(error) if isinstance(error, ValueError) else "Username already exists."
                status = 400
        rows = db().execute("SELECT id, username, role, active FROM users ORDER BY username").fetchall()
        return render_template("users.html", rows=rows, roles=ROLES, error=message), status

    @app.post("/users/<int:user_id>/toggle")
    @require("administrator")
    def toggle_user(user_id):
        if user_id > 2**63 - 1:
            abort(404)
        if user_id == g.user["id"]:
            deny("access.denied", "own-account")
        with db():
            cursor = db().execute("UPDATE users SET active=1-active WHERE id=?", (user_id,))
            if not cursor.rowcount:
                abort(404)
            db().execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
            audit("user.status_changed", "allowed", f"user:{user_id}")
        flash("User status updated. Existing sessions were cleared.")
        return redirect(url_for("users"), code=303)

    @app.get("/activity")
    @require("administrator")
    def activity():
        rows = db().execute(
            """SELECT a.*, u.username FROM audit a LEFT JOIN users u ON u.id = a.actor
               ORDER BY a.rowid DESC LIMIT 100"""
        ).fetchall()
        incidents = db().execute(
            """SELECT i.*, a.occurred, a.request_id, a.resource FROM incidents i JOIN audit a ON a.id=i.audit_id
               ORDER BY i.id DESC LIMIT 50"""
        ).fetchall()
        return render_template("activity.html", rows=rows, incidents=incidents)

    @app.post("/incidents/<int:incident_id>/review")
    @require("administrator")
    def review_incident(incident_id):
        if incident_id > 2**63 - 1:
            abort(404)
        with db():
            cursor = db().execute(
                "UPDATE incidents SET state='Reviewed' WHERE id=? AND state='New'", (incident_id,)
            )
            if cursor.rowcount:
                audit("incident.reviewed", "allowed", f"incident:{incident_id}")
            elif db().execute("SELECT id FROM incidents WHERE id=?", (incident_id,)).fetchone() is None:
                abort(404)
        return redirect(url_for("activity"), code=303)

    def read_comparison():
        directory = Path(app.config["EVIDENCE_DIR"])
        evidence = load_evidence(directory)
        return evidence, comparison(directory, evidence, _verified_artifact, RULES)

    @app.get("/comparison")
    @require()
    def laboratory():
        evidence, report = read_comparison()
        return render_template("comparison.html", report=report, evidence=evidence)

    @app.get("/proof")
    @require()
    def proof():
        evidence, report = read_comparison()
        selected = request.args.get("finding", "FND-01")
        if selected != "FND-01" and (not report or selected not in report["cases"]):
            abort(404)
        return render_template("proof.html", evidence=evidence, report=report, selected=selected,
                               watch=WATCH, rules=RULES)

    @app.get("/proof/files/<evidence_id>")
    @require()
    def proof_file(evidence_id):
        evidence = load_evidence(app.config["EVIDENCE_DIR"])
        item = next((item for item in evidence["files"] if item["id"] == evidence_id), None)
        if not item or not item["valid"]:
            abort(404)
        content = _verified_artifact(Path(app.config["EVIDENCE_DIR"]), item)
        if content is None:
            abort(404)
        response = Response(content, mimetype="application/octet-stream")
        response.headers["Content-Disposition"] = f'attachment; filename="{item["file"]}"'
        return response

    def new_user(username, password, role):
        username = username.strip().lower()
        if not re.fullmatch(r"[a-z][a-z0-9_.-]{2,31}", username):
            raise ValueError("Use 3–32 letters, digits, dots, underscores or hyphens. Start with a letter.")
        if not 12 <= len(password) <= 128 or role not in ROLES:
            raise ValueError("Choose a supported role and a password of 12–128 characters.")
        db().execute(
            "INSERT INTO users (username,password_hash,role) VALUES (?,?,?)",
            (username, generate_password_hash(password), role),
        )

    @app.cli.command("add-user")
    @click.argument("username")
    @click.option("--role", type=click.Choice(ROLES), default="administrator")
    def add_user(username, role):
        password = getpass("Password: ")
        if password != getpass("Repeat password: "):
            raise click.ClickException("Passwords differ.")
        try:
            with db():
                new_user(username, password, role)
                audit("user.bootstrapped", "allowed", "local-cli")
        except (ValueError, sqlite3.IntegrityError) as error:
            raise click.ClickException(str(error)) from error
        click.echo("User created.")

    @app.cli.command("seed-demo")
    def seed_demo():
        """Create synthetic accounts with generated passwords and example records."""
        passwords = {name: secrets.token_urlsafe(18) for name in ("demo-admin", "demo-analyst")}
        with db():
            db().execute("BEGIN IMMEDIATE")
            if db().execute("SELECT 1 FROM users LIMIT 1").fetchone():
                raise click.ClickException("Choose a new data directory for the synthetic demo.")
            for name, password in passwords.items():
                new_user(name, password, "administrator" if name == "demo-admin" else "analyst")
            for owner, title, summary, state in (
                ("demo-analyst", "Inventory reconciliation", "Verify the synthetic inventory ledger.", "Open"),
                ("demo-admin", "Service access review", "Review the fictional vendor roster.", "In review"),
                ("demo-analyst", "Retention verification", "Check expiry for demo work orders.", "Resolved"),
            ):
                db().execute(
                    """INSERT INTO records (owner,title,summary,state,updated_at)
                       SELECT id,?,?,?,? FROM users WHERE username=?""", (title, summary, state, utc(), owner)
                )
            audit("demo.seeded", "allowed", "local-cli")
        for username, password in passwords.items():
            click.echo(f"{username}: {password}")

    @app.cli.command("serve")
    @click.option("--port", type=click.IntRange(1024, 65535), default=8787)
    def serve(port):
        """Start the single-host lab on IPv4 loopback."""
        run_simple("127.0.0.1", port, app, threaded=True, use_reloader=False, use_debugger=False)

    @app.cli.command("export-audit")
    def export_audit():
        """Write the local audit trail as JSON Lines to stdout."""
        for row in db().execute("SELECT * FROM audit ORDER BY rowid"):
            click.echo(json.dumps(dict(row), separators=(",", ":")))

    return app


def _unique_json_object(pairs):
    values = dict(pairs)
    if len(values) != len(pairs):
        raise ValueError("Duplicate JSON field")
    return values


def _read_vault_file(path, limit=10_000_000):
    """Use the same bounded regular-file checks for manifests, proofs and downloads."""
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1 or metadata.st_size > limit:
        raise ValueError("Expected a single regular file within the vault size limit")
    with path.open("rb") as stream:
        if not os.path.samestat(metadata, os.fstat(stream.fileno())):
            raise ValueError("Vault file changed while opening")
        content = stream.read(limit + 1)
    if len(content) != metadata.st_size:
        raise ValueError("Vault file changed while reading")
    return content


def _verified_artifact(directory, item):
    try:
        content = _read_vault_file(directory / item["file"])
    except (OSError, ValueError):
        return None
    if hashlib.sha256(content).hexdigest() != item["sha256"]:
        return None
    return content


def _manifest_entries(directory):
    raw = _read_vault_file(directory / "manifest.json", 256_000)
    manifest = json.loads(raw, object_pairs_hook=_unique_json_object)
    # Unversioned manifests predate the explicit algorithm and version fields.
    if manifest.get("algorithm", "SHA-256") != "SHA-256" or manifest.get("version", 1) != 1:
        raise ValueError("Unsupported evidence manifest")
    entries = manifest["files"]
    if not isinstance(entries, list) or not 1 <= len(entries) <= 99:
        raise ValueError("Invalid evidence inventory")
    identifiers = set()
    filenames = {"manifest.json"}
    for item in entries:
        name = item["file"]
        key = item["id"]
        if (
            not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}", name)
            or name.endswith(".")
            or re.fullmatch(r"CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9]", name.split(".")[0], re.I)
            or name.lower() in filenames
            or not re.fullmatch(r"EV-(?:0[1-9]|[1-9][0-9])", key)
            or key in identifiers
            or not re.fullmatch(r"[a-f0-9]{64}", item["sha256"])
            or not isinstance(item["timestamp"], str)
            or not item["timestamp"].strip()
        ):
            raise ValueError("Invalid or ambiguous evidence entry")
        if "version" in manifest and datetime.fromisoformat(item["timestamp"]).tzinfo is None:
            raise ValueError("Evidence timestamp needs a time zone")
        identifiers.add(key)
        filenames.add(name.lower())
    return entries


def _validate_proof(proof, verified_ids):
    required = proof["required_evidence"]
    if not isinstance(required, list) or not required or not set(required).issubset(verified_ids):
        raise ValueError("Unverified proof dependency")
    if not isinstance(proof["commit"], str) or not proof["commit"].strip():
        raise ValueError("Missing proof revision")
    for field, columns in (
        ("cases", ("id", "title", "observed", "status")),
        ("graph", ("id", "stage", "detail", "evidence")),
        ("comparison", ("control", "baseline", "retest")),
    ):
        rows = proof[field]
        if not isinstance(rows, list):
            raise ValueError("Expected a list of proof records")
        for row in rows:
            if not all(isinstance(row[key], str) and row[key].strip() for key in columns):
                raise ValueError("Missing proof field")
        if len({row[columns[0]] for row in rows}) != len(rows):
            raise ValueError("Duplicate proof record")
    nodes = proof["graph"]
    if any(node["evidence"] not in verified_ids for node in nodes):
        raise ValueError("Missing graph evidence")
    expected_edges = [
        {"from": left["id"], "to": right["id"]} for left, right in zip(nodes, nodes[1:])
    ]
    if proof.get("edges", []) != expected_edges:
        raise ValueError("Broken graph chain")


def load_evidence(directory):
    """Check each artifact against the local manifest before displaying the proof."""
    directory = Path(directory)
    result = {"files": [], "graph": [], "cases": [], "comparison": [], "commit": "", "available": False}
    try:
        summary = None
        verified_ids = set()
        for item in _manifest_entries(directory):
            content = _verified_artifact(directory, item)
            result["files"].append(dict(item, valid=content is not None))
            if content is not None:
                if item["file"] == "proof.json":
                    summary = content
                else:
                    verified_ids.add(item["id"])
        if summary is not None:
            # Only parse bytes that have already passed the digest check.
            proof = json.loads(summary, object_pairs_hook=_unique_json_object)
            _validate_proof(proof, verified_ids)
            result.update({key: proof[key] for key in ("cases", "comparison", "graph", "commit")})
            result["available"] = True
    except (OSError, ValueError, TypeError, AttributeError, KeyError, RecursionError):
        return result
    return result
