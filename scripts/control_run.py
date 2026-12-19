"""Non-exploit control verification against a fresh, in-process application."""

import argparse
import json
import re
import sqlite3
import subprocess
import tempfile
from contextlib import closing
from pathlib import Path

from sentinel import create_app, utc


def csrf(client, path):
    page = client.get(path)
    assert page.status_code == 200, (path, page.status_code)
    return re.search(r'name="_csrf" value="([a-f0-9]{64})"', page.text)[1]


def seed(app):
    result = app.test_cli_runner().invoke(args=["seed-demo"])
    if result.exit_code:
        raise RuntimeError("Could not seed a new fixture") from result.exception
    return dict(line.split(": ", 1) for line in result.output.strip().splitlines())


def sign_in(client, name, password):
    token = csrf(client, "/login")
    return client.post("/login", data={"_csrf": token, "username": name, "password": password})


def run(artifacts, phase):
    assert phase in ("baseline", "retest")
    artifacts.mkdir(exist_ok=True, parents=True)
    checks = []
    started = utc()

    def check(case, title, condition, observed, response=None):
        item = {"id": case, "title": title, "observed": observed, "status": "Verified" if condition else "Failed"}
        if response is not None:
            item.update(http_status=response.status_code, request_id=response.headers.get("X-Request-ID"))
        checks.append(item)
        if not condition:
            raise AssertionError(item)

    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        app = create_app({"DATA_DIR": root, "TESTING": True, "EVIDENCE_DIR": root / "empty"})
        accounts = seed(app)
        admin, analyst, anonymous = [app.test_client() for _ in range(3)]
        response = anonymous.get("/records")
        check("CTL-01", "Authenticated route", response.status_code == 302
              and response.location.endswith("/login"), "Anonymous record request redirected to sign-in.", response)
        response = sign_in(analyst, "demo-analyst", accounts["demo-analyst"])
        cookie = response.headers.get("Set-Cookie", "")
        check("CTL-02", "Session establishment", response.status_code == 303
              and all(flag in cookie for flag in ("HttpOnly", "SameSite=Strict")),
              "Valid sign-in returned 303 with HttpOnly and SameSite=Strict.", response)
        response = analyst.get("/records/2")
        check("CTL-03", "Record ownership", response.status_code == 403,
              "The analyst received 403 for a record outside their scope.", response)
        response = analyst.get("/users")
        check("CTL-04", "Administrative role", response.status_code == 403,
              "The analyst received 403 for the accounts page.", response)
        assert sign_in(admin, "demo-admin", accounts["demo-admin"]).status_code == 303
        response = admin.get("/records/2")
        check("CTL-05", "Administrator positive control", response.status_code == 200
              and "Service access review" in response.text, "The administrator opened the same record successfully.", response)

        form = {"title": "Verification work order", "summary": "Synthetic approval", "state": "Open"}
        with closing(sqlite3.connect(root / "sentinel.sqlite3")) as db:
            before = db.execute("SELECT COUNT(*) FROM records").fetchone()[0]
            response = analyst.post("/records/new", data=form)
            after = db.execute("SELECT COUNT(*) FROM records").fetchone()[0]
            csrf_request_id = response.headers["X-Request-ID"]
            check("CTL-06", "CSRF rejection", response.status_code == 403 and before == after,
                  f"No-token submission returned {response.status_code}; record count stayed {after}.", response)
            event = db.execute(
                "SELECT id FROM audit WHERE request_id=? AND event='csrf.denied'", (csrf_request_id,)
            ).fetchone()
            assert event, "CSRF rejection audit event is missing"
            incident = db.execute("SELECT id, rule FROM incidents WHERE audit_id=?", (event[0],)).fetchone()
            detection = {
                "request_id": csrf_request_id, "audit_id": event[0],
                "incident_id": incident[0] if incident else None, "rule": incident[1] if incident else None,
            }
            expected = incident is None if phase == "baseline" else bool(incident and incident[1] == "DET-02")
            check("CTL-07", "Detection policy outcome", expected,
                  "No incident recorded for the audit event." if incident is None
                  else f"{incident[1]} opened incident {incident[0]} for the correlated audit event.")

        response = analyst.post("/records/new", data=dict(form, _csrf=csrf(analyst, "/records/new")))
        assert response.status_code == 303
        assert "Verification work order" in analyst.get(response.location).text
        result = analyst.get("/records", query_string={"q": "Verification work order"})
        check("CTL-08", "Valid write and search", result.status_code == 200
              and "Verification work order" in result.text and "Inventory reconciliation" not in result.text,
              "Token-bearing write redirected with 303; literal search returned the new record.", result)
        response = analyst.get("/records")
        check("CTL-09", "Scoped list and security headers", "Service access review" not in response.text
              and response.headers.get("Cache-Control") == "no-store"
              and "frame-ancestors 'none'" in response.headers.get("Content-Security-Policy", ""),
              "List was owner-scoped, uncacheable and configured to deny framing.", response)

        if incident:
            response = admin.get("/activity")
            assert csrf_request_id in response.text
            response = admin.post(f"/incidents/{incident[0]}/review",
                                  data={"_csrf": csrf(admin, "/activity")})
            with closing(sqlite3.connect(root / "sentinel.sqlite3")) as db:
                state = db.execute("SELECT state FROM incidents WHERE id=?", (incident[0],)).fetchone()[0]
                review = db.execute(
                    "SELECT id FROM audit WHERE request_id=? AND event='incident.reviewed'",
                    (response.headers["X-Request-ID"],),
                ).fetchone()
            check("CTL-10", "Incident review workflow", response.status_code == 303 and state == "Reviewed"
                  and bool(review), f"Administrator marked incident {incident[0]} reviewed and audit recorded it.", response)
            detection["review_audit_id"] = review[0]

        raw_cookie = analyst.get_cookie("sdt_session").value
        response = analyst.post("/logout", data={"_csrf": csrf(analyst, "/")})
        assert response.status_code == 303
        analyst.set_cookie("sdt_session", raw_cookie)
        response = analyst.get("/records")
        check("CTL-11", "Server-side session revocation", response.status_code == 302,
              "The cleared server-side session no longer authenticated the previous browser session.", response)
        response = anonymous.get("/health", environ_overrides={"REMOTE_ADDR": "192.0.2.1"})
        check("CTL-12", "Local request boundary", response.status_code == 403,
              "The application rejected a test-client request with a non-loopback peer.", response)

        auth = app.test_client()
        token = csrf(auth, "/login")
        for _ in range(5):
            assert auth.post("/login", data={"_csrf": token, "username": "synthetic-user"}).status_code == 401
        response = auth.post("/login", data={"_csrf": token, "username": "synthetic-user"})
        check("CTL-13", "Failed sign-in budget", response.status_code == 429,
              "The sixth sign-in attempt in the fixture returned 429.", response)
        with closing(sqlite3.connect(root / "sentinel.sqlite3")) as db:
            row = db.execute(
                """SELECT i.rule FROM incidents i JOIN audit a ON a.id=i.audit_id
                   WHERE a.request_id=? AND a.event='auth.throttled'""", (response.headers["X-Request-ID"],),
            ).fetchone()
        expected = row is None if phase == "baseline" else bool(row and row[0] == "DET-03")
        check("CTL-14", "Throttle detection policy", expected,
              "Throttle was logged without an incident." if row is None else f"{row[0]} opened a correlated incident.")

        # Check the real error response without allowing the test harness to re-raise it.
        app.config["PROPAGATE_EXCEPTIONS"] = False
        app.logger.disabled = True
        try:
            response = anonymous.get("/health", headers={"Host": "invalid.example"})
        finally:
            app.logger.disabled = False
        expected_status = 500 if phase == "baseline" else 400
        check("CTL-15", "Untrusted Host response", response.status_code == expected_status,
              f"Untrusted Host routing probe returned HTTP {response.status_code}.", response)

        audit = app.test_cli_runner().invoke(args=["export-audit"])
        assert audit.exit_code == 0
        (artifacts / f"{phase}-audit.jsonl").write_text(audit.output, encoding="utf-8")
        report = {"phase": phase, "started_utc": started, "completed_utc": utc(),
                  "checks": checks, "csrf_detection": detection}
        report["commit"] = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
        (artifacts / f"{phase}.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"{phase}: {len(checks)} checked; all matched the expected policy behavior.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=["baseline", "retest"])
    parser.add_argument("directory", type=Path)
    options = parser.parse_args()
    run(options.directory, options.phase)
