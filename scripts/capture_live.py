"""Verify the actual Windows loopback listener and capture the browser UI."""

import argparse
import json
import os
from pathlib import Path
import platform
import socket
import subprocess
import sys
import sysconfig
import tempfile
import time
from urllib import request

from scripts.control_run import csrf, seed, sign_in
from sentinel import create_app, utc


def capture(output):
    if platform.system() != "Windows":
        raise RuntimeError("This capture harness checks the Windows TCP listener through netstat.")
    output = output.resolve()
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        app = create_app({"DATA_DIR": folder, "TESTING": True})
        users = seed(app)
        admin, analyst = app.test_client(), app.test_client()
        assert sign_in(admin, "demo-admin", users["demo-admin"]).status_code == 303
        assert sign_in(analyst, "demo-analyst", users["demo-analyst"]).status_code == 303
        assert analyst.get("/users").status_code == 403
        assert analyst.post("/records/new", data={"title": "Demo fixture"}).status_code == 403
        assert "Request integrity enforced" in admin.get("/activity").text
        assert admin.post("/incidents/2/review", data={"_csrf": csrf(admin, "/activity")}).status_code == 303
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        url = f"http://127.0.0.1:{port}"
        env = dict(os.environ, SDT_DATA_DIR=str(folder), SDT_EVIDENCE_DIR=str(output),
                   PYTHONPATH=sysconfig.get_path("purelib"))
        # The venv Windows executable redirects to a different process. Use the
        # same interpreter and installed dependencies without the redirector.
        server_cmd = [sys._base_executable, "-m", "flask", "--app", "sentinel:create_app",
                      "serve", "--port", str(port)]
        with (folder / "server.log").open("w", encoding="utf-8") as log:
            server = subprocess.Popen(server_cmd, env=env, stdout=log, stderr=log)
            try:
                opener = request.build_opener(request.ProxyHandler({}))
                for attempt in range(40):
                    try:
                        with opener.open(url + "/health", timeout=1) as response:
                            assert response.status == 200
                            http = {"status": response.status,
                                    "request_id": response.headers["X-Request-ID"],
                                    "content_type": response.headers["Content-Type"],
                                    "cache_control": response.headers["Cache-Control"],
                                    "body": json.load(response)}
                        break
                    except OSError as error:
                        if server.poll() is not None or attempt == 39:
                            startup_log = (folder / "server.log").read_text(
                                encoding="utf-8", errors="replace"
                            ).strip()
                            raise RuntimeError(f"Loopback health request failed. Server log: {startup_log}") from error
                        time.sleep(.25)
                output_text = subprocess.check_output(["netstat", "-ano", "-p", "TCP"], text=True)
                listeners = [line.split() for line in output_text.splitlines()
                             if line.split() and line.split()[-1] == str(server.pid)
                             and "LISTENING" in line]
                assert [entry[1] for entry in listeners] == [f"127.0.0.1:{port}"], listeners
                assert http["body"] == {"service": "sdt", "status": "ok", "scope": "loopback"}
                http["collected_utc"] = utc()
                http["application_pid"] = server.pid
                http["listener_rows"] = listeners
                http["url"] = url + "/health"
                with (output / "v5-live-http.json").open("w", encoding="utf-8") as stream:
                    json.dump(http, stream, indent=2)
                    stream.write("\n")
                # Child uses generated credentials only in this temporary run.
                capture_env = dict(
                    env, SDT_CAPTURE_ORIGIN=url, SDT_CAPTURE_DIRECTORY=str(output),
                    SDT_CAPTURE_ADMIN=users["demo-admin"], SDT_CAPTURE_ANALYST=users["demo-analyst"],
                )
                subprocess.run(["node", "scripts/browser_capture.cjs"], env=capture_env, check=True, timeout=100)
            finally:
                server.terminate()
                server.wait(timeout=10)
    print("Live HTTP response, binding assertion and browser screenshots recorded.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    capture(parser.parse_args().directory)
