# Local installation

Use CPython 3.12 x64 on Windows or a compatible manylinux distribution. Run the applicable commands from the repository root.

~~~powershell
py -3.12 -m venv .venv
$python = ".\.venv\Scripts\python.exe"
& $python -m pip install --require-hashes --only-binary=:all: -r requirements.lock
& $python -m pip check
& $python -m unittest discover -s tests -v
& $python -m flask --app sentinel:create_app seed-demo
& $python -m flask --app sentinel:create_app serve
~~~

~~~sh
python3.12 -m venv .venv
python_bin=.venv/bin/python
"$python_bin" -m pip install --require-hashes --only-binary=:all: -r requirements.lock
"$python_bin" -m pip check
"$python_bin" -m unittest discover -s tests -v
"$python_bin" -m flask --app sentinel:create_app seed-demo
"$python_bin" -m flask --app sentinel:create_app serve
~~~

Open [127.0.0.1:8787](http://127.0.0.1:8787/). Use a synthetic account printed by the seed command. Seeding requires an empty user table. For a private blank workspace, use the local CLI command add-user with a username and choose a password when prompted. Stop the server with Ctrl+C.

The default instance directory holds the SQLite database and generated session key. Choose a separate directory with SDT_DATA_DIR. If port 8787 is occupied, pass --port 8788 to serve and use the corresponding URL.

## Re-run verification

From a Git checkout, run python -m scripts.control_run retest runtime-evidence. For the baseline run, clone the Git bundle and check out the baseline revision listed in the evidence; select baseline as the runner's first argument.

Use python -m flask --app sentinel:create_app export-audit for live JSON Lines. Future Wazuh evaluation can use an exported synthetic file and an independently provisioned manager. Wazuh integration has no verified execution in this release. [Wazuh decoder documentation](https://documentation.wazuh.com/current/user-manual/data-analysis/decoders.html)

## Historical replay from the source ZIP

First verify the distribution against an independently retained checksum list. The replay runs code from the supplied history bundle, so only run a trusted copy. From the extracted project with Git and the locked Python environment installed, run the following with a new destination.

~~~powershell
& .\.venv\Scripts\python.exe -m scripts.build_proof evidence --verify
& .\.venv\Scripts\python.exe -m scripts.replay ..\fresh-replay
~~~

The replay creates two separate detached clones, runs only the in-process synthetic fixture in each and checks the SQLite join before cleanup. It writes independent-review.json and reproduction files in the new folder. It leaves the distributed history, evidence and running application untouched. Expect new identifiers, timestamps, suite durations and a different bundle digest from EV-27, which used the previous backup. Never use --refresh to repair an untrusted inventory.
