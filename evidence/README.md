# Evidence

Extract the contents of Evidence.zip into this directory or point SDT_EVIDENCE_DIR to the extracted directory. The archived private source release includes its matching evidence. A fresh repository checkout can operate with live telemetry before evidence is installed.

Each manifest record supplies an ID, UTC collection time, file name and SHA-256 digest. The UI hashes files before listing or serving a match. The manifest and vault share a local trust boundary. Controlled events in the evidence came from synthetic fixtures. Hashes verify file integrity against an independently trusted manifest. The collection process determines the evidentiary value of each event.
