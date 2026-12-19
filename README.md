![SDT · Security Decision Tracer — web application controls and incident detection](docs/media/banner.png)

[![Verify defensive controls](https://github.com/abooddmour/SDT-AYMAN/actions/workflows/verify.yml/badge.svg?branch=main)](https://github.com/abooddmour/SDT-AYMAN/actions/workflows/verify.yml)
![Python 3.12](https://img.shields.io/badge/Python-3.12-24445B)
[![MIT License](https://img.shields.io/badge/license-MIT-24445B)](LICENSE)

SDT (Security Decision Tracer) is a local Flask and SQLite application for tracing a security decision from an HTTP response to the audit event, detection rule and incident that follow. Analysts work with their own records. Administrators can inspect all records and review incidents.

[Architecture](docs/ARCHITECTURE.md) · [Verified findings](reports/ASSESSMENT.md) · [Run locally](#run-locally)

![SDT workspace and control results in a synthetic session](docs/media/overview.png)

## How a denial reaches the reviewer

```mermaid
flowchart LR
    B[Local browser] -->|HTTP 127.0.0.1| F[Flask]
    F --> P[Session and access checks]
    P --> A[(SQLite audit)]
    A -->|Matched event| I[(Linked incident)]
    I --> R[Administrator review]
    R --> A
```

The application uses scrypt password hashes, revocable sessions and per-session CSRF tokens. Its evidence view reads a separately supplied manifest and verifies file digests. The comparison page connects historical test results to audit and incident records.

## Verified outcomes

| Historical observation | Retest |
|---|---|
| FND-01 · The application rejected an invalid form, but the denial had no incident. | HTTP 403 persisted. DET-02 opened a correlated incident that an administrator reviewed. |
| FND-02 · Sign-in throttling produced an audit event without an incident. | HTTP 429 persisted. DET-03 opened an incident. |
| FND-03 · An untrusted Host caused a server error during rejection. | The corrected handler returned HTTP 400. |

A separate browser comparison requested the same synthetic record under both roles. The analyst received 403 and the administrator received 200. The denied request correlated to DET-01. [Assessment detail and screenshots](reports/ASSESSMENT.md)

![Recorded baseline and retest for the three findings](docs/media/comparison.png)

## Run locally

From the repository root on Windows with CPython 3.12 x64 installed:

~~~powershell
py -3.12 -m venv .venv
$python = ".\.venv\Scripts\python.exe"
& $python -m pip install --require-hashes --only-binary=:all: -r requirements.lock
& $python -m flask --app sentinel:create_app seed-demo
& $python -m flask --app sentinel:create_app serve
~~~

Open [the local application](http://127.0.0.1:8787/) with a generated demo account. The seed command expects an empty user table. The live workflows use the local database. The historical comparison requires the private release evidence installed separately.

## Documentation

- [Architecture and trust boundaries](docs/ARCHITECTURE.md)
- [Linux installation, configuration and verification](docs/DEPLOYMENT.md)
- [Detection and incident review](reports/INCIDENT-RESPONSE.md)
- [Research and attribution](docs/RESEARCH.md)
- [Security policy](SECURITY.md) and [MIT license](LICENSE)

The assessment covers selected defensive controls. An intentionally vulnerable educational edition and a full penetration test are outside the scope of this version.

## Authors

- Abdel Rahman Wasfi Fawwaz Aldhmour
- Ayman Thaer Radwan Al Rawash

Released under the [MIT license](LICENSE).
