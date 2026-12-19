# Security policy

SDT is a single-host educational assurance lab for synthetic data. Use the supplied loopback command and store instance files under the local user account. Report suspected weaknesses to the repository owner through a private channel. Include the tested revision, expected behavior and observed result. Leave credentials and session data out of evidence.

Review the [scope and trust assumptions](docs/ARCHITECTURE.md) before changing the listener, authentication or audit pipeline.

Keep local captures, reports, databases and private release archives outside the checkout. Use synthetic screenshots that have been checked for visible identifiers and embedded metadata when updating docs/media. Use a GitHub noreply identity for project commits. The loopback service is reachable by other processes on the same workstation.
