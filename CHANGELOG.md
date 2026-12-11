# Changelog

## Unreleased

- Updated `cryptography` to 51.0.1. The upstream 51.0 release tightened X.509 parsing; some non-conforming older certificates (for example, ones with an empty Subject Alternative Name extension) may no longer be readable. DSA support is deprecated upstream, not yet removed. If you use the composite action, pin a tested commit rather than `@main` and validate the update with a representative certificate set before changing your pin. See the [upstream changelog](https://cryptography.io/en/51.0.1/changelog/).
- Removed internal restore notes and the original agent task prompt (`RESTORE_REPORT.md`, `SPEC.md`) from the repository root.
- IMAP STARTTLS certificate checks via `imap://host[:port]` in endpoint lists and `check --host`, with port 143 by default and optional SNI, without mailbox access
- Input errors fail loudly: `check` exits 3 when a `--path` or `--db` does not exist instead of reporting "OK: 0 certificates"; `report` and `notify` refuse a missing database instead of creating an empty one; `checkmk` reports UNKNOWN for a missing database; `scan --config` with invalid YAML prints the line and column instead of a traceback.
- Webhooks: optional `--only-on-change` delivery for `notify` and `scan`, with per-certificate OK/WARN/CRIT state, first-run baselines, transition details in previews and payloads, and state advancement only after HTTP 2xx
- CI: the setuptools build backend is in the hash-pinned `requirements-ci.txt`, and the project is installed with `--no-build-isolation`, so the build no longer downloads an unhashed setuptools.
- Action: `action.yml` installs runtime dependencies from the hash-pinned `requirements-action.txt` (`--require-hashes`, compiled from `requirements-action.in`), then CertClock itself with `--no-deps --no-build-isolation`.
- Dependabot: weekly Python updates (uv ecosystem) for `pyproject.toml`, `requirements-ci.in` and the hash-pinned `requirements-ci.txt`. `requirements-ci.txt` is now compiled from `requirements-ci.in` so Dependabot can recompile it with hashes.
- Dependencies: runtime, dev and build requirements in `pyproject.toml` are pinned to exact versions (`==`). CI installs from the hash-pinned `requirements-ci.txt` (`pip install --require-hashes`), then the project itself with `--no-deps`. Prompted by the malicious `agent-framework` 1.26.1/1.26.2 releases on PyPI ([MAL-2026-20101](https://osv.dev/vulnerability/MAL-2026-20101)); none of these projects depend on it.
- `certclock intune-connector` and `Get-CertClockIntuneConnector.ps1`: read-only export of the Certificate Connector for Microsoft Intune events (source `Microsoft-Intune-CertificateConnectors`) and a rating from the event IDs documented on Microsoft Learn: health upload 5000/5001/5002, `*Failure` and retry events. Exit 0/1/2. No message text is exported
- `long_validity` finding: end-entity certificates valid for longer than `max_validity_days` (default 100, `0` off; `--max-validity-days` on the CLI). The message names the CA/Browser Forum SC-081v3 limit for the issue date (398/200/100/47 days) and the ADCS certificate template. `check` lists them without changing the exit code

### Fixed

- `check --db` with `--host`/`--path` no longer writes to the production database; ad-hoc data is collected into a temporary database and merged in memory
- Certificates from the production DB and ad-hoc inputs are deduplicated by SHA-256 fingerprint with observations merged (e.g., `file` + `tls` sources combined)
- Cross-database issuer matching works: a leaf from `--path` with issuer only in `--db` gets `issuer_expires_first` finding
- Unreadable or corrupt `--db` file now exits with code 3 (catches `sqlite3.Error` explicitly)

## 0.2.0 - 2026-10-28

- `certclock check`: CI and cron gate with exit codes 0/1/2/3, ad hoc `--host`/`--path` collection or `--db`, `--fail-on warn|crit|never`, and `text`, `json`, or `markdown` output
- GitHub Action (`action.yml`) that runs `check` and writes the Markdown report to the job summary
- `report.md`: Markdown summary written next to the other reports
- ROADMAP.md with good first issues, issue forms, and a pull request template
- Renamed the project from `certpilot` to `certclock`: package, CLI, environment variables, files and docs. Entries below use the old name.

## 0.1.0 - 2026-10-21

First release.

- TLS hosts, PEM/DER/PFX files, a Windows certificate-store JSON export, an ADCS `certutil -view` CSV, and Linux JSON from the included Ansible playbook
- SQLite inventory deduplicated by SHA-256 of the public certificate, with owner rules and issuer dependency notes
- HTML timeline (expired, 7, 30, 90 days, later), ICS reminders, Checkmk local-check text, Prometheus textfile, JSON, and CSV
- Webhook preview for generic JSON, Slack, and Teams. Nothing is sent unless `--send` is passed
- `certpilot demo` builds a fictional inventory, optionally scans loopback TLS servers, and writes the reports
- pytest coverage that generates its own certificates and does not need an external network
