<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/logo-light.svg">
    <img src="docs/assets/logo-light.svg" alt="certclock" height="64">
  </picture>
</p>

<p align="center">Catches certificates that expire with their CA, not just on their own.</p>

<p align="center">
  <img src="docs/assets/readme-hero.png" width="800" alt="Terminal output of certclock demo: 13 fictional certificates by expiry window and issue type, then certclock check --fail-on crit listing CRIT and WARN certificates and exit code 2.">
</p>

# CertClock

[![CI](https://github.com/Abbasi26/certclock/actions/workflows/ci.yml/badge.svg)](https://github.com/Abbasi26/certclock/actions/workflows/ci.yml)

CertClock is an agentless certificate expiry radar. It reads the certificate sources you already have and puts them on one local timeline.

A gateway certificate expired overnight, and the same certificate was also sitting in a file on a Linux host. It was issued by an internal CA that itself expires in 70 days. A second server certificate still has 200 days left, but clients will stop trusting it when that CA expires. Tools that watch only TLS endpoints, only files, or only the CA each see one piece. CertClock records all of them, deduplicates by fingerprint, and says which certificate depends on which issuer.

Public TLS lifetimes are already down to 200 days (since 15 March 2026) and are scheduled to reach 47 days in 2029 ([CA/Browser Forum baseline requirements](https://cabforum.org/working-groups/server/baseline-requirements/requirements/)). The 7, 30, and 90 day windows are the ones operations teams actually page on.

## Demo video

[![Demo video for certclock](docs/media/brag.jpg)](docs/media/brag.mp4)

CertClock reads the certificate sources you already have and puts them on one local timeline. The part that matters: it tells you which leaf dies when its CA does. (Click the image to play the video.)

Music: Sascha Ende ([ende.app](https://ende.app)), licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

## Quickstart

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
certclock demo
```

That writes `certclock-demo/` in under a minute. Open `certclock-demo/index.html`. The data is fictional (`example.test`, Example Laboratory). Add `--offline` to skip the loopback TLS servers. Nothing is sent anywhere. `webhook_sent: no` in the summary means the preview file was written and not posted.

Use a fresh or empty `--out` directory. You can rerun in a directory created by this version of the demo as long as it contains only its generated files. For an older demo directory or one holding other files, choose a new path; CertClock leaves the existing contents untouched.

## Gate a pipeline with `certclock check`

`check` is the one-liner for CI, cron, and "is it safe to change this?" moments. It collects ad hoc (or reads an existing `--db`), prints the certificates that need attention, and sets the exit code:

| Exit code | Meaning |
| --- | --- |
| `0` | Nothing at or past the failing level |
| `1` | Something is at WARN (default 30 days), only with `--fail-on warn` |
| `2` | Something is at CRIT (default 7 days) or already expired |
| `3` | Usage or input error, including missing inputs and an incomplete inventory with `--require-complete` |

```bash
certclock check --host vpn.example.test:443 --path /etc/ssl/certs/app.pem
certclock check --db certclock.db --fail-on warn --format json
certclock check --host mail.example.test:443 --warn-days 45 --crit-days 14 --format markdown
certclock check --hosts-file hosts.txt --warn-days 45 --crit-days 14 --format markdown
```

Example text output:

```text
CRIT: 3 certificates, 1 expired, 1 within 7 days, 1 within 30 days
  CRIT    -3d  gone.example.test  (/etc/ssl/certs/gone.pem)
  CRIT     4d  edge.example.test  (10.0.0.8:443 SNI edge.example.test)
  WARN    20d  soon.example.test  (/etc/ssl/certs/soon.pem)
```

For a gate that must not pass on missing data, add `--require-complete`. It
returns 3 for zero certificates, a collection gap, or any collection warning
(including ignored private-key blocks). That takes precedence over
`--fail-on` and applies to saved inventory data too. The command still emits the
report; JSON includes `input_complete` and `warning_count`, but not raw warning text, alongside the expiry
status. Without this option, existing exit behavior is unchanged.

### GitHub Action

```yaml
- uses: Abbasi26/certclock@main   # pin a tag or commit once v0.2 is released
  with:
    hosts: |
      www.example.test:443
      api.example.test:443
    paths: deploy/certs
    warn-days: "30"
    crit-days: "7"
    fail-on: crit        # warn, crit, or never
```

The step writes the Markdown report to the job summary and fails the job on CRIT. `exit-code` is available as a step output.

For a nightly scheduled check of TLS endpoints and certificate files, copy [`examples/certclock-scheduled-check.yml`](examples/certclock-scheduled-check.yml) into your repository's `.github/workflows/` directory and replace the example hosts and paths.

## Real usage

One config file runs every collector that has an input, replaces the local SQLite snapshot, and writes the reports:

```bash
certclock scan --config examples/certclock.yml
```

The example hosts list is comments only, so that command does not open a network connection. Point `hosts_file` and `file_paths` at your own inventory when you are ready.

Reports in the output directory:

| File | What it is |
| --- | --- |
| `index.html` | Self-contained timeline with expired, 7, 30, 90 day, and later buckets |
| `calendar.ics` | One event per certificate inside the horizon (default 90 days), with 30, 7, and 1 day reminders. Events do not block availability in calendar apps that honor iCalendar transparency. |
| `checkmk.out` | Checkmk local-check text. WARN at 30 days, CRIT at 7 days or already expired |
| `certclock.prom` | Prometheus textfile snapshot |
| `inventory.json`, `inventory.csv` | The same rows for anything else |
| `report.md` | Markdown summary and table, sorted by expiry, with the issuing CA column, for issues, wikis, and chat |
| `webhook-preview.json` | The notification body. Not sent |

You can also collect one source at a time and report later:

```bash
certclock collect tls --db certclock.db --hosts hosts.txt
certclock collect files --db certclock.db --path /etc/ssl/certs --path /etc/pki/tls/certs
certclock import windows --db certclock.db stores.json
certclock import adcs --db certclock.db issued.csv --issuer "CN=Example Laboratory Issuing CA"
certclock import linux --db certclock.db web01.json
certclock report --db certclock.db --out certclock-out --owners owners.yml
certclock checkmk --db certclock.db --owners owners.yml
```

`report` refuses to write any files if one of its output paths points to the inventory database.

`scan` starts from an empty database. `collect` and `import` replace previous rows from that same source and leave the others. Delete the database for a full reset. The database is the latest snapshot, not a history of past scans. ADCS imports reject missing or malformed CSV exports before replacing the snapshot, including duplicate recognized columns and incomplete issued-certificate rows. A header-only valid certificate view may intentionally clear the ADCS snapshot.

### TLS endpoints

`hosts.txt` is one endpoint per line. `#` comments are ignored.

```text
vpn.example.test:443
10.0.0.8:8443 vpn.example.test
[2001:db8::10]:443 vpn.example.test
```

The optional second field is the SNI name and the name checked against the SAN (or the common name, if the certificate has no SAN). CertClock records the leaf and every other certificate the handshake presented. On Python 3.13+ it uses `SSLSocket.get_unverified_chain()`. On older 3.11 and 3.12 it uses `openssl s_client -showcerts` when `openssl` is on `PATH`, and otherwise keeps the leaf only. A leaf-only read is not reported as a missing intermediate, because the chain was not seen.

Use `imap://` to check a mail server's STARTTLS certificate without signing in or reading mail. The default port is 143; an explicit port and optional SNI name are supported in `--host` and hosts files. Missing or rejected STARTTLS is reported as a collection gap.

```bash
certclock check --host imap://mail.example.test --fail-on warn
```

### Files

Directories are walked for `.pem`, `.crt`, `.cer`, `.der`, `.pfx`, and `.p12`. A file you pass directly is read even if the suffix is unusual. Certificate blocks are stored. `PRIVATE KEY` blocks are ignored and called out in a warning. Password-protected PKCS#12 is skipped. CertClock does not prompt for a password and does not try one. Export the public certificates yourself (`openssl pkcs12 -nokeys`) if you need them in the inventory. Files larger than 2 MB are skipped.

### Windows certificate stores

v0.1 does not open WinRM. Run the read-only script on the Windows host, copy the JSON back, and import it. The script opens stores with `ReadOnly` and `OpenExistingOnly`. It writes the SHA-256 thumbprint, subject, issuer, serial, dates, SAN, key type, key size, signature algorithm, and `has_private_key`. It does not write the key.

```powershell
pwsh -File src/certclock/bundled/Get-CertClockStore.ps1 -OutFile stores.json
```

`certclock export-collectors --dest ./collectors` copies that script, the Linux collector, and the Ansible playbook out of the installed package.

### ADCS

Produce a CSV on the CA with `certutil -view`. This is the shape that imports cleanly; column labels are matched loosely (`Request Common Name` and `RequestCommonName` are the same idea), and a `CertUtil:` footer is ignored:

```text
certutil -view -restrict "Disposition=20" -out "RequestID,RequesterName,RequestCommonName,RequestDisposition,CertificateTemplate,SerialNumber,NotBefore,NotAfter" csv > issued.csv
```

Rows whose disposition is present and not issued (`20`) are skipped, so a revoked certificate does not sit on the renewal timeline. Dependency notes need the issuer DN. Add an issuer column, pass `--issuer`, or set `issuer` under `adcs_csv` in the config. CertClock does not run `certutil` and does not load PSPKI.

### Linux files

Missing, unreadable or malformed Linux exports fail the collection rather than replacing the previous inventory with an apparently empty result. An explicit empty certificate list is still valid.

The Ansible playbook is read-only apart from uploading its own script to a temporary directory (Ansible removes that copy) and writing JSON on the controller:

```bash
certclock export-collectors --dest ./collectors
ansible-playbook collectors/certclock-linux.yml -i inventory.ini
certclock import linux --db certclock.db ./certclock-linux/web01.example.test.json
```

Inventory group name: `certclock_linux`. Default search paths are `/etc/ssl` and `/etc/pki`. Override `certclock_paths`. The remote script shells out to `openssl`, prints JSON on stdout, and never prints a private key. You can run `collect_linux_certs.py` by hand on a host without Ansible.

The same playbook is also packaged as the Ansible collection `abbasi26.certclock` (sources in [`ansible/collection`](ansible/collection), built by `ansible/build-collection.sh`). Once it is published on Ansible Galaxy: `ansible-galaxy collection install abbasi26.certclock`, then `ansible-playbook abbasi26.certclock.certclock_linux -i inventory.ini`.

### Owners and dependencies

`owners.yml` is applied when the report is built, so editing it does not require another collection. The first matching rule wins. Every rule needs a non-empty `match` map. Unknown match keys are an error.

Match keys: `common_name`, `common_name_contains`, `subject_contains`, `issuer_contains`, `san_contains`, `san_suffix`, `source`, `source_detail_contains`, `serial`, and `any: true` as an explicit catch-all.
If present, `any` must be the YAML boolean `true`; other values are rejected. When `source` and `source_detail_contains` are combined, both must match the same observation of the certificate.

When one certificate's issuer is another certificate in the inventory, the report says so. Matching prefers the authority key identifier, then the issuer DN. If the issuer expires before the leaf, the finding is `issuer_expires_first`: clients stop trusting the leaf when the CA expires. A TLS handshake that omitted an intermediate you have is `chain_omits_issuer`. A handshake that omitted an issuer you do not have is `missing_intermediate`. A self-signed root is not flagged just because the server did not send it. Other findings:

| Code | Meaning |
| --- | --- |
| `expired`, `expires_within_7`, `expires_within_30`, `expires_within_90` | The tightest expiry window |
| `san_mismatch` | The name you connected with is not in the SAN (or the CN, if there is no SAN) |
| `weak_key` | RSA shorter than 2048 bits (configurable), EC shorter than 256 bits, or any DSA key |
| `sha1` | Signature algorithm is SHA-1 |
| `long_validity` | End-entity certificate valid for longer than `max_validity_days` (default 100, `0` turns it off). Names the CA/Browser Forum limit for its issue date and, for ADCS rows, the certificate template |
| `self_signed` | End-entity certificate, or a self-signed certificate we cannot tell is a CA |
| `issuer_not_in_inventory` | No chain was observed and the issuer was not collected, so the dependency cannot be timed |

### Validity limits (CA/Browser Forum SC-081v3)

Since Ballot [SC-081v3](https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/) the Baseline Requirements (section 6.3.2) cap the validity of publicly trusted TLS server certificates by the date they were issued:

| Issued | Maximum validity |
| --- | --- |
| before 15 Mar 2026 | 398 days |
| from 15 Mar 2026 | 200 days |
| from 15 Mar 2027 | 100 days |
| from 15 Mar 2029 | 47 days |

`long_validity` uses your own threshold, `max_validity_days` in the config or `--max-validity-days` on `report`, `notify`, `checkmk`, and `check`. The default of 100 days flags what will no longer be issuable publicly from March 2027, so internal templates and renewal automation can be shortened in time. The message also says whether the certificate exceeds the limit that applied on its own issue date. That limit binds public CAs only; for an internal ADCS template it is a hint, and the message names the template. CA certificates are not flagged. `check` lists these certificates as `LONG` lines (`long_validity` in JSON) but does not change its exit code.

### Intune Certificate Connector events

Intune shows the health of the Certificate Connector for Microsoft Intune only in the admin center; the separate [Graph beta `ndesConnector` resource](https://learn.microsoft.com/en-us/graph/api/resources/intune-deviceconfig-ndesconnector?view=graph-rest-beta) does not expose that status and is not used by this check. The connector does log locally. Microsoft Learn documents the log (Applications and Services Logs > Microsoft > Intune > Certificate Connectors, Admin and Operational), the event source `Microsoft-Intune-CertificateConnectors`, and every event ID ([overview, Logging](https://learn.microsoft.com/en-us/intune/fundamentals/certificates/connector/overview#logging), [install](https://learn.microsoft.com/en-us/intune/fundamentals/certificates/connector/setup-connector)).

On the connector server, export the events read-only and evaluate them anywhere:

```powershell
powershell -ExecutionPolicy Bypass -File Get-CertClockIntuneConnector.ps1 -Hours 168 -OutFile intune.json
```

```bash
certclock intune-connector --path intune.json --window-hours 24
```

The export holds event ID, UTC time, level and log name only, no message text (events can name devices, users and thumbprints). The result is `failure` (exit 2) when the newest health upload event is 5002 `HealthMessageUploadFailure` or a documented `*Failure` event occurred in the window, `warning` (exit 1) for 5001 or a documented retry event, no recent successful health upload, or an incomplete, stale or inconsistent export (including read errors), and `ok` (exit 0) only for recent successful evidence without detected gaps. The collector records time at second precision; if different health-upload outcomes share the newest timestamp, CertClock uses the highest severity and reports the ambiguity instead of treating input order as chronology. The window (1–8760 hours, default 24) is an operator choice, not a Microsoft-defined health SLA. The report includes the collection timestamp and allows up to five minutes between collection and evaluation; a longer gap warns rather than claiming current evidence. Raw read-error details are omitted from text and JSON reports; the input file itself may still contain local details. This is the connector's own view, not the admin-center status. Service state and the connector's client certificate are not checked, because Learn does not document their names for the current connector.

### Checkmk and Prometheus

`certclock checkmk` prints local-check lines and exits 0. Checkmk reads the status number, not the exit code. A missing database is reported as state 3 (UNKNOWN), never as an empty OK. Put a shell wrapper on the agent:

```sh
#!/bin/sh
exec certclock checkmk --db /var/lib/certclock/certclock.db --owners /etc/certclock/owners.yml
```

`certclock.prom` is a textfile for `node_exporter`. Rewrite it on a schedule. CertClock does not listen for scrapes.

### Webhook

Webhooks are off. `scan` writes `webhook-preview.json` and does not post it. `--send` is the switch that transmits, and it still prints the preview first.

```bash
certclock notify --db certclock.db --preview
certclock notify --db certclock.db --send --url https://hooks.example.test/certclock --format slack
certclock notify --db certclock.db --send --url https://hooks.example.test/certclock --only-on-change
certclock scan --config certclock.yml --send
```

`scan --send` also requires `webhook.enabled: true` and `webhook.url` in the config. Formats are `generic` (JSON), `slack` (`{"text": ...}`), and `teams` (MessageCard). The URL must be `http://` or `https://`. Only certificates inside `notify_within_days` (default 30), including already expired ones, are included.

Add `--only-on-change`, or set `webhook.only_on_change: true` for `scan`, to notify once when a certificate first reaches WARN or CRIT and again whenever it moves between OK, WARN, and CRIT. The first successful send records all observed levels; an all-OK first run writes the baseline without posting. State is kept beside the resolved database as `certclock.db.notify-state.json`. Preview-only runs never change it, incomplete collections are rejected, and only a successful HTTP 2xx response advances it. The database directory must be writable, and only one change-only sender should use a database at a time.

## Required permissions

CertClock does not change remote systems. The only write outside the output directory and the SQLite file is a webhook POST, and only with `--send`.

| Source | What it needs |
| --- | --- |
| TLS | A network path to `host:port`. No certificate, no login |
| Files | Read access to the certificate files. A private key in the same PEM is ignored |
| Windows script | Permission to open the store read-only. LocalMachine stores usually need an administrator. The script does not export keys |
| Intune connector script | Read access to the connector event log on the connector server (local administrators have it). No Intune or Graph permission |
| ADCS CSV | Whoever runs `certutil -view` needs read access on the CA. CertClock only reads the file they produce |
| Ansible | SSH as an account that can read the certificate paths. `become` is off. Ansible stages the collector script in a temp directory on the host |
| Webhook | Outbound HTTP from the machine running CertClock, and only after `--send`; change-only delivery also needs write access beside the database |

Treat `certclock.db` and the reports as an inventory: they contain host names, paths, and certificate metadata.

## How this differs from existing tools

Each source already has a specialist. CertClock is the read-only join, not a replacement for issuing or for a full CLM suite.

| Tool | What it already does | What CertClock does not copy |
| --- | --- | --- |
| [CertAlert](https://www.redkestrel.co.uk/products/certalert/faq) | Commercial TLS discovery, reports, and mail | No CA database, no stores, no file inventory |
| [Certimate](https://github.com/certimate-go/certimate) | ACME issuance and deployment | Not an inventory of internal certificates |
| [x509-certificate-exporter](https://github.com/enix/x509-certificate-exporter) | Prometheus metrics for files and Kubernetes secrets | No MS-CA, no Windows stores; expects Prometheus |
| [blackbox_exporter](https://github.com/prometheus/blackbox_exporter) | Probe a TLS endpoint | No inventory and no other sources |
| [PSPKI](https://github.com/Crypt32/PSPKI) | Deep ADCS queries such as issued-request filters | A library, not a timeline. CertClock imports `certutil` CSV instead of wrapping PSPKI |
| [No-Cert-Left-Behind](https://github.com/SamErde/No-Cert-Left-Behind) | ADCS expiry report by template | ADCS only |
| [Keyfactor Command](https://www.keyfactor.com/products/command/) | Commercial discovery, inventory, alerts, and renewal, with orchestrator agents | CertClock does not renew certificates and does not install an agent |
| [Intune Certificate Connector](https://learn.microsoft.com/en-us/intune/device-configuration/certificates/pkcs-profiles) | Issues SCEP and PKCS certificates | No expiry radar. Intune inventory is not in v0.1 |

## Development

How to contribute is in [CONTRIBUTING.md](CONTRIBUTING.md).

```bash
pip install -e ".[dev]"
pytest -q
```

The pytest suite generates its own certificates and talks only to `127.0.0.1` when it exercises TLS. The Windows script has a Pester 5 test (`tests/powershell/Get-CertClockStore.Tests.ps1`) that builds a certificate in process and checks the export has no private key.

Collectors are objects with `collect() -> CollectionResult`. `Inventory.ingest` accepts any object that returns that shape, which is how a caller adds a source the CLI does not know. The built-in collectors are also registered as `certclock.collectors` entry points. `scan` itself runs the built-ins selected by the config file; it does not download or execute third-party code.

## Roadmap

See [ROADMAP.md](ROADMAP.md) for v0.2 progress and good first issues.

- Read-only Intune SCEP/PKCS inventory
- An optional WinRM runner for the Windows script that already ships
- STARTTLS for LDAP (SMTP and IMAP are supported)
- Invoking `certutil` on a local CA, still read-only
- Keeping more than the latest snapshot

## Limitations

- No renewal, no store changes, no remote remediation
- No Intune, no Kubernetes, no STARTTLS in v0.1
- Windows and Linux hosts are collected by the script or playbook, then imported. CertClock does not open WinRM or SSH itself
- ADCS is a CSV import, not a live CA query
- Issuer linking is the authority key identifier when we have one, otherwise a normalized issuer/subject string. Odd DN encodings can miss a link
- Password-protected PKCS#12 is skipped
- A TLS stack that cannot show the chain (no `get_unverified_chain`, no `openssl`) records the leaf and does not claim the intermediate was missing
- The Checkmk file is local-check text, not a compiled check plugin
- Webhook delivery is a single POST with no retry

## Status

Version 0.2.0, early but usable. Python package `certclock` (CLI `certclock`). MIT licensed. Every push runs the test suite in GitHub Actions (`.github/workflows/ci.yml`).

## Install

```sh
pip install .
```

## Tests

```sh
python -m pytest   # plus: pwsh -c "Invoke-Pester tests/powershell"
```

## License

MIT. Copyright (c) 2026 Wasaf Abbasi.

## Kurzfassung (Deutsch)

CertClock ist ein lokales Kommandozeilenwerkzeug ohne Agenten. Es sammelt öffentliche Zertifikatsdaten von TLS-Endpunkten, PEM/DER/PFX-Dateien, einem nur lesenden PowerShell-Export der Windows-Zertifikatsspeicher, einem `certutil -view`-CSV der Microsoft-CA und einem Ansible-Lauf für Linux-Dateien. Dieselbe Zertifikatsdatei wird über den SHA-256-Fingerabdruck zusammengeführt. Ein YAML-Mapping setzt Owner und Dienst. Der Bericht zeigt, welches Blatt von welcher ausstellenden CA abhängt, auch wenn die CA früher abläuft als das Blatt. Ausgaben sind eine HTML-Zeitleiste (7/30/90 Tage), eine ICS-Datei mit Erinnerungen, Checkmk-Local-Check-Text, eine Prometheus-Textdatei, JSON und CSV. Private Schlüssel werden nicht gespeichert, passwortgeschützte PFX-Dateien werden ausgelassen. Es gibt keine Telemetrie. Ein Webhook geht nur mit `--send` hinaus. Der Befund `long_validity` meldet End-Entity-Zertifikate mit einer Laufzeit über `max_validity_days` (Standard 100 Tage) und nennt die CA/B-Forum-Grenze zum Ausstellungsdatum (398/200/100/47 Tage nach SC-081v3) sowie bei ADCS die Vorlage. `certclock demo` zeigt den Ablauf mit erfundenen `example.test`-Daten in unter einer Minute, ohne echte Infrastruktur.

`certclock check` ist das Gate für CI und Cron. Es liest (oder sammelt ad hoc) Zertifikate, listet die, die Aufmerksamkeit brauchen, und setzt den Exit-Code: `0` = nichts Kritisches; `1` = WARN (Standard 30 Tage), nur mit `--fail-on warn`; `2` = CRIT (Standard 7 Tage) oder bereits abgelaufen; `3` = Nutzungs-/Inputfehler. Typischer Aufruf: `certclock check --host vpn.example.test:443 --fail-on crit`.
