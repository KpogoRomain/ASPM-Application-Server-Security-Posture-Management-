# After `./setup.sh`: what is left for you

`setup.sh` prints the items that apply to *your* installation and saves them in `INSTALL_SUMMARY.md`.
This page explains every possible item. Do them in this order; sections for components you did not install can be skipped.

## 1. Log in and change nothing yet

| Service | Address (default) | User | Password |
|---|---|---|---|
| DefectDojo | http://localhost:8080 | `admin` | `grep DD_ADMIN_PASSWORD .env` |
| Dependency-Track | http://localhost:8082 | `admin` | `grep DT_ADMIN_PASSWORD .env` |

By default both only listen on the machine itself. From your laptop use an SSH tunnel (setup prints the exact command),
or re-run `./setup.sh` and answer *yes* to "reachable from other machines" (then protect them: docs/SECURITY.md).

Run `./aspmctl doctor`. Expect `OK` for config, manifests, state db, defectdojo and (if installed) dependency-trk.
`WARN` lines are optional features that are not configured.

## 2. DefectDojo (do this once, 15 minutes)

**a. Users.** Configuration > Users: create one user per person. Give your lead developer a *Global role* of Reader or Writer
(not superuser) so every present and future product is visible to them.

**b. E-mail and notifications.** If you gave setup.sh an SMTP server and the administrators' addresses, it did this for you:
* the mail transport: `dojo/extra.env` holds `DD_EMAIL_URL` in DefectDojo's format, e.g. `smtp+tls://me%40gmail.com:app_password@smtp.gmail.com:587`
  (`smtp+tls` = STARTTLS, `smtp+ssl` = implicit TLS on 465, `smtp` = no encryption; user name and password percent-encoded, `@` = `%40`);
* *Configuration > System Settings*: mail notifications on, "Mail notifications to" = the administrators, sender address;
* system-wide notifications with the **Mail** channel for: *Scan added* (a scan with findings was imported), *SLA breach* (and the combined
  version), *Risk acceptance expiration*. The first administrator address is also the e-mail of the built-in `admin` account.

Check it: import a scan (`aspm run <asset> --tool <t>`) and look for the mail, or send a test with
`docker compose exec uwsgi python manage.py shell -c "from django.core.mail import send_mail; send_mail('ASPM test','ok','from@example.com',['you@example.com'])"`.
Too many mails? *Scan added* fires for every imported scan: trim the events in *Configuration > Notifications*.
Other people get mail only when they enable it under their own user > Notifications. To change the SMTP server or the administrators: `./setup.sh` again.

**c. SLA.** setup.sh tried to set Critical 7 / High 30 / Medium 90 / Low 180 days. Check Configuration > SLA Configuration.
(The executive report computes its own SLA by ASPM priority P1 7d, P2 30d, P3 90d, P4 180d.)

**d. Your first asset.** See "Create an asset from the command line" in docs/USER_GUIDE.md. An *asset* is a Dojo **Product** (product type
`Applications` or `Infrastructure`, both created for you) with tags and a small `---aspm---` block in its description.
Start with one that is safe to scan. The easiest way is the wizard: `aspm assets add` (see docs/USER_GUIDE.md). Then:

```bash
./aspmctl assets validate
./aspmctl run <asset-name> --tool trivy --dry-run     # shows the exact docker commands
./aspmctl run <asset-name> --tool trivy               # real scan, results appear in Dojo
```

**e. If `aspm doctor` or setup reported a "service account" problem.** Create a Dojo user `aspm-orchestrator` (no superuser),
Configuration > Global Roles: role *Maintainer* (or *Writer* if you do not want `aspm assets add/edit`). Log in as that user, user menu > API v2 Key, put it in `.env` as `DOJO_TOKEN='...'`,
then `./aspmctl restart`.

## SMTP: what is accepted

ASPM sends alert and report e-mails itself (plain SMTP client); DefectDojo and Dependency-Track send their own notifications through the same SMTP account, configured for you by setup.sh. The administrators you name receive all of it.

| Setting | Accepted |
|---|---|
| Port / encryption | **587 + STARTTLS** (default), **465 + implicit TLS (ssl)**, or **no encryption** (internal relay, e.g. port 25). Any port number works; pick the encryption to match |
| Login | username + password (plain `AUTH`, sent only after TLS unless you chose `none`). Used only when **both** are set; leave the user empty for an unauthenticated relay |
| Sender / recipients | one sender address; a comma-separated list of alert recipients; a separate list for reports |
| Certificates | the server certificate must be trusted by the public CA store of the container. A private/internal CA or a self-signed certificate is **not** supported: use a relay with a public certificate, or `none` on a trusted internal network |

Not supported: OAuth2 / "modern auth" and client certificates. In practice:
* **Gmail**: use an *app password* (2-step verification on), `smtp.gmail.com`, 587 + starttls.
* **Microsoft 365**: SMTP AUTH is often disabled; use an authenticated relay (your mail gateway, or a connector that allows your server's IP) instead.
* Transactional providers (SES, SendGrid, Mailgun, Brevo ...): use their SMTP credentials on 587.
* Passwords must not contain a single quote `'` (setup refuses it; change the password or edit `.env` carefully).

Check it: `aspm notify test` (ASPM's own mail). The same SMTP account is configured for DefectDojo (`dojo/extra.env`) and Dependency-Track (by setup.sh): see section 2b.

## 3. Dependency-Track (if installed)

* setup.sh changed the default `admin/admin` password, created the API key for team *Automation*
  (permissions BOM_UPLOAD, PROJECT_CREATION_UPLOAD, VIEW_PORTFOLIO, PORTFOLIO_MANAGEMENT) and stored it as `DT_TOKEN`.
* **DefectDojo integration.** setup.sh tries to switch it on. Open Administration > Integrations > DefectDojo and confirm it shows
  *enabled* with URL `http://defectdojo:8080` and an API key. If not, enable it, set that URL, paste the value of `DOJO_TOKEN`.
  (Use the container name `defectdojo`, not `localhost`: DT must reach Dojo from inside its own container.)
* **E-mail.** setup.sh gives Dependency-Track the same SMTP account as the rest of ASPM (Administration > Configuration > Email). Its "SSL/TLS" switch means
  STARTTLS; implicit SSL on port 465 may not work in DT, so prefer 587.
* **Alerts to the administrators.** Two alert rules were created (Administration > Notifications > Alerts), publisher *Email*, destination = the administrators:
  *ASPM administrators: vulnerabilities* (scope Portfolio: New Vulnerability, New Vulnerable Dependency, Policy Violation, BOM Processing Failed) and
  *ASPM administrators: system errors* (Analyzer Error). Running `./setup.sh` again updates them; edit or add rules in the UI as you like.
* **Vulnerability sources.** NVD is on by default. setup.sh also enabled **Google OSV Advisories for every ecosystem** this DT offers (answer *no* to that setup question
  to skip it). The first sync of all ecosystems downloads several GB and can take hours (see `aspm logs dtrack-apiserver`); untick what you do not need in
  Administration > Vulnerability Sources > Google OSV Advisories. GitHub Advisories need a token and are not enabled.
* Known limitation: DT's internal analyzer finds nothing for OS packages of Alpine/Debian images (they have no CPE); it is strong for
  application dependencies (npm, PyPI, Maven ...), i.e. repository SBOMs. Trivy remains the source for OS-package findings.

## 4. Scanners that need something from you

**WPScan.** Create a free account on wpscan.com, copy the API token, put it in `.env` as `WPSCAN_API_TOKEN='...'`, `./aspmctl up`.
Free plan = about 25 API requests/day and each detected plugin costs one, so scan WordPress sites on different days
(`cadence_override`, see USER_GUIDE). Without a token WPScan returns no vulnerability data.

**Trivy on private repositories / registries.** `GITHUB_TOKEN` = fine-grained personal access token, read-only "Contents" on the selected repos.
Private registries: `TRIVY_USERNAME` / `TRIVY_PASSWORD` in `.env`. Then `./aspmctl up`.

**Wazuh.** ASPM reads vulnerability data from *your* Wazuh indexer (Wazuh 4.8+, index `wazuh-states-vulnerabilities-*`).
Create a read-only indexer user limited to that index, allow port 9200 from this machine only, and set in `.env`:
`WAZUH_INDEXER_URL`, `WAZUH_USER`, `WAZUH_PASS` (and `WAZUH_TLS`: `ca` with the CA at `secrets/wazuh-ca.pem`, `verify`, or `insecure`).
Each server's Dojo product needs `wazuh_agent: <agent name>` in its `---aspm---` block, exactly as in the Wazuh dashboard.
Check with `./aspmctl doctor`, then `./aspmctl run <server> --tool wazuh`.

**ZAP.** Needs about 4 GB RAM while running; it only scans a product's `preprod_url`. Add `zap: {exclude: ["/logout"]}` to skip URLs.

**Greenbone / GVM.** If setup.sh could not finish it (no network, `--skip-gvm-init`): `./setup.sh --gvm-init`.
It downloads the official Greenbone compose file into `./greenbone`, adds a socket override, pulls several GB of images,
starts the stack, sets the admin password (stored as `GVM_PASS`) and leaves it **loading its vulnerability feed for 30-90+ minutes**.
Wait until the Greenbone web UI (`ssh -L 9392:localhost:9392 user@server`, then http://localhost:9392) shows Administration > Feed Status = *Current*
for all feeds before the first scan. Then `./aspmctl gvm-stop` (ASPM starts and stops it per scan, between 00:00 and 06:00 local time).
Never run `docker compose down -v` in `./greenbone`: it deletes the feed.
Add a product of type *Infrastructure* with tag `scan:gvm` and `hosts: [<authorised IP>]`. A scan from this machine is **not** an outside-in view.

## 4b. Tools you picked from the catalogue

* If setup lists tools as **unpinned**, pin each one's image version (`aspm pin <tool> <version>`, list with `aspm pin --list`). Until then that tool is not loaded.
* Give missing credentials: `secrets/tools.env` (`NAME='value'`), then `aspm up`.
* Read the notes at the top of `tools/<tool>.yml` and adapt paths/flags there.
* If setup reported *"Dojo does not know this scan type"*, open `tools/<tool>.yml` and set `dojo_scan_type` to the closest name it printed.
* More details: docs/ADDING_TOOLS.md, section A.

## 5. Reports (optional)

Default is *off*. `./aspmctl report generate --sample` renders PDFs from fake data into `data/reports/` (English and French).
Brand it: edit `templates/report/theme.css` (colours), replace `templates/report/logo.png`, edit the wording in `strings.en.yml` / `strings.fr.yml`.
Test mail to yourself: `./aspmctl report generate --period 90d --send --to you@example.com`.
To switch on the schedule: set `report.schedule: true` in `config/aspm.yml`, `./aspmctl restart`. The first automatic report goes out at the *next* due date, never on the day you switch it on.

## 6. Make it permanent

* `./aspmctl backup` regularly (cron) and copy the files **off the machine**. DefectDojo is the only long-term store of your findings.
* Never run `docker compose down -v`: it deletes the databases.
* Updates: docs/OPERATIONS.md.
