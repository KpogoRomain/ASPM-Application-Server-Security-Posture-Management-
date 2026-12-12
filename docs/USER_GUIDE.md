# User guide

## The idea in one minute

* You describe **what you own** in DefectDojo: one **Product** per application or server (an *asset*).
* You say **what to scan** with tags (`scan:trivy`, `scan:nuclei`, ...) and **where** with a small block in the product description.
* ASPM reads those products every 30 minutes, works out a schedule, runs the scanners (Docker containers), and imports the results back
  into the same DefectDojo product. Re-importing the same scan closes findings that were fixed.
* Every morning ASPM adds public exploit data (EPSS, CISA KEV) and sets a **priority P1-P5** on each finding (tag `prio:p1` ...).
* Optionally a PDF report is e-mailed each quarter or month; alerts go to your mailing list when something is wrong with ASPM itself.

You work in DefectDojo (triage, assignment, risk acceptance). ASPM never needs you to edit its own database.

## Create an asset from the command line

The quickest way. Answer the questions (it asks only what applies to an application or to a server, and only offers scans that
can actually run with what you gave it):

```bash
aspm assets add
```

```
What are you adding?  1) an application / website   2) a server / host  [1]: 1
Name (lowercase, hyphens: billing-portal): billing-portal
Business criticality (very high / high / medium / low / very low) [medium]: high
Production URL ... / Pre-production URL ... / Source repository ... / Container images ...
Is this a WordPress site? ...
Which of them (servers) does it run on? ...
Scans from your enabled tools:
   1  gvm           no   needs hosts
   2  nuclei        yes  scans prod_url, preprod_url, every 3d
   3  trivy         yes  scans repo, every 7d
   ...
Which scans should run? Enter = all that apply, 'none', or numbers (e.g. 1,3):
Other tags (optional, e.g. team:payments):
Create this asset in DefectDojo? [Y/n]
```

It checks everything with the same rules the scheduler uses *before* creating anything, creates the Dojo product (type, criticality, tags and
the `---aspm---` block) and shows what ASPM will run and when. Without questions (scripts):

```bash
aspm assets add --yes --kind app --name billing-portal --criticality high \
    --prod-url https://billing.example.com --preprod-url https://billing-pre.example.com \
    --repo https://github.com/acme/billing --image ghcr.io/acme/billing:1.4.2 \
    --scan nuclei --scan zap --scan trivy --tag team:finance
aspm assets add --yes --kind server --name web-01 --host 10.0.0.5 --scan gvm --dry-run     # --dry-run: check only
```

Change an asset later:

| I want to... | Command |
|---|---|
| see its scans and what could run | `aspm assets scans billing-portal` |
| switch scans on/off by number | `aspm assets scans billing-portal -i` |
| **stop particular scans** | `aspm assets scan-remove billing-portal zap trivy` (all of them: `--all`) |
| start scans | `aspm assets scan-add billing-portal gitleaks` |
| pause everything, keep the settings | `aspm assets pause billing-portal` / `aspm assets resume billing-portal` |
| change a URL, repo, images, hosts, criticality | `aspm assets edit billing-portal --preprod-url https://new.example.com --add-image acme/app:2.0 --criticality very high` |
| remove a target | `aspm assets edit billing-portal --prod-url ""` or `--remove-image acme/app:1.0` |
| change a scan interval for this asset | `aspm assets edit billing-portal --cadence zap=7d` (`--cadence zap=` removes it) |
| add a team or label tag | `aspm assets tag billing-portal --add team:finance --remove team:old` |

Edits are validated before they are saved: a change that would leave a scan with nothing to scan is refused (add `--force` to override).
Text you wrote outside the `---aspm---` block is kept. Removing a scan stops *future* runs; findings already in DefectDojo stay. Deleting an
asset is done in DefectDojo.

**Permissions.** Creating and editing assets needs more than scan-importing rights. If setup's question *"Let ASPM create and edit assets
from the command line?"* was answered yes (the default), ASPM's Dojo service account is a *Maintainer*. If you answered no, or you get
*"permission denied"*, either re-run `./setup.sh` and answer yes, or add `--ask-token` to the command to use an administrator's API token for
that one command (it is asked for, used once and never stored).

## Describe an asset in DefectDojo by hand

The same thing without the CLI. Create a Product in DefectDojo (Products > Add Product):

| Field | Value |
|---|---|
| Name | unique, lowercase, hyphenated: `billing-portal`, `web-01` |
| Product type | `Applications` for apps and sites, `Infrastructure` for servers |
| Business criticality | very high / high / medium / low / very low (feeds the priority) |
| Tags | `kind:app` or `kind:server`, plus one `scan:*` tag per scanner you want |
| Description | free text, then the block below |

The block (everything outside `---aspm---` ... `---end---` is ignored). **Never put secrets in it.**

```
Billing portal, owned by the finance team.

---aspm---
prod_url: https://billing.example.com
preprod_url: https://billing-preprod.example.com
repo: https://github.com/acme/billing
repo_ref: main
images:
  - ghcr.io/acme/billing:1.4.2
zap:
  exclude: ["/logout", "/admin/delete.*"]
cadence_override:
  zap: 7d
---end---
```

| Key | Meaning |
|---|---|
| `prod_url`, `preprod_url` | http(s) URLs. Production is scanned gently (passive), pre-production fully |
| `repo`, `repo_ref` | `https://host/owner/name` and branch/tag (default `main`) |
| `images` | container images to scan (use real tags; avoid `latest`) |
| `hosts` | IPs or host names for network scanning (GVM) |
| `servers` | names of other Dojo products (servers) this application runs on |
| `wazuh_agent` | the agent name as shown in Wazuh (servers) |
| `credential_ref` | name of an entry in `secrets/credentials.yml` for authenticated scans |
| `cadence_override` | per-tool interval for this asset only, e.g. `{zap: 7d, trivy: 1d}` |
| `zap:` / `wpscan:` | tool options (ZAP: `exclude`, `spider_minutes`, `scan_minutes`, `extra`, `timeout_minutes`; WPScan: `throttle_ms`, `max_threads`, `request_timeout`, `timeout_minutes`) |

### Tags

| Tag | Effect | Needs |
|---|---|---|
| `kind:app` / `kind:server` | what the asset is (guessed from the product type if missing, with a warning) | |
| `scan:nuclei` | Nuclei on prod (passive) and preprod | a URL |
| `scan:zap` | ZAP full scan | `preprod_url` |
| `scan:wpscan` + `type:wordpress` | WPScan (Trivy is skipped for WordPress) | `preprod_url` |
| `scan:trivy` | images and repository, plus SBOM | `repo` and/or `images` |
| `scan:gvm` | Greenbone network scan | `hosts` |
| `scan:off` | pause everything for this asset (`aspm assets pause` / `resume`) | |
| `scan:<tool>` | any tool you enabled from the catalogue (`aspm catalog`) or wrote yourself (docs/ADDING_TOOLS.md): `scan:gitleaks`, `scan:hadolint`, ... | what its manifest says (`applies_to`: `repo`, `prod_url`, `preprod_url`, `images`, `hosts`) |

Tags for tools you did not install are reported by `assets validate` as errors, not silently ignored.

Check your work any time:

```bash
./aspmctl assets sync        # read Dojo now (otherwise every 30 min)
./aspmctl assets validate    # errors and warnings per asset
./aspmctl assets list
./aspmctl assets show billing-portal
./aspmctl schedule list      # what will run and how often
```

## What runs when

* Each (asset, tool) pair has an interval: your `cadence_override`, else `cadence_defaults` in `config/aspm.yml`, else the tool's own
  `cadence` in its manifest, else 7 days. Shipped defaults: nuclei 3d, trivy 7d, wpscan 7d, zap 14d, gvm 14d, wazuh daily.
* Some tools only start inside a time window (ZAP 01:00-05:00, GVM 00:00-06:00, in the time zone you chose).
* At most `concurrency.global` scans run at once; ZAP and GVM never run together (`concurrency` in `config/aspm.yml`).
* A failed scan is retried (10 minutes, then 30 minutes apart) and, if it keeps failing, an alert e-mail is sent.

Run something now: `./aspmctl run billing-portal --tool nuclei` (add `--dry-run` to only see the commands, `--no-import` to skip Dojo).
History: `./aspmctl runs list`, `runs show <id>`, `runs logs <id>`, `runs retry <id>`.

## Reading the results: priorities

Severity alone says little, so ASPM scores each finding 0-100 and sets a band:

| Band | Score | Meaning | Report SLA |
|---|---|---|---|
| P1 | 90-100 | act now; includes anything on the CISA KEV (actively exploited) list | 7 days |
| P2 | 70-89 | high | 30 days |
| P3 | 40-69 | medium | 90 days |
| P4 | 15-39 | low | 180 days |
| P5 | under 15 | informational | none |

With a CVE: `score = 100 x (CVSS/10) x (0.25 + 0.75 x EPSS percentile) x (0.6 + 0.1 x criticality weight)`, and KEV = 100.
Without a CVE (ZAP, WPScan, misconfigurations, secrets) the score comes from the tool's severity and the asset criticality.
A finding can drop at most one band below the scanner's own severity (the original value, see below). In Dojo, filter findings by tag `prio:p1`.
See how a score comes about: `aspm enrich explain --severity high --weight 4 --cve CVE-2024-1234 --cvss 7.5`. Recompute now: `aspm enrich run`.

**Severity follows priority.** After scoring, ASPM also sets each open finding's *Severity* in Dojo to match its band (P1 Critical, P2 High,
P3 Medium, P4 Low, P5 Info), so the plain Severity column already shows what is critical right now: no tag filter needed. The scanner's own
severity is kept in a tag `sev0:<level>` (for example `sev0:critical`), so nothing is lost and the change reverses itself when the priority
falls again. Scoring always starts from that original value, so priorities do not drift from one run to the next. If a rescan resets a
finding's severity, the next enrichment run puts it back; if the scanner reports a genuinely different severity, the new value becomes the
original. Because Dojo derives its own SLA from severity, those SLA dates now follow the priority too (P1 7 days ... as in the table above).
Closed findings (mitigated, duplicate, false positive, out of scope) are not touched. Switch it off with `enrichment: {sync_severity: false}`
in `aspm.yml`; try it first with `aspm enrich run --dry-run`, which lists each severity change as `critical->high`.

Triage in Dojo as usual (assign, mark false positive, accept risk). ASPM does not overwrite those decisions.

## Reports

`./aspmctl report generate` writes an English and a French PDF to `data/reports/` (`--lang en`, `--period quarter|month|90d`,
`--sample` for fake data, `--send --to you@example.com` to e-mail it). Colours: `templates/report/theme.css`; logo: `templates/report/logo.png`;
wording: `strings.en.yml` / `strings.fr.yml`. The report is written for management: status light (green/amber/red), top risks in plain
language, SLA compliance, trend. Turn the schedule on with `report.schedule: true` in `config/aspm.yml`.

## Alerts you may receive

Scan failed after retries; asset configuration error; a job without success for more than twice its interval; EPSS/KEV data older than
3 days; DefectDojo, Dependency-Track, Wazuh or Docker unreachable; disk above 85%. Test the mail path: `./aspmctl notify test`.

## Everyday commands

| | |
|---|---|
| `./aspmctl status` | containers and `aspm doctor` |
| `./aspmctl logs` | follow the orchestrator log |
| `./aspmctl tools list` / `tools validate` | active scanner manifests |
| `./aspmctl config show` | effective configuration (secrets hidden) |
| `./aspmctl cleanup` | delete old raw outputs now (also automatic) |
| `./aspmctl restart` | after editing `config/aspm.yml` or `tools/*.yml` |
| `./aspmctl backup` | database dumps into `./backups` |

## Good habits

1. Start with one low-risk asset, `--dry-run` first, then a real run, then check the findings in Dojo.
2. Pin image tags in `images:` so a rescan means the same thing.
3. Give every product a business criticality: it changes priorities.
4. Scan only what you are authorised to scan.
