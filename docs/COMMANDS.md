# Command reference

Everything you can type, in one place. After `./setup.sh` the command **`aspm`** works from any folder
(it is `aspmctl` linked into `~/.local/bin`). Inside the repo you can also use `./aspmctl`; both are the same script.

```
aspm <something>      ASPM itself (scans, assets, reports ...)   -> runs inside the orchestrator container
aspm up | down | ...  control of the installation                -> section 2
aspm catalog | pin    scanner catalogue                          -> section 3
./setup.sh            install / change settings / upgrade        -> section 1
```

## 1. `./setup.sh` (install, reconfigure, upgrade)

| Command | What it does |
|---|---|
| `./setup.sh` | interactive; every question shows the current value as default; safe to repeat |
| `./setup.sh --yes --accept-scan-policy` | no questions: keep current values or use the defaults (full package on a first run) |
| `--profile full\|minimal\|custom` | full = the 6 shipped scanners + Dojo + Dependency-Track; minimal = Dojo only; custom = you choose |
| `--tools LIST` | scanners to install (implies custom): names, groups or numbers, e.g. `trivy,gitleaks` or `tested,ready,-zap` |
| `--no-dependency-track` | skip Dependency-Track |
| `--external-dojo URL` | use an existing DefectDojo (token in `DOJO_TOKEN`) |
| `--no-start` | write the configuration only, start nothing |
| `--skip-pull` | do not pull images (already present, or offline) |
| `--gvm-init` / `--skip-gvm-init` | (only) run / skip the Greenbone download and initialisation |
| `--reconfigure` | same as running it again; accepted for clarity |
| `--help` | the list above, from the script itself |

Answers can also be given as environment variables (names in `.env.example`), e.g.
`BROWSER_HOST=10.0.0.5 DD_BIND=0.0.0.0 SMTP_HOST=smtp.example.com SMTP_USER=me@example.com SMTP_PASSWORD=... ADMIN_EMAILS=a@example.com,b@example.com ./setup.sh --yes --accept-scan-policy`.

## 2. `aspm` control commands (the installation)

| Command | What it does |
|---|---|
| `aspm up` | start everything that setup installed |
| `aspm down` | stop everything (keeps all data; never uses `-v`) |
| `aspm restart` | restart the orchestrator: after editing `config/aspm.yml`, `tools/*.yml` or `secrets/tools.env` |
| `aspm status` | containers + `aspm doctor` |
| `aspm logs [service]` | follow logs (default `orchestrator`; others: `uwsgi`, `dtrack-apiserver`, ...) |
| `aspm update` | `git pull` + re-apply pinned versions + pull images + bootstrap + checks |
| `aspm backup` | database dumps and orchestrator state into `./backups` |
| `aspm shell` | a shell inside the orchestrator container |
| `aspm gvm-stop` | stop the Greenbone stack (it is otherwise started and stopped per scan) |
| `aspm help` | short version of this section |

## 3. Scanner catalogue

| Command | What it does |
|---|---|
| `aspm catalog` | the numbered list of every tool you can enable, grouped, with status (tested / ready / setup) |
| `aspm catalog info <tool>` | what it scans, notes, what it needs (`cfn_nag` = `cfn-nag`) |
| `aspm catalog enable <tool>...` | copy tools into `tools/` and print what is still needed (pin, secrets, per-asset options) |
| `aspm catalog update` | rebuild `tools-catalog/` after replacing `catalog/manifest.yml` |
| `aspm catalog lint` | check `catalog/manifest.yml` for mistakes (bad image lines, missing cadence ...) |
| `aspm pin --list` | enabled tools whose image still says `:PIN` |
| `aspm pin <tool> <version>` | set the image version (checks that the tag exists; use a version at least 2 weeks old) |

## 4. The ASPM tool itself: `aspm <command>`

| Command | What it does |
|---|---|
| `aspm doctor` | health check: config, manifests, Dojo, Dependency-Track, Docker, secrets, disk |
| `aspm version` | version |
| `aspm config show` | effective configuration (secrets hidden) |
| `aspm assets add [--yes --kind app\|server --name N ...]` | **create an asset** (asks what applies; `--yes` + options for scripts; `--dry-run` to check only) |
| `aspm assets edit <asset> [--prod-url U --add-image I --criticality C --cadence tool=7d ...]` | change targets, criticality, description |
| `aspm assets scans <asset> [-i]` | which scans it has / could have; `-i` toggles them by number |
| `aspm assets scan-add <asset> <tool>...` / `scan-remove <asset> <tool>...` (`--all`) | start / **stop particular scans** |
| `aspm assets pause <asset>` / `resume <asset>` | stop all scans without losing settings (`scan:off`) |
| `aspm assets tag <asset> --add X --remove Y` | free-form tags (team:..., not scan:/kind:) |
| (every asset-changing command accepts `--ask-token`) | use an administrator's Dojo token for that one command (never stored) |
| `aspm assets sync` | read the products from Dojo now (otherwise every 30 min) |
| `aspm assets validate` | errors and warnings per asset |
| `aspm assets list [--json]` | all assets |
| `aspm assets show <asset>` | one asset in detail |
| `aspm tools list` / `aspm tools validate` | active scanner manifests, and why one is rejected |
| `aspm schedule list` | what will run and how often |
| `aspm schedule due [--only-due]` | what is due now |
| `aspm run <asset> --tool <t>` | run a scan now. Options: `--profile P`, `--target T`, `--dry-run` (print the commands only), `--no-import` (scan, do not send to Dojo), `--retries N`, `--force` (ignore concurrency limits) |
| `aspm runs list [--asset A] [--tool T] [-n N]` | recent runs |
| `aspm runs show <id>` / `runs logs <id>` | one run / its log |
| `aspm runs retry <id> [--no-import]` | run it again |
| `aspm sbom refresh <asset>` | rebuild and upload the asset's SBOM |
| `aspm enrich run [--dry-run] [--refresh]` | compute priorities P1-P5 now and make each finding's severity follow its priority (`sync_severity`); EPSS/KEV data first with `--refresh` |
| `aspm enrich refresh` / `enrich status` | download EPSS/KEV data / show its age |
| `aspm enrich explain --severity high --weight 4 [--cve CVE-... --cvss 7.5]` | show how a score would be computed |
| `aspm report generate` | PDF report(s) into `data/reports`. Options: `--period quarter\|month\|90d`, `--lang en\|fr\|both`, `--out DIR`, `--as-of YYYY-MM-DD`, `--sample` (fake data, to preview the look), `--html-only`, `--send [--to addr ...]` |
| `aspm notify test` | send a test alert mail |
| `aspm cleanup [--dry-run]` | delete old raw outputs now (also automatic) |
| `aspm daemon [--once]` | the scheduler (the container runs it for you) |
| `aspm bootstrap run ...` | first-run configuration of Dojo / Dependency-Track (setup calls it) |

## 5. Recipes

| I want to... | Do |
|---|---|
| scan something new | `aspm assets add` (answer the questions), then `aspm run <asset> --tool <t> --dry-run`, then without `--dry-run` |
| stop one scan on an app | `aspm assets scan-remove <asset> <tool>` (everything: `aspm assets pause <asset>`) |
| add a scanner | `aspm catalog` -> `aspm catalog enable <tool>` -> `aspm pin <tool> <v>` if needed -> secrets in `secrets/tools.env` -> `aspm restart` (docs/ADDING_TOOLS.md) |
| change SMTP, ports, address, scanners | `./setup.sh` again |
| see why a scan failed | `aspm runs list`, `aspm runs show <id>`, `aspm runs logs <id>` |
| preview the report | `aspm report generate --sample`, open the PDFs in `data/reports/` |
| e-mail myself a real report | `aspm report generate --period 90d --send --to me@example.com` |
| back up | `aspm backup`, then copy `./backups` off the machine |
| upgrade | `aspm backup`, then `aspm update` |
| see what is running | `aspm status` |

## 6. Files you edit, and what to do afterwards

| File | Purpose | After editing |
|---|---|---|
| `config/aspm.yml` | settings (generated; setup keeps a `.bak`) | `aspm restart` |
| `tools/<tool>.yml` | one scanner: image version, flags, scan type, schedule | `aspm tools validate`, `aspm restart` |
| `secrets/tools.env` | credentials of catalogue tools (`NAME='value'`) | `aspm up` |
| `.env` | generated secrets and answers (mode 600) | rerun `./setup.sh` instead of editing |
| `templates/report/` | report colours (`theme.css`), `logo.png`, wording (`strings.*.yml`) | `aspm report generate --sample` |
| `catalog/manifest.yml` | the tool catalogue | `aspm catalog lint`, `aspm catalog update` |
| `versions.env` | pinned versions of Dojo, Dependency-Track, databases | `aspm update` |
