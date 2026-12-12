# ASPM: Application&Server Security Posture Management

ASPM scans your deployed applications and servers on a schedule, ranks every finding by real-world
risk (CVSS + EPSS + CISA KEV + business criticality), keeps everything in **DefectDojo**, tracks software
components in **Dependency-Track**, and can e-mail an executive PDF report (English / French).

It is a small orchestrator (Python) that drives open-source scanners in Docker. Which scanners you run is
decided by YAML *manifests*, so you can pick from the shipped ones or add your own without writing code.

| Included | What it does |
|---|---|
| DefectDojo 3.4 (Community) | findings, triage, SLAs, notifications (installed for you, or bring your own) |
| Dependency-Track 4.14 | SBOM / component monitoring (optional) |
| Trivy | container image + repository vulnerabilities, secrets, SBOMs |
| Nuclei | web CVE detection |
| OWASP ZAP | DAST scan of pre-production |
| WPScan | WordPress |
| Greenbone / OpenVAS | network vulnerability scan of servers |
| Wazuh (connector) | pulls vulnerability data from **your** existing Wazuh server |
| **~50 more** (catalogue) | Gitleaks, Semgrep, Checkov, KICS, Grype, Hadolint, testssl.sh, Nikto, ... pick them in `setup.sh` or later with `aspm catalog` |

## Install (5 minutes of your time + image downloads)

Requirements: a Linux machine (or VM) with **Docker + the Compose plugin (2.24+)**, a user in the `docker`
group (**run setup as that user, not with `sudo`**: administrator rights are only needed once, to install Docker itself
and add yourself to that group), and 4 GB RAM minimum for DefectDojo alone, **16 GB recommended for the full package**
(12 GB minimum). No Python needed on the host.

```bash
git clone <this repository> aspm && cd aspm
./setup.sh
```

The script asks what you want (press Enter for the **full package**, or choose which scanners to install,
or install none and add your own later), generates all passwords, pulls the images, starts everything,
configures DefectDojo and Dependency-Track through their APIs, checks that the result works, and prints
what is left to do by hand.

Unattended: `./setup.sh --yes --accept-scan-policy` (full package) or e.g.
`ASPM_TOOLS=trivy,nuclei ./setup.sh --yes --accept-scan-policy --no-dependency-track`. See `./setup.sh --help`.

> **Only scan systems you own or are authorised to test.** The scheduler scans every Dojo product you tag `scan:*`.

## After the install

1. **docs/POST_INSTALL.md** : the short list of manual steps (first login, optional tokens). Start here.
   Then add your first asset without touching the Dojo UI: **`aspm assets add`** (wizard for applications and servers).
2. **docs/USER_GUIDE.md** : how to describe assets, what gets scanned when, priorities, reports, daily commands.
3. **docs/ADDING_TOOLS.md** : add your own scanner with a YAML manifest.

Day to day: `aspm help` from any folder (setup links `~/.local/bin/aspm`; `./aspmctl` is the same script) (`up`, `down`, `status`, `logs`, `update`, `backup`, or any `aspm` command such as `./aspmctl doctor`).

## Documentation

| | |
|---|---|
| docs/COMMANDS.md | **every command in one place** (setup, `aspm`, catalogue, recipes) |
| docs/POST_INSTALL.md | manual steps after `setup.sh`, per component |
| docs/USER_GUIDE.md | using ASPM |
| docs/ADDING_TOOLS.md | writing a tool manifest |
| docs/OPERATIONS.md | update, backup/restore, resources, uninstall |
| docs/TROUBLESHOOTING.md | when something does not work |
| docs/SECURITY.md | what you are trusting (Docker socket, exposure, secrets) |
| docs/design/ | original design notes and decision log |

## Layout

```
setup.sh  aspmctl           installer and day-to-day wrapper
docker-compose.yml          the orchestrator;  compose/*.yml = DefectDojo, Dependency-Track, Greenbone add-ons
versions.env                every pinned version (DefectDojo, Dependency-Track, databases)
tools-available/            catalogue of scanner manifests shipped with ASPM
tools/                      ACTIVE manifests (created by setup.sh; put your own here)   [not committed]
config/aspm.yml             generated configuration                                       [not committed]
.env                        generated secrets                                             [not committed]
templates/report/           report wording, colours (theme.css), logo.png: edit freely
aspm/  tests/  diagnostics/ the Python orchestrator, its tests, and diagnostic probes
```

## Status and licence

Verified end to end by hand on one deployment before packaging (Trivy, Nuclei, ZAP, WPScan, GVM, Wazuh,
Dependency-Track, DefectDojo 2.x). The container installer and DefectDojo 3.4 support are new: setup.sh
runs a compatibility test against your DefectDojo at the end and tells you if anything fails.
No licence file is included yet: add one before publishing the repository.
