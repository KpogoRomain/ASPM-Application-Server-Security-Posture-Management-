# Tool catalogue

`manifest.yml` is the catalogue: one block per tool of DefectDojo's supported-tools list that can run as a Docker
container, separated by `=====` lines. Each block starts with comment headers (`# FILE:`, `# TOOL:`, `# STATUS:`,
`# COVERS:`, `# NOTE:`) followed by an ordinary ASPM tool manifest (or, for tools that cannot run as a scheduled
scan, only an explanation of why and how to get their findings into DefectDojo).

You never edit this file by hand during normal use:

* `./setup.sh` reads it to show the tool picker, and copies the tools you choose into `tools/` (the ACTIVE folder).
* `./aspmctl catalog` shows the same list later; `./aspmctl catalog enable <tool>` adds one more.
* `tools-catalog/` is generated from this file (`./aspmctl catalog update`): one file per tool, for browsing. Do not edit it.

## Replacing the catalogue (e.g. a new version with pinned images)

1. Overwrite `catalog/manifest.yml` with the new file (keep the header format above).
2. `./aspmctl catalog update` regenerates `tools-catalog/`.
3. Tools you already enabled keep YOUR copy in `tools/` (setup never overwrites it). To take the catalogue's newer manifest for one
   tool, move yours away (`mv tools/gitleaks.yml tools/gitleaks.yml.mine`) and run `./aspmctl catalog enable gitleaks`.

## Status values

| STATUS | Shown as | Meaning |
|---|---|---|
| READY, READY-VERIFY | ready | complete manifest; enable it and tag a product |
| NEEDS-STDOUT-CAPTURE | ready | the tool prints its report; ASPM saves stdout automatically (adds `stdout_to` when enabling). A `# NOTE:` mentioning stdout has the same effect, so you may relabel these tools READY |
| NEEDS-SETUP | setup | also needs credentials, a config file, ...: see the notes |
| anything without a manifest body (comment-only entry) | not selectable | not installable as a scan; listed by `./aspmctl catalog infolist` with its explanation |
| ALREADY-SHIPPED | | in `tools-available/` already (trivy, nuclei, zap, wpscan, gvm, wazuh); not needed in this file |

Image lines must be a plain reference, `registry/name:1.2.3` or `name@sha256:...` (a pasted `docker pull ...` prefix is cleaned automatically).
`./aspmctl catalog lint` checks the file for mistakes before you commit it.
