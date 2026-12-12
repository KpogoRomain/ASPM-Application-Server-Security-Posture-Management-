# Adding scanners

There are two ways, and the first needs no YAML at all.

## A. Enable a tool from the catalogue (about 50 tools)

ASPM ships a catalogue of about 50 more scanners (Gitleaks, Semgrep, Checkov, KICS, Grype, Hadolint, testssl.sh, Nikto ...), taken from the tools
DefectDojo can import. `./setup.sh` shows them in a list when you choose *Custom*; later: `./aspmctl catalog`, then
`./aspmctl catalog enable gitleaks hadolint`. Look at one before choosing: `./aspmctl catalog info <tool>`.

What you will do for a catalogue tool, in this order:

1. **Pin the image version** if the catalogue still says `:PIN` for that tool (most entries are already pinned). ASPM refuses to load `:PIN` until you give a real version:
   `./aspmctl pin gitleaks 8.30.0` (it checks the tag exists in the registry; use a version at least two weeks old; `./aspmctl pin --list`
   shows what is still unpinned). A tool that is not pinned is not scanned and its assets show a configuration error.
2. **Give it its credentials**, if it needs any: setup asks and stores them in `secrets/tools.env` (`NAME='value'`, mode 600); add or
   change them there by hand any time, then `./aspmctl up`.
3. **Read its notes** (the `# NOTE:` lines at the top of `tools/<tool>.yml`, also in `INSTALL_SUMMARY.md`). Some tools need a path or a
   flag adapted to your repositories; you only edit that one file.
4. **Switch it on for an asset**: `aspm assets scan-add <asset> <tool>` (it refuses if the asset lacks what the tool scans: `repo`, `prod_url`, `images`,
   `hosts`...; add it with `aspm assets edit`), or tag the product `scan:<tool>` in Dojo.
5. **Try it**: `./aspmctl run <asset> --tool <tool> --dry-run`, then `--no-import`, then a real run.

Status words in the list: **tested** (shipped with ASPM, verified end to end), **ready** (complete manifest with a pinned image: enable it, tag a product),
**setup** (also needs credentials or configuration: read its notes). A tool whose image still says `:PIN` shows a note in the list and is not loaded until you
`aspm pin` it. Names accept `_` or `-` (`cfn_nag` = `cfn-nag`).

Good to know:

* The catalogue is `catalog/manifest.yml`; replace it with a newer version and run `./aspmctl catalog update` (see catalog/README.md).
* Setup checks that every Dojo **scan-type name** in your manifests exists in *your* DefectDojo (names change between versions). Anything
  unknown is listed with the closest match; fix `dojo_scan_type:` in that tool's file.
* Tools that only print their report (hadolint, trufflehog, shellcheck ...) work because setup adds `stdout_to: <file>` to their scan step.
* Catalogue tools overlap with the shipped ones (Grype/Trivy, Gitleaks/Trivy secrets): expect duplicate findings in Dojo for the same CVE.

## B. Write your own manifest

A scanner is **one YAML file** in `tools/` (the active folder). No code changes. ASPM runs the tool as a Docker container,
collects a result file, and imports it into DefectDojo with one of DefectDojo's own parsers.

```
tools-available/   catalogue shipped with ASPM (read-only reference, also good examples)
tools/             what is ACTIVE. setup.sh copies the scanners you chose here. Add yours here.
```

## 1. Prerequisites

* A Docker image for the tool, with a **real, pinned tag**. `latest` is rejected on purpose, and a tag that is not pinned makes scans irreproducible.
* An output format DefectDojo can import. Find the exact **scan type name** in DefectDojo: Findings > Import Scan Results > "Scan type"
  (the dropdown) or the supported-tools list in the DefectDojo documentation. It must match exactly.
* The command line that produces the output file, tested by hand:
  `docker run --rm -v "$PWD/out:/out" <image> <args>`.

## 2. Write the manifest

Copy the template and edit it: `cp tools-available/_template.yml.example tools/mytool.yml` (the file name **must equal** `name:`).

```yaml
name: mytool
manifest_version: 1
cadence: 7d                        # default interval (config/aspm.yml cadence_defaults wins)
image: "example/mytool:1.2.3"      # pinned!
runner: docker
limits: {cpu: "1", memory: 1g, timeout: 30m}
ok_exit_codes: [0]
# forbidden_tags: ["type:wordpress"]   # never run on assets with these tags

profiles:
  scan:                            # profile name: your choice
    applies_to: prod_url           # prod_url | preprod_url | repo | images | hosts
    env: prod                      # prod | preprod: used in the Dojo engagement name (<tool>-<env>)
    foreach: true                  # one run per target when an asset lists several
    steps:
      - name: scan
        args: ["-u", "{{target}}", "-o", "/out/result.json"]
    outputs:
      - file: result.json
        sink: defectdojo
        dojo_scan_type: "Generic Findings Import"   # exact name from DefectDojo
        test_title: "{{target}}"
        empty_content: "{}"
```

Other fields: `window` (start only inside a local-time window), `env` (secret names passed into the container), `volumes`
(persistent cache volume), `stdout_to` (on a step: save that step's stdout as `/out/<file>`, for tools that only print their report), `prepare` (a command run once before scans, e.g. update templates), `requires_tags` (profile only for assets with
these tags), `fail_if_json_keys` (make the run fail when the output JSON has an error key), and per-step `image` for helper steps.

Look at the shipped files for working examples (`trivy.yml` has a two-step scan plus an SBOM sent to Dependency-Track, `zap.yml` has a start window
and options). The design is documented in docs/design/ASPM_02_TOOL_MANIFESTS_AND_PIPELINE.txt.

## 3. Check it

```bash
./aspmctl tools validate                       # parse + pin check, per file
./aspmctl tools list
```

Tag a test asset in Dojo with `scan:mytool`, then:

```bash
./aspmctl assets sync && ./aspmctl assets validate
./aspmctl run my-test-asset --tool mytool --dry-run    # prints the exact docker command: read it
./aspmctl run my-test-asset --tool mytool --no-import  # real scan, nothing sent to Dojo; look in data/runs/
./aspmctl run my-test-asset --tool mytool              # real scan + import
```

Then `./aspmctl restart` so the scheduler picks up the new manifest, and `./aspmctl schedule list` to see it planned.

## 4. Things to know

* **Exit codes.** Many scanners exit non-zero when they *find* something. List those codes in `ok_exit_codes`.
* **Mounts.** The run folder is mounted at `/out` in the container; write results there. Nothing else from the host is mounted unless you ask.
* **Secrets.** Never write tokens in the manifest. Reference an environment variable that you add to `.env` and to the `environment:` list of the
  orchestrator service in `docker-compose.yml`, then `./aspmctl up`.
* **Tools that need to scan the local machine** (`localhost`) see the container, not the host: use real addresses.
* **Network scanners** (Nmap-like) from this machine give an inside view; say so in your report.
* **No parser in DefectDojo?** Have the tool emit *Generic Findings Import* (CSV/JSON) or SARIF and use that scan type.
* **Version bumps.** Change `image:` to the new pinned tag; `./aspmctl up` pulls it. Check release notes: an output format change breaks parsers.
* **Sharing.** To contribute a manifest to the catalogue, put it in `tools-available/` and open a pull request.

## 5. Special tools

`gvm` (Greenbone, API over a socket) and `wazuh` (pulls from an indexer) use their own runners (`runner: gmp`, `runner: http_pull`)
and are not good templates for new tools. Copy `trivy.yml`, `nuclei.yml` or `zap.yml` instead.
