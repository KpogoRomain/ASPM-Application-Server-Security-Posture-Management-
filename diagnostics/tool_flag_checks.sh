#!/usr/bin/env bash
# ASPM Phase 0 - verify tool flags/versions against real images.
# Run on VM-1. Pulls images (for checking only; pin versions afterwards).
# Output: phase0_tools.txt  -> review the RESULT lines.
set -u
OUT="$(dirname "$0")/phase0_tools.txt"
: > "$OUT"
log(){ echo "$*" | tee -a "$OUT"; }
has(){ # has <label> <haystack-file> <needle>
  if grep -q -- "$3" "$2"; then log "RESULT OK    $1: $3"; else log "RESULT MISSING $1: $3"; fi; }
TMP=$(mktemp)

log "== Trivy =="
docker run --rm aquasec/trivy:latest --version 2>&1 | tee -a "$OUT"
docker run --rm aquasec/trivy:latest image --help > "$TMP" 2>&1
for f in "--scanners" "--format" "--output" "--timeout" "--no-progress"; do has trivy-image "$TMP" "$f"; done
docker run --rm aquasec/trivy:latest fs --help > "$TMP" 2>&1
has trivy-fs "$TMP" "--scanners"; has trivy-fs "$TMP" "cyclonedx"

log "== Nuclei =="
docker run --rm projectdiscovery/nuclei:latest -version 2>&1 | tee -a "$OUT"
docker run --rm projectdiscovery/nuclei:latest -h > "$TMP" 2>&1
for f in "-jsonl" "-etags" "-tags" "-severity" "-rl" "-c," "-ni" "-update-templates" "-disable-update-check" "-timeout" "-retries" "-silent"; do has nuclei "$TMP" "$f"; done

log "== ZAP =="
docker run --rm ghcr.io/zaproxy/zaproxy:stable zap-full-scan.py -h > "$TMP" 2>&1
for f in "--client-spider" "--ajax-spider" "-J" "-x" "-a" "-m" "-T" "-I" "-z"; do has zap-full-scan "$TMP" " $f"; done
docker run --rm ghcr.io/zaproxy/zaproxy:stable zap.sh -version 2>&1 | tail -1 | tee -a "$OUT"

log "== WPScan =="
docker run --rm wpscanteam/wpscan:latest --version 2>&1 | tee -a "$OUT"
docker run --rm wpscanteam/wpscan:latest --help > "$TMP" 2>&1
for f in "--api-token" "--enumerate" "--detection-mode" "--random-user-agent" "--throttle" "--format" "--output" "--no-banner"; do has wpscan "$TMP" "$f"; done

rm -f "$TMP"
log "Done. Output saved to $OUT"
