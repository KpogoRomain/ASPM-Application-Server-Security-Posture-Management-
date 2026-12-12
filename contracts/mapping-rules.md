# Source-to-contract mapping rules (informative, binding for WP4)

Derived from real samples of the owner's systems (2026-12-06). They explain HOW raw data becomes the
contract shapes of openapi.yaml 1.2.1. A rule that contradicts openapi.yaml is a bug in this file.

## DefectDojo -> Finding
| Contract field | Source | Note |
|---|---|---|
| id, external_id | `dojo-<id>`, `str(id)` | |
| severity | `severity.lower()` | Dojo sends Critical/High/Medium/Low/Info |
| original_severity | `aspm.scoring.original_severity(severity, tags)` | Equals `severity` when there is no `sev0:` tag. The live data has NO sev0 tags (severity sync is not active), so never assume the tag exists. Always non-null in practice |
| priority | tag `prio:pN` -> `pN`, else null | Present even on Info findings (prio:p5) |
| status | flags, first match wins: duplicate, false_p -> false_positive, out_of_scope, risk_accepted, is_mitigated -> mitigated, else active | |
| cve | `aspm.enrich.finding_cves(f)` | `vulnerability_ids` is a list of objects `{"vulnerability_id": ...}`; may be empty |
| epss_score, epss_percentile, known_exploited, kev_date | same names | null when not enriched |
| component | `"<component_name> <component_version>"` or null | |
| remediation | `mitigation` | |
| first_seen / last_seen | `created` / `last_reviewed` (fallback `updated`) | |
| description | as is in the detail; the LIST may cut it to 1000 characters with "..." | OpenVAS descriptions are very long tables |
| source_url | `<public Dojo URL>/finding/<id>` or null | Optional setting `ASPM_DOJO_PUBLIC_URL`. NEVER copy `url` or any `next` link from the payload: they hold `localhost:8080` |
| asset | product name via test -> engagement -> product | **A finding has only `test` (an integer).** Resolve test -> engagement -> product with cached index calls (/tests/, /engagements/), not one call per finding |
| engagement, environment, origin | engagement `name` = `<tool>-<env>` (gvm-prod, wazuh-prod, zap-preprod ...) | origin = tool part; environment: prod -> production, preprod -> preproduction; other names -> environment null; Dependency-Track pushes into `dependency-track-prod` (origin `dependency_track`) |
| test_id | `str(test)` | |

Paging: Dojo uses `limit` and `offset` plus `count`. Contract page/page_size -> offset = (page-1)*page_size.
Other facts: findings of Wazuh carry tags `agent:<name>` and `wazuh`. The products payload contains a
`findings_list` with every finding id (729 entries for one product): never fetch full product objects for lists.

## Dependency-Track -> DependencyProject
| Contract field | Source | Note |
|---|---|---|
| uuid, name, version | same | |
| asset_id | `name.split("/")[0]` if it is a known asset, else null | `demo-webapp/bkimminich/juice-shop` -> `demo-webapp` (the image path has slashes of its own) |
| last_bom_import | `lastBomImport` | EPOCH MILLISECONDS -> ISO UTC `Z` |
| metrics | the `metrics` object inside the project: critical, high, medium, low, unassigned, components | no extra call needed for the list |
| (drop) | `directDependencies` | about 106 KB of JSON stored as a STRING, per project. Drop it immediately, keep page sizes small, cache |
Also seen: `isLatest` can be false even when version is "latest"; `lastBomImportFormat` "CycloneDX 1.7".

### Dependency-Track components and vulnerabilities (real samples, 2026-12-06)
- **Paging:** send BOTH `pageSize` and `pageNumber`. With only `pageSize` the request is not paged and returns up to
  100 objects. The total is in the response header `X-Total-Count`.
- **Size:** every component and every vulnerability embeds the FULL project object, including the 106 KB
  `directDependencies` string: about 120 KB per object, 12 MB for 100. Use small pages (25), cache by project
  with a short TTL, drop the nested `project` immediately, and never log or return raw payloads.
- **Component -> DependencyComponent:** uuid, name, version, purl, `vulnerability_count` = `metrics.vulnerabilities`
  (7 of 100 sampled components had any). `group` is null or a scope such as `@types`.
- **Vulnerability -> DependencyVulnerability:** one object per (component, vulnerability) pair. A DT vulnerability
  object lists its affected components in `components[]`; build one pair per entry. The same vulnerability can
  appear TWICE in a page (101 objects, 97 unique uuids): de-duplicate on (vulnerability uuid, component uuid).
- `vulnId` is the identifier: `GHSA-...` (GITHUB) or `ECHO-...` (OSV) in the samples, no CVE. `source` is
  copied as is. `aliases` can be empty. `title` can be null (OSV): fall back to `vulnId`.
- `severity` is UPPER CASE: CRITICAL, HIGH, MEDIUM, LOW, UNASSIGNED -> lower case; `UNASSIGNED` -> `unassigned`.
  `cvss`: the CVSS v3 base score if present, else v2, else null (keys exist on 89 of 101 sampled objects).
- `published`/`updated` are ISO strings already; `lastBomImport` and the metrics occurrence fields are epoch ms.

## Wazuh indexer -> Monitoring
- Index pattern `wazuh-states-vulnerabilities-*` (the sample index ends with the cluster name, `-wazuh`).
- agent_id = `agent.id` ("002"), agent_name = `agent.name`, cve = `vulnerability.id`,
  severity = `vulnerability.severity.lower()` (Critical/High/Medium/Low; anything else, such as Untriaged -> `info`),
  package = `"<package.name> <package.version>"`, detected_at = `vulnerability.detected_at`.
- `hits.total.value` is the total (sample: 4481). The indexer holds more documents than DefectDojo (which only imports vulnerabilities, and only from enrolled agents).
- The indexer gives agent id and name only. Agent STATUS needs the Wazuh manager API (optional configuration).
