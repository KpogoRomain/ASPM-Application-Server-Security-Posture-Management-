"""Link Dependency-Track projects to a DefectDojo CI/CD engagement.

Dependency-Track pushes its findings to Dojo itself (Administration > Integrations > DefectDojo).
For that, every DT project needs three properties; this module sets them after each SBOM upload:
  defectdojo.engagementId  ID of the CI/CD engagement (created here when missing)
  defectdojo.reimport      true: update the existing test instead of creating a new one
  defectdojo.testTitle     one test per DT project+version, so projects of the same asset
                           never overwrite (or close) each other's findings  (DT >= 4.13)
"""
from __future__ import annotations

from .dtrack import DTrackError

DEFAULT_ENGAGEMENT = "dependency-track-prod"
GROUP = "integrations"


def _cfg(settings) -> dict:
    return ((settings.dtrack or {}).get("defectdojo") or {})


def link_enabled(settings) -> bool:
    return bool(_cfg(settings).get("enabled"))


def link_engagement_name(settings) -> str:
    return str(_cfg(settings).get("engagement") or DEFAULT_ENGAGEMENT)


def link_project(dt, dojo, product: str, project_name: str, version: str,
                 engagement: str = DEFAULT_ENGAGEMENT, reimport: bool = True) -> str:
    """Idempotent. Returns a one-line note for the run log."""
    eid = dojo.ensure_cicd_engagement(product, engagement)
    uuid = dt.lookup_project(project_name, version)
    if not uuid:
        raise DTrackError(f"project {project_name} {version} not found in Dependency-Track")
    wanted = [
        ("defectdojo.engagementId", str(eid), "STRING"),
        ("defectdojo.reimport", "true" if reimport else "false", "BOOLEAN"),
        ("defectdojo.testTitle", f"{project_name}:{version}", "STRING"),
    ]
    changes = [f"{n.split('.', 1)[1]} {dt.ensure_property(uuid, GROUP, n, v, t)}"
               for n, v, t in wanted]
    return (f"{project_name} {version} linked to Dojo engagement {engagement} (#{eid}): "
            + ", ".join(changes))
