"""Pydantic models: settings, tool manifests, assets."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, model_validator

TARGET_FIELDS = ("prod_url", "preprod_url", "images", "repo", "hosts", "wazuh_agents")


# ----------------------------------------------------------------- settings
class DojoCfg(BaseModel):
    url: str
    token_env: str = "DOJO_TOKEN"
    verify_tls: bool = True


class SchedulerCfg(BaseModel):
    tick: str = "5m"
    assets_sync: str = "30m"
    timezone: str = "UTC"            # IANA name, e.g. Europe/Paris; set by setup.sh
    health_every: str = "1h"          # how often health/alert checks run
    cleanup_at: str = "04:00"         # daily cleanup of old raw outputs (local time)
    shutdown_wait: str = "1m"         # how long `daemon` waits for running jobs on SIGTERM
    request_poll_seconds: int = 5     # how often the daemon looks for scan requests from the web API
    request_expiry: str = "24h"       # a request that could not start within this time is expired


class ConcurrencyCfg(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    global_: int = Field(2, alias="global")
    per_tool: dict[str, int] = {"zap": 1, "gvm": 1}
    exclusive: list[list[str]] = [["zap", "gvm"]]


class PathsCfg(BaseModel):
    data_dir: str = "data"
    tools_dir: str = "tools"
    secrets_file: str = "secrets/credentials.yml"


class Settings(BaseModel):
    model_config = ConfigDict(extra="ignore")
    dojo: DojoCfg
    dtrack: Optional[dict[str, Any]] = None
    wazuh: Optional[dict[str, Any]] = None
    gvm: Optional[dict[str, Any]] = None
    cadence_defaults: dict[str, str] = {
        "nuclei": "3d", "zap": "14d", "wpscan": "7d",
        "trivy": "7d", "gvm": "14d", "wazuh": "1d",
    }
    scheduler: SchedulerCfg = SchedulerCfg()
    concurrency: ConcurrencyCfg = ConcurrencyCfg()
    retention: dict[str, Any] = {"raw_outputs_days": 14, "run_history_days": 180}
    enrichment: dict[str, Any] = {"run_at": "06:00"}
    notify: dict[str, Any] = {}
    report: dict[str, Any] = {}
    paths: PathsCfg = PathsCfg()
    root: Path = Path(".")

    @property
    def data_dir(self) -> Path:
        return (self.root / self.paths.data_dir).resolve()

    @property
    def tools_dir(self) -> Path:
        return (self.root / self.paths.tools_dir).resolve()

    @property
    def secrets_file(self) -> Path:
        return (self.root / self.paths.secrets_file).resolve()

    @property
    def assets_file(self) -> Path:
        return self.data_dir / "assets.json"

    @property
    def state_db(self) -> Path:
        return self.data_dir / "state.db"


# ---------------------------------------------------------------- manifests
class Output(BaseModel):
    file: str
    sink: Literal["defectdojo", "dependency_track"]
    dojo_scan_type: Optional[str] = None
    test_title: Optional[str] = None
    project: Optional[str] = None
    empty_content: Optional[str] = None   # written when the tool leaves no/empty file (clean scan)
    fail_if_json_keys: list[str] = []     # run FAILS if the JSON output has any of these (dotted) keys set

    @model_validator(mode="after")
    def _check(self) -> "Output":
        if self.sink == "defectdojo" and not self.dojo_scan_type:
            raise ValueError("sink defectdojo requires dojo_scan_type")
        if self.sink == "dependency_track" and not self.project:
            raise ValueError("sink dependency_track requires project")
        return self


class Step(BaseModel):
    name: str
    image: Optional[str] = None
    args: list[str]
    workdir_mount: Optional[str] = None
    stdout_to: Optional[str] = None      # save this step's STDOUT as /out/<file> (tools that print their report, e.g. hadolint)


class Profile(BaseModel):
    model_config = ConfigDict(extra="allow")      # gmp: {...} etc.
    applies_to: Literal["prod_url", "preprod_url", "images", "repo", "hosts"]
    env: Literal["prod", "preprod"]
    foreach: bool = False
    requires_tags: list[str] = []
    steps: list[Step] = []
    outputs: list[Output] = []


class Manifest(BaseModel):
    model_config = ConfigDict(extra="allow")      # stack, source, normalize ...
    name: str
    manifest_version: int = 1
    runner: Literal["docker", "gmp", "http_pull"] = "docker"
    image: Optional[str] = None
    limits: dict[str, Any] = {}
    ok_exit_codes: list[int] = [0]
    window: Optional[str] = None
    cadence: Optional[str] = None               # default scan interval, e.g. "7d" (config cadence_defaults wins)
    forbidden_tags: list[str] = []              # assets carrying one of these tags cannot use this tool
    volumes: list[dict[str, Any]] = []
    env: list[str] = []
    prepare: list[dict[str, Any]] = []
    profiles: dict[str, Profile]

    @model_validator(mode="after")
    def _check(self) -> "Manifest":
        if not self.profiles:
            raise ValueError("manifest has no profiles")
        if self.runner == "docker":
            if not self.image:
                raise ValueError("docker runner requires image")
            _check_pinned(self.image)
            for pname, p in self.profiles.items():
                if not p.steps:
                    raise ValueError(f"profile {pname}: docker runner needs steps")
                for s in p.steps:
                    if s.image:
                        _check_pinned(s.image, allow_unpinned_helper=True)
        return self


def _check_pinned(image: str, allow_unpinned_helper: bool = False) -> None:
    """Images must carry an explicit, non-floating tag (or a digest)."""
    if "@sha256:" in image:
        return
    last = image.rsplit("/", 1)[-1]
    if ":" not in last:
        if allow_unpinned_helper:
            return        # small helper images (e.g. alpine/git) tolerated
        raise ValueError(f"image {image!r} has no tag; pin a version")
    tag = last.split(":", 1)[1]
    if tag in ("latest", "PIN", ""):
        raise ValueError(f"image {image!r} is not pinned (tag {tag!r})")


# ------------------------------------------------------------------- assets
class Schedule(BaseModel):
    tool: str
    profile: str
    env: str
    target: str           # name of the targets field (prod_url, images, ...)
    every: str


class Asset(BaseModel):
    id: int
    name: str
    product_type: str
    kind: str
    criticality: str
    criticality_weight: int
    tags: list[str] = []
    targets: dict[str, Any] = {}
    credential_ref: Optional[str] = None
    tool_options: dict[str, Any] = {}
    schedule: list[Schedule] = []
    # {"ref": "...", "expires": "YYYY-MM-DD"}: written authorization to scan (ZAP/GVM manual launches)
    authorization: Optional[dict[str, str]] = None
    errors: list[str] = []
    warnings: list[str] = []
