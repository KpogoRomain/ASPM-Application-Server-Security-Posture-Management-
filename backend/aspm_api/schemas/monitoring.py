"""openapi.yaml MonitoringSummary / MonitoringAgent / MonitoringVulnerability."""
from typing import Literal, Optional

from pydantic import BaseModel


class AgentCounts(BaseModel):
    total: int
    active: int
    disconnected: int


class VulnCounts(BaseModel):
    critical: int
    high: int
    medium: int
    low: int


class MonitoringSummary(BaseModel):
    agents: Optional[AgentCounts]               # null while the Wazuh manager API is unavailable
    vulnerabilities: Optional[VulnCounts]       # null while the Wazuh indexer is unavailable


class MonitoringAgent(BaseModel):
    id: str
    name: str
    status: str
    ip: Optional[str]
    os: Optional[str]
    last_keepalive: Optional[str]
    category: Literal["agent"]


class MonitoringVulnerability(BaseModel):
    agent_id: str
    agent_name: str
    cve: str
    severity: Literal["critical", "high", "medium", "low", "info"]
    package: Optional[str]
    detected_at: Optional[str]
    category: Literal["vulnerability"]
