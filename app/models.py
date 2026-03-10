from __future__ import annotations

from typing import Literal, Optional
from pydantic import BaseModel, Field


class ScanRequest(BaseModel):
    github_urls: list[str] = Field(..., min_length=1, max_length=2)
    app_description: str = ""
    language: Literal["ru", "en"] = "ru"


class ScanResponse(BaseModel):
    scan_id: str


# ── STRIDE Threat Category ────────────────────────────────────────────────────
class Threat(BaseModel):
    id: str                                     # e.g. "T-01"
    title: str
    category: str                               # STRIDE: Spoofing | Tampering | Repudiation | Information Disclosure | Denial of Service | Elevation of Privilege
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    affected_component: str                     # file:line or module name
    entry_point: str = ""                       # endpoint / handler / function
    data_flow: str = ""                         # which data path is affected
    attack_scenario: str = ""                   # realistic attack scenario 3-5 sentences
    prerequisites: list[str] = []               # what attacker needs
    impact: str = ""                            # what happens if exploited
    likelihood: Literal["HIGH", "MEDIUM", "LOW"] = "MEDIUM"
    existing_controls: list[str] = []           # what's already in place
    recommended_mitigations: list[str] = []     # what should be done
    evidence: list[str] = []                    # code evidence supporting the threat
    effort_to_fix: str = "1d"                   # 1h | 2-4h | 1d | 2-3d | 1w


class DataFlowNode(BaseModel):
    id: str             # e.g. "browser", "api_gateway", "db"
    label: str          # human-readable
    type: str           # "external_entity" | "process" | "data_store" | "trust_boundary"


class DataFlowEdge(BaseModel):
    source: str         # node id
    target: str         # node id
    label: str          # e.g. "HTTPS / JSON"
    threats: list[str] = []   # threat IDs affecting this edge


class TrustBoundary(BaseModel):
    id: str
    label: str
    contains: list[str] = []   # node IDs inside this boundary


class DataFlowDiagram(BaseModel):
    nodes: list[DataFlowNode] = []
    edges: list[DataFlowEdge] = []
    boundaries: list[TrustBoundary] = []
    mermaid_code: str = ""                      # Claude-generated Mermaid diagram


class ThreatModelSummary(BaseModel):
    total_threats: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    repos_analyzed: int = 0
    files_scanned: int = 0
    stride_breakdown: dict[str, int] = Field(default_factory=dict)   # category -> count


class ThreatModelReport(BaseModel):
    summary: ThreatModelSummary = Field(default_factory=ThreatModelSummary)
    threats: list[Threat] = []
    data_flow: DataFlowDiagram = Field(default_factory=DataFlowDiagram)
    architecture_overview: str = ""             # AI-generated text description


class ScanStatus(BaseModel):
    status: Literal["pending", "cloning", "reading", "analyzing", "done", "error"] = "pending"
    progress: int = 0
    message: str = ""
    result: Optional[ThreatModelReport] = None
    error: Optional[str] = None
