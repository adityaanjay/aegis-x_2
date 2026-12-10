"""Pydantic data models shared across all AEGIS-X engines."""
from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class FindingStatus(str, Enum):
    INFO = "INFO"
    POTENTIAL = "POTENTIAL"
    NEEDS_MANUAL_VERIFICATION = "NEEDS_MANUAL_VERIFICATION"
    CONFIRMED = "CONFIRMED"


class ParamSource(str, Enum):
    QUERY = "query"
    FORM = "form"
    JSON = "json"
    PATH = "path"
    HEADER = "header"
    COOKIE = "cookie"
    HIDDEN = "hidden"
    JAVASCRIPT = "javascript"
    API = "api"


SEVERITY_ORDER = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class ScopeConfig(BaseModel):
    """Target authorization scope. Active testing is impossible outside it."""
    allowed_hosts: list[str] = Field(default_factory=list)
    allowed_schemes: list[str] = Field(default_factory=lambda: ["http", "https"])
    allow_subdomains: bool = False
    denied_paths: list[str] = Field(default_factory=list)
    max_requests: int = 20000


class ScanConfig(BaseModel):
    """Conservative-by-default scan configuration."""
    target: str
    depth: int = 3
    max_pages: int = 100
    concurrency: int = 5
    rate_limit_rps: float = 5.0
    timeout_seconds: float = 15.0
    retries: int = 2
    follow_redirects: bool = True
    user_agent: str = "AEGIS-X/1.0 (+authorized-security-scan)"
    test_mode: bool = False  # active probing gate; must be explicitly enabled
    aggressive: bool = False  # deep mode: full probe wordlist + auto-PoC + exploit chains (still non-destructive)
    scope: ScopeConfig = Field(default_factory=ScopeConfig)
    exclude_patterns: list[str] = Field(default_factory=lambda: [r"\.(png|jpe?g|gif|css|woff2?|ttf|eot|mp4|webm|ico)(\?|$)"])
    plugins_dir: Optional[str] = None
    max_evidence_bytes: int = 20000


class HTTPRequestRecord(BaseModel):
    method: str
    url: str
    headers: dict[str, str] = Field(default_factory=dict)
    body: Optional[str] = None


class HTTPResponseRecord(BaseModel):
    status: int = 0
    headers: dict[str, str] = Field(default_factory=dict)
    body: str = ""
    elapsed_ms: float = 0.0
    redirects: list[str] = Field(default_factory=list)

    def header(self, name: str) -> Optional[str]:
        return self.headers.get(name.lower())

    @property
    def content_type(self) -> str:
        return (self.header("content-type") or "").split(";")[0].strip().lower()


class Endpoint(BaseModel):
    id: str = Field(default_factory=lambda: new_id("EP"))
    url: str
    method: str = "GET"
    content_type: str = "text/html"
    discovered_via: str = "crawl"
    status_code: Optional[int] = None
    title: Optional[str] = None
    is_api: bool = False
    is_graphql: bool = False
    is_auth_page: bool = False
    is_admin: bool = False
    depth: int = 0
    parameters: list[str] = Field(default_factory=list)


class Parameter(BaseModel):
    id: str = Field(default_factory=lambda: new_id("PRM"))
    name: str
    source: ParamSource
    endpoint_url: str
    method: str = "GET"
    content_type: str = "text/html"
    initial_value: Optional[str] = None
    location: str = ""
    risk_notes: list[str] = Field(default_factory=list)
    relevant_detectors: list[str] = Field(default_factory=list)


class Technology(BaseModel):
    name: str
    category: str
    version: Optional[str] = None
    confidence: float = 0.0
    evidence: list[str] = Field(default_factory=list)


class Evidence(BaseModel):
    id: str = Field(default_factory=lambda: new_id("EVD"))
    finding_id: Optional[str] = None
    kind: str = "http"
    description: str = ""
    location: str = ""
    request: Optional[HTTPRequestRecord] = None
    response: Optional[HTTPResponseRecord] = None
    raw_excerpt: str = ""
    created_at: str = Field(default_factory=now_iso)

    @property
    def content_hash(self) -> str:
        material = (self.raw_excerpt or "") + str(self.request.model_dump() if self.request else "")
        return hashlib.sha256(material.encode("utf-8", "replace")).hexdigest()[:16]


class Finding(BaseModel):
    id: str = Field(default_factory=lambda: new_id("FND"))
    detector_id: str
    title: str
    category: str
    severity: Severity = Severity.INFO
    status: FindingStatus = FindingStatus.POTENTIAL
    confidence: float = 0.0
    endpoint_url: str = ""
    method: str = "GET"
    parameter: Optional[str] = None
    description: str = ""
    remediation: str = ""
    references: list[str] = Field(default_factory=list)
    fp_possibilities: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
    scan_id: Optional[str] = None
    created_at: str = Field(default_factory=now_iso)


class TestCase(BaseModel):
    """SQLMap-inspired manual testing package. Always non-destructive."""
    id: str = Field(default_factory=lambda: new_id("TC"))
    finding_id: str
    name: str
    category: str
    endpoint_url: str
    method: str = "GET"
    parameter: Optional[str] = None
    content_type: str = "text/html"
    baseline_request: Optional[HTTPRequestRecord] = None
    baseline_response_info: dict[str, Any] = Field(default_factory=dict)
    harmless_marker: str = ""
    expected_behavior: str = ""
    observed_behavior: str = ""
    evidence_ids: list[str] = Field(default_factory=list)
    confidence: float = 0.0
    fp_possibilities: list[str] = Field(default_factory=list)
    manual_instructions: list[str] = Field(default_factory=list)
    remediation: str = ""
    created_at: str = Field(default_factory=now_iso)


class CrawlPage(BaseModel):
    url: str
    final_url: str = ""
    status: int = 0
    depth: int = 0
    content_type: str = ""
    title: Optional[str] = None
    body_excerpt: str = ""
    links: list[str] = Field(default_factory=list)
    forms: list[dict[str, Any]] = Field(default_factory=list)
    redirect_chain: list[str] = Field(default_factory=list)
    discovered_via: str = "seed"
    fetched_at: str = Field(default_factory=now_iso)

    @property
    def is_html(self) -> bool:
        return "html" in self.content_type

    @property
    def is_json(self) -> bool:
        return "json" in self.content_type

    @property
    def is_javascript(self) -> bool:
        return "javascript" in self.content_type


class JSIntel(BaseModel):
    """Findings from the JavaScript intelligence engine for one source file."""
    source_url: str
    urls: list[str] = Field(default_factory=list)
    api_routes: list[str] = Field(default_factory=list)
    sourcemap_refs: list[str] = Field(default_factory=list)
    dangerous_sinks: list[dict[str, Any]] = Field(default_factory=list)
    secret_candidates: list[dict[str, Any]] = Field(default_factory=list)
    config_exposures: list[dict[str, Any]] = Field(default_factory=list)
    auth_logic_notes: list[str] = Field(default_factory=list)
    localstorage_uses: list[str] = Field(default_factory=list)
    postmessage_uses: list[str] = Field(default_factory=list)
    outdated_libraries: list[dict[str, Any]] = Field(default_factory=list)


class ScanSummary(BaseModel):
    scan_id: str = Field(default_factory=lambda: new_id("SCAN"))
    target: str
    started_at: str = Field(default_factory=now_iso)
    finished_at: Optional[str] = None
    pages_crawled: int = 0
    requests_sent: int = 0
    endpoints_found: int = 0
    parameters_found: int = 0
    findings_count: int = 0
    severity_distribution: dict[str, int] = Field(default_factory=dict)
    config: ScanConfig
