from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional
from uuid import uuid4

from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class OwaspCategory(str, Enum):
    A01 = "A01:2021-Broken Access Control"
    A02 = "A02:2021-Cryptographic Failures"
    A03 = "A03:2021-Injection"
    A04 = "A04:2021-Insecure Design"
    A05 = "A05:2021-Security Misconfiguration"
    A06 = "A06:2021-Vulnerable Components"
    A07 = "A07:2021-Identification and Authentication Failures"
    A08 = "A08:2021-Software and Data Integrity Failures"
    A09 = "A09:2021-Security Logging and Monitoring Failures"
    A10 = "A10:2021-Server-Side Request Forgery"


class Endpoint(BaseModel):
    url: str
    method: str = "GET"
    params: List[str] = Field(default_factory=list)
    tags: List[str] = Field(default_factory=list)
    source: str = "crawl"
    auth_required: bool = False


class Technology(BaseModel):
    name: str
    category: str = "framework"
    confidence: float = 0.8
    evidence: str = ""


class SessionContext(BaseModel):
    cookies: Dict[str, str] = Field(default_factory=dict)
    headers: Dict[str, str] = Field(default_factory=dict)
    jwt_tokens: List[str] = Field(default_factory=list)
    roles_tested: List[str] = Field(default_factory=list)


class Finding(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    title: str
    description: str
    severity: Severity = Severity.MEDIUM
    confidence: float = Field(ge=0.0, le=1.0, default=0.7)
    owasp: OwaspCategory = OwaspCategory.A05
    cwe: str = ""
    endpoint: str = ""
    method: str = "GET"
    parameter: str = ""
    evidence: str = ""
    request_sample: str = ""
    response_sample: str = ""
    impact: str = ""
    remediation: str = ""
    exploitation_guide: str = ""
    agent: str = ""
    created_at: datetime = Field(default_factory=datetime.utcnow)
    metadata: Dict[str, Any] = Field(default_factory=dict)


class ScanSession(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    target: str
    started_at: datetime = Field(default_factory=datetime.utcnow)
    finished_at: Optional[datetime] = None
    status: str = "running"
    endpoints: List[Endpoint] = Field(default_factory=list)
    technologies: List[Technology] = Field(default_factory=list)
    findings: List[Finding] = Field(default_factory=list)
    screenshots: List[str] = Field(default_factory=list)
    session_context: SessionContext = Field(default_factory=SessionContext)
