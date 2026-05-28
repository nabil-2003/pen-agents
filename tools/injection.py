from __future__ import annotations

from urllib.parse import urlencode, urlparse, parse_qs, urlunparse

from memory.models import Finding, OwaspCategory, Severity
from memory.store import SharedMemory
from payloads.safe_payloads import SQL_ERROR_INDICATORS, get_payloads
from tools.http_client import LabHttpClient


async def run_injection_tests(target: str, memory: SharedMemory) -> dict:
    count = 0
    async with LabHttpClient(target) as client:
        # SQLi via search
        baseline = await client.get("/search", params={"q": "keyboard"})
        base_len = len(baseline.text)

        for payload in get_payloads("sqli"):
            try:
                r = await client.get("/search", params={"q": payload})
            except Exception:
                continue
            body_lower = r.text.lower()
            if any(ind in body_lower for ind in SQL_ERROR_INDICATORS):
                memory.add_finding(
                    Finding(
                        title="SQL injection indicator in search parameter",
                        description="Database error strings reflected after safe probe.",
                        severity=Severity.HIGH,
                        confidence=0.85,
                        owasp=OwaspCategory.A03,
                        cwe="CWE-89",
                        endpoint="/search",
                        parameter="q",
                        evidence=body_lower[:400],
                        request_sample=f"GET /search?q={payload}",
                        impact="Data read/modify potential in lab context.",
                        remediation="Use parameterized queries.",
                        agent="injection",
                    )
                )
                count += 1
                break
            if abs(len(r.text) - base_len) > base_len * 0.5 and payload.startswith("'"):
                memory.add_finding(
                    Finding(
                        title="Anomalous search response to SQL probe",
                        severity=Severity.MEDIUM,
                        confidence=0.55,
                        owasp=OwaspCategory.A03,
                        endpoint="/search",
                        parameter="q",
                        agent="injection",
                        description="Response length delta suggests injection side-effect.",
                        remediation="Parameterize SQL queries.",
                    )
                )
                count += 1

        # SSTI
        for payload in get_payloads("ssti"):
            try:
                r = await client.post(
                    "/api/email/preview",
                    json={"template": payload, "data": {}},
                )
                if "49" in r.text and "7*7" not in r.text:
                    memory.add_finding(
                        Finding(
                            title="Server-side template injection indicator",
                            severity=Severity.HIGH,
                            confidence=0.8,
                            owasp=OwaspCategory.A03,
                            cwe="CWE-1336",
                            endpoint="/api/email/preview",
                            agent="injection",
                            description="Template evaluated arithmetic expression.",
                            remediation="Sandbox templates; never render user input as code.",
                        )
                    )
                    count += 1
            except Exception:
                pass

        # SSRF
        for payload in get_payloads("ssrf")[:2]:
            for ep in ["/api/media/import", "/api/webhooks/test", "/admin/api/tools/webhook"]:
                try:
                    r = await client.post(ep, json={"url": payload, "payload": {}})
                    if r.status_code == 200 and len(r.text) > 10:
                        memory.add_finding(
                            Finding(
                                title="SSRF-capable endpoint responds to internal URL",
                                severity=Severity.HIGH,
                                confidence=0.7,
                                owasp=OwaspCategory.A10,
                                cwe="CWE-918",
                                endpoint=ep,
                                parameter="url",
                                evidence=r.text[:300],
                                agent="injection",
                                description=f"Server fetched or attempted fetch of {payload}",
                                remediation="Block private IPs; use allowlist fetch proxy.",
                            )
                        )
                        count += 1
                except Exception:
                    pass

        # Command injection — media processor (returns log in JSON)
        for payload in get_payloads("cmd")[:1]:
            try:
                r = await client.post(
                    "/api/media/process",
                    json={"path": f"/tmp/test.jpg{payload}"},
                )
                body = r.text.lower()
                if "websec_marker" in body or '"injectionconfirmed":true' in body:
                    memory.add_finding(
                        Finding(
                            title="Command injection (RCE) in media processor",
                            severity=Severity.CRITICAL,
                            confidence=0.9,
                            owasp=OwaspCategory.A03,
                            cwe="CWE-78",
                            endpoint="/api/media/process",
                            parameter="path",
                            evidence=r.text[:400],
                            agent="injection",
                            description="Benign marker echoed in shell output — OS command execution.",
                            impact="Remote code execution in lab; chain to reverse shell.",
                            remediation="Avoid shell exec; use safe APIs.",
                        )
                    )
                    count += 1
                    break
            except Exception:
                pass

        # Diagnostics RCE
        try:
            r = await client.post(
                "/api/diagnostics/run",
                json={"command": "echo websec_marker"},
            )
            if r.status_code == 200 and "websec_marker" in r.text:
                memory.add_finding(
                    Finding(
                        title="Unauthenticated OS command execution (diagnostics API)",
                        severity=Severity.CRITICAL,
                        confidence=0.95,
                        owasp=OwaspCategory.A03,
                        cwe="CWE-78",
                        endpoint="/api/diagnostics/run",
                        parameter="command",
                        evidence=r.text[:400],
                        agent="injection",
                        description="POST /api/diagnostics/run executes arbitrary shell commands.",
                        impact="Full RCE on app container.",
                        remediation="Remove endpoint or strict allowlist; never pass user input to shell.",
                    )
                )
                count += 1
        except Exception:
            pass

    return {"findings": count}
