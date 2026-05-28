from __future__ import annotations

from memory.models import Finding, OwaspCategory, Severity
from memory.store import SharedMemory
from payloads.safe_payloads import VERBOSE_ERROR_INDICATORS
from tools.http_client import LabHttpClient


async def run_monitoring_checks(target: str, memory: SharedMemory) -> dict:
    count = 0
    async with LabHttpClient(target) as client:
        probes = [
            ("/api/orders/999999", "GET"),
            ("/search", "GET"),
            ("/api/nonexistent-endpoint", "GET"),
        ]
        for path, method in probes:
            try:
                r = await client.request(method, path, params={"q": "'"} if "search" in path else None)
                body = r.text.lower()
                if any(v in body for v in VERBOSE_ERROR_INDICATORS):
                    memory.add_finding(
                        Finding(
                            title="Verbose error / stack trace exposed",
                            severity=Severity.MEDIUM,
                            confidence=0.8,
                            owasp=OwaspCategory.A05,
                            cwe="CWE-209",
                            endpoint=path,
                            method=method,
                            evidence=body[:500],
                            agent="monitoring",
                            description="Detailed error aids attackers mapping internals.",
                            remediation="Generic errors in production; log server-side only.",
                        )
                    )
                    count += 1
                    break
            except Exception:
                pass

        try:
            r = await client.get("/api/internal/health/debug")
            if r.status_code == 200 and "jwt" in r.text.lower():
                memory.add_finding(
                    Finding(
                        title="Debug endpoint leaks configuration metadata",
                        severity=Severity.HIGH,
                        confidence=0.9,
                        owasp=OwaspCategory.A05,
                        cwe="CWE-200",
                        endpoint="/api/internal/health/debug",
                        evidence=r.text[:400],
                        agent="monitoring",
                        description="Health/debug route exposes secrets preview and headers.",
                        remediation="Disable debug routes outside development.",
                    )
                )
                count += 1
        except Exception:
            pass

    return {"findings": count}
