from __future__ import annotations

from memory.models import Finding, OwaspCategory, Severity
from memory.store import SharedMemory
from tools.http_client import LabHttpClient

IDOR_PATHS = [
    "/api/orders/1",
    "/api/orders/2",
    "/api/tickets/1",
    "/account/orders/1",
    "/admin/api/orders/1",
]


async def run_access_control_tests(target: str, memory: SharedMemory) -> dict:
    findings_count = 0
    async with LabHttpClient(target) as client:
        baseline_sizes = {}
        for path in IDOR_PATHS:
            try:
                r = await client.get(path)
                baseline_sizes[path] = (r.status_code, len(r.text))
            except Exception:
                continue

        for path, (status, size) in baseline_sizes.items():
            if status == 200 and size > 50:
                memory.add_finding(
                    Finding(
                        title="Potential IDOR — object accessible without ownership check",
                        description=f"GET {path} returned 200 with body length {size} without role context.",
                        severity=Severity.HIGH,
                        confidence=0.7,
                        owasp=OwaspCategory.A01,
                        cwe="CWE-639",
                        endpoint=path,
                        method="GET",
                        evidence=f"HTTP {status}, {size} bytes",
                        impact="Horizontal privilege escalation across user objects.",
                        remediation="Authorize object access against session user ID.",
                        agent="access_control",
                    )
                )
                findings_count += 1

        # Privilege escalation API probe
        for path in ["/api/users/1/role", "/admin/api/users/1/role"]:
            try:
                r = await client.post(path, json={"role": "admin"})
                if r.status_code in (200, 201):
                    memory.add_finding(
                        Finding(
                            title="Role change endpoint lacks admin authorization",
                            description=f"POST {path} accepted role change with unauthenticated/low-priv client.",
                            severity=Severity.CRITICAL,
                            confidence=0.8,
                            owasp=OwaspCategory.A01,
                            cwe="CWE-269",
                            endpoint=path,
                            method="POST",
                            evidence=r.text[:300],
                            impact="Vertical privilege escalation to administrator.",
                            remediation="Require admin role and audit all role mutations.",
                            agent="access_control",
                        )
                    )
                    findings_count += 1
            except Exception:
                pass

        # Order status tampering
        try:
            r = await client.request("PATCH", "/api/orders/1/status", json={"status": "delivered"})
            if r.status_code == 200:
                memory.add_finding(
                    Finding(
                        title="Order status mutable without authorization",
                        severity=Severity.HIGH,
                        confidence=0.75,
                        owasp=OwaspCategory.A01,
                        endpoint="/api/orders/1/status",
                        method="PATCH",
                        agent="access_control",
                        description="PATCH accepted for order workflow.",
                        remediation="Validate order ownership and admin role.",
                    )
                )
                findings_count += 1
        except Exception:
            pass

    return {"findings": findings_count}
