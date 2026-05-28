from __future__ import annotations

from memory.models import Finding, OwaspCategory, Severity
from memory.store import SharedMemory
from tools.http_client import LabHttpClient


async def run_business_logic_tests(target: str, memory: SharedMemory) -> dict:
    count = 0
    async with LabHttpClient(target) as client:
        # Coupon stacking preview
        try:
            r = await client.post(
                "/api/coupons/preview",
                json={"codes": ["WELCOME10", "STACK5", "FLAT50"], "subtotal": 500},
            )
            data = r.json()
            discount = data.get("totalDiscount", 0)
            if discount and float(discount) > 50:
                memory.add_finding(
                    Finding(
                        title="Coupon stacking yields excessive discount",
                        severity=Severity.MEDIUM,
                        confidence=0.75,
                        owasp=OwaspCategory.A04,
                        cwe="CWE-840",
                        endpoint="/api/coupons/preview",
                        method="POST",
                        evidence=str(data)[:400],
                        agent="business_logic",
                        description="Multiple stackable coupons applied to single cart.",
                        impact="Revenue loss / checkout abuse.",
                        remediation="Enforce single coupon or non-stackable rules server-side.",
                    )
                )
                count += 1
        except Exception:
            pass

        # Debug/backup business-adjacent misconfig
        for path in ["/assets/releases/", "/api/internal/health/debug"]:
            try:
                r = await client.get(path)
                if r.status_code == 200:
                    memory.add_finding(
                        Finding(
                            title="Sensitive operational endpoint exposed",
                            severity=Severity.MEDIUM,
                            confidence=0.8,
                            owasp=OwaspCategory.A05,
                            endpoint=path,
                            agent="business_logic",
                            description="Operational data reachable without auth.",
                            remediation="Restrict to internal networks and admin auth.",
                        )
                    )
                    count += 1
            except Exception:
                pass

    return {"findings": count}
