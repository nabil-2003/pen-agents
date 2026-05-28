from __future__ import annotations

import re
from typing import Dict, List

from memory.models import Finding, OwaspCategory, Severity
from memory.store import SharedMemory
from tools.http_client import LabHttpClient
from tools.jwt_utils import analyze_jwt, try_weak_secrets

AUTH_PATHS = ["/account/login", "/login", "/api/auth/login", "/account/forgot", "/account/register"]


async def run_auth_analysis(target: str, memory: SharedMemory) -> dict:
    issues = 0
    async with LabHttpClient(target) as client:
        for path in AUTH_PATHS:
            try:
                r = await client.get(path)
            except Exception:
                continue

            raw_cookie = r.headers.get("set-cookie", "")
            set_cookie = [raw_cookie] if raw_cookie else []
            for raw in set_cookie:
                if not raw:
                    continue
                if "httponly" not in raw.lower():
                    memory.add_finding(
                        Finding(
                            title="Session cookie missing HttpOnly",
                            description="Cookie may be readable via XSS in lab apps.",
                            severity=Severity.MEDIUM,
                            confidence=0.85,
                            owasp=OwaspCategory.A02,
                            cwe="CWE-1004",
                            endpoint=path,
                            evidence=raw[:200],
                            impact="Session theft via client-side scripts.",
                            remediation="Set HttpOnly and Secure on session cookies.",
                            agent="authentication",
                        )
                    )
                    issues += 1
                if "secure" not in raw.lower():
                    memory.add_finding(
                        Finding(
                            title="Session cookie missing Secure flag",
                            severity=Severity.LOW,
                            confidence=0.8,
                            owasp=OwaspCategory.A02,
                            endpoint=path,
                            evidence=raw[:200],
                            agent="authentication",
                            description="Cookie transmitted over HTTP in non-TLS labs.",
                            remediation="Set Secure flag in production.",
                        )
                    )
                    issues += 1

            for match in re.findall(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*", r.text):
                memory.session_context.jwt_tokens.append(match)
                for item in analyze_jwt(match):
                    memory.add_finding(
                        Finding(
                            title=f"JWT issue: {item['issue']}",
                            severity=Severity.HIGH if item["severity"] == "critical" else Severity.MEDIUM,
                            confidence=0.75,
                            owasp=OwaspCategory.A02,
                            cwe="CWE-347",
                            endpoint=path,
                            evidence=match[:80] + "...",
                            agent="authentication",
                            description=item["issue"],
                            remediation="Use strong secrets, reject alg=none, prefer RS256.",
                        )
                    )
                    issues += 1
                weak = try_weak_secrets(match)
                if weak:
                    memory.add_finding(
                        Finding(
                            title="JWT signed with weak predictable secret",
                            severity=Severity.CRITICAL,
                            confidence=0.9,
                            owasp=OwaspCategory.A02,
                            cwe="CWE-521",
                            endpoint=path,
                            evidence=f"Secret matched lab wordlist entry (length {len(weak)})",
                            agent="authentication",
                            description="Token verified with common weak secret in safe wordlist check.",
                            remediation="Rotate to cryptographically random secret.",
                        )
                    )
                    issues += 1

        # Token via query string pattern
        try:
            r = await client.get("/?token=eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.")
            if r.status_code == 200:
                memory.add_finding(
                    Finding(
                        title="Token accepted via query parameter pattern",
                        severity=Severity.MEDIUM,
                        confidence=0.5,
                        owasp=OwaspCategory.A07,
                        endpoint="/",
                        agent="authentication",
                        description="Application may honor ?token= JWT/session confusion.",
                        remediation="Accept tokens only via Authorization header.",
                    )
                )
                issues += 1
        except Exception:
            pass

        # Password reset exposure
        try:
            r = await client.post("/account/forgot", data={"email": "test@lab.local"})
            if "token=" in r.text or "reset" in r.headers.get("location", "").lower():
                memory.add_finding(
                    Finding(
                        title="Password reset token may leak in response",
                        severity=Severity.HIGH,
                        confidence=0.65,
                        owasp=OwaspCategory.A07,
                        cwe="CWE-640",
                        endpoint="/account/forgot",
                        agent="authentication",
                        description="Reset flow returns sensitive token hints.",
                        remediation="Email link only; use single-use high-entropy tokens.",
                    )
                )
                issues += 1
        except Exception:
            pass

    return {"issues": issues}
