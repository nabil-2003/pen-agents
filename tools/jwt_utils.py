from __future__ import annotations

import base64
import json
from typing import Any, Dict, List, Optional, Tuple

import jwt


def decode_header(token: str) -> Dict[str, Any]:
    try:
        part = token.split(".")[0]
        padded = part + "=" * (-len(part) % 4)
        return json.loads(base64.urlsafe_b64decode(padded))
    except Exception:
        return {}


def analyze_jwt(token: str) -> List[Dict[str, Any]]:
    """Passive JWT analysis — no brute force of secrets."""
    findings: List[Dict[str, Any]] = []
    header = decode_header(token)
    alg = header.get("alg", "")

    if alg.lower() == "none":
        findings.append({"issue": "JWT accepts none algorithm in header", "severity": "high"})
    if alg == "HS256":
        findings.append({"issue": "Symmetric HS256 — verify secret strength offline in lab", "severity": "info"})

    for weak in ("none", "HS256"):
        try:
            jwt.decode(token, options={"verify_signature": False}, algorithms=[weak])
            if weak == "none":
                findings.append({"issue": "Library may accept alg=none", "severity": "critical"})
        except Exception:
            pass

    return findings


def try_weak_secrets(token: str, secrets: Tuple[str, ...] = ("secret", "velora123", "changeme")) -> Optional[str]:
    """Lab-only weak secret check against a tiny wordlist — not full brute force."""
    for s in secrets:
        try:
            jwt.decode(token, s, algorithms=["HS256"])
            return s
        except Exception:
            continue
    return None
