from __future__ import annotations

import re
from typing import List, Set
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

from memory.models import Endpoint, OwaspCategory, Severity, Technology
from memory.store import SharedMemory
from tools.http_client import LabHttpClient

JS_ROUTE_RE = re.compile(r"""['"](/api/[^'"]+|/admin[^'"]*|/v\d+/[^'"]*)['"]""")
TECH_SIGNATURES = {
    "express": (["X-Powered-By: Express", "express"], "framework"),
    "django": (["csrfmiddlewaretoken", "django"], "framework"),
    "laravel": (["laravel_session", "X-Powered-By: PHP"], "framework"),
    "spring": (["Whitelabel Error", "spring"], "framework"),
    "nextjs": (["__NEXT_DATA__", "_next/static"], "framework"),
}


async def run_recon(target: str, memory: SharedMemory) -> dict:
    discovered: Set[str] = set()
    async with LabHttpClient(target) as client:
        resp = await client.get("/")
        body = resp.text
        headers = dict(resp.headers)

        for name, (markers, cat) in TECH_SIGNATURES.items():
            if any(m.lower() in body.lower() or m.lower() in str(headers).lower() for m in markers):
                memory.add_technology(Technology(name=name, category=cat, evidence="response markers"))

        if "X-Powered-By" in headers:
            memory.add_technology(
                Technology(name=headers["X-Powered-By"], category="header", evidence="X-Powered-By")
            )

        for path in ["/robots.txt", "/sitemap.xml"]:
            try:
                r = await client.get(path)
                if r.status_code == 200:
                    for line in r.text.splitlines():
                        if line.startswith("Disallow:") or line.startswith("Allow:"):
                            p = line.split(":", 1)[1].strip()
                            if p.startswith("/"):
                                discovered.add(p)
            except Exception:
                pass

        for route in JS_ROUTE_RE.findall(body):
            discovered.add(route)

        soup = BeautifulSoup(body, "html.parser")
        for a in soup.find_all("a", href=True):
            href = a["href"]
            if href.startswith("/"):
                discovered.add(href.split("?")[0])

        memory.add_endpoint(Endpoint(url=target, method="GET", tags=["root"], source="recon"))

        for path in sorted(discovered):
            if len(path) > 200:
                continue
            full = urljoin(target, path)
            memory.add_endpoint(Endpoint(url=full, method="GET", source="recon"))

        from payloads.safe_payloads import ADMIN_PATHS, DEBUG_PATHS

        for path in ADMIN_PATHS + DEBUG_PATHS:
            try:
                r = await client.get(path)
                if r.status_code < 404:
                    tag = "admin" if "admin" in path else "debug"
                    memory.add_endpoint(
                        Endpoint(url=urljoin(target, path), method="GET", tags=[tag], source="recon-probe")
                    )
            except Exception:
                pass

    return {"endpoints": len(memory.get_session().endpoints), "technologies": len(memory.get_session().technologies)}
