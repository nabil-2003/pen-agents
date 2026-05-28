from __future__ import annotations

import asyncio
from collections import deque
from typing import Deque, Set
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

from memory.models import Endpoint
from memory.store import SharedMemory
from tools.http_client import LabHttpClient


async def run_crawl(target: str, memory: SharedMemory, max_depth: int | None = None, max_pages: int | None = None) -> dict:
    from config import get_settings

    settings = get_settings()
    depth_limit = max_depth or settings.max_crawl_depth
    page_limit = max_pages or settings.max_pages
    base_host = urlparse(target).netloc
    visited: Set[str] = set()
    queue: Deque[tuple[str, int]] = deque([(target, 0)])
    forms_found = 0

    async with LabHttpClient(target) as client:
        while queue and len(visited) < page_limit:
            url, depth = queue.popleft()
            norm = url.split("#")[0]
            if norm in visited or depth > depth_limit:
                continue
            visited.add(norm)

            try:
                resp = await client.get(norm)
            except Exception:
                continue

            memory.add_endpoint(
                Endpoint(url=norm, method="GET", source="crawl", tags=[f"status:{resp.status_code}"])
            )

            soup = BeautifulSoup(resp.text, "html.parser")
            for form in soup.find_all("form"):
                forms_found += 1
                action = form.get("action") or norm
                method = (form.get("method") or "GET").upper()
                params = [i.get("name") for i in form.find_all(["input", "textarea"]) if i.get("name")]
                full_action = urljoin(norm, action)
                memory.add_endpoint(
                    Endpoint(url=full_action, method=method, params=params, source="form")
                )

            if depth < depth_limit:
                for a in soup.find_all("a", href=True):
                    href = urljoin(norm, a["href"])
                    if urlparse(href).netloc == base_host:
                        queue.append((href.split("#")[0], depth + 1))

    return {"pages": len(visited), "forms": forms_found}
