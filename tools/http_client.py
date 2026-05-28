from __future__ import annotations

import asyncio
from typing import Any, Dict, Optional
from urllib.parse import urlparse

import httpx
from tenacity import retry, stop_after_attempt, wait_exponential

from config import get_settings


class LabHttpClient:
    """Rate-limited HTTP client with host allowlist for authorized testing."""

    def __init__(self, base_url: str, cookies: Optional[Dict[str, str]] = None):
        self.settings = get_settings()
        self.base_url = base_url.rstrip("/")
        self._validate_target(base_url)
        self.cookies = cookies or {}
        self._client: Optional[httpx.AsyncClient] = None

    def _validate_target(self, url: str) -> None:
        host = urlparse(url).hostname or ""
        allowed = self.settings.allowed_host_list
        if allowed and host.lower() not in allowed:
            raise ValueError(
                f"Target host '{host}' not in ALLOWED_HOSTS. "
                "Only authorized lab targets are permitted."
            )

    async def __aenter__(self) -> "LabHttpClient":
        self._client = httpx.AsyncClient(
            timeout=self.settings.request_timeout,
            follow_redirects=True,
            cookies=self.cookies,
            limits=httpx.Limits(max_connections=10, max_keepalive_connections=5),
            headers={"User-Agent": "WebSecFramework/1.0 (Authorized-Lab-Scanner)"},
        )
        return self

    async def __aexit__(self, *args: Any) -> None:
        if self._client:
            await self._client.aclose()

    @retry(
        stop=stop_after_attempt(2),
        wait=wait_exponential(multiplier=0.3, max=2),
        reraise=True,
    )
    async def request(
        self,
        method: str,
        path: str,
        *,
        params: Optional[Dict[str, str]] = None,
        json: Optional[Dict[str, Any]] = None,
        data: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> httpx.Response:
        assert self._client
        url = path if path.startswith("http") else f"{self.base_url}{path}"
        await asyncio.sleep(self.settings.rate_limit_delay)
        return await self._client.request(
            method.upper(), url, params=params, json=json, data=data, headers=headers
        )

    async def get(self, path: str, **kwargs: Any) -> httpx.Response:
        return await self.request("GET", path, **kwargs)

    async def post(self, path: str, **kwargs: Any) -> httpx.Response:
        return await self.request("POST", path, **kwargs)
