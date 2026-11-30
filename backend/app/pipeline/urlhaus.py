"""URLhaus API enrichment client."""
import os
from typing import Any

import aiohttp

from config import get_settings


class URLhausClient:
    """Async URLhaus API client for malicious URL checks."""

    BASE_URL = "https://urlhaus-api.abuse.ch/v1"

    def __init__(self):
        self._session: aiohttp.ClientSession | None = None

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession()
        return self._session

    async def close(self):
        if self._session and not self._session.closed:
            await self._session.close()

    async def _request(self, endpoint: str, data: dict | None = None) -> dict[str, Any]:
        session = await self._get_session()
        url = f"{self.BASE_URL}{endpoint}"
        try:
            async with session.post(url, data=data) as resp:
                if resp.status == 200:
                    return await resp.json()
                else:
                    return {"error": f"API error: {resp.status}"}
        except Exception as e:
            return {"error": f"Request failed: {e}"}

    async def check_url(self, url: str) -> dict[str, Any]:
        """Check if URL is malicious."""
        return await self._request("/url/", {"url": url})

    async def check_host(self, host: str) -> dict[str, Any]:
        """Check host (domain/IP) for malicious URLs."""
        return await self._request("/host/", {"host": host})

    async def check_payload(self, sha256: str) -> dict[str, Any]:
        """Check payload by hash."""
        return await self._request("/payload/", {"sha256_hash": sha256})


async def enrich_from_urlhaus(static_result: dict[str, Any]) -> dict[str, Any]:
    """Enrich extracted URLs and domains with URLhaus data.

    Args:
        static_result: Output from static_analysis.py

    Returns:
        Enrichment results for URLs and domains.
    """
    client = URLhausClient()
    results = {
        "urls": {},
        "domains": {},
        "payload": None,
    }

    try:
        # Check payload hash
        sha256 = static_result.get("sha256")
        if sha256:
            results["payload"] = await client.check_payload(sha256)

        # Check URLs
        urls = static_result.get("strings", {}).get("iocs", {}).get("urls", [])
        for url in urls[:15]:
            results["urls"][url] = await client.check_url(url)

        # Check domains
        domains = static_result.get("strings", {}).get("iocs", {}).get("domains", [])
        for domain in domains[:15]:
            results["domains"][domain] = await client.check_host(domain)

    finally:
        await client.close()

    return results