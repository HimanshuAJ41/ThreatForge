"""VirusTotal API enrichment client."""
import os
import asyncio
from typing import Any

import aiohttp

from config import get_settings


class VirusTotalClient:
    """Async VirusTotal API client for hash, IP, and domain lookups."""

    BASE_URL = "https://www.virustotal.com/api/v3"

    def __init__(self, api_key: str | None = None):
        self.api_key = api_key or get_settings().VIRUSTOTAL_API_KEY
        self._session: aiohttp.ClientSession | None = None

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            headers = {"x-apikey": self.api_key} if self.api_key else {}
            self._session = aiohttp.ClientSession(headers=headers)
        return self._session

    async def close(self):
        if self._session and not self._session.closed:
            await self._session.close()

    async def _request(self, endpoint: str) -> dict[str, Any]:
        if not self.api_key:
            return {"error": "No API key configured"}

        session = await self._get_session()
        url = f"{self.BASE_URL}{endpoint}"
        try:
            async with session.get(url) as resp:
                if resp.status == 200:
                    return await resp.json()
                elif resp.status == 404:
                    return {"error": "Not found", "status": 404}
                elif resp.status == 429:
                    return {"error": "Rate limited", "status": 429}
                else:
                    return {"error": f"API error: {resp.status}", "status": resp.status}
        except Exception as e:
            return {"error": f"Request failed: {e}"}

    async def lookup_hash(self, hash_value: str) -> dict[str, Any]:
        """Lookup file hash."""
        return await self._request(f"/files/{hash_value}")

    async def lookup_ip(self, ip: str) -> dict[str, Any]:
        """Lookup IP address."""
        return await self._request(f"/ip_addresses/{ip}")

    async def lookup_domain(self, domain: str) -> dict[str, Any]:
        """Lookup domain."""
        return await self._request(f"/domains/{domain}")

    async def lookup_url(self, url: str) -> dict[str, Any]:
        """Lookup URL (requires URL ID)."""
        import base64
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        return await self._request(f"/urls/{url_id}")


async def enrich_from_vt(static_result: dict[str, Any]) -> dict[str, Any]:
    """Enrich static analysis results with VirusTotal data.

    Args:
        static_result: Output from static_analysis.py

    Returns:
        Enrichment results dictionary.
    """
    client = VirusTotalClient()
    results = {
        "hash": None,
        "ips": {},
        "domains": {},
        "urls": {},
        "summary": {"detection_ratio": 0.0, "malicious_count": 0, "total_engines": 0},
    }

    try:
        sha256 = static_result.get("sha256")
        if sha256:
            hash_result = await client.lookup_hash(sha256)
            results["hash"] = hash_result
            # Parse detection stats
            if "data" in hash_result:
                stats = hash_result["data"].get("attributes", {}).get("last_analysis_stats", {})
                malicious = stats.get("malicious", 0)
                total = sum(stats.values()) if stats else 1
                results["summary"]["detection_ratio"] = malicious / total if total > 0 else 0
                results["summary"]["malicious_count"] = malicious
                results["summary"]["total_engines"] = total

        # Enrich IPs in parallel
        ips = static_result.get("strings", {}).get("iocs", {}).get("ipv4", [])[:10]
        if ips:
            ip_tasks = [client.lookup_ip(ip) for ip in ips]
            ip_results = await asyncio.gather(*ip_tasks, return_exceptions=True)
            for ip, result in zip(ips, ip_results):
                results["ips"][ip] = result if not isinstance(result, Exception) else {"error": str(result)}

        # Enrich domains in parallel
        domains = static_result.get("strings", {}).get("iocs", {}).get("domains", [])[:10]
        if domains:
            domain_tasks = [client.lookup_domain(domain) for domain in domains]
            domain_results = await asyncio.gather(*domain_tasks, return_exceptions=True)
            for domain, result in zip(domains, domain_results):
                results["domains"][domain] = result if not isinstance(result, Exception) else {"error": str(result)}

        # Enrich URLs in parallel
        urls = static_result.get("strings", {}).get("iocs", {}).get("urls", [])[:10]
        if urls:
            url_tasks = [client.lookup_url(url) for url in urls]
            url_results = await asyncio.gather(*url_tasks, return_exceptions=True)
            for url, result in zip(urls, url_results):
                results["urls"][url] = result if not isinstance(result, Exception) else {"error": str(result)}

    finally:
        await client.close()

    return results