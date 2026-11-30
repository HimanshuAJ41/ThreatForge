"""AbuseIPDB API enrichment client."""
import os
from typing import Any

import aiohttp

from config import get_settings


class AbuseIPDBClient:
    """Async AbuseIPDB API client for IP reputation checks."""

    BASE_URL = "https://api.abuseipdb.com/api/v2"

    def __init__(self, api_key: str | None = None):
        self.api_key = api_key or get_settings().ABUSEIPDB_API_KEY
        self._session: aiohttp.ClientSession | None = None

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            headers = {
                "Key": self.api_key,
                "Accept": "application/json",
            } if self.api_key else {}
            self._session = aiohttp.ClientSession(headers=headers)
        return self._session

    async def close(self):
        if self._session and not self._session.closed:
            await self._session.close()

    async def check_ip(self, ip: str, max_age_days: int = 30) -> dict[str, Any]:
        """Check IP reputation.

        Args:
            ip: IP address to check.
            max_age_days: Max age of reports in days.

        Returns:
            AbuseIPDB response data.
        """
        if not self.api_key:
            return {"error": "No API key configured", "abuse_confidence": 0}

        session = await self._get_session()
        url = f"{self.BASE_URL}/check"
        params = {"ipAddress": ip, "maxAgeInDays": max_age_days, "verbose": True}

        try:
            async with session.get(url, params=params) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    return data.get("data", {})
                elif resp.status == 429:
                    return {"error": "Rate limited", "abuse_confidence": 0}
                else:
                    return {"error": f"API error: {resp.status}", "abuse_confidence": 0}
        except Exception as e:
            return {"error": f"Request failed: {e}", "abuse_confidence": 0}


async def enrich_ips_from_abuseipdb(static_result: dict[str, Any]) -> dict[str, Any]:
    """Enrich extracted IPs with AbuseIPDB reputation scores.

    Args:
        static_result: Output from static_analysis.py

    Returns:
        Dictionary mapping IPs to their abuse confidence scores.
    """
    client = AbuseIPDBClient()
    results = {}

    try:
        ips = static_result.get("strings", {}).get("iocs", {}).get("ipv4", [])
        for ip in ips[:20]:  # Limit to 20 IPs to avoid rate limits
            result = await client.check_ip(ip)
            results[ip] = {
                "abuse_confidence": result.get("abuseConfidenceScore", 0),
                "country": result.get("countryCode", ""),
                "isp": result.get("isp", ""),
                "domain": result.get("domain", ""),
                "total_reports": result.get("totalReports", 0),
                "is_whitelisted": result.get("isWhitelisted", False),
                "last_reported": result.get("lastReportedAt", ""),
            }
    finally:
        await client.close()

    return results