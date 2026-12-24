"""Indicator enrichment against VirusTotal and AbuseIPDB.

Constraints taken into account:
  * Free VirusTotal allows 4 requests per minute, so calls are serialised
    and spaced out.
  * Free AbuseIPDB allows 1000 requests per day with no aggressive per-minute
    limit.
  * A disk cache avoids burning the quota twice on the same host.
"""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import Callable

import httpx

VT_URL = "https://www.virustotal.com/api/v3"
ABUSE_URL = "https://api.abuseipdb.com/api/v2/check"

# A verdict ages: an address clean last month may be listed today.
CACHE_DAYS = 7


class Enricher:
    def __init__(
        self,
        vt_key: str = "",
        abuse_key: str = "",
        cache_path: Path | None = None,
        vt_interval: float = 15.5,
    ) -> None:
        self.vt_key = vt_key
        self.abuse_key = abuse_key
        self.vt_interval = vt_interval
        self.cache_path = cache_path
        self.cache: dict[str, dict] = {}
        self._last_vt = 0.0
        # Service -> why it is out for the rest of this run.
        self.stopped: dict[str, str] = {}
        self._quota_hits = 0
        if cache_path and cache_path.exists():
            try:
                self.cache = json.loads(cache_path.read_text(encoding="utf-8"))
            except (ValueError, OSError):
                self.cache = {}
            if not isinstance(self.cache, dict):
                self.cache = {}

    # -- helpers ----------------------------------------------------------
    def _save(self) -> None:
        if not self.cache_path:
            return
        try:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            self.cache_path.write_text(json.dumps(self.cache), encoding="utf-8")
        except OSError:
            pass

    async def _vt_throttle(self) -> None:
        wait = self.vt_interval - (time.monotonic() - self._last_vt)
        if wait > 0:
            await asyncio.sleep(wait)
        self._last_vt = time.monotonic()

    def _stop(self, service: str, reason: str) -> dict:
        """A rejected key or an exhausted quota will not fix itself on the next
        indicator: stop asking instead of waiting 15 s for each refusal."""
        self.stopped[service] = reason
        return {"error": reason}

    def _known(self, key: str) -> dict:
        """Cached answers still usable. Errors never are: versions up to 2.0.1
        stored them, and an indicator refused once was never checked again."""
        entry = self.cache.get(key)
        if not isinstance(entry, dict):
            return {}
        if time.time() - (entry.get("checked_at") or 0) > CACHE_DAYS * 86400:
            return {}
        return {name: entry[name] for name in ("virustotal", "abuseipdb")
                if isinstance(entry.get(name), dict) and not entry[name].get("error")}

    # -- calls ------------------------------------------------------------
    async def _virustotal(self, client: httpx.AsyncClient, kind: str, value: str) -> dict | None:
        if not self.vt_key:
            return None
        endpoint = {
            "ip": f"{VT_URL}/ip_addresses/{value}",
            "domain": f"{VT_URL}/domains/{value}",
            "sha256": f"{VT_URL}/files/{value}",
            "sha1": f"{VT_URL}/files/{value}",
            "md5": f"{VT_URL}/files/{value}",
        }.get(kind)
        if not endpoint:
            return None
        if "virustotal" in self.stopped:
            return {"error": self.stopped["virustotal"]}

        await self._vt_throttle()
        try:
            response = await client.get(endpoint, headers={"x-apikey": self.vt_key})
        except httpx.HTTPError as exc:
            return {"error": f"VirusTotal unreachable: {exc.__class__.__name__}"}

        if response.status_code == 404:
            return {"found": False}
        if response.status_code in (401, 403):
            return self._stop("virustotal", "VirusTotal key rejected")
        if response.status_code == 429:
            # Per-minute limits pass; three refusals in a row at this pace
            # mean the daily quota is gone.
            self._quota_hits += 1
            if self._quota_hits >= 3:
                return self._stop("virustotal", "VirusTotal quota reached")
            return {"error": "VirusTotal quota reached"}
        self._quota_hits = 0
        if response.status_code >= 400:
            return {"error": f"VirusTotal HTTP {response.status_code}"}

        try:
            attributes = response.json()["data"]["attributes"]
        except (ValueError, KeyError, TypeError):
            return {"error": "VirusTotal answer unreadable"}
        stats = attributes.get("last_analysis_stats", {})
        return {
            "found": True,
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "reputation": attributes.get("reputation"),
            "label": (attributes.get("popular_threat_classification") or {}).get(
                "suggested_threat_label"
            ),
            "country": attributes.get("country"),
            "as_owner": attributes.get("as_owner"),
            "names": (attributes.get("names") or [])[:3],
        }

    async def _abuseipdb(self, client: httpx.AsyncClient, value: str) -> dict | None:
        if not self.abuse_key:
            return None
        if "abuseipdb" in self.stopped:
            return {"error": self.stopped["abuseipdb"]}
        try:
            response = await client.get(
                ABUSE_URL,
                headers={"Key": self.abuse_key, "Accept": "application/json"},
                params={"ipAddress": value, "maxAgeInDays": 90, "verbose": ""},
            )
        except httpx.HTTPError as exc:
            return {"error": f"AbuseIPDB unreachable: {exc.__class__.__name__}"}

        if response.status_code in (401, 403):
            return self._stop("abuseipdb", "AbuseIPDB key rejected")
        if response.status_code == 429:
            return self._stop("abuseipdb", "AbuseIPDB quota reached")
        if response.status_code >= 400:
            return {"error": f"AbuseIPDB HTTP {response.status_code}"}

        try:
            data = response.json()["data"]
            data.get
        except (ValueError, KeyError, TypeError, AttributeError):
            return {"error": "AbuseIPDB answer unreadable"}
        return {
            "score": data.get("abuseConfidenceScore", 0),
            "reports": data.get("totalReports", 0),
            "country": data.get("countryCode"),
            "isp": data.get("isp"),
            "usage": data.get("usageType"),
            "tor": data.get("isTor", False),
            "last_report": data.get("lastReportedAt"),
        }

    # -- orchestration ----------------------------------------------------
    async def enrich(
        self,
        iocs: list[dict],
        limit: int = 25,
        on_progress: Callable[[int, int, dict], None] | None = None,
    ) -> list[dict]:
        selection = iocs[:limit]
        if not selection:
            return []

        try:
            async with httpx.AsyncClient(timeout=25.0) as client:
                for index, ioc in enumerate(selection, start=1):
                    key = f"{ioc['type']}:{ioc['value']}"
                    # Per service: a key added since the last run completes the
                    # entry instead of being ignored.
                    result = self._known(key)
                    fresh = False
                    if "virustotal" not in result:
                        vt = await self._virustotal(client, ioc["type"], ioc["value"])
                        if vt is not None:
                            result["virustotal"], fresh = vt, True
                    if ioc["type"] == "ip" and "abuseipdb" not in result:
                        abuse = await self._abuseipdb(client, ioc["value"])
                        if abuse is not None:
                            result["abuseipdb"], fresh = abuse, True
                    ioc["enrichment"] = result
                    ioc["threat"] = threat_level(ioc)
                    keep = {k: v for k, v in result.items() if not v.get("error")}
                    if fresh and keep:
                        self.cache[key] = {**keep, "checked_at": time.time()}
                    if on_progress:
                        on_progress(index, len(selection), ioc)
        finally:
            # Also when the analyst stops: at four requests a minute, what was
            # already checked is worth keeping.
            self._save()
        return selection


def threat_level(ioc: dict) -> str:
    """Short, readable verdict derived from both sources.

    "clean" means a service knows the indicator and has nothing against it. A
    rejected key, an exhausted quota or an unreachable service is "unchecked":
    calling it clean told the analyst a C2 address was safe.
    """
    data = ioc.get("enrichment") or {}
    vt = data.get("virustotal") or {}
    abuse = data.get("abuseipdb") or {}
    vt = {} if vt.get("error") else vt
    abuse = {} if abuse.get("error") else abuse

    malicious = vt.get("malicious", 0) or 0
    suspicious = vt.get("suspicious", 0) or 0
    score = abuse.get("score", 0) or 0

    if malicious >= 5 or score >= 75:
        return "malicious"
    if malicious >= 1 or suspicious >= 3 or score >= 25:
        return "suspicious"
    if vt.get("found") is False and not abuse:
        return "unknown"
    if not vt and not abuse:
        return "unchecked"
    return "clean"
