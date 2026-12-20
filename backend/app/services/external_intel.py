"""Optional live threat-intelligence feed connectors with DB caching.

Supported sources (enabled automatically via .env — never required for offline scanning):
- Google Safe Browsing API v4 (SAFECLICK_GOOGLE_SAFE_BROWSING_API_KEY)
- abuse.ch URLhaus API (SAFECLICK_URLHAUS_API_URL, e.g. https://urlhaus-api.abuse.ch/v1/url/)

All responses are cached in `external_intel_checks` with a TTL so SafeClick stays fast
and respects provider rate limits. Never leaks API keys or crashes if a feed is down.
"""

from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models import ExternalIntelCheck, ThreatDomain

DEFAULT_CACHE_TTL_HOURS = 6


def _get_cached_check(db: Session, domain_id: int, provider: str) -> ExternalIntelCheck | None:
    now = datetime.now(timezone.utc)
    return db.scalar(
        select(ExternalIntelCheck)
        .where(
            ExternalIntelCheck.domain_id == domain_id,
            ExternalIntelCheck.provider == provider,
            ExternalIntelCheck.expires_at > now,
        )
        .order_by(ExternalIntelCheck.checked_at.desc())
    )


def _save_check(
    db: Session,
    domain: ThreatDomain,
    provider: str,
    verdict: str,
    summary: dict[str, Any],
    ttl_hours: int = DEFAULT_CACHE_TTL_HOURS,
) -> ExternalIntelCheck:
    now = datetime.now(timezone.utc)
    row = ExternalIntelCheck(
        domain_id=domain.id,
        provider=provider,
        verdict=verdict,
        raw_summary_json=summary,
        checked_at=now,
        expires_at=now + timedelta(hours=ttl_hours),
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def check_google_safe_browsing(url: str, api_key: str) -> tuple[str, dict[str, Any]]:
    """Query Google Safe Browsing Lookup API v4 for a single URL."""
    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"
    body = {
        "client": {"clientId": "safeclick", "clientVersion": "0.1.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    resp = httpx.post(endpoint, json=body, timeout=4.0)
    resp.raise_for_status()
    data = resp.json()
    matches = data.get("matches") or []
    if matches:
        threat_types = sorted({str(m.get("threatType", "THREAT")) for m in matches})
        return "confirmed", {"threat_types": threat_types, "match_count": len(matches)}
    return "clean", {"match_count": 0}


def check_urlhaus(url: str, endpoint_url: str) -> tuple[str, dict[str, Any]]:
    """Query abuse.ch URLhaus API for malware/phishing distribution URLs."""
    resp = httpx.post(endpoint_url, data={"url": url}, timeout=4.0)
    resp.raise_for_status()
    data = resp.json()
    query_status = str(data.get("query_status", "no_results"))
    if query_status == "ok":
        return "confirmed", {
            "threat": str(data.get("threat", "malware_download")),
            "url_status": str(data.get("url_status", "unknown")),
        }
    return "clean", {"query_status": query_status}


def query_configured_feeds(
    db: Session,
    registered_domain: str,
    normalized_url: str,
) -> list[dict[str, Any]]:
    """Check any configured external threat feeds with DB caching.

    Returns a list of findings (empty when no external API keys are configured or offline).
    """
    settings = get_settings()
    gsb_key = settings.google_safe_browsing_api_key.strip()
    urlhaus_url = settings.urlhaus_api_url.strip()

    if not gsb_key and not urlhaus_url:
        return []

    domain_row = db.scalar(
        select(ThreatDomain).where(ThreatDomain.registered_domain == registered_domain)
    )
    if domain_row is None:
        domain_row = ThreatDomain(
            registered_domain=registered_domain,
            status="unknown",
            risk_score=0,
            confidence=0.0,
        )
        db.add(domain_row)
        db.commit()
        db.refresh(domain_row)

    findings: list[dict[str, Any]] = []

    if gsb_key:
        cached = _get_cached_check(db, domain_row.id, "google_safe_browsing")
        if cached is not None:
            if cached.verdict == "confirmed":
                findings.append({"provider": "google_safe_browsing", "verdict": cached.verdict, "summary": cached.raw_summary_json})
        else:
            try:
                verdict, summary = check_google_safe_browsing(normalized_url, gsb_key)
                _save_check(db, domain_row, "google_safe_browsing", verdict, summary)
                if verdict == "confirmed":
                    findings.append({"provider": "google_safe_browsing", "verdict": verdict, "summary": summary})
            except Exception:
                pass  # Graceful offline/provider failure

    if urlhaus_url:
        cached = _get_cached_check(db, domain_row.id, "urlhaus")
        if cached is not None:
            if cached.verdict == "confirmed":
                findings.append({"provider": "urlhaus", "verdict": cached.verdict, "summary": cached.raw_summary_json})
        else:
            try:
                verdict, summary = check_urlhaus(normalized_url, urlhaus_url)
                _save_check(db, domain_row, "urlhaus", verdict, summary)
                if verdict == "confirmed":
                    findings.append({"provider": "urlhaus", "verdict": verdict, "summary": summary})
            except Exception:
                pass  # Graceful offline/provider failure

    return findings
