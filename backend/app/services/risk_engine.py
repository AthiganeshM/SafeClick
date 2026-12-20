"""Explainable risk scoring engine for SafeClick Milestone 1.

Core honesty rules:
- Official trusted domains short-circuit to verdict='trusted_official', risk_score=0.
- Explicitly reviewed 'benign' domains stay safe (risk_score=0) to avoid false positives.
- An unfamiliar domain with no suspicious indicators is 'unknown', NEVER 'malicious'.
- A single unverified community report NEVER classifies a website as dangerous.
"""

from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import CommunityReport, ScanEvent, ThreatDomain, TrustedDomain
from app.schemas.api import IndicatorItem, MatchedBrand, UrlScanResponse
from app.services.domain_verifier import load_trusted_domains, verify_domain_against_brands
from app.services.external_intel import query_configured_feeds
from app.services.url_normalizer import ParsedUrlInfo

_SUSPICIOUS_DOMAIN_WORDS = {
    "security",
    "verify",
    "verification",
    "secure",
    "login",
    "signin",
    "account",
    "support",
    "recovery",
    "update",
    "billing",
    "reward",
    "giveaway",
    "sponsor",
}

_LOGIN_PATH_WORDS = {"login", "signin", "sign-in", "verify", "account", "password", "auth", "wallet"}

# Consensus threshold before unmoderated reports elevate a domain beyond 'unknown'
MIN_DISTINCT_REPORTERS_FOR_SUSPECTED = 3


def count_domain_reports(db: Session, registered_domain: str) -> tuple[int, int]:
    """Return (pending_report_count, distinct_reporter_count) for a domain."""
    pending_count = db.scalar(
        select(func.count(CommunityReport.id)).where(
            CommunityReport.registered_domain == registered_domain,
            CommunityReport.status == "pending",
        )
    ) or 0
    distinct_reporters = db.scalar(
        select(func.count(func.distinct(CommunityReport.reporter_key_hash))).where(
            CommunityReport.registered_domain == registered_domain,
            CommunityReport.status.in_(["pending", "triaged", "accepted"]),
        )
    ) or 0
    return int(pending_count), int(distinct_reporters)


def _record_scan_event(db: Session, module_name: str, verdict_status: str, risk_score: int) -> None:
    """Log aggregate non-identifying scan stats (zero URLs, zero user IDs)."""
    now = datetime.now(timezone.utc)
    hour_bucket = now.replace(minute=0, second=0, microsecond=0)
    db.add(
        ScanEvent(
            module_name=module_name,
            verdict_status=verdict_status,
            risk_score=risk_score,
            cache_hit=False,
            hour_bucket=hour_bucket,
        )
    )
    db.commit()


def evaluate_url_scan(
    db: Session,
    parsed: ParsedUrlInfo,
    source: str = "manual_scan",
    record_event: bool = True,
) -> UrlScanResponse:
    """Run offline-safe checks + DB lookups and return an explainable assessment."""
    trusted_brands: list[TrustedDomain] = load_trusted_domains(db)
    brand_match = verify_domain_against_brands(
        registered_domain=parsed.registered_domain,
        unicode_hostname=parsed.unicode_hostname,
        subdomain=parsed.subdomain,
        trusted_brands=trusted_brands,
    )

    pending_reports, distinct_reporters = count_domain_reports(db, parsed.registered_domain)

    # 1. Official trusted domain match (including valid subdomains like mail.google.com)
    if brand_match.is_official and brand_match.official_brand is not None:
        brand = brand_match.official_brand
        indicators = [
            IndicatorItem(
                code="OFFICIAL_TRUSTED_DOMAIN",
                severity="info",
                points=0,
                message=(
                    f"Registered domain '{parsed.registered_domain}' matches {brand.company_name}'s "
                    "verified official record in SafeClick."
                ),
            )
        ]
        if parsed.scheme == "http":
            indicators.append(
                IndicatorItem(
                    code="UNENCRYPTED_HTTP",
                    severity="low",
                    points=10,
                    message="Connection uses HTTP instead of HTTPS. Prefer the HTTPS version of this official site.",
                )
            )
        response = UrlScanResponse(
            normalized_url=parsed.normalized_url,
            registered_domain=parsed.registered_domain,
            hostname=parsed.hostname,
            scheme=parsed.scheme,
            verdict_status="trusted_official",
            risk_score=10 if parsed.scheme == "http" else 0,
            confidence=0.95,
            is_official=True,
            matched_brand=MatchedBrand(
                company_name=brand.company_name,
                official_domain=brand.registered_domain,
            ),
            indicators=indicators,
            recommended_action="allow",
            explanation=(
                f"This URL belongs to {brand.company_name}'s official registered domain "
                f"({brand.registered_domain})."
            ),
            official_report_channel=brand.official_report_url,
            pending_report_count=pending_reports,
        )
        if record_event:
            _record_scan_event(db, source, response.verdict_status, response.risk_score)
        return response

    # 2. Check existing threat_domains DB record (manual overrides & verified threats)
    db_domain = db.scalar(
        select(ThreatDomain).where(ThreatDomain.registered_domain == parsed.registered_domain)
    )

    if db_domain is not None and db_domain.status == "benign":
        response = UrlScanResponse(
            normalized_url=parsed.normalized_url,
            registered_domain=parsed.registered_domain,
            hostname=parsed.hostname,
            scheme=parsed.scheme,
            verdict_status="benign",
            risk_score=0,
            confidence=0.9,
            is_official=False,
            indicators=[
                IndicatorItem(
                    code="MODERATOR_BENIGN_OVERRIDE",
                    severity="info",
                    points=0,
                    message="This domain was reviewed and marked benign to prevent false positives.",
                )
            ],
            recommended_action="allow",
            explanation="This domain has been reviewed as benign in SafeClick.",
            pending_report_count=pending_reports,
        )
        if record_event:
            _record_scan_event(db, source, response.verdict_status, response.risk_score)
        return response

    indicators: list[IndicatorItem] = []
    score = 0
    matched_brand_schema: MatchedBrand | None = None
    report_channel: str | None = None

    # 3. Brand impersonation / lookalike indicators
    if brand_match.impersonated_brand is not None and brand_match.match_code is not None:
        brand = brand_match.impersonated_brand
        matched_brand_schema = MatchedBrand(
            company_name=brand.company_name,
            official_domain=brand.registered_domain,
        )
        report_channel = brand.official_report_url
        indicators.append(
            IndicatorItem(
                code=brand_match.match_code,
                severity=brand_match.severity,  # type: ignore[arg-type]
                points=brand_match.points,
                message=brand_match.match_reason or "Possible brand impersonation detected.",
            )
        )
        score += brand_match.points

    # 4. Punycode / IDN homograph warning
    if parsed.is_punycode or parsed.has_non_ascii_host:
        indicators.append(
            IndicatorItem(
                code="PUNYCODE_OR_IDN_HOST",
                severity="medium",
                points=20,
                message=(
                    f"Hostname uses internationalized or punycode encoding ('{parsed.hostname}'), "
                    "which can be used to imitate trusted letters."
                ),
            )
        )
        score += 20

    # 5. Userinfo '@' trick (e.g., https://google.com@evil.example)
    if parsed.has_userinfo:
        indicators.append(
            IndicatorItem(
                code="URL_USERINFO_TRICK",
                severity="high",
                points=30,
                message=(
                    f"URL contains '@' before the real host. The browser actually connects to "
                    f"'{parsed.registered_domain}', not the text before '@'."
                ),
            )
        )
        score += 30

    # 6. Raw IP address instead of domain name
    if parsed.is_ip_address:
        indicators.append(
            IndicatorItem(
                code="RAW_IP_ADDRESS",
                severity="medium",
                points=25,
                message="URL connects directly to an IP address instead of a recognizable domain name.",
            )
        )
        score += 25

    # 7. Suspicious high-pressure words inside the domain OR subdomain (weighted when paired with a brand)
    host_tokens = set(
        parsed.registered_domain.split(".")[0].replace("-", " ").split()
    ) | set(parsed.subdomain.replace(".", " ").replace("-", " ").split())
    matched_words = sorted(host_tokens & _SUSPICIOUS_DOMAIN_WORDS)
    if matched_words and matched_brand_schema is not None:
        indicators.append(
            IndicatorItem(
                code="SUSPICIOUS_BRAND_KEYWORD_PAIR",
                severity="medium",
                points=18,
                message=(
                    f"Hostname combines a brand name with high-pressure keyword(s): {', '.join(matched_words)}."
                ),
            )
        )
        score += 18

    # 8. Login-related path keywords (low weight alone — only meaningful alongside other risks)
    path_lower = parsed.path.lower()
    if any(word in path_lower for word in _LOGIN_PATH_WORDS) and (
        score > 0 or parsed.scheme == "http"
    ):
        indicators.append(
            IndicatorItem(
                code="LOGIN_PATH_KEYWORD",
                severity="low",
                points=12,
                message="URL path references sign-in/verification keywords, common on credential-phishing pages.",
            )
        )
        score += 12

    # 9. Unencrypted HTTP indicator (informational — not phishing proof)
    if parsed.scheme == "http":
        indicators.append(
            IndicatorItem(
                code="UNENCRYPTED_HTTP",
                severity="low",
                points=10,
                message="Site uses unencrypted HTTP instead of HTTPS. Avoid entering passwords or personal data.",
            )
        )
        score += 10

    # 10. Excessive subdomains (e.g., a.b.c.d.example.com)
    if parsed.subdomain and parsed.subdomain.count(".") >= 3:
        indicators.append(
            IndicatorItem(
                code="EXCESSIVE_SUBDOMAINS",
                severity="low",
                points=10,
                message="Hostname has unusually many subdomains, a pattern sometimes used to hide the real domain.",
            )
        )
        score += 10

    # 11. Community report consensus check (ONE report NEVER classifies a domain as dangerous!)
    if distinct_reporters >= MIN_DISTINCT_REPORTERS_FOR_SUSPECTED:
        indicators.append(
            IndicatorItem(
                code="COMMUNITY_REPORT_CONSENSUS",
                severity="medium",
                points=30,
                message=(
                    f"{distinct_reporters} distinct reporters have flagged this domain (awaiting full moderator verification)."
                ),
            )
        )
        score += 30
    elif pending_reports > 0:
        indicators.append(
            IndicatorItem(
                code="SINGLE_OR_FEW_PENDING_REPORTS",
                severity="info",
                points=0,
                message=(
                    f"{pending_reports} pending community report(s) exist. One or two unverified reports "
                    "do not classify a website as dangerous."
                ),
            )
        )

    # 12. Optional live external threat-intelligence feeds (cached in DB; skipped when unconfigured)
    ext_hits = query_configured_feeds(db, parsed.registered_domain, parsed.normalized_url)
    ext_confirmed = False
    for hit in ext_hits:
        ext_confirmed = True
        provider = str(hit.get("provider", "external_feed"))
        indicators.insert(
            0,
            IndicatorItem(
                code=f"EXTERNAL_FEED_{provider.upper()}",
                severity="critical",
                points=95,
                message=f"External threat feed '{provider}' confirmed this URL as malicious.",
            ),
        )
        score = max(score, 95)

    # 13. Existing verified / confirmed threat DB verdict
    if db_domain is not None and db_domain.status in {"verified", "confirmed"}:
        floor_score = 90 if db_domain.status == "confirmed" else 80
        score = max(score, db_domain.risk_score, floor_score)
        indicators.insert(
            0,
            IndicatorItem(
                code=f"DB_{db_domain.status.upper()}_THREAT",
                severity="critical" if db_domain.status == "confirmed" else "high",
                points=floor_score,
                message=f"This domain is marked '{db_domain.status}' in the SafeClick threat database.",
            ),
        )

    score = max(0, min(100, score))

    # Determine honest verdict_status and recommended_action
    if ext_confirmed or (db_domain is not None and db_domain.status == "confirmed"):
        verdict = "confirmed"
        confidence = max(0.92, db_domain.confidence if db_domain is not None else 0.92)
        action = "block"
        explanation = (
            "This domain is confirmed malicious in SafeClick. Do not enter credentials or download files."
        )
    elif db_domain is not None and db_domain.status == "verified":
        verdict = "verified"
        confidence = max(0.8, db_domain.confidence)
        action = "block" if score >= 80 else "warn"
        explanation = (
            "This domain has been verified as high risk by multiple independent signals. Proceed with extreme caution."
        )
    elif score >= 50:
        verdict = "suspected"
        confidence = 0.72
        action = "warn"
        explanation = (
            "Multiple risk indicators were detected. Review the domain carefully before interacting."
        )
    elif score >= 25:
        verdict = "suspected"
        confidence = 0.45
        action = "info"
        explanation = (
            "Some caution indicators were found, though this is not confirmed malicious. Double-check the address."
        )
    else:
        verdict = "unknown"
        confidence = 0.25
        action = "allow"
        if score == 0:
            score = 5  # Neutral baseline for unfamiliar sites (low risk, clearly 'unknown')
        explanation = (
            "This is an unfamiliar domain with no verified threat indicators. Unfamiliar sites are not automatically dangerous."
        )

    response = UrlScanResponse(
        normalized_url=parsed.normalized_url,
        registered_domain=parsed.registered_domain,
        hostname=parsed.hostname,
        scheme=parsed.scheme,
        verdict_status=verdict,  # type: ignore[arg-type]
        risk_score=score,
        confidence=round(confidence, 2),
        is_official=False,
        matched_brand=matched_brand_schema,
        indicators=indicators,
        recommended_action=action,  # type: ignore[arg-type]
        explanation=explanation,
        official_report_channel=report_channel,
        pending_report_count=pending_reports,
    )
    if record_event:
        _record_scan_event(db, source, response.verdict_status, response.risk_score)
    return response
