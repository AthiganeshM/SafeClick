"""Social media / Instagram fake account indicator analysis (Module 7).

Honesty & compliance guarantees:
- NEVER scrapes Instagram behind logins or violates platform access restrictions.
- Analyzes only user-submitted public profile details (URL/username, display name, bio, external link).
- Reports impersonation INDICATORS — never claims an account is fake solely from a similar username.
- Links only to Instagram's verified official impersonation reporting form.
"""

import re
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from app.models import TrustedDomain
from app.schemas.api import IndicatorItem, MatchedBrand, SocialProfileScanRequest, SocialProfileScanResponse
from app.services.domain_verifier import load_trusted_domains
from app.services.homograph import fold_confusables, levenshtein_distance
from app.services.risk_engine import evaluate_url_scan
from app.services.url_normalizer import UrlValidationError, normalize_and_parse_url

INSTAGRAM_OFFICIAL_IMPERSONATION_FORM = "https://help.instagram.com/contact/636276399721841"

_IMPERSONATION_MODIFIERS = {
    "official", "real", "backup", "support", "help", "helpdesk", "giveaway",
    "verify", "verified", "prize", "rewards", "promo", "deals", "collab", "fans", "team",
}

_SCAM_BIO_PHRASES = (
    "dm for promo",
    "free giveaway",
    "claim your prize",
    "you won",
    "double your money",
    "guaranteed profit",
    "crypto investment",
    "send otp",
    "whatsapp me",
    "message on telegram",
    "link in bio to claim",
    "seed phrase",
    "cashapp",
    "limited winners",
)

_HANDLE_CLEAN_RE = re.compile(r"^[a-z0-9._]{1,60}$")


def extract_instagram_username(raw_input: str) -> str:
    """Normalize an Instagram username or profile URL into a lowercase handle."""
    cleaned = raw_input.strip().lstrip("@")
    if "://" in cleaned or cleaned.lower().startswith("instagram.com/") or cleaned.lower().startswith("www.instagram.com/"):
        candidate = cleaned if "://" in cleaned else f"https://{cleaned}"
        parts = urlsplit(candidate)
        segs = [s for s in parts.path.split("/") if s]
        if segs:
            cleaned = segs[0]
    cleaned = cleaned.strip().rstrip("/").lower()
    if not cleaned:
        return ""
    return cleaned


def _strip_modifiers_and_digits(handle: str) -> str:
    parts = [p for p in re.split(r"[._-]+", handle.lower()) if p]
    filtered = [p for p in parts if p not in _IMPERSONATION_MODIFIERS]
    base = "".join(filtered) if filtered else "".join(parts)
    return re.sub(r"\d+$", "", base)


def evaluate_social_profile(
    db: Session,
    payload: SocialProfileScanRequest,
) -> SocialProfileScanResponse:
    """Analyze user-submitted public profile information for impersonation indicators."""
    trusted_brands: list[TrustedDomain] = load_trusted_domains(db)
    username = extract_instagram_username(payload.username_or_url)
    display_lower = payload.display_name.strip().lower()
    bio_lower = payload.bio.strip().lower()
    real_handle = extract_instagram_username(payload.compare_to_official_handle or "")

    indicators: list[IndicatorItem] = []
    score = 0
    matched_brand: MatchedBrand | None = None

    if not username:
        raise ValueError("Provide a valid username or Instagram profile URL.")

    base_handle = _strip_modifiers_and_digits(username)
    folded_handle = fold_confusables(base_handle)
    handle_parts = [p for p in re.split(r"[._-]+", username) if p]

    # 1. Compare against a user-supplied real creator/brand handle (great for creators!)
    if real_handle:
        if username == real_handle:
            indicators.append(
                IndicatorItem(
                    code="EXACT_HANDLE_MATCH",
                    severity="info",
                    points=0,
                    message=f"Username '@{username}' matches the handle you entered as official.",
                )
            )
        else:
            real_base = fold_confusables(_strip_modifiers_and_digits(real_handle))
            dist = levenshtein_distance(folded_handle, real_base)
            if real_base and (folded_handle == real_base or (len(real_base) >= 4 and 0 < dist <= 2) or real_base in folded_handle):
                indicators.append(
                    IndicatorItem(
                        code="CREATOR_HANDLE_SIMILARITY",
                        severity="high",
                        points=36,
                        message=(
                            f"Username '@{username}' closely resembles '@{real_handle}'. "
                            "Similar usernames alone do not prove fraud — check follower history and linked official website."
                        ),
                    )
                )
                score += 36

    # 2. Check against verified trusted brands (only >=4-char tokens to avoid false positives)
    if not real_handle:
        for brand in trusted_brands:
            b_core = brand.registered_domain.split(".")[0].lower()
            if len(b_core) < 4:
                continue
            folded_brand = fold_confusables(b_core)
            if username == b_core:
                indicators.append(
                    IndicatorItem(
                        code="MATCHES_KNOWN_BRAND_HANDLE",
                        severity="info",
                        points=0,
                        message=(
                            f"Handle matches {brand.company_name}'s primary name. Still confirm verified badge "
                            "and official link inside Instagram — SafeClick cannot fetch live Instagram status."
                        ),
                    )
                )
                matched_brand = MatchedBrand(company_name=brand.company_name, official_domain=brand.registered_domain)
                break
            dist = levenshtein_distance(folded_handle, folded_brand)
            if folded_handle == folded_brand or (len(b_core) >= 5 and 0 < dist <= 1) or b_core in handle_parts:
                matched_brand = MatchedBrand(company_name=brand.company_name, official_domain=brand.registered_domain)
                indicators.append(
                    IndicatorItem(
                        code="BRAND_HANDLE_SIMILARITY",
                        severity="medium",
                        points=30,
                        message=(
                            f"Username '@{username}' resembles {brand.company_name} ('{brand.registered_domain}'). "
                            "Verify through the company's official website before trusting DMs or links."
                        ),
                    )
                )
                score += 30
                break

    # 3. Suspicious modifier words in handle (e.g., _official, _giveaway, _backup, _support)
    mod_hits = sorted({p for p in handle_parts if p in _IMPERSONATION_MODIFIERS})
    if mod_hits:
        pts = 20 if score > 0 else 10
        indicators.append(
            IndicatorItem(
                code="IMPERSONATION_MODIFIER_WORD",
                severity="medium" if score > 0 else "low",
                points=pts,
                message=f"Handle includes impersonation/lure word(s): {', '.join(mod_hits)}.",
            )
        )
        score += pts

    # 4. Excessive repeated characters / digits in handle (e.g. brand___99281)
    if re.search(r"(\.|_){2,}", username) or re.search(r"\d{4,}$", username):
        indicators.append(
            IndicatorItem(
                code="UNUSUAL_HANDLE_PATTERN",
                severity="low",
                points=12,
                message="Handle uses repeated separators or trailing random numbers, common on throwaway impersonation accounts.",
            )
        )
        score += 12

    # 5. Scam / lure phrases inside public bio
    bio_hits = [p for p in _SCAM_BIO_PHRASES if p in bio_lower]
    if bio_hits:
        pts = min(35, 18 + (len(bio_hits) - 1) * 9)
        indicators.append(
            IndicatorItem(
                code="SCAM_BIO_PATTERN",
                severity="high",
                points=pts,
                message=f"Profile bio contains high-risk scam phrase(s): {', '.join(bio_hits[:3])}.",
            )
        )
        score += pts

    # 6. Check display name mentioning a known brand while handle is unrelated
    if display_lower and matched_brand is None:
        for brand in trusted_brands:
            b_core = brand.registered_domain.split(".")[0].lower()
            if len(b_core) < 4:
                continue
            if re.search(rf"\b{re.escape(b_core)}\b", display_lower) and b_core not in username:
                matched_brand = MatchedBrand(company_name=brand.company_name, official_domain=brand.registered_domain)
                indicators.append(
                    IndicatorItem(
                        code="DISPLAY_NAME_BRAND_CLAIM",
                        severity="medium",
                        points=24,
                        message=f"Display name mentions {brand.company_name} while handle '@{username}' does not match.",
                    )
                )
                score += 24
                break

    # 7. External link in bio checked through SafeClick's real URL engine
    external_link_verdict = None
    external_link_score = None
    if payload.external_url and payload.external_url.strip():
        try:
            parsed_link = normalize_and_parse_url(payload.external_url.strip())
            link_res = evaluate_url_scan(db, parsed_link, source="social_bio_link", record_event=False)
            external_link_verdict = link_res.verdict_status
            external_link_score = link_res.risk_score
            if link_res.risk_score >= 25:
                add_pts = min(35, int(link_res.risk_score * 0.6))
                indicators.append(
                    IndicatorItem(
                        code="SUSPICIOUS_BIO_LINK",
                        severity="high" if link_res.risk_score >= 50 else "medium",
                        points=add_pts,
                        message=(
                            f"External bio link points to '{link_res.registered_domain}' "
                            f"(risk score {link_res.risk_score}/100)."
                        ),
                    )
                )
                score += add_pts
        except UrlValidationError:
            indicators.append(
                IndicatorItem(
                    code="INVALID_BIO_LINK",
                    severity="low",
                    points=8,
                    message="Submitted external bio link is not a standard http:// or https:// URL.",
                )
            )
            score += 8

    score = max(0, min(100, score))

    if score >= 55:
        verdict = "suspected"
        action = "warn"
        explanation = (
            "Multiple impersonation or scam indicators were found. Do not send money, OTPs, or personal details — "
            "verify through the official account or report it inside Instagram."
        )
        confidence = 0.72
    elif score >= 28:
        verdict = "suspected"
        action = "info"
        explanation = (
            "Some caution indicators were found. Remember: a similar username alone does not prove an account is fake."
        )
        confidence = 0.48
    else:
        verdict = "unknown"
        action = "allow"
        if score == 0:
            score = 5
        explanation = (
            "No strong impersonation indicators were found in the submitted public details. Stay cautious with unexpected DMs."
        )
        confidence = 0.3

    return SocialProfileScanResponse(
        platform=payload.platform,
        username=username,
        profile_url=f"https://www.instagram.com/{username}/" if payload.platform == "instagram" else None,
        verdict_status=verdict,  # type: ignore[arg-type]
        risk_score=score,
        confidence=confidence,
        matched_brand=matched_brand,
        recommended_action=action,  # type: ignore[arg-type]
        explanation=explanation,
        indicators=indicators,
        external_link_verdict=external_link_verdict,
        external_link_score=external_link_score,
        official_report_channel=INSTAGRAM_OFFICIAL_IMPERSONATION_FORM if payload.platform == "instagram" else None,
    )
