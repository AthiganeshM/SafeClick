"""Domain verification against the trusted_domains registry."""

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import TrustedDomain
from app.services.homograph import fold_confusables, levenshtein_distance, split_domain_tokens

# Everyday English words that happen to also be brand names.
# When matched alone WITHOUT any phishing/account/trade context, treat gently to avoid false positives
# (e.g., "steam-cooking-recipes.example" or "fresh-apple-farm.example").
_COMMON_WORD_BRANDS = {"steam", "apple"}
_BRAND_RISK_CONTEXT_WORDS = {
    "login", "signin", "sign", "verify", "verification", "account", "secure", "security",
    "support", "locked", "unlock", "icloud", "trade", "offer", "wallet", "billing",
    "refund", "payment", "reward", "giveaway", "nitro", "password", "auth", "update", "reset",
    "claim", "community",
}


@dataclass(frozen=True)
class BrandMatchResult:
    is_official: bool
    official_brand: TrustedDomain | None = None
    impersonated_brand: TrustedDomain | None = None
    match_code: str | None = None
    match_reason: str | None = None
    severity: str = "info"
    points: int = 0


def _brand_core_label(registered_domain: str) -> str:
    """Extract the main brand label (e.g., 'google.com' -> 'google')."""
    return registered_domain.split(".")[0].lower()


def load_trusted_domains(db: Session) -> list[TrustedDomain]:
    return list(db.scalars(select(TrustedDomain).order_by(TrustedDomain.company_name)).all())


def verify_domain_against_brands(
    registered_domain: str,
    unicode_hostname: str,
    subdomain: str,
    trusted_brands: list[TrustedDomain],
) -> BrandMatchResult:
    """Compare a registered domain and hostname against verified official brands.

    Rules:
    - Exact registered domain match (including subdomains like mail.google.com) -> official.
    - Never flag an unfamiliar domain simply because it is not in trusted_domains.
    - Flag homographs, typosquats, and brand keywords embedded in unrelated domains/subdomains.
    """
    reg_lower = registered_domain.lower()
    host_lower = unicode_hostname.lower()
    sub_lower = subdomain.lower()

    # 1. Exact official registered-domain OR verified companion/mail domain match
    #    (e.g., mail.google.com -> google.com, noreply@redditmail.com -> reddit.com's official alias)
    for brand in trusted_brands:
        if reg_lower == brand.registered_domain.lower():
            return BrandMatchResult(is_official=True, official_brand=brand)
        for alias in (brand.aliases_json or []):
            alias_clean = str(alias).strip().lower()
            if "." in alias_clean and (reg_lower == alias_clean or host_lower == alias_clean or host_lower.endswith(f".{alias_clean}")):
                return BrandMatchResult(is_official=True, official_brand=brand)

    # Extract domain label without public suffix for lookalike comparison
    reg_core = reg_lower.split(".")[0]
    unicode_reg_core = host_lower.split(".")[-2] if host_lower.count(".") >= 1 else reg_core
    folded_reg_core = fold_confusables(unicode_reg_core)
    reg_tokens = split_domain_tokens(reg_core)
    sub_tokens = split_domain_tokens(sub_lower) if sub_lower else []

    for brand in trusted_brands:
        brand_domain = brand.registered_domain.lower()
        brand_core = _brand_core_label(brand_domain)
        aliases = [a.lower().strip() for a in (brand.aliases_json or []) if a.strip()]
        keywords = [kw for kw in ([brand_core] + [a for a in aliases if "." not in a and len(a) >= 4]) if len(kw) >= 4]

        # 2. Full official domain embedded inside a subdomain (e.g., google.com.fake-site.net)
        if sub_lower and (sub_lower == brand_domain or sub_lower.endswith(f".{brand_domain}") or brand_domain in sub_lower):
            return BrandMatchResult(
                is_official=False,
                impersonated_brand=brand,
                match_code="BRAND_DOMAIN_IN_SUBDOMAIN",
                match_reason=(
                    f"Hostname puts '{brand_domain}' in a subdomain, but the real registered domain "
                    f"is '{reg_lower}', not '{brand_domain}'."
                ),
                severity="high",
                points=40,
            )

        # 3. Homograph / visual lookalike (e.g., g00gle.com, rnicrosoft.com, Cyrillic 'gоogle.com')
        if folded_reg_core == fold_confusables(brand_core) and reg_core != brand_core:
            return BrandMatchResult(
                is_official=False,
                impersonated_brand=brand,
                match_code="HOMOGRAPH_LOOKALIKE",
                match_reason=(
                    f"Registered domain '{reg_lower}' visually mimics {brand.company_name}'s official "
                    f"domain ('{brand_domain}') using lookalike characters."
                ),
                severity="high",
                points=42,
            )

        # 4. Close typosquatting edit distance against the primary brand label
        #    (checked before alias substring matching so 'instagarm.com' gets the clearer explanation)
        if len(brand_core) >= 5 and len(reg_core) >= 4:
            dist = levenshtein_distance(folded_reg_core, brand_core)
            max_dist = 1 if len(brand_core) <= 7 else 2
            if 0 < dist <= max_dist:
                return BrandMatchResult(
                    is_official=False,
                    impersonated_brand=brand,
                    match_code="TYPOSQUAT_SIMILARITY",
                    match_reason=(
                        f"Registered domain '{reg_lower}' is spelled very similarly to {brand.company_name}'s "
                        f"official domain ('{brand_domain}')."
                    ),
                    severity="high",
                    points=32,
                )

        # 5. Brand keyword or alias inside an unrelated domain (e.g., google-security-example.com)
        for kw in keywords:
            if kw in reg_tokens or (len(kw) >= 5 and kw in reg_core):
                if kw in _COMMON_WORD_BRANDS:
                    has_risk_ctx = any(t in _BRAND_RISK_CONTEXT_WORDS for t in (reg_tokens + sub_tokens))
                    if not has_risk_ctx:
                        continue
                return BrandMatchResult(
                    is_official=False,
                    impersonated_brand=brand,
                    match_code="BRAND_KEYWORD_LOOKALIKE",
                    match_reason=(
                        f"Registered domain '{reg_lower}' contains trusted brand '{kw}' but does not "
                        f"belong to {brand.company_name}'s official domain ('{brand_domain}')."
                    ),
                    severity="high",
                    points=35,
                )

        # 6. Brand keyword inside subdomain of an unrelated domain (e.g., gmail-verify.evil.example)
        for kw in keywords:
            if len(kw) >= 5 and kw in sub_tokens:
                return BrandMatchResult(
                    is_official=False,
                    impersonated_brand=brand,
                    match_code="BRAND_IN_SUBDOMAIN",
                    match_reason=(
                        f"Subdomain mentions '{kw}' while the registered domain is '{reg_lower}' "
                        f"(not '{brand_domain}')."
                    ),
                    severity="medium",
                    points=28,
                )

    return BrandMatchResult(is_official=False)
