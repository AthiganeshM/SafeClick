"""Trusted brand registry (with ETag caching) and domain reputation lookup."""

import hashlib
import json

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.models import ThreatDomain, TrustedDomain
from app.schemas.api import (
    DomainReputationResponse,
    IndicatorItem,
    MatchedBrand,
    TrustedDomainItem,
    TrustedDomainsResponse,
)
from app.services.domain_verifier import load_trusted_domains, verify_domain_against_brands
from app.services.risk_engine import count_domain_reports
from app.services.url_normalizer import UrlValidationError, normalize_domain_input

router = APIRouter(tags=["domains"])


@router.get("/trusted-domains", response_model=TrustedDomainsResponse)
def list_trusted_domains(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> TrustedDomainsResponse | Response:
    brands = load_trusted_domains(db)
    items = [
        TrustedDomainItem(
            id=b.id,
            company_name=b.company_name,
            registered_domain=b.registered_domain,
            aliases=b.aliases_json or [],
            official_report_url=b.official_report_url,
            report_method=b.report_method,
            verification_notes=b.verification_notes,
        )
        for b in brands
    ]
    version_seed = json.dumps(
        [
            {
                "d": i.registered_domain,
                "c": i.company_name,
                "a": i.aliases,
                "r": i.official_report_url,
            }
            for i in items
        ],
        sort_keys=True,
    )
    etag_hash = hashlib.sha256(version_seed.encode("utf-8")).hexdigest()[:16]
    etag = f'"{etag_hash}"'

    if request.headers.get("if-none-match") == etag:
        return Response(status_code=status.HTTP_304_NOT_MODIFIED, headers={"ETag": etag})

    response.headers["ETag"] = etag
    response.headers["Cache-Control"] = "public, max-age=300"

    return TrustedDomainsResponse(version=etag_hash, count=len(items), items=items)


@router.get("/domains/{domain}", response_model=DomainReputationResponse)
def get_domain_reputation(
    domain: str,
    db: Session = Depends(get_db),
) -> DomainReputationResponse:
    try:
        reg_domain = normalize_domain_input(domain)
    except UrlValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    trusted_brands: list[TrustedDomain] = load_trusted_domains(db)
    brand_match = verify_domain_against_brands(
        registered_domain=reg_domain,
        unicode_hostname=reg_domain,
        subdomain="",
        trusted_brands=trusted_brands,
    )
    pending_reports, distinct_reporters = count_domain_reports(db, reg_domain)

    if brand_match.is_official and brand_match.official_brand is not None:
        brand = brand_match.official_brand
        return DomainReputationResponse(
            registered_domain=reg_domain,
            verdict_status="trusted_official",
            risk_score=0,
            confidence=0.95,
            is_official=True,
            matched_brand=MatchedBrand(
                company_name=brand.company_name,
                official_domain=brand.registered_domain,
            ),
            pending_report_count=pending_reports,
            distinct_reporter_count=distinct_reporters,
            reasons=[
                IndicatorItem(
                    code="OFFICIAL_TRUSTED_DOMAIN",
                    severity="info",
                    points=0,
                    message=f"Verified official domain for {brand.company_name}.",
                )
            ],
            official_report_channel=brand.official_report_url,
        )

    db_domain = db.scalar(
        select(ThreatDomain).where(ThreatDomain.registered_domain == reg_domain)
    )
    if db_domain is not None:
        reasons = [
            IndicatorItem(
                code=r.get("code", "DB_RECORD"),
                severity=r.get("severity", "info"),
                points=int(r.get("points", 0)),
                message=r.get("message", "Stored threat database indicator."),
            )
            for r in (db_domain.reasons_json or [])
            if isinstance(r, dict)
        ]
        matched_brand = None
        report_channel = None
        if db_domain.impersonated_brand is not None:
            matched_brand = MatchedBrand(
                company_name=db_domain.impersonated_brand.company_name,
                official_domain=db_domain.impersonated_brand.registered_domain,
            )
            report_channel = db_domain.impersonated_brand.official_report_url

        return DomainReputationResponse(
            registered_domain=reg_domain,
            verdict_status=db_domain.status,  # type: ignore[arg-type]
            risk_score=db_domain.risk_score,
            confidence=db_domain.confidence,
            is_official=False,
            matched_brand=matched_brand,
            pending_report_count=pending_reports,
            distinct_reporter_count=distinct_reporters,
            reasons=reasons,
            last_verified_at=db_domain.last_verified_at,
            official_report_channel=report_channel,
        )

    reasons: list[IndicatorItem] = []
    score = 5
    matched_brand = None
    report_channel = None
    verdict = "unknown"
    confidence = 0.25

    if brand_match.impersonated_brand is not None and brand_match.match_code is not None:
        brand = brand_match.impersonated_brand
        matched_brand = MatchedBrand(
            company_name=brand.company_name,
            official_domain=brand.registered_domain,
        )
        report_channel = brand.official_report_url
        reasons.append(
            IndicatorItem(
                code=brand_match.match_code,
                severity=brand_match.severity,  # type: ignore[arg-type]
                points=brand_match.points,
                message=brand_match.match_reason or "Possible brand lookalike.",
            )
        )
        score = min(100, brand_match.points)
        verdict = "suspected"
        confidence = 0.6

    return DomainReputationResponse(
        registered_domain=reg_domain,
        verdict_status=verdict,  # type: ignore[arg-type]
        risk_score=score,
        confidence=confidence,
        is_official=False,
        matched_brand=matched_brand,
        pending_report_count=pending_reports,
        distinct_reporter_count=distinct_reporters,
        reasons=reasons,
        official_report_channel=report_channel,
    )


@router.get("/blocklist/dnr")
def get_dnr_blocklist(db: Session = Depends(get_db)) -> dict:
    """Return strongly verified/confirmed malicious domains for Chrome DNR block rules.

    Never includes 'unknown' or 'suspected' domains so ordinary sites are never auto-blocked.
    """
    rows = list(
        db.scalars(
            select(ThreatDomain)
            .where(ThreatDomain.status.in_(["verified", "confirmed"]))
            .order_by(ThreatDomain.registered_domain)
            .limit(500)
        ).all()
    )
    items = [
        {
            "registered_domain": r.registered_domain,
            "status": r.status,
            "risk_score": r.risk_score,
        }
        for r in rows
    ]
    return {"count": len(items), "items": items}
