"""Community threat report submission endpoint with anti-abuse protections."""

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.rate_limit import get_client_ip, rate_limiter
from app.core.security import daily_ip_bucket_hash, hash_url_canonical, hmac_hash
from app.db.session import get_db
from app.models import CommunityReport, ThreatDomain
from app.schemas.api import CommunityReportRequest, CommunityReportResponse
from app.services.url_normalizer import UrlValidationError, normalize_and_parse_url

router = APIRouter(prefix="/reports", tags=["reports"])


@router.post("", response_model=CommunityReportResponse, status_code=status.HTTP_201_CREATED)
def submit_community_report(
    payload: CommunityReportRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> CommunityReportResponse:
    """Store a suspicious-URL report as 'pending'.

    Anti-abuse guarantees:
    - Rate-limited per client IP.
    - Deduplicated per (canonical URL, hashed reporter identifier).
    - Single report NEVER automatically classifies a website as dangerous.
    - Raw IP addresses and reporter IDs are never saved in plaintext.
    """
    settings = get_settings()
    client_ip = get_client_ip(request)
    rate_limiter.check(f"report:{client_ip}", limit=settings.report_rate_limit_per_minute)

    try:
        parsed = normalize_and_parse_url(payload.url)
    except UrlValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    url_hash = hash_url_canonical(parsed.normalized_url)
    ip_hash = daily_ip_bucket_hash(client_ip, settings.hash_secret)

    # Privacy-preserving reporter key: hash of optional anonymous ID or daily IP bucket
    reporter_seed = (
        f"cid:{payload.client_reporter_id}"
        if payload.client_reporter_id
        else f"ip:{ip_hash}"
    )
    reporter_hash = hmac_hash(reporter_seed, settings.hash_secret)

    existing_report = db.scalar(
        select(CommunityReport).where(
            CommunityReport.url_hash == url_hash,
            CommunityReport.reporter_key_hash == reporter_hash,
        )
    )

    db_domain = db.scalar(
        select(ThreatDomain).where(ThreatDomain.registered_domain == parsed.registered_domain)
    )
    domain_status = db_domain.status if db_domain is not None else "unknown"

    if existing_report is not None:
        response.status_code = status.HTTP_200_OK
        return CommunityReportResponse(
            report_id=existing_report.id,
            registered_domain=parsed.registered_domain,
            normalized_url=parsed.normalized_url,
            report_status=existing_report.status,
            duplicate=True,
            domain_status=domain_status,  # type: ignore[arg-type]
            message=(
                "You already reported this URL. Duplicate reports are ignored so reputation stays fair."
            ),
        )

    evidence_flags: list[str] = []
    if parsed.has_userinfo:
        evidence_flags.append("userinfo_trick")
    if parsed.is_ip_address:
        evidence_flags.append("raw_ip_host")
    if parsed.is_punycode or parsed.has_non_ascii_host:
        evidence_flags.append("punycode_or_idn")
    if parsed.scheme == "http":
        evidence_flags.append("unencrypted_http")

    report = CommunityReport(
        url_hash=url_hash,
        submitted_url=parsed.normalized_url,
        registered_domain=parsed.registered_domain,
        reporter_key_hash=reporter_hash,
        ip_bucket_hash=ip_hash,
        category=payload.category,
        evidence_note=payload.evidence_note,
        evidence_flags_json=evidence_flags,
        status="pending",
    )
    db.add(report)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        existing_after_race = db.scalar(
            select(CommunityReport).where(
                CommunityReport.url_hash == url_hash,
                CommunityReport.reporter_key_hash == reporter_hash,
            )
        )
        assert existing_after_race is not None
        response.status_code = status.HTTP_200_OK
        return CommunityReportResponse(
            report_id=existing_after_race.id,
            registered_domain=parsed.registered_domain,
            normalized_url=parsed.normalized_url,
            report_status=existing_after_race.status,
            duplicate=True,
            domain_status=domain_status,  # type: ignore[arg-type]
            message=(
                "You already reported this URL. Duplicate reports are ignored so reputation stays fair."
            ),
        )

    db.refresh(report)
    return CommunityReportResponse(
        report_id=report.id,
        registered_domain=parsed.registered_domain,
        normalized_url=parsed.normalized_url,
        report_status="pending",
        duplicate=False,
        domain_status=domain_status,  # type: ignore[arg-type]
        message=(
            "Thank you! Your report is stored as pending review. A single report never automatically "
            "blocks or classifies a website as dangerous."
        ),
    )
