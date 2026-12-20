"""Manual URL, redirect, and email phishing scan endpoints (zero server-side fetching)."""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.rate_limit import get_client_ip, rate_limiter
from app.db.session import get_db
from app.models import ScanEvent
from app.schemas.api import (
    EmailImageScanRequest,
    EmailImageScanResponse,
    EmailScanRequest,
    EmailScanResponse,
    RawEmlScanRequest,
    SocialProfileScanRequest,
    SocialProfileScanResponse,
    UrlScanRequest,
    UrlScanResponse,
)
from app.services.email_scanner import ParsedEmailInput, evaluate_email, parse_raw_eml
from app.services.image_ocr import ImageOcrError, run_local_ocr_and_redact
from app.services.social_scanner import evaluate_social_profile
from app.services.risk_engine import evaluate_url_scan
from app.services.url_normalizer import UrlValidationError, normalize_and_parse_url

router = APIRouter(prefix="/scan", tags=["scan"])


def _record_email_event(db: Session, verdict_status: str, risk_score: int) -> None:
    now = datetime.now(timezone.utc)
    db.add(
        ScanEvent(
            module_name="email_scan",
            verdict_status=verdict_status,
            risk_score=risk_score,
            cache_hit=False,
            hour_bucket=now.replace(minute=0, second=0, microsecond=0),
        )
    )
    db.commit()


@router.post("/url", response_model=UrlScanResponse)
def scan_url(
    payload: UrlScanRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> UrlScanResponse:
    settings = get_settings()
    client_ip = get_client_ip(request)
    rate_limiter.check(f"scan:{client_ip}", limit=settings.scan_rate_limit_per_minute)

    try:
        parsed = normalize_and_parse_url(payload.url)
    except UrlValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    return evaluate_url_scan(db, parsed, source=payload.source, record_event=True)


@router.post("/email", response_model=EmailScanResponse)
def scan_email(
    payload: EmailScanRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> EmailScanResponse:
    settings = get_settings()
    client_ip = get_client_ip(request)
    rate_limiter.check(f"email_scan:{client_ip}", limit=settings.scan_rate_limit_per_minute)

    if not any([payload.from_header.strip(), payload.subject.strip(), payload.body.strip(), payload.attachment_names]):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Provide at least a sender, subject, body, or attachment filename to analyze.",
        )

    parsed_email = ParsedEmailInput(
        from_header=payload.from_header,
        reply_to=payload.reply_to,
        subject=payload.subject,
        body=payload.body,
        attachment_names=payload.attachment_names,
    )
    result = evaluate_email(db, parsed_email)
    _record_email_event(db, result.verdict_status, result.risk_score)
    return result


@router.post("/email/eml", response_model=EmailScanResponse)
def scan_raw_eml(
    payload: RawEmlScanRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> EmailScanResponse:
    settings = get_settings()
    client_ip = get_client_ip(request)
    rate_limiter.check(f"email_scan:{client_ip}", limit=settings.scan_rate_limit_per_minute)

    parsed_email = parse_raw_eml(payload.raw_eml)
    result = evaluate_email(db, parsed_email)
    _record_email_event(db, result.verdict_status, result.risk_score)
    return result


@router.post("/email/image", response_model=EmailImageScanResponse)
def scan_email_image(
    payload: EmailImageScanRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> EmailImageScanResponse:
    """Read text from an email screenshot using local offline OCR and scan for phishing.

    Privacy guarantee:
    - Images are never stored; OCR runs locally in a temporary directory deleted immediately.
    - Passwords, OTPs, and secret values are automatically redacted before returning.
    """
    settings = get_settings()
    client_ip = get_client_ip(request)
    rate_limiter.check(f"image_scan:{client_ip}", limit=20)

    try:
        ocr = run_local_ocr_and_redact(payload.image_base64)
    except ImageOcrError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    email_result = evaluate_email(db, ocr.parsed_email)
    _record_email_event(db, email_result.verdict_status, email_result.risk_score)
    return EmailImageScanResponse(
        extracted_text=ocr.redacted_text,
        redacted_count=ocr.redacted_count,
        privacy_warning=ocr.privacy_warning,
        email_scan=email_result,
    )


@router.post("/social-profile", response_model=SocialProfileScanResponse)
def scan_social_profile(
    payload: SocialProfileScanRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> SocialProfileScanResponse:
    """Assess user-submitted public social profile info for impersonation indicators."""
    settings = get_settings()
    client_ip = get_client_ip(request)
    rate_limiter.check(f"social_scan:{client_ip}", limit=settings.scan_rate_limit_per_minute)

    try:
        result = evaluate_social_profile(db, payload)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    now = datetime.now(timezone.utc)
    db.add(
        ScanEvent(
            module_name="social_scan",
            verdict_status=result.verdict_status,
            risk_score=result.risk_score,
            cache_hit=False,
            hour_bucket=now.replace(minute=0, second=0, microsecond=0),
        )
    )
    db.commit()
    return result
