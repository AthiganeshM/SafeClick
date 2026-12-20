"""Authenticated admin moderation, verdict override, stats, and audit-log endpoints."""

from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import verify_access_token
from app.db.session import get_db
from app.models import AdminUser, AuditLog, CommunityReport, ScanEvent, ThreatDomain, TrustedDomain
from app.services.url_normalizer import UrlValidationError, normalize_domain_input

router = APIRouter(prefix="/admin", tags=["admin"])


def require_admin(
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> AdminUser:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing bearer token.")
    token = authorization.split(" ", 1)[1].strip()
    payload = verify_access_token(token, get_settings().hash_secret)
    if payload is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired token.")
    admin_id = payload.get("sub")
    user = db.scalar(select(AdminUser).where(AdminUser.id == int(admin_id), AdminUser.is_active.is_(True)))
    if user is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Admin account inactive or missing.")
    return user


class ReportModerationRequest(BaseModel):
    status: Literal["pending", "triaged", "accepted", "rejected", "duplicate"]
    moderator_note: str | None = Field(default=None, max_length=500)


class DomainVerdictOverrideRequest(BaseModel):
    status: Literal["unknown", "suspected", "verified", "confirmed", "benign"]
    risk_score: int = Field(..., ge=0, le=100)
    note: str | None = Field(default=None, max_length=500)


@router.get("/stats")
def get_admin_stats(
    _admin: AdminUser = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict:
    report_counts = dict(
        db.execute(
            select(CommunityReport.status, func.count(CommunityReport.id)).group_by(CommunityReport.status)
        ).all()
    )
    domain_counts = dict(
        db.execute(
            select(ThreatDomain.status, func.count(ThreatDomain.id)).group_by(ThreatDomain.status)
        ).all()
    )
    scan_counts = dict(
        db.execute(
            select(ScanEvent.verdict_status, func.count(ScanEvent.id)).group_by(ScanEvent.verdict_status)
        ).all()
    )
    trusted_count = int(db.scalar(select(func.count(TrustedDomain.id))) or 0)
    return {
        "trusted_domains_count": trusted_count,
        "reports_by_status": report_counts,
        "domains_by_status": domain_counts,
        "scans_by_verdict": scan_counts,
    }


@router.get("/reports")
def list_admin_reports(
    report_status: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    _admin: AdminUser = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict:
    stmt = select(CommunityReport).order_by(CommunityReport.created_at.desc()).limit(limit)
    if report_status:
        stmt = stmt.where(CommunityReport.status == report_status)
    rows = list(db.scalars(stmt).all())
    return {
        "count": len(rows),
        "items": [
            {
                "id": r.id,
                "submitted_url": r.submitted_url,
                "registered_domain": r.registered_domain,
                "category": r.category,
                "evidence_note": r.evidence_note,
                "evidence_flags": r.evidence_flags_json,
                "status": r.status,
                "moderator_note": r.moderator_note,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ],
    }


@router.patch("/reports/{report_id}")
def moderate_report(
    report_id: int,
    payload: ReportModerationRequest,
    admin: AdminUser = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict:
    report = db.scalar(select(CommunityReport).where(CommunityReport.id == report_id))
    if report is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")

    old_status = report.status
    report.status = payload.status
    report.moderator_note = payload.moderator_note

    db.add(
        AuditLog(
            admin_id=admin.id,
            action="moderate_report",
            target_type="community_report",
            target_id=str(report.id),
            details_json={"from": old_status, "to": payload.status, "note": payload.moderator_note},
        )
    )
    db.commit()
    return {"id": report.id, "status": report.status, "moderator_note": report.moderator_note}


@router.put("/domains/{domain}/verdict")
def override_domain_verdict(
    domain: str,
    payload: DomainVerdictOverrideRequest,
    admin: AdminUser = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict:
    try:
        reg_domain = normalize_domain_input(domain)
    except UrlValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    row = db.scalar(select(ThreatDomain).where(ThreatDomain.registered_domain == reg_domain))
    old_status = row.status if row else "unknown"
    now = datetime.now(timezone.utc)
    reason_entry = {
        "code": "MODERATOR_OVERRIDE",
        "severity": "critical" if payload.status == "confirmed" else "info",
        "points": payload.risk_score,
        "message": payload.note or f"Moderator set verdict to '{payload.status}'.",
    }

    if row is None:
        row = ThreatDomain(
            registered_domain=reg_domain,
            status=payload.status,
            risk_score=payload.risk_score,
            confidence=0.95 if payload.status in {"confirmed", "benign"} else 0.75,
            reasons_json=[reason_entry],
            last_verified_at=now,
        )
        db.add(row)
    else:
        row.status = payload.status
        row.risk_score = payload.risk_score
        row.confidence = 0.95 if payload.status in {"confirmed", "benign"} else 0.75
        row.reasons_json = [reason_entry]
        row.last_verified_at = now

    db.add(
        AuditLog(
            admin_id=admin.id,
            action="override_domain_verdict",
            target_type="threat_domain",
            target_id=reg_domain,
            details_json={"from": old_status, "to": payload.status, "risk_score": payload.risk_score},
        )
    )
    db.commit()
    return {"registered_domain": reg_domain, "status": row.status, "risk_score": row.risk_score}


@router.get("/audit-logs")
def list_audit_logs(
    limit: int = Query(default=50, ge=1, le=200),
    _admin: AdminUser = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict:
    rows = list(db.scalars(select(AuditLog).order_by(AuditLog.created_at.desc()).limit(limit)).all())
    return {
        "count": len(rows),
        "items": [
            {
                "id": a.id,
                "admin_id": a.admin_id,
                "action": a.action,
                "target_type": a.target_type,
                "target_id": a.target_id,
                "details": a.details_json,
                "created_at": a.created_at.isoformat(),
            }
            for a in rows
        ],
    }
