"""SQLAlchemy database models matching SafeClick's approved architecture schema."""

from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, utc_now


class TrustedDomain(Base):
    """Official verified company/institution domain records."""

    __tablename__ = "trusted_domains"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    company_name: Mapped[str] = mapped_column(String(120), nullable=False)
    registered_domain: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    aliases_json: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    official_report_url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    report_method: Mapped[str] = mapped_column(String(40), default="manual_link", nullable=False)
    verification_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_verified_source: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False
    )

    impersonated_threats: Mapped[list["ThreatDomain"]] = relationship(back_populates="impersonated_brand")
    corporate_reports: Mapped[list["CorporateReportSubmission"]] = relationship(back_populates="trusted_domain")


class ThreatDomain(Base):
    """Reputation record for a registered domain (eTLD+1)."""

    __tablename__ = "threat_domains"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    registered_domain: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    # Allowed values: trusted_official, unknown, suspected, verified, confirmed, benign
    status: Mapped[str] = mapped_column(String(32), default="unknown", nullable=False, index=True)
    risk_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    impersonated_brand_id: Mapped[int | None] = mapped_column(
        ForeignKey("trusted_domains.id", ondelete="SET NULL"), nullable=True
    )
    reasons_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    last_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    impersonated_brand: Mapped[TrustedDomain | None] = relationship(back_populates="impersonated_threats")
    urls: Mapped[list["ThreatUrl"]] = relationship(back_populates="domain")
    external_checks: Mapped[list["ExternalIntelCheck"]] = relationship(back_populates="domain")


class ThreatUrl(Base):
    """Specific normalized URL reputation entry linked to a registered domain."""

    __tablename__ = "threat_urls"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    url_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    normalized_url: Mapped[str] = mapped_column(Text, nullable=False)
    domain_id: Mapped[int] = mapped_column(ForeignKey("threat_domains.id", ondelete="CASCADE"), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="unknown", nullable=False, index=True)
    risk_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    source_summary: Mapped[str | None] = mapped_column(String(255), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False
    )

    domain: Mapped[ThreatDomain] = relationship(back_populates="urls")
    corporate_reports: Mapped[list["CorporateReportSubmission"]] = relationship(back_populates="threat_url")


class CommunityReport(Base):
    """User-submitted suspicious website report (starts pending; never auto-blocks)."""

    __tablename__ = "community_reports"
    __table_args__ = (
        UniqueConstraint("url_hash", "reporter_key_hash", name="uq_report_url_reporter"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    url_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    submitted_url: Mapped[str] = mapped_column(Text, nullable=False)
    registered_domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    reporter_key_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    ip_bucket_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(50), default="phishing", nullable=False)
    evidence_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    evidence_flags_json: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    # Allowed values: pending, triaged, accepted, rejected, duplicate
    status: Mapped[str] = mapped_column(String(32), default="pending", nullable=False, index=True)
    moderator_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


class ExternalIntelCheck(Base):
    """Cached verdict from optional external threat feeds (Safe Browsing, URLhaus, PhishTank)."""

    __tablename__ = "external_intel_checks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("threat_domains.id", ondelete="CASCADE"), nullable=False)
    provider: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    verdict: Mapped[str] = mapped_column(String(32), default="unknown", nullable=False)
    raw_summary_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    domain: Mapped[ThreatDomain] = relationship(back_populates="external_checks")


class CorporateReportSubmission(Base):
    """Tracks user-approved corporate phishing reports (never claims sent without confirmation)."""

    __tablename__ = "corporate_report_submissions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    threat_url_id: Mapped[int] = mapped_column(ForeignKey("threat_urls.id", ondelete="CASCADE"), nullable=False)
    trusted_domain_id: Mapped[int] = mapped_column(
        ForeignKey("trusted_domains.id", ondelete="RESTRICT"), nullable=False
    )
    channel_url: Mapped[str] = mapped_column(String(500), nullable=False)
    submission_mode: Mapped[str] = mapped_column(String(32), default="manual_link", nullable=False)
    user_approved: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    user_approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Allowed values: draft, awaiting_approval, opened_official_page, submitted, failed
    status: Mapped[str] = mapped_column(String(32), default="draft", nullable=False)
    confirmation_ref: Mapped[str | None] = mapped_column(String(120), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    threat_url: Mapped[ThreatUrl] = relationship(back_populates="corporate_reports")
    trusted_domain: Mapped[TrustedDomain] = relationship(back_populates="corporate_reports")


class ScanEvent(Base):
    """Privacy-preserving aggregate scan stats (NO URLs, NO browsing history, NO user IDs)."""

    __tablename__ = "scan_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    module_name: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    verdict_status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False)
    cache_hit: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    hour_bucket: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)


class AdminUser(Base):
    """Authenticated moderator/admin account for the Stage 6 dashboard."""

    __tablename__ = "admin_users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    username: Mapped[str] = mapped_column(String(80), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(32), default="moderator", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    audit_logs: Mapped[list["AuditLog"]] = relationship(back_populates="admin")


class AuditLog(Base):
    """Immutable log of moderation actions, verdict overrides, and brand changes."""

    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    admin_id: Mapped[int | None] = mapped_column(
        ForeignKey("admin_users.id", ondelete="SET NULL"), nullable=True
    )
    action: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    target_type: Mapped[str] = mapped_column(String(50), nullable=False)
    target_id: Mapped[str] = mapped_column(String(120), nullable=False)
    details_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    admin: Mapped[AdminUser | None] = relationship(back_populates="audit_logs")
