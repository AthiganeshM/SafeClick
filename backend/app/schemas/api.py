"""Pydantic schemas for SafeClick API requests and responses."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator


VerdictStatus = Literal[
    "trusted_official",
    "unknown",
    "suspected",
    "verified",
    "confirmed",
    "benign",
]

RecommendedAction = Literal["allow", "info", "warn", "block"]

ReportCategory = Literal[
    "phishing",
    "fake_login",
    "fake_download",
    "scam_ad",
    "malware",
    "impersonation",
    "other",
]


class HealthResponse(BaseModel):
    status: str
    service: str
    version: str
    environment: str
    database_ok: bool
    external_feeds_configured: dict[str, bool]


class UrlScanRequest(BaseModel):
    url: str = Field(..., min_length=4, max_length=2048, description="Full HTTP/HTTPS URL to analyze")
    source: Literal["manual_scan", "redirect_check", "popup_check"] = "manual_scan"
    referrer_domain: str | None = Field(default=None, max_length=255)

    @field_validator("url")
    @classmethod
    def strip_url(cls, value: str) -> str:
        return value.strip()


class MatchedBrand(BaseModel):
    company_name: str
    official_domain: str


class IndicatorItem(BaseModel):
    code: str
    severity: Literal["info", "low", "medium", "high", "critical"]
    points: int
    message: str


class UrlScanResponse(BaseModel):
    normalized_url: str
    registered_domain: str
    hostname: str
    scheme: str
    verdict_status: VerdictStatus
    risk_score: int = Field(..., ge=0, le=100)
    confidence: float = Field(..., ge=0.0, le=1.0)
    is_official: bool
    matched_brand: MatchedBrand | None = None
    indicators: list[IndicatorItem] = Field(default_factory=list)
    recommended_action: RecommendedAction
    explanation: str
    official_report_channel: str | None = None
    pending_report_count: int = 0
    note: str = (
        "DNS resolves domains to IP addresses and HTTPS encrypts traffic; neither proves company ownership. "
        "SafeClick cannot guarantee 100% protection."
    )


class TrustedDomainItem(BaseModel):
    id: int
    company_name: str
    registered_domain: str
    aliases: list[str]
    official_report_url: str | None = None
    report_method: str
    verification_notes: str | None = None


class TrustedDomainsResponse(BaseModel):
    version: str
    count: int
    items: list[TrustedDomainItem]


class DomainReputationResponse(BaseModel):
    registered_domain: str
    verdict_status: VerdictStatus
    risk_score: int = Field(..., ge=0, le=100)
    confidence: float = Field(..., ge=0.0, le=1.0)
    is_official: bool
    matched_brand: MatchedBrand | None = None
    pending_report_count: int = 0
    distinct_reporter_count: int = 0
    reasons: list[IndicatorItem] = Field(default_factory=list)
    last_verified_at: datetime | None = None
    official_report_channel: str | None = None


class CommunityReportRequest(BaseModel):
    url: str = Field(..., min_length=4, max_length=2048)
    category: ReportCategory = "phishing"
    evidence_note: str | None = Field(default=None, max_length=1000)
    client_reporter_id: str | None = Field(
        default=None,
        max_length=128,
        description="Optional anonymous extension-generated ID (stored only as an HMAC hash).",
    )

    @field_validator("url")
    @classmethod
    def strip_url(cls, value: str) -> str:
        return value.strip()

    @field_validator("evidence_note")
    @classmethod
    def strip_note(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None


class CommunityReportResponse(BaseModel):
    report_id: int
    registered_domain: str
    normalized_url: str
    report_status: str
    duplicate: bool = False
    domain_status: VerdictStatus
    message: str


class EmailScanRequest(BaseModel):
    from_header: str = Field(default="", max_length=300, description="Sender From header, e.g. Google <alert@evil.example>")
    reply_to: str = Field(default="", max_length=300)
    subject: str = Field(default="", max_length=500)
    body: str = Field(default="", max_length=50000)
    attachment_names: list[str] = Field(default_factory=list, max_length=20)


class RawEmlScanRequest(BaseModel):
    raw_eml: str = Field(..., min_length=10, max_length=2500000, description="Raw .eml file text (read-only analysis)")


class EmailLinkFinding(BaseModel):
    url: str
    registered_domain: str
    verdict_status: VerdictStatus
    risk_score: int = Field(..., ge=0, le=100)
    recommended_action: RecommendedAction


class EmailAttachmentFinding(BaseModel):
    filename: str
    severity: Literal["info", "low", "medium", "high", "critical"]
    reason: str


class EmailScanResponse(BaseModel):
    sender_display_name: str | None = None
    sender_address: str | None = None
    sender_domain: str | None = None
    reply_to_domain: str | None = None
    subject: str | None = None
    verdict_status: VerdictStatus
    risk_score: int = Field(..., ge=0, le=100)
    confidence: float = Field(..., ge=0.0, le=1.0)
    matched_brand: MatchedBrand | None = None
    recommended_action: RecommendedAction
    explanation: str
    indicators: list[IndicatorItem] = Field(default_factory=list)
    links: list[EmailLinkFinding] = Field(default_factory=list)
    attachments: list[EmailAttachmentFinding] = Field(default_factory=list)
    official_report_channel: str | None = None
    note: str = (
        "Static analysis only: SafeClick never executes attachments, never connects to your inbox, "
        "and cannot verify SPF/DKIM/DMARC signatures without mail-server authentication headers."
    )


class EmailImageScanRequest(BaseModel):
    image_base64: str = Field(..., min_length=20, max_length=30000000, description="Base64 PNG, JPEG, WebP, or HEIC screenshot (max 20 MB)")
    filename: str | None = Field(default=None, max_length=120)


class EmailImageScanResponse(BaseModel):
    extracted_text: str
    redacted_count: int
    privacy_warning: str | None = None
    email_scan: EmailScanResponse


class SocialProfileScanRequest(BaseModel):
    platform: Literal["instagram", "other"] = "instagram"
    username_or_url: str = Field(..., min_length=2, max_length=300)
    display_name: str = Field(default="", max_length=120)
    bio: str = Field(default="", max_length=2000)
    external_url: str | None = Field(default=None, max_length=2048)
    compare_to_official_handle: str | None = Field(default=None, max_length=120)


class SocialProfileScanResponse(BaseModel):
    platform: str
    username: str
    profile_url: str | None = None
    verdict_status: VerdictStatus
    risk_score: int = Field(..., ge=0, le=100)
    confidence: float = Field(..., ge=0.0, le=1.0)
    matched_brand: MatchedBrand | None = None
    recommended_action: RecommendedAction
    explanation: str
    indicators: list[IndicatorItem] = Field(default_factory=list)
    external_link_verdict: VerdictStatus | None = None
    external_link_score: int | None = None
    official_report_channel: str | None = None
    note: str = (
        "Assesses user-submitted public info only (never scrapes behind logins). "
        "A similar username or image alone does not prove an account is fake."
    )



