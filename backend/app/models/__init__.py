"""Export all SQLAlchemy models so Alembic discovers them automatically."""

from app.models.tables import (
    AdminUser,
    AuditLog,
    CommunityReport,
    CorporateReportSubmission,
    ExternalIntelCheck,
    ScanEvent,
    ThreatDomain,
    ThreatUrl,
    TrustedDomain,
)

__all__ = [
    "AdminUser",
    "AuditLog",
    "CommunityReport",
    "CorporateReportSubmission",
    "ExternalIntelCheck",
    "ScanEvent",
    "ThreatDomain",
    "ThreatUrl",
    "TrustedDomain",
]
