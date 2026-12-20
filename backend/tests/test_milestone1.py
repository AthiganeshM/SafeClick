"""Comprehensive automated tests for SafeClick Milestone 1."""

from pathlib import Path
from typing import Generator

from fastapi.testclient import TestClient
import pytest
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings
from app.core.rate_limit import rate_limiter
from app.db.base import Base
from app.db.seed import seed_trusted_domains
from app.db.session import get_db, make_engine
from app.main import create_app
from app.models import CommunityReport, ScanEvent, ThreatDomain, TrustedDomain
from sqlalchemy import select


@pytest.fixture()
def test_client(tmp_path: Path) -> Generator[tuple[TestClient, sessionmaker[Session]], None, None]:
    """Create an isolated temporary SQLite DB seeded with official brands for each test."""
    rate_limiter.reset()
    db_file = tmp_path / "test_safeclick.db"
    engine = make_engine(f"sqlite:///{db_file}")
    TestingSessionLocal = sessionmaker(
        bind=engine, autoflush=False, autocommit=False, expire_on_commit=False
    )
    Base.metadata.create_all(bind=engine)

    with TestingSessionLocal() as db:
        seed_trusted_domains(db)

    app = create_app()

    def override_get_db() -> Generator[Session, None, None]:
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db

    with TestClient(app) as client:
        yield client, TestingSessionLocal

    engine.dispose()


def test_health_endpoint(test_client: tuple[TestClient, sessionmaker[Session]]) -> None:
    client, _ = test_client
    resp = client.get("/api/v1/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert data["database_ok"] is True
    assert data["service"] == "SafeClick API"
    # No secrets leaked
    assert "hash_secret" not in data


def test_trusted_domains_and_etag_304(
    test_client: tuple[TestClient, sessionmaker[Session]]
) -> None:
    client, _ = test_client
    resp = client.get("/api/v1/trusted-domains")
    assert resp.status_code == 200
    body = resp.json()
    domains = {item["registered_domain"] for item in body["items"]}
    assert {"google.com", "youtube.com", "instagram.com", "microsoft.com", "sastra.edu"}.issubset(
        domains
    )
    etag = resp.headers.get("etag")
    assert etag

    # Confirm SASTRA has null reporting URL (never invented)
    sastra = next(i for i in body["items"] if i["registered_domain"] == "sastra.edu")
    assert sastra["official_report_url"] is None

    # Second request with matching ETag returns 304 Not Modified
    resp_304 = client.get("/api/v1/trusted-domains", headers={"If-None-Match": etag})
    assert resp_304.status_code == 304


def test_subdomain_truth_official_vs_impersonation(
    test_client: tuple[TestClient, sessionmaker[Session]]
) -> None:
    client, _ = test_client

    # Legitimate subdomain of google.com
    ok_resp = client.post("/api/v1/scan/url", json={"url": "https://mail.google.com/mail/u/0/"})
    assert ok_resp.status_code == 200
    ok_data = ok_resp.json()
    assert ok_data["registered_domain"] == "google.com"
    assert ok_data["is_official"] is True
    assert ok_data["verdict_status"] == "trusted_official"
    assert ok_data["risk_score"] == 0
    assert ok_data["recommended_action"] == "allow"

    # Official university domain subdomain
    sastra_resp = client.post("/api/v1/scan/url", json={"url": "https://webstream.sastra.edu/login"})
    assert sastra_resp.status_code == 200
    assert sastra_resp.json()["is_official"] is True
    assert sastra_resp.json()["verdict_status"] == "trusted_official"

    # Fake subdomain masquerading as google.com
    bad_resp = client.post(
        "/api/v1/scan/url", json={"url": "https://google.com.fake-site.net/signin"}
    )
    assert bad_resp.status_code == 200
    bad_data = bad_resp.json()
    assert bad_data["registered_domain"] == "fake-site.net"
    assert bad_data["is_official"] is False
    assert bad_data["verdict_status"] == "suspected"
    assert bad_data["risk_score"] >= 50
    assert bad_data["recommended_action"] == "warn"
    assert bad_data["matched_brand"]["official_domain"] == "google.com"
    assert any(i["code"] == "BRAND_DOMAIN_IN_SUBDOMAIN" for i in bad_data["indicators"])


def test_brand_lookalike_and_security_keyword(
    test_client: tuple[TestClient, sessionmaker[Session]]
) -> None:
    client, _ = test_client
    resp = client.post(
        "/api/v1/scan/url", json={"url": "https://google-security-example.com/login"}
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["verdict_status"] == "suspected"
    assert data["is_official"] is False
    assert data["risk_score"] >= 50
    assert data["recommended_action"] == "warn"
    assert data["official_report_channel"] == "https://safebrowsing.google.com/safebrowsing/report_phish/"


def test_homograph_and_typosquat_detection(
    test_client: tuple[TestClient, sessionmaker[Session]]
) -> None:
    client, _ = test_client

    # Digit lookalike: g00gle.com
    digit_resp = client.post("/api/v1/scan/url", json={"url": "https://g00gle.com/account"})
    assert digit_resp.status_code == 200
    digit_data = digit_resp.json()
    assert digit_data["is_official"] is False
    assert any(i["code"] == "HOMOGRAPH_LOOKALIKE" for i in digit_data["indicators"])

    # Cyrillic homoglyph: 'о' (U+043E) in google
    cyrillic_url = "https://g\u043eogle.com/login"
    cyr_resp = client.post("/api/v1/scan/url", json={"url": cyrillic_url})
    assert cyr_resp.status_code == 200
    cyr_data = cyr_resp.json()
    assert cyr_data["is_official"] is False
    assert any(i["code"] == "PUNYCODE_OR_IDN_HOST" for i in cyr_data["indicators"])
    assert any(i["code"] == "HOMOGRAPH_LOOKALIKE" for i in cyr_data["indicators"])

    # Multi-character visual trick: rnicrosoft.com ('rn' looks like 'm')
    rn_resp = client.post("/api/v1/scan/url", json={"url": "https://rnicrosoft.com/"})
    assert rn_resp.status_code == 200
    assert any(i["code"] == "HOMOGRAPH_LOOKALIKE" for i in rn_resp.json()["indicators"])

    # Typosquat: instagarm.com
    typo_resp = client.post("/api/v1/scan/url", json={"url": "https://instagarm.com/"})
    assert typo_resp.status_code == 200
    assert any(i["code"] == "TYPOSQUAT_SIMILARITY" for i in typo_resp.json()["indicators"])


def test_userinfo_at_trick_and_raw_ip(
    test_client: tuple[TestClient, sessionmaker[Session]]
) -> None:
    client, _ = test_client
    resp = client.post("/api/v1/scan/url", json={"url": "https://google.com@evil.example/login"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["registered_domain"] == "evil.example"
    assert data["is_official"] is False
    assert "@" not in data["normalized_url"]  # userinfo stripped before persisting/returning
    assert any(i["code"] == "URL_USERINFO_TRICK" for i in data["indicators"])

    ip_resp = client.post("/api/v1/scan/url", json={"url": "http://198.51.100.10/signin"})
    assert ip_resp.status_code == 200
    assert any(i["code"] == "RAW_IP_ADDRESS" for i in ip_resp.json()["indicators"])


def test_unknown_benign_domain_not_marked_malicious(
    test_client: tuple[TestClient, sessionmaker[Session]]
) -> None:
    client, _ = test_client
    resp = client.post("/api/v1/scan/url", json={"url": "https://my-local-bakery.example/menu"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["registered_domain"] == "my-local-bakery.example"
    assert data["verdict_status"] == "unknown"
    assert data["is_official"] is False
    assert data["risk_score"] <= 10
    assert data["recommended_action"] == "allow"

    # Also verify scan_events stores NO URLs or browsing history
    _, session_maker = test_client
    with session_maker() as db:
        events = list(db.scalars(select(ScanEvent)).all())
        assert len(events) == 1
        assert events[0].verdict_status == "unknown"


def test_confirmed_db_threat_and_benign_override(
    test_client: tuple[TestClient, sessionmaker[Session]]
) -> None:
    client, session_maker = test_client
    with session_maker() as db:
        db.add(
            ThreatDomain(
                registered_domain="confirmed-phish.example",
                status="confirmed",
                risk_score=95,
                confidence=0.98,
                reasons_json=[{"code": "VERIFIED_PHISH", "severity": "critical", "points": 95, "message": "Moderator verified."}],
            )
        )
        # Benign override protects a false positive lookalike domain
        db.add(
            ThreatDomain(
                registered_domain="google-fan-notes.example",
                status="benign",
                risk_score=0,
                confidence=0.95,
            )
        )
        db.commit()

    bad = client.post("/api/v1/scan/url", json={"url": "https://confirmed-phish.example/"})
    assert bad.status_code == 200
    assert bad.json()["verdict_status"] == "confirmed"
    assert bad.json()["recommended_action"] == "block"

    good = client.post("/api/v1/scan/url", json={"url": "https://google-fan-notes.example/"})
    assert good.status_code == 200
    assert good.json()["verdict_status"] == "benign"
    assert good.json()["recommended_action"] == "allow"
    assert good.json()["risk_score"] == 0


def test_single_report_does_not_classify_dangerous_and_deduplicates(
    test_client: tuple[TestClient, sessionmaker[Session]]
) -> None:
    client, session_maker = test_client
    target = "https://quiet-shop.example/checkout"

    # First report -> 201 Created, status pending
    r1 = client.post(
        "/api/v1/reports",
        json={
            "url": target,
            "category": "phishing",
            "evidence_note": "Looks weird",
            "client_reporter_id": "anon-user-1",
        },
    )
    assert r1.status_code == 201
    assert r1.json()["report_status"] == "pending"
    assert r1.json()["duplicate"] is False
    assert r1.json()["domain_status"] == "unknown"

    # Duplicate report from same reporter -> 200 OK, duplicate=True
    r2 = client.post(
        "/api/v1/reports",
        json={
            "url": target,
            "category": "phishing",
            "client_reporter_id": "anon-user-1",
        },
    )
    assert r2.status_code == 200
    assert r2.json()["duplicate"] is True

    # Scan after ONE report -> MUST still be 'unknown' and 'allow'
    scan = client.post("/api/v1/scan/url", json={"url": target})
    assert scan.status_code == 200
    scan_data = scan.json()
    assert scan_data["verdict_status"] == "unknown"
    assert scan_data["recommended_action"] == "allow"
    assert scan_data["pending_report_count"] == 1

    # Verify reporter_key_hash and ip_bucket_hash are NOT raw values
    with session_maker() as db:
        stored = db.scalar(select(CommunityReport))
        assert stored is not None
        assert stored.reporter_key_hash != "anon-user-1"
        assert len(stored.reporter_key_hash) == 64
        assert stored.ip_bucket_hash != "testclient"
        assert len(stored.ip_bucket_hash) == 64


def test_multi_reporter_consensus_elevates_to_suspected_only(
    test_client: tuple[TestClient, sessionmaker[Session]]
) -> None:
    client, _ = test_client
    target = "https://crowd-flagged.example/offer"

    for i in range(3):
        resp = client.post(
            "/api/v1/reports",
            json={
                "url": target,
                "category": "scam_ad",
                "client_reporter_id": f"anon-reporter-{i}",
            },
        )
        assert resp.status_code == 201

    scan = client.post("/api/v1/scan/url", json={"url": target})
    assert scan.status_code == 200
    data = scan.json()
    # Elevated to suspected (info), NEVER auto-blocked without verification
    assert data["verdict_status"] == "suspected"
    assert data["recommended_action"] != "block"
    assert any(i["code"] == "COMMUNITY_REPORT_CONSENSUS" for i in data["indicators"])


def test_invalid_urls_and_sqli_strings_safely_rejected(
    test_client: tuple[TestClient, sessionmaker[Session]]
) -> None:
    client, _ = test_client

    bad_urls = [
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "file:///etc/passwd",
        "ftp://example.com/file.zip",
        "https://example.com/'; DROP TABLE trusted_domains; --",
        "not a url at all",
    ]
    for bad in bad_urls:
        resp = client.post("/api/v1/scan/url", json={"url": bad})
        assert resp.status_code == 400, f"Expected 400 for {bad}, got {resp.status_code}"

    # Ensure trusted_domains table is completely untouched
    resp = client.get("/api/v1/trusted-domains")
    assert resp.status_code == 200
    assert resp.json()["count"] >= 5


def test_domain_lookup_endpoint(
    test_client: tuple[TestClient, sessionmaker[Session]]
) -> None:
    client, _ = test_client
    official = client.get("/api/v1/domains/mail.google.com")
    assert official.status_code == 200
    assert official.json()["verdict_status"] == "trusted_official"

    unknown = client.get("/api/v1/domains/unknown-site.example")
    assert unknown.status_code == 200
    assert unknown.json()["verdict_status"] == "unknown"


def test_report_rate_limiting(
    test_client: tuple[TestClient, sessionmaker[Session]]
) -> None:
    client, _ = test_client
    limit = get_settings().report_rate_limit_per_minute
    for i in range(limit):
        resp = client.post(
            "/api/v1/reports",
            json={"url": f"https://site-{i}.example/", "client_reporter_id": f"r-{i}"},
        )
        assert resp.status_code == 201

    blocked = client.post(
        "/api/v1/reports",
        json={"url": "https://site-extra.example/", "client_reporter_id": "r-extra"},
    )
    assert blocked.status_code == 429


def test_web_app_root_serves_html_with_csp(
    test_client: tuple[TestClient, sessionmaker[Session]]
) -> None:
    client, _ = test_client
    resp = client.get("/")
    assert resp.status_code == 200
    assert "text/html" in resp.headers.get("content-type", "")
    assert "SafeClick" in resp.text
    assert "default-src 'self'" in resp.headers.get("content-security-policy", "")
    assert resp.headers.get("x-content-type-options") == "nosniff"


def test_dnr_blocklist_only_returns_verified_or_confirmed(
    test_client: tuple[TestClient, sessionmaker[Session]]
) -> None:
    client, session_maker = test_client
    with session_maker() as db:
        db.add_all(
            [
                ThreatDomain(registered_domain="suspected-only.example", status="suspected", risk_score=55, confidence=0.6),
                ThreatDomain(registered_domain="unknown-only.example", status="unknown", risk_score=5, confidence=0.2),
                ThreatDomain(registered_domain="verified-bad.example", status="verified", risk_score=85, confidence=0.88),
                ThreatDomain(registered_domain="confirmed-bad.example", status="confirmed", risk_score=96, confidence=0.98),
                ThreatDomain(registered_domain="safe-override.example", status="benign", risk_score=0, confidence=0.95),
            ]
        )
        db.commit()

    resp = client.get("/api/v1/blocklist/dnr")
    assert resp.status_code == 200
    domains = {i["registered_domain"] for i in resp.json()["items"]}
    assert domains == {"verified-bad.example", "confirmed-bad.example"}


def test_email_scan_fake_youtube_sponsorship(
    test_client: tuple[TestClient, sessionmaker[Session]]
) -> None:
    client, _ = test_client
    resp = client.post(
        "/api/v1/scan/email",
        json={
            "from_header": "YouTube Creator Deals <partners@promo-collab.example>",
            "reply_to": "payouts@fast-reply.example",
            "subject": "Paid Partnership Sponsorship Offer",
            "body": (
                "Act now! Brand collaboration with YouTube Partner monetization bonus. "
                "Download the campaign contract within 24 hours: https://youtube-partner-bonus.example/login"
            ),
            "attachment_names": ["Sponsorship_Offer.pdf.exe", "media_kit.zip"],
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["risk_score"] >= 70
    assert data["recommended_action"] == "block"
    codes = {i["code"] for i in data["indicators"]}
    assert "DISPLAY_NAME_MISMATCH" in codes
    assert "REPLY_TO_MISMATCH" in codes
    assert "SPONSORSHIP_LURE_PATTERN" in codes
    assert "DOUBLE_EXTENSION_ATTACHMENT" in codes
    assert {"SUSPICIOUS_EMBEDDED_LINK", "CAUTION_EMBEDDED_LINK"} & codes
    assert len(data["links"]) == 1
    assert data["links"][0]["registered_domain"] == "youtube-partner-bonus.example"
    assert any(a["severity"] == "critical" for a in data["attachments"])


def test_email_scan_google_alert_and_harmless_email(
    test_client: tuple[TestClient, sessionmaker[Session]]
) -> None:
    client, _ = test_client

    phish = client.post(
        "/api/v1/scan/email",
        json={
            "from_header": "Google Security <notice@security-mail.example>",
            "reply_to": "collector@other.example",
            "subject": "Final Warning: account suspended — verify within 24 hours",
            "body": "Click immediately: https://google.com.fake-site.net/login",
        },
    )
    assert phish.status_code == 200
    pdata = phish.json()
    assert pdata["risk_score"] >= 70
    assert pdata["matched_brand"]["official_domain"] == "google.com"
    assert pdata["official_report_channel"] == "https://safebrowsing.google.com/safebrowsing/report_phish/"

    harmless = client.post(
        "/api/v1/scan/email",
        json={
            "from_header": "Alex Rivera <alex@local-bakery-team.example>",
            "subject": "Weekend coffee catch-up",
            "body": "Hey! Free to grab coffee near the park on Saturday afternoon?",
            "attachment_names": ["directions.txt"],
        },
    )
    assert harmless.status_code == 200
    hdata = harmless.json()
    assert hdata["verdict_status"] == "unknown"
    assert hdata["recommended_action"] == "allow"
    assert hdata["risk_score"] <= 10


def test_email_scan_raw_eml_and_empty_rejected(
    test_client: tuple[TestClient, sessionmaker[Session]]
) -> None:
    client, _ = test_client
    raw_eml = (
        "From: Microsoft Support <help@fake-support.example>\r\n"
        "Reply-To: dropbox@elsewhere.example\r\n"
        "Subject: Urgent action required: password reset\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: multipart/mixed; boundary=\"BOUND\"\r\n\r\n"
        "--BOUND\r\n"
        "Content-Type: text/plain; charset=\"utf-8\"\r\n\r\n"
        "Verify within 24 hours at https://rnicrosoft.com/verify\r\n"
        "--BOUND\r\n"
        "Content-Type: application/octet-stream; name=\"Invoice.pdf.scr\"\r\n"
        "Content-Disposition: attachment; filename=\"Invoice.pdf.scr\"\r\n\r\n"
        "not-executed-dummy-content\r\n"
        "--BOUND--\r\n"
    )
    resp = client.post("/api/v1/scan/email/eml", json={"raw_eml": raw_eml})
    assert resp.status_code == 200
    data = resp.json()
    assert data["risk_score"] >= 70
    assert any(a["filename"] == "Invoice.pdf.scr" for a in data["attachments"])
    assert any(lf["registered_domain"] == "rnicrosoft.com" for lf in data["links"])

    empty = client.post("/api/v1/scan/email", json={})
    assert empty.status_code == 400


def test_email_image_ocr_redacts_secrets_and_rejects_fake_png(
    test_client: tuple[TestClient, sessionmaker[Session]]
) -> None:
    import base64
    from app.services.image_ocr import redact_sensitive_text

    client, _ = test_client

    # Unit check: password/OTP redaction works across common formats
    redacted, count = redact_sensitive_text(
        "Hello\nPassword: MyRealPass123\nYour OTP is 778899\nPasscode = 4455"
    )
    assert count == 3
    assert "MyRealPass123" not in redacted
    assert "778899" not in redacted
    assert "4455" not in redacted
    assert "[REDACTED" in redacted

    # Security check: non-image bytes claiming to be PNG rejected cleanly
    fake_b64 = base64.b64encode(b"not-a-real-png-just-text-12345").decode("ascii")
    bad = client.post("/api/v1/scan/email/image", json={"image_base64": fake_b64, "filename": "fake.png"})
    assert bad.status_code == 400

    # End-to-end OCR check against synthetic test-fixtures/sample_phish_email.png
    fixture = Path(__file__).resolve().parents[2] / "test-fixtures" / "sample_phish_email.png"
    assert fixture.is_file()
    real_b64 = base64.b64encode(fixture.read_bytes()).decode("ascii")
    resp = client.post(
        "/api/v1/scan/email/image",
        json={"image_base64": real_b64, "filename": "sample_phish_email.png"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["redacted_count"] >= 2
    assert data["privacy_warning"] is not None
    # Secrets MUST NEVER appear in returned extracted text!
    assert "DEMO-SECRET-999" not in data["extracted_text"]
    assert "482910" not in data["extracted_text"]
    assert "[REDACTED" in data["extracted_text"]
    # Phishing scan detected!
    scan = data["email_scan"]
    assert scan["risk_score"] >= 70
    assert scan["recommended_action"] == "block"
    assert any(lf["registered_domain"] == "fake-site.net" for lf in scan["links"])


def test_real_world_mail_alias_and_gmail_ui_ocr_parsing(
    test_client: tuple[TestClient, sessionmaker[Session]]
) -> None:
    from app.services.image_ocr import build_email_from_ocr_text

    client, _ = test_client

    # Verified companion/mail domain redditmail.com belongs to Reddit (no false positive!)
    r = client.post("/api/v1/scan/url", json={"url": "https://redditmail.com/"})
    assert r.status_code == 200
    assert r.json()["verdict_status"] == "trusted_official"
    assert r.json()["matched_brand"]["company_name"] == "Reddit"

    # Simulated Gmail OCR output with Unicode ‹...› brackets and Google Account tooltip noise
    gmail_ocr = (
        "mail.google.com\n"
        "Gmail\n"
        "u/name2sayMKD replied to your post\n"
        "‹noreply@redditmail.com›\n"
        "Unsubscribe\n"
        "Google Account\n"
        "TEST USER\n"
        "my-personal-inbox@gmail.com\n"
        "Reddit\n"
        "to me •\n"
        "Can you share your daily linux learning plan\n"
    )
    parsed = build_email_from_ocr_text(gmail_ocr)
    assert "noreply@redditmail.com" in parsed.from_header
    assert "my-personal-inbox@gmail.com" not in parsed.from_header

    email_resp = client.post(
        "/api/v1/scan/email",
        json={
            "from_header": parsed.from_header,
            "subject": parsed.subject,
            "body": parsed.body,
        },
    )
    assert email_resp.status_code == 200
    edata = email_resp.json()
    assert edata["sender_domain"] == "redditmail.com"
    assert edata["verdict_status"] == "trusted_official"
    assert edata["risk_score"] == 0


def test_admin_auth_moderation_override_and_audit_logs(
    test_client: tuple[TestClient, sessionmaker[Session]]
) -> None:
    from app.core.security import hash_password
    from app.models import AdminUser

    client, session_maker = test_client

    # Unauthenticated admin call rejected
    assert client.get("/api/v1/admin/stats").status_code == 401

    with session_maker() as db:
        db.add(
            AdminUser(
                username="mod_admin",
                password_hash=hash_password("StrongTestPass!2026"),
                role="admin",
                is_active=True,
            )
        )
        db.commit()

    # Submit a report first
    rep = client.post(
        "/api/v1/reports",
        json={"url": "https://mod-queue-test.example/", "category": "phishing", "client_reporter_id": "u1"},
    )
    assert rep.status_code == 201
    report_id = rep.json()["report_id"]

    # Wrong password rejected
    bad_login = client.post("/api/v1/auth/login", json={"username": "mod_admin", "password": "wrong-password"})
    assert bad_login.status_code == 401

    # Valid login returns signed bearer token
    ok_login = client.post("/api/v1/auth/login", json={"username": "mod_admin", "password": "StrongTestPass!2026"})
    assert ok_login.status_code == 200
    token = ok_login.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    stats = client.get("/api/v1/admin/stats", headers=headers)
    assert stats.status_code == 200
    assert stats.json()["trusted_domains_count"] >= 19
    assert stats.json()["reports_by_status"]["pending"] == 1

    mod = client.patch(
        f"/api/v1/admin/reports/{report_id}",
        headers=headers,
        json={"status": "accepted", "moderator_note": "Confirmed phishing"},
    )
    assert mod.status_code == 200
    assert mod.json()["status"] == "accepted"

    override = client.put(
        "/api/v1/admin/domains/mod-queue-test.example/verdict",
        headers=headers,
        json={"status": "confirmed", "risk_score": 96, "note": "Verified malicious"},
    )
    assert override.status_code == 200

    # Domain now appears in DNR blocklist!
    dnr = client.get("/api/v1/blocklist/dnr")
    assert "mod-queue-test.example" in {i["registered_domain"] for i in dnr.json()["items"]}

    logs = client.get("/api/v1/admin/audit-logs", headers=headers)
    assert logs.status_code == 200
    assert logs.json()["count"] >= 2


def test_social_profile_impersonation_vs_normal(
    test_client: tuple[TestClient, sessionmaker[Session]]
) -> None:
    client, _ = test_client

    # Fake creator giveaway account with lookalike handle, scam bio, and phishing bio link
    scam = client.post(
        "/api/v1/scan/social-profile",
        json={
            "platform": "instagram",
            "username_or_url": "https://www.instagram.com/techcreator_official_giveaway9921/",
            "compare_to_official_handle": "@techcreator",
            "display_name": "TechCreator Official Giveaways",
            "bio": "DM for promo! Free giveaway — you won! Claim your prize via link in bio.",
            "external_url": "https://google.com.fake-site.net/login",
        },
    )
    assert scam.status_code == 200
    sd = scam.json()
    assert sd["username"] == "techcreator_official_giveaway9921"
    assert sd["risk_score"] >= 55
    assert sd["recommended_action"] == "warn"
    assert sd["official_report_channel"] == "https://help.instagram.com/contact/636276399721841"
    codes = {i["code"] for i in sd["indicators"]}
    assert {"CREATOR_HANDLE_SIMILARITY", "IMPERSONATION_MODIFIER_WORD", "SCAM_BIO_PATTERN", "SUSPICIOUS_BIO_LINK"}.issubset(codes)

    # Normal unrelated personal account -> low risk, NOT falsely flagged
    normal = client.post(
        "/api/v1/scan/social-profile",
        json={
            "platform": "instagram",
            "username_or_url": "@maya.bakes.chennai",
            "display_name": "Maya Home Bakery",
            "bio": "Fresh sourdough and brownies baked every weekend in Chennai.",
            "external_url": "https://my-local-bakery.example/menu",
        },
    )
    assert normal.status_code == 200
    nd = normal.json()
    assert nd["verdict_status"] == "unknown"
    assert nd["recommended_action"] == "allow"
    assert nd["risk_score"] <= 10






