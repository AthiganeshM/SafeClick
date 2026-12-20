"""Email phishing detection service (Module 6).

Security guarantees:
- Strictly static analysis of text, headers, links, and attachment FILENAMES.
- Never executes attachments, never fetches URLs, and never stores email bodies or inbox credentials.
- Reuses SafeClick's official-domain verifier and URL risk engine for links and sender domains.
"""

from dataclasses import dataclass
from email import policy
from email.parser import Parser
from email.utils import parseaddr
import html
import re

from sqlalchemy.orm import Session

from app.models import TrustedDomain
from app.schemas.api import (
    EmailAttachmentFinding,
    EmailLinkFinding,
    EmailScanResponse,
    IndicatorItem,
    MatchedBrand,
)
from app.services.domain_verifier import load_trusted_domains, verify_domain_against_brands
from app.services.risk_engine import evaluate_url_scan
from app.services.url_normalizer import UrlValidationError, normalize_and_parse_url, normalize_domain_input

_URL_RE = re.compile(r"https?://[^\s<>'\"\)\]]+", re.IGNORECASE)
_HTML_TAG_RE = re.compile(r"<[^>]+>")

_DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js",
    ".jse", ".hta", ".lnk", ".msi", ".iso", ".img", ".com", ".pif",
}
_CAUTION_EXTENSIONS = {".zip", ".rar", ".7z", ".docm", ".xlsm", ".pptm", ".dmg"}

_URGENCY_PHRASES = (
    "account suspended",
    "verify within 24",
    "final warning",
    "urgent action required",
    "immediately verify",
    "click immediately",
    "your account will be closed",
    "unusual sign-in",
    "reset your password now",
    "confirm your identity",
    "limited time",
    "act now",
)

_SPONSORSHIP_PHRASES = (
    "sponsorship",
    "brand collaboration",
    "paid partnership",
    "youtube partner",
    "monetization",
    "creator program",
    "media kit",
    "campaign contract",
    "ad deal",
)

_FINANCIAL_LURE_PHRASES = (
    "wire transfer",
    "gift card",
    "crypto wallet",
    "seed phrase",
    "claim your prize",
    "invoice attached",
    "payment failed",
    "refund pending",
)


@dataclass(frozen=True)
class ParsedEmailInput:
    from_header: str
    reply_to: str
    subject: str
    body: str
    attachment_names: list[str]


def _extract_domain_from_address(address: str) -> str:
    if not address or "@" not in address:
        return ""
    host = address.rsplit("@", 1)[-1].strip().strip(">").rstrip(".").lower()
    if not host:
        return ""
    try:
        return normalize_domain_input(host)
    except UrlValidationError:
        return host


def _strip_html(raw: str) -> str:
    text = _HTML_TAG_RE.sub(" ", raw)
    return html.unescape(text)


def parse_raw_eml(raw_eml: str) -> ParsedEmailInput:
    """Safely parse a raw .eml string without writing or executing attachments."""
    msg = Parser(policy=policy.default).parsestr(raw_eml)
    from_header = str(msg.get("From", "") or "")
    reply_to = str(msg.get("Reply-To", "") or "")
    subject = str(msg.get("Subject", "") or "")

    body_parts: list[str] = []
    attachment_names: list[str] = []

    if msg.is_multipart():
        for part in msg.walk():
            disposition = str(part.get_content_disposition() or "").lower()
            filename = part.get_filename()
            if filename or disposition == "attachment":
                if filename:
                    attachment_names.append(filename.strip())
                continue
            ctype = part.get_content_type()
            if ctype in {"text/plain", "text/html"}:
                try:
                    content = part.get_content()
                except Exception:
                    content = ""
                if isinstance(content, str) and content.strip():
                    body_parts.append(content if ctype == "text/plain" else _strip_html(content))
    else:
        ctype = msg.get_content_type()
        try:
            content = msg.get_content()
        except Exception:
            content = ""
        if isinstance(content, str):
            body_parts.append(content if ctype == "text/plain" else _strip_html(content))

    return ParsedEmailInput(
        from_header=from_header,
        reply_to=reply_to,
        subject=subject,
        body="\n".join(body_parts),
        attachment_names=attachment_names,
    )


def _extract_unique_urls(text: str, limit: int = 12) -> list[str]:
    seen: set[str] = set()
    urls: list[str] = []
    for match in _URL_RE.findall(text):
        cleaned = match.rstrip(".,;:!?")
        if cleaned not in seen:
            seen.add(cleaned)
            urls.append(cleaned)
        if len(urls) >= limit:
            break
    return urls


def _check_attachments(filenames: list[str], has_sponsorship_lure: bool) -> tuple[list[EmailAttachmentFinding], list[IndicatorItem], int]:
    findings: list[EmailAttachmentFinding] = []
    indicators: list[IndicatorItem] = []
    points = 0

    for raw_name in filenames[:20]:
        name = raw_name.strip()
        if not name:
            continue
        lower = name.lower()
        parts = lower.rsplit(".", 2)
        ext = f".{lower.rsplit('.', 1)[-1]}" if "." in lower else ""
        is_double_ext = len(parts) == 3 and f".{parts[2]}" in _DANGEROUS_EXTENSIONS

        if is_double_ext:
            findings.append(
                EmailAttachmentFinding(
                    filename=name,
                    severity="critical",
                    reason="Double extension hides an executable file behind a document extension (common malware trick).",
                )
            )
            indicators.append(
                IndicatorItem(
                    code="DOUBLE_EXTENSION_ATTACHMENT",
                    severity="critical",
                    points=45,
                    message=f"Attachment '{name}' uses a disguised double extension.",
                )
            )
            points += 45
        elif ext in _DANGEROUS_EXTENSIONS:
            findings.append(
                EmailAttachmentFinding(
                    filename=name,
                    severity="high",
                    reason=f"Executable/script attachment type ({ext}) can run malicious code or infostealers.",
                )
            )
            indicators.append(
                IndicatorItem(
                    code="EXECUTABLE_ATTACHMENT",
                    severity="high",
                    points=35,
                    message=f"Attachment '{name}' has a risky executable/script extension ({ext}).",
                )
            )
            points += 35
        elif ext in _CAUTION_EXTENSIONS:
            pts = 22 if has_sponsorship_lure else 12
            findings.append(
                EmailAttachmentFinding(
                    filename=name,
                    severity="medium",
                    reason=(
                        "Archive or macro-capable file paired with a sponsorship/invoice lure — common infostealer delivery method."
                        if has_sponsorship_lure
                        else f"Archive or macro-capable attachment ({ext}) should be scanned carefully before opening."
                    ),
                )
            )
            indicators.append(
                IndicatorItem(
                    code="ARCHIVE_OR_MACRO_ATTACHMENT",
                    severity="medium",
                    points=pts,
                    message=f"Attachment '{name}' ({ext}) can hide malicious files or macros.",
                )
            )
            points += pts
        else:
            findings.append(
                EmailAttachmentFinding(
                    filename=name,
                    severity="info",
                    reason="Filename extension is not flagged as executable, though SafeClick never guarantees an attachment is safe.",
                )
            )

    return findings, indicators, points


def evaluate_email(
    db: Session,
    email_data: ParsedEmailInput,
) -> EmailScanResponse:
    """Analyze email headers, body text, links, and attachment filenames."""
    trusted_brands: list[TrustedDomain] = load_trusted_domains(db)
    indicators: list[IndicatorItem] = []
    score = 0
    matched_brand_schema: MatchedBrand | None = None
    report_channel: str | None = None

    display_name, sender_address = parseaddr(email_data.from_header)
    sender_address = sender_address.strip().lower()
    sender_domain = _extract_domain_from_address(sender_address)

    _, reply_to_address = parseaddr(email_data.reply_to)
    reply_to_address = reply_to_address.strip().lower()
    reply_to_domain = _extract_domain_from_address(reply_to_address)

    sender_is_official = False
    if sender_domain:
        sender_match = verify_domain_against_brands(
            registered_domain=sender_domain,
            unicode_hostname=sender_domain,
            subdomain="",
            trusted_brands=trusted_brands,
        )
        if sender_match.is_official and sender_match.official_brand is not None:
            sender_is_official = True
            brand = sender_match.official_brand
            matched_brand_schema = MatchedBrand(
                company_name=brand.company_name,
                official_domain=brand.registered_domain,
            )
            report_channel = brand.official_report_url
            indicators.append(
                IndicatorItem(
                    code="OFFICIAL_SENDER_DOMAIN",
                    severity="info",
                    points=0,
                    message=(
                        f"Sender domain '{sender_domain}' matches {brand.company_name}'s official record "
                        "(note: email headers can still be spoofed without SPF/DKIM/DMARC verification)."
                    ),
                )
            )
        elif sender_match.impersonated_brand is not None and sender_match.match_code is not None:
            brand = sender_match.impersonated_brand
            matched_brand_schema = MatchedBrand(
                company_name=brand.company_name,
                official_domain=brand.registered_domain,
            )
            report_channel = brand.official_report_url
            indicators.append(
                IndicatorItem(
                    code=f"SENDER_{sender_match.match_code}",
                    severity="high",
                    points=sender_match.points,
                    message=sender_match.match_reason or "Sender domain looks like a brand impersonation.",
                )
            )
            score += sender_match.points

    # Display-name mismatch: e.g. "Google Security <alert@evil.example>"
    # Require >= 4-char whole-word terms so short brands like "X" never falsely match "Alex".
    display_lower = display_name.lower().strip()
    if display_lower and not sender_is_official:
        for brand in trusted_brands:
            b_domain = brand.registered_domain.lower()
            b_core = b_domain.split(".")[0]
            raw_terms = [brand.company_name.lower(), b_core] + [
                a.lower() for a in (brand.aliases_json or []) if len(a) >= 5 and "." not in a
            ]
            terms = [t for t in raw_terms if len(t) >= 4]
            hit = next(
                (t for t in terms if re.search(rf"\b{re.escape(t)}\b", display_lower)),
                None,
            )
            if hit and sender_domain != b_domain:
                matched_brand_schema = matched_brand_schema or MatchedBrand(
                    company_name=brand.company_name,
                    official_domain=b_domain,
                )
                report_channel = report_channel or brand.official_report_url
                indicators.append(
                    IndicatorItem(
                        code="DISPLAY_NAME_MISMATCH",
                        severity="high",
                        points=32,
                        message=(
                            f"Display name mentions '{brand.company_name}', but the sender address "
                            f"is from '{sender_domain or 'unknown'}' instead of '{b_domain}'."
                        ),
                    )
                )
                score += 32
                break

    # Reply-To domain mismatch
    if sender_domain and reply_to_domain and reply_to_domain != sender_domain:
        indicators.append(
            IndicatorItem(
                code="REPLY_TO_MISMATCH",
                severity="medium",
                points=22,
                message=(
                    f"Replies go to '{reply_to_domain}' instead of the sender domain '{sender_domain}', "
                    "a common phishing redirect trick."
                ),
            )
        )
        score += 22

    # Content heuristic checks (plain text only)
    combined_text = f"{email_data.subject}\n{email_data.body}".lower()
    urgency_hits = [p for p in _URGENCY_PHRASES if p in combined_text]
    if urgency_hits:
        pts = min(28, 12 + (len(urgency_hits) - 1) * 8)
        indicators.append(
            IndicatorItem(
                code="URGENT_MANIPULATIVE_LANGUAGE",
                severity="medium",
                points=pts,
                message=f"Uses high-pressure wording ({', '.join(urgency_hits[:3])}).",
            )
        )
        score += pts

    sponsorship_hits = [p for p in _SPONSORSHIP_PHRASES if p in combined_text]
    if sponsorship_hits and not sender_is_official:
        indicators.append(
            IndicatorItem(
                code="SPONSORSHIP_LURE_PATTERN",
                severity="medium",
                points=18,
                message=(
                    f"Matches common creator-targeting sponsorship wording ({', '.join(sponsorship_hits[:3])}). "
                    "Verify the company independently before downloading contracts or media kits."
                ),
            )
        )
        score += 18

    financial_hits = [p for p in _FINANCIAL_LURE_PHRASES if p in combined_text]
    if financial_hits:
        indicators.append(
            IndicatorItem(
                code="FINANCIAL_OR_CRYPTO_LURE",
                severity="medium",
                points=20,
                message=f"Mentions sensitive payment/wallet lure phrases ({', '.join(financial_hits[:3])}).",
            )
        )
        score += 20

    # Attachments check (filenames only — never executed)
    attachment_findings, att_indicators, att_pts = _check_attachments(
        email_data.attachment_names,
        has_sponsorship_lure=bool(sponsorship_hits),
    )
    indicators.extend(att_indicators)
    score += att_pts

    # Extract and scan embedded links via SafeClick's URL engine (without polluting scan_events)
    raw_links = _extract_unique_urls(f"{email_data.subject}\n{email_data.body}")
    link_findings: list[EmailLinkFinding] = []
    worst_link_score = 0
    for raw_url in raw_links:
        try:
            parsed_url = normalize_and_parse_url(raw_url)
        except UrlValidationError:
            continue
        scan_res = evaluate_url_scan(db, parsed_url, source="email_scan", record_event=False)
        link_findings.append(
            EmailLinkFinding(
                url=scan_res.normalized_url,
                registered_domain=scan_res.registered_domain,
                verdict_status=scan_res.verdict_status,
                risk_score=scan_res.risk_score,
                recommended_action=scan_res.recommended_action,
            )
        )
        if scan_res.risk_score > worst_link_score:
            worst_link_score = scan_res.risk_score
        if scan_res.matched_brand is not None and not scan_res.is_official and matched_brand_schema is None:
            matched_brand_schema = scan_res.matched_brand
            report_channel = report_channel or scan_res.official_report_channel

    if worst_link_score >= 50:
        link_pts = min(40, int(worst_link_score * 0.6))
        indicators.append(
            IndicatorItem(
                code="SUSPICIOUS_EMBEDDED_LINK",
                severity="high",
                points=link_pts,
                message=f"Contains a high-risk embedded link (top link score: {worst_link_score}/100). Do not click it.",
            )
        )
        score += link_pts
    elif worst_link_score >= 25:
        indicators.append(
            IndicatorItem(
                code="CAUTION_EMBEDDED_LINK",
                severity="medium",
                points=15,
                message=f"Contains an embedded link with caution signs (top link score: {worst_link_score}/100).",
            )
        )
        score += 15

    score = max(0, min(100, score))

    if score >= 70:
        verdict = "confirmed" if any(lf.verdict_status == "confirmed" for lf in link_findings) else "suspected"
        action = "block" if score >= 80 else "warn"
        explanation = (
            "Strong phishing warning! Do not click links, reply with personal details, or open attachments from this email."
        )
        confidence = 0.85
    elif score >= 40:
        verdict = "suspected"
        action = "warn"
        explanation = (
            "Multiple phishing or impersonation warning signs were found in this email. Verify with the sender through an official channel."
        )
        confidence = 0.72
    elif score >= 20:
        verdict = "suspected"
        action = "info"
        explanation = (
            "Some caution indicators were detected. Double-check the sender address and links before interacting."
        )
        confidence = 0.45
    else:
        verdict = "trusted_official" if (sender_is_official and not link_findings) else "unknown"
        action = "allow"
        if score == 0 and verdict == "unknown":
            score = 5
        explanation = (
            "No strong phishing indicators were found in the submitted text. Remember to stay cautious with unexpected requests."
        )
        confidence = 0.35 if verdict == "unknown" else 0.75

    return EmailScanResponse(
        sender_display_name=display_name or None,
        sender_address=sender_address or None,
        sender_domain=sender_domain or None,
        reply_to_domain=reply_to_domain or None,
        subject=email_data.subject or None,
        verdict_status=verdict,  # type: ignore[arg-type]
        risk_score=score,
        confidence=confidence,
        matched_brand=matched_brand_schema,
        recommended_action=action,  # type: ignore[arg-type]
        explanation=explanation,
        indicators=indicators,
        links=link_findings,
        attachments=attachment_findings,
        official_report_channel=report_channel,
    )
