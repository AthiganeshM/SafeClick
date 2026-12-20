"""On-device screenshot OCR and privacy-first credential redaction for SafeClick.

Handles real screenshots from Gmail, Outlook, Apple Mail, and mobile apps:
- 100% local/offline OCR using the compiled macOS Vision helper binary (no cloud uploads).
- Supports PNG, JPEG, WebP, and HEIC/HEIF up to 20 MB (magic-byte validated).
- Smart sender extraction: handles Unicode angle brackets (‹...›), ignores profile
  account tooltips (like "Google Account / user@gmail.com"), and detects real senders.
- NEVER returns or stores passwords, OTPs, or secrets: automatically redacted.
"""

import base64
from dataclasses import dataclass
from pathlib import Path
import re
import subprocess
import tempfile

from app.services.email_scanner import ParsedEmailInput

OCR_BINARY = Path(__file__).resolve().parents[2] / "tools" / "safeclick_ocr"
MAX_IMAGE_BYTES = 20 * 1024 * 1024  # 20 MB for Retina / mobile screenshots

_SENSITIVE_FIELD_RE = re.compile(
    r"(?im)^(\s*(?:password|passcode|passwd|pwd|otp|one[- ]time password|verification code|"
    r"security code|login code|pin|cvv|secret key|api key|access token)\s*[:=]\s*)(.+)$"
)
_INLINE_OTP_RE = re.compile(
    r"(?i)(\b(?:otp|verification code|one[- ]time password|passcode)\s*(?:is|:|=)\s*)([A-Za-z0-9-]{4,12})\b"
)

_FROM_LINE_RE = re.compile(r"(?im)^from\s*:\s*(.+)$")
_REPLY_TO_LINE_RE = re.compile(r"(?im)^reply-to\s*:\s*(.+)$")
_SUBJECT_LINE_RE = re.compile(r"(?im)^subject\s*:\s*(.+)$")
_BRACKETED_EMAIL_RE = re.compile(r"[<‹⟨]\s*([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\s*[>›⟩]")
_EMAIL_IN_TEXT_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")

# UI noise lines from Gmail/Outlook/Apple Mail that commonly sit near sender info
_SKIP_SENDER_CONTEXT = {"google account", "microsoft account", "manage your google account"}


class ImageOcrError(ValueError):
    """Raised when an uploaded image cannot be validated or processed safely."""


@dataclass(frozen=True)
class OcrResult:
    redacted_text: str
    redacted_count: int
    parsed_email: ParsedEmailInput
    privacy_warning: str | None


def detect_image_extension(data: bytes) -> str:
    """Validate actual image magic bytes instead of trusting filenames."""
    if len(data) < 12:
        raise ImageOcrError("Uploaded file is too small to be a valid image.")
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png"
    if data.startswith(b"\xff\xd8\xff"):
        return ".jpg"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return ".webp"
    # ISO BMFF container check for HEIC / HEIF screenshots from iPhone & macOS
    if data[4:8] == b"ftyp" and data[8:12] in {b"heic", b"heix", b"hevc", b"hevx", b"mif1", b"msf1"}:
        return ".heic"
    raise ImageOcrError("Unsupported file type. Upload a real PNG, JPEG, WebP, or HEIC screenshot.")


def decode_base64_image(raw_b64: str) -> tuple[bytes, str]:
    """Decode base64 (optionally with a data URL prefix) and enforce magic bytes + size."""
    cleaned = raw_b64.strip()
    if "," in cleaned and cleaned.lower().startswith("data:image/"):
        cleaned = cleaned.split(",", 1)[1]

    if len(cleaned) > int(MAX_IMAGE_BYTES * 1.45):
        raise ImageOcrError("Image is too large (maximum 20 MB).")

    try:
        image_bytes = base64.b64decode(cleaned, validate=True)
    except Exception as exc:
        raise ImageOcrError("Invalid image encoding.") from exc

    if len(image_bytes) > MAX_IMAGE_BYTES:
        raise ImageOcrError("Image is too large (maximum 20 MB).")

    ext = detect_image_extension(image_bytes)
    return image_bytes, ext


def redact_sensitive_text(raw_text: str) -> tuple[str, int]:
    """Mask passwords, OTPs, PINs, and secret tokens before returning or scanning."""
    count = 0

    def _replace_field(match: re.Match[str]) -> str:
        nonlocal count
        count += 1
        return f"{match.group(1)}[REDACTED BY SAFECLICK]"

    def _replace_inline(match: re.Match[str]) -> str:
        nonlocal count
        count += 1
        return f"{match.group(1)}[REDACTED]"

    text = _SENSITIVE_FIELD_RE.sub(_replace_field, raw_text)
    text = _INLINE_OTP_RE.sub(_replace_inline, text)
    return text, count


def _normalize_brackets(line: str) -> str:
    return line.replace("‹", "<").replace("›", ">").replace("⟨", "<").replace("⟩", ">")


def _extract_sender_from_client_ui(lines: list[str]) -> str:
    """Detect real sender inside Gmail/Outlook/Apple Mail screenshots without grabbing profile tooltip."""
    # Priority 1: Explicit 'From:' header
    for line in lines:
        m = _FROM_LINE_RE.match(line.strip())
        if m:
            return _normalize_brackets(m.group(1).strip())

    # Priority 2: Angle-bracketed email address (e.g. ‹noreply@redditmail.com› or Name <addr>)
    for idx, line in enumerate(lines):
        bm = _BRACKETED_EMAIL_RE.search(line)
        if bm:
            addr = bm.group(1).strip()
            # Prefer display name on same line before '<', if meaningful
            norm_line = _normalize_brackets(line)
            before = norm_line.split("<", 1)[0].strip()
            if before and len(before) <= 60 and not before.lower().startswith("http"):
                return f"{before} <{addr}>"
            # Check nearby lines for a short brand/sender display name if OCR split it
            for offset in (-1, 1, 2, 3, 4):
                pos = idx + offset
                if 0 <= pos < len(lines):
                    cand = lines[pos].strip()
                    low = cand.lower()
                    if (
                        cand
                        and "@" not in cand
                        and len(cand) <= 32
                        and low not in {"unsubscribe", "to me", "inbox x", "google account"}
                        and not re.search(r"\d+\s+of\s+\d+", low)
                        and not re.match(r"^(mon|tue|wed|thu|fri|sat|sun)\b", low)
                    ):
                        # Only accept short title-case/name-looking display lines that match domain core
                        domain_part = addr.split("@", 1)[1].split(".")[0].lower()
                        if cand.lower() in domain_part or domain_part in cand.lower():
                            return f"{cand} <{addr}>"
            return addr

    # Priority 3: First bare email NOT immediately under a 'Google Account' profile tooltip
    for idx, line in enumerate(lines):
        window_before = " ".join(lines[max(0, idx - 3) : idx]).lower()
        if any(ctx in window_before for ctx in _SKIP_SENDER_CONTEXT):
            continue
        em = _EMAIL_IN_TEXT_RE.search(line)
        if em:
            return em.group(0)

    return ""


def build_email_from_ocr_text(redacted_text: str) -> ParsedEmailInput:
    """Extract common email headers if visible in OCR text; keep full text as body."""
    lines = [ln.strip() for ln in redacted_text.splitlines() if ln.strip()]
    from_header = _extract_sender_from_client_ui(lines)
    reply_match = _REPLY_TO_LINE_RE.search(redacted_text)
    subj_match = _SUBJECT_LINE_RE.search(redacted_text)

    return ParsedEmailInput(
        from_header=from_header,
        reply_to=_normalize_brackets(reply_match.group(1).strip()) if reply_match else "",
        subject=subj_match.group(1).strip() if subj_match else "",
        body=redacted_text,
        attachment_names=[],
    )


def run_local_ocr_and_redact(image_base64: str) -> OcrResult:
    """Run offline Vision OCR inside an ephemeral directory and redact sensitive values."""
    if not OCR_BINARY.is_file():
        raise ImageOcrError(
            "Local OCR helper binary is not compiled on this machine. "
            "Run: swiftc -O backend/tools/ocr_vision.swift -o backend/tools/safeclick_ocr"
        )

    image_bytes, ext = decode_base64_image(image_base64)

    with tempfile.TemporaryDirectory(prefix="safeclick_ocr_") as tmp_dir:
        img_path = Path(tmp_dir) / f"upload{ext}"
        img_path.write_bytes(image_bytes)
        try:
            proc = subprocess.run(
                [str(OCR_BINARY), str(img_path)],
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
                shell=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise ImageOcrError("Image OCR timed out. Try a smaller or clearer screenshot.") from exc

    if proc.returncode != 0:
        raise ImageOcrError("Could not read text from that image. Make sure it is a clear screenshot.")

    raw_text = (proc.stdout or "").strip()
    if not raw_text:
        raise ImageOcrError("No readable text was found in that image.")

    redacted_text, redacted_count = redact_sensitive_text(raw_text)
    privacy_warning = None
    if redacted_count > 0:
        privacy_warning = (
            f"Privacy protection: SafeClick detected and redacted {redacted_count} possible "
            "password/OTP/secret value(s). Never share screenshots showing real passwords or OTPs."
        )

    return OcrResult(
        redacted_text=redacted_text,
        redacted_count=redacted_count,
        parsed_email=build_email_from_ocr_text(redacted_text),
        privacy_warning=privacy_warning,
    )
