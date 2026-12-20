"""Strict URL normalization and offline registered-domain (eTLD+1) extraction.

Security guarantees:
- Never performs any network request or DNS lookup (prevents SSRF and leaks).
- Rejects non-HTTP(S) schemes such as javascript:, data:, file:, ftp:.
- Flags URLs containing userinfo '@' tricks (e.g. https://google.com@evil.example).
- Uses tldextract with its bundled offline Public Suffix List snapshot.
"""

from dataclasses import dataclass
import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit

import tldextract

# Strictly offline extractor: suffix_list_urls=() disables all network fetches.
_OFFLINE_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), fallback_to_snapshot=True)

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f\s]")
_RESERVED_LOCAL_TLDS = {"example", "test", "invalid", "localhost", "local"}
_DEFAULT_PORTS = {"http": 80, "https": 443}


class UrlValidationError(ValueError):
    """Raised when a user-submitted URL is malformed or unsafe to parse."""


@dataclass(frozen=True)
class ParsedUrlInfo:
    normalized_url: str
    scheme: str
    hostname: str
    unicode_hostname: str
    registered_domain: str
    subdomain: str
    path: str
    query: str
    has_userinfo: bool
    is_ip_address: bool
    is_punycode: bool
    has_non_ascii_host: bool


def _to_ascii_and_unicode_host(raw_host: str) -> tuple[str, str, bool, bool]:
    cleaned = raw_host.strip().rstrip(".").lower()
    if not cleaned:
        raise UrlValidationError("URL is missing a valid hostname.")

    has_non_ascii = any(ord(ch) > 127 for ch in cleaned)

    try:
        ascii_host = cleaned.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise UrlValidationError("Hostname contains invalid international characters.") from exc

    is_punycode = "xn--" in ascii_host
    try:
        unicode_host = ascii_host.encode("ascii").decode("idna").lower()
    except UnicodeError:
        unicode_host = cleaned

    return ascii_host, unicode_host, is_punycode, has_non_ascii


def _extract_registered_domain(ascii_host: str, is_ip: bool) -> tuple[str, str]:
    """Return (registered_domain, subdomain) using an offline PSL snapshot."""
    if is_ip:
        return ascii_host, ""

    extracted = _OFFLINE_EXTRACT(ascii_host)
    if extracted.top_domain_under_public_suffix:
        return extracted.top_domain_under_public_suffix, extracted.subdomain

    # Handle RFC 2606 / local testing suffixes (.example, .test, .localhost) offline
    labels = ascii_host.split(".")
    if len(labels) == 1:
        return ascii_host, ""
    if labels[-1] in _RESERVED_LOCAL_TLDS:
        reg = ".".join(labels[-2:])
        sub = ".".join(labels[:-2])
        return reg, sub

    # Fallback: last two labels so domain checks never return empty
    reg = ".".join(labels[-2:])
    sub = ".".join(labels[:-2])
    return reg, sub


def normalize_and_parse_url(raw_url: str) -> ParsedUrlInfo:
    """Validate and normalize a URL string without making any network calls."""
    if not raw_url or not isinstance(raw_url, str):
        raise UrlValidationError("URL must be a non-empty string.")

    candidate = raw_url.strip()
    if len(candidate) > 2048:
        raise UrlValidationError("URL is too long (maximum 2048 characters).")

    if _CONTROL_CHAR_RE.search(candidate):
        raise UrlValidationError("URL must not contain spaces or control characters.")

    if "://" not in candidate:
        # Reject explicit non-HTTP schemes like javascript:alert(1) or data:text/html
        first_colon = candidate.find(":")
        first_slash = candidate.find("/")
        if first_colon != -1 and (first_slash == -1 or first_colon < first_slash):
            prefix = candidate[:first_colon].lower()
            if prefix not in {"localhost"} and not prefix.isdigit():
                raise UrlValidationError(
                    f"Unsupported URL scheme '{prefix}:'. Only http:// and https:// URLs are allowed."
                )
        raise UrlValidationError("URL must start with http:// or https://.")

    parts = urlsplit(candidate)
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        raise UrlValidationError(
            f"Unsupported URL scheme '{scheme}'. Only http and https are allowed."
        )

    if not parts.hostname:
        raise UrlValidationError("URL is missing a valid hostname.")

    # Reject invalid port numbers early
    try:
        port = parts.port
    except ValueError as exc:
        raise UrlValidationError("URL contains an invalid port number.") from exc

    has_userinfo = parts.username is not None or parts.password is not None

    # Check if host is a literal IPv4/IPv6 address
    raw_host = parts.hostname
    is_ip = False
    try:
        ipaddress.ip_address(raw_host)
        is_ip = True
        ascii_host = raw_host.lower()
        unicode_host = ascii_host
        is_punycode = False
        has_non_ascii = False
    except ValueError:
        ascii_host, unicode_host, is_punycode, has_non_ascii = _to_ascii_and_unicode_host(raw_host)

    # Validate host contains sensible characters (reject SQL-style payloads in hostname)
    if not is_ip and not re.fullmatch(r"[a-z0-9.-]+", ascii_host):
        raise UrlValidationError("Hostname contains invalid characters.")

    registered_domain, subdomain = _extract_registered_domain(ascii_host, is_ip)

    # Rebuild canonical netloc without userinfo (never persist embedded passwords/usernames)
    host_for_netloc = f"[{ascii_host}]" if is_ip and ":" in ascii_host else ascii_host
    if port is not None and port != _DEFAULT_PORTS[scheme]:
        netloc = f"{host_for_netloc}:{port}"
    else:
        netloc = host_for_netloc

    path = parts.path or "/"
    query = parts.query

    # Strip fragments (#...) and userinfo from stored canonical URL
    normalized_url = urlunsplit((scheme, netloc, path, query, ""))

    return ParsedUrlInfo(
        normalized_url=normalized_url,
        scheme=scheme,
        hostname=ascii_host,
        unicode_hostname=unicode_host,
        registered_domain=registered_domain,
        subdomain=subdomain,
        path=path,
        query=query,
        has_userinfo=has_userinfo,
        is_ip_address=is_ip,
        is_punycode=is_punycode,
        has_non_ascii_host=has_non_ascii,
    )


def normalize_domain_input(raw_domain: str) -> str:
    """Validate and extract a canonical registered domain from a domain lookup string."""
    cleaned = raw_domain.strip().rstrip(".").lower()
    if not cleaned or len(cleaned) > 255:
        raise UrlValidationError("Domain must be between 1 and 255 characters.")
    if "://" in cleaned or "/" in cleaned or _CONTROL_CHAR_RE.search(cleaned):
        raise UrlValidationError("Pass a domain name only (without scheme or path).")
    parsed = normalize_and_parse_url(f"https://{cleaned}/")
    return parsed.registered_domain
