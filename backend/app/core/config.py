"""Application configuration loaded safely from environment variables."""

from functools import lru_cache
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings for SafeClick backend.

    All sensitive values should come from environment variables or a local `.env`
    file that is excluded from Git.
    """

    model_config = SettingsConfigDict(
        env_prefix="SAFECLICK_",
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    env: str = "development"
    debug: bool = False
    api_v1_prefix: str = "/api/v1"
    project_name: str = "SafeClick API"
    version: str = "0.1.0"

    # SQLite for local dev, PostgreSQL URL for production
    database_url: str = "sqlite:///./safeclick.db"

    # Used only to HMAC-hash reporter keys and IP buckets for privacy-preserving dedup
    hash_secret: str = Field(
        default="dev-only-insecure-hash-secret-change-in-production",
        min_length=8,
    )

    # Comma-separated list of allowed frontend origins
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Basic in-memory per-IP rate limits (requests per 60 seconds)
    scan_rate_limit_per_minute: int = 60
    report_rate_limit_per_minute: int = 10

    # Optional external threat-intelligence keys (not required for Milestone 1)
    google_safe_browsing_api_key: str = ""
    urlhaus_api_url: str = ""
    phishtank_api_key: str = ""

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def external_feeds_status(self) -> dict[str, bool]:
        return {
            "google_safe_browsing": bool(self.google_safe_browsing_api_key),
            "urlhaus": bool(self.urlhaus_api_url),
            "phishtank": bool(self.phishtank_api_key),
        }


@lru_cache
def get_settings() -> Settings:
    return Settings()
