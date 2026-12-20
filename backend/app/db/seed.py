"""Idempotent database seeder for verified official trusted domains."""

import json
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.session import SessionLocal
from app.models import TrustedDomain

DEFAULT_SEED_FILE = Path(__file__).resolve().parents[2] / "seed" / "trusted_domains.json"


def seed_trusted_domains(db: Session, seed_file: Path = DEFAULT_SEED_FILE) -> int:
    """Insert or update official brand records without creating duplicates.

    Returns the number of records inserted or updated.
    """
    records = json.loads(seed_file.read_text(encoding="utf-8"))
    changed = 0

    for item in records:
        domain = item["registered_domain"].strip().lower()
        existing = db.scalar(
            select(TrustedDomain).where(TrustedDomain.registered_domain == domain)
        )
        if existing is None:
            db.add(
                TrustedDomain(
                    company_name=item["company_name"],
                    registered_domain=domain,
                    aliases_json=item.get("aliases", []),
                    official_report_url=item.get("official_report_url"),
                    report_method=item.get("report_method", "manual_link"),
                    verification_notes=item.get("verification_notes"),
                    is_verified_source=bool(item.get("is_verified_source", True)),
                )
            )
            changed += 1
        else:
            existing.company_name = item["company_name"]
            existing.aliases_json = item.get("aliases", [])
            existing.official_report_url = item.get("official_report_url")
            existing.report_method = item.get("report_method", "manual_link")
            existing.verification_notes = item.get("verification_notes")
            existing.is_verified_source = bool(item.get("is_verified_source", True))
            changed += 1

    db.commit()
    return changed


def main() -> None:
    with SessionLocal() as db:
        count = seed_trusted_domains(db)
        print(f"Seeded/updated {count} trusted domain records.")


if __name__ == "__main__":
    main()
