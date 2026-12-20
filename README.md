# SafeClick

**Detect threats. Protect users. Report malicious websites. Secure everyone.**

SafeClick is a cybersecurity platform combining a Chrome extension (Manifest V3), a FastAPI backend, and a React dashboard to help users and creators spot suspicious websites, fake login pages, deceptive redirects, and impersonation threats before damage happens.

> **Current status:** Milestone 1 — Backend Foundation & Core Domain Verification.
> SafeClick never collects passwords, cookie values, or unnecessary browsing history. It separates **unknown**, **suspected**, **verified**, **confirmed**, and **benign** verdicts and never guarantees 100% protection.

## Project Structure

```text
SafeClick/
├── backend/          # Python + FastAPI API, threat database, risk engine, pytest suite
├── extension/        # Chrome Manifest V3 extension (Milestone 2+)
├── dashboard/        # React + TypeScript admin dashboard (Stage 6)
├── test-fixtures/    # Safe local simulated phishing/redirect test pages (Stage 7)
└── docs/             # Architecture, API, security, install & Wireshark notes
```

## Milestone 1 Quickstart (Backend)

1. Go into `backend/`:
   ```bash
   cd backend
   ```
2. Create and activate a virtual environment:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```
3. Install dependencies:
   ```bash
   pip install -e ".[dev]"
   ```
4. Copy the example environment file (optional for local dev defaults):
   ```bash
   cp ../.env.example ../.env
   ```
5. Run database migrations and seed verified trusted domains:
   ```bash
   alembic upgrade head
   python -m app.db.seed
   ```
6. Start the API server:
   ```bash
   uvicorn app.main:app --reload
   ```
   Open `http://127.0.0.1:8000/docs` to explore the interactive API docs.

7. Run automated tests:
   ```bash
   pytest -v
   ```

## Security Defaults

- Zero server-side fetching of user-submitted URLs (prevents SSRF).
- SQLAlchemy parameterized queries everywhere (prevents SQL injection).
- Single community report stays `pending` and never auto-blocks a website.
- HMAC-hashed reporter identifiers and IP buckets (never raw IP addresses stored).
- Secrets live in `.env` (gitignored), never in source code.
