"""Admin authentication endpoint (login returning signed short-lived bearer token)."""

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.rate_limit import get_client_ip, rate_limiter
from app.core.security import create_access_token, verify_password
from app.db.session import get_db
from app.models import AdminUser

router = APIRouter(prefix="/auth", tags=["auth"])


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=80)
    password: str = Field(..., min_length=6, max_length=256)


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    username: str
    role: str
    expires_in: int


@router.post("/login", response_model=LoginResponse)
def admin_login(
    payload: LoginRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> LoginResponse:
    settings = get_settings()
    rate_limiter.check(f"login:{get_client_ip(request)}", limit=10)

    user = db.scalar(select(AdminUser).where(AdminUser.username == payload.username.strip()))
    if user is None or not user.is_active or not verify_password(payload.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        )

    expires_in = 3600
    token = create_access_token(
        {"sub": str(user.id), "username": user.username, "role": user.role},
        secret=settings.hash_secret,
        expires_in_seconds=expires_in,
    )
    return LoginResponse(
        access_token=token,
        username=user.username,
        role=user.role,
        expires_in=expires_in,
    )
