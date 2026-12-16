from pydantic import BaseModel, EmailStr
from typing import Optional
from backend.auth.roles import Role


class LoginRequest(BaseModel):
    email: Optional[str] = None
    username: Optional[str] = None
    identity: Optional[str] = None
    password: str
    mfa_code: Optional[str] = None

    @property
    def resolved_identity(self) -> str:
        return self.identity or self.email or self.username or ""


class RefreshRequest(BaseModel):
    refresh_token: Optional[str] = None


class RegisterRequest(BaseModel):
    email: EmailStr
    password: str
    role: Role


class MfaVerifyRequest(BaseModel):
    code: str


class MfaDisableRequest(BaseModel):
    password: str
    code: str


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    role: Optional[str] = None
    tenant_id: Optional[str] = None
    mfa_enabled: Optional[bool] = None
