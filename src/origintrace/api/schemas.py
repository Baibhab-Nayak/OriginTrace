"""Pydantic request and response schemas for the OriginTrace API."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class RegisterRequest(BaseModel):
    """Payload for creating a new user account."""

    model_config = ConfigDict(extra="forbid")

    email: str = Field(..., max_length=254)
    password: str


class LoginRequest(BaseModel):
    """Payload for exchanging credentials for a bearer token."""

    model_config = ConfigDict(extra="forbid")

    email: str = Field(..., max_length=254)
    password: str


class TokenResponse(BaseModel):
    """Bearer token returned on successful login."""

    model_config = ConfigDict(extra="forbid")

    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_at: str


class UserResponse(BaseModel):
    """Public user profile returned by registration and /auth/me."""

    model_config = ConfigDict(extra="forbid")

    id: int
    email: str
    created_at: str


class HealthResponse(BaseModel):
    """Service health response."""

    model_config = ConfigDict(extra="forbid")

    status: str
    version: str


class VerifyHashRequest(BaseModel):
    """Payload for browser-side fingerprint verification."""

    model_config = ConfigDict(extra="forbid")

    file_sha256: str


class ChangePasswordRequest(BaseModel):
    """Payload for changing the authenticated user's password."""

    model_config = ConfigDict(extra="forbid")

    current_password: str
    new_password: str
