"""Pydantic request/response schemas."""
from __future__ import annotations

from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=8, max_length=128)


class SettingsUpdate(BaseModel):
    window_seconds: float | None = Field(default=None, ge=1, le=5)
    consecutive_n: int | None = Field(default=None, ge=1, le=10)
    mode: str | None = Field(default=None, pattern="^(simulation|live|replay)$")
    interface: str | None = Field(default=None, max_length=128)
    replay_speed: float | None = Field(default=None, ge=0.1, le=20)


class CreateUserRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=8, max_length=128)
    role: str = Field(pattern="^(admin|viewer)$")
