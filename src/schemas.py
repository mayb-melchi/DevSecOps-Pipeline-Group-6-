"""
Request schemas for the Juice Shop pipeline.
Uses Pydantic to enforce types, lengths, formats and ranges
so nothing unsanitised hits the database or the template layer.
"""
from pydantic import BaseModel, Field, field_validator, EmailStr
import re

# ---------- helpers ----------

_USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]+$")


def _no_null_bytes(v: str, field_name: str) -> str:
    if "\x00" in v:
        raise ValueError(f"{field_name} must not contain null bytes")
    return v


# ---------- user registration ----------

class UserRegistration(BaseModel):
    username: str = Field(min_length=3, max_length=32)
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)

    @field_validator("username")
    @classmethod
    def username_chars(cls, v: str) -> str:
        v = _no_null_bytes(v, "username")
        if not _USERNAME_RE.match(v):
            raise ValueError(
                "username may only contain letters, digits, dots, hyphens and underscores"
            )
        return v

    @field_validator("password")
    @classmethod
    def password_strength(cls, v: str) -> str:
        v = _no_null_bytes(v, "password")
        if not any(c.isupper() for c in v):
            raise ValueError("password needs at least one uppercase letter")
        if not any(c.isdigit() for c in v):
            raise ValueError("password needs at least one digit")
        return v


# ---------- product search ----------

class ProductSearch(BaseModel):
    query: str = Field(min_length=1, max_length=200)
    category: str = Field(default="all", max_length=50)
    page: int = Field(default=1, ge=1, le=1000)
    per_page: int = Field(default=20, ge=1, le=100)

    @field_validator("query")
    @classmethod
    def clean_query(cls, v: str) -> str:
        v = _no_null_bytes(v, "query")
        v = v.strip()
        if not v:
            raise ValueError("query must not be blank")
        return v


# ---------- review / feedback ----------

class ReviewSubmission(BaseModel):
    product_id: int = Field(ge=1)
    rating: int = Field(ge=1, le=5)
    comment: str = Field(min_length=1, max_length=2000)

    @field_validator("comment")
    @classmethod
    def clean_comment(cls, v: str) -> str:
        v = _no_null_bytes(v, "comment")
        return v.strip()


# ---------- feedback form ----------

class FeedbackForm(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    email: EmailStr
    subject: str = Field(min_length=1, max_length=200)
    message: str = Field(min_length=1, max_length=5000)

    @field_validator("name", "subject", "message")
    @classmethod
    def reject_nulls(cls, v: str, info) -> str:
        return _no_null_bytes(v, info.field_name)
