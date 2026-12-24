from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = "Chronis Bookmark Ingestion Service"
    environment: str = "dev"

    database_url: str = "postgresql+psycopg://chronis_app:chronis_app_dev@localhost:5432/chronis"
    migration_database_url: str | None = None

    jwt_secret: str = Field(
        default="dev-only-change-me-chronis-jwt-secret-key-32bytes-min",
        min_length=32,
    )
    jwt_algorithm: str = "HS256"
    jwt_ttl_seconds: int = Field(default=3600, ge=60, le=86400 * 7)

    signature_max_skew_seconds: int = Field(default=300, ge=30, le=3600)
    clock_skew_warn_seconds: int = Field(default=300, ge=30)
    clock_skew_reject_future_seconds: int = Field(default=86400, ge=60)

    max_upload_bytes: int = Field(default=10 * 1024 * 1024, ge=1, le=50 * 1024 * 1024)
    upload_session_ttl_seconds: int = Field(default=3600, ge=60)

    storage_backend: Literal["local", "s3"] = "local"
    local_storage_dir: Path = Path("./data/storage")

    s3_bucket: str = "chronis-bookmarks"
    s3_endpoint_url: str | None = None
    s3_access_key: str | None = None
    s3_secret_key: str | None = None
    s3_region: str = "us-east-1"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
