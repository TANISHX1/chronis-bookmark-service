from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

DEV_JWT_SECRET_DEFAULT = "dev-only-change-me-chronis-jwt-secret-key-32bytes-min"
DEV_DB_PASSWORD_MARKERS = ("chronis_app_dev", "chronis_dev")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = "Chronis Bookmark Ingestion Service"
    environment: str = "dev"

    database_url: str = "postgresql+psycopg://chronis_app:chronis_app_dev@localhost:5432/chronis"
    migration_database_url: str | None = None

    jwt_secret: str = Field(
        default=DEV_JWT_SECRET_DEFAULT,
        min_length=32,
    )
    jwt_algorithm: str = "HS256"
    jwt_ttl_seconds: int = Field(default=3600, ge=60, le=86400 * 7)

    signature_max_skew_seconds: int = Field(default=300, ge=30, le=3600)
    clock_skew_warn_seconds: int = Field(default=300, ge=30)
    clock_skew_reject_future_seconds: int = Field(default=86400, ge=60)

    max_upload_bytes: int = Field(default=10 * 1024 * 1024, ge=1, le=50 * 1024 * 1024)
    upload_session_ttl_seconds: int = Field(default=3600, ge=60)
    reconciler_interval_seconds: int = Field(
        default=0,
        ge=0,
        description="Optional background expired-upload cleanup interval in seconds (0=disabled).",
    )

    storage_backend: Literal["local", "s3"] = "local"
    local_storage_dir: Path = Path("./data/storage")

    s3_bucket: str = "chronis-bookmarks"
    s3_endpoint_url: str | None = None
    s3_access_key: str | None = None
    s3_secret_key: str | None = None
    s3_region: str = "us-east-1"

    @model_validator(mode="after")
    def validate_production_defaults(self) -> Settings:
        if self.environment.strip().lower() in {"prod", "production"}:
            if self.jwt_secret == DEV_JWT_SECRET_DEFAULT or "change-me" in self.jwt_secret.lower():
                raise ValueError(
                    "Production environment requires a non-default JWT_SECRET."
                )
            if any(marker in self.database_url for marker in DEV_DB_PASSWORD_MARKERS):
                raise ValueError(
                    "Production environment must not use default development database credentials."
                )
        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
