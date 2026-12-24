from __future__ import annotations

from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app


def test_demo_page_mounted_only_outside_production() -> None:
    dev_app = create_app(Settings(environment="dev"))
    with TestClient(dev_app) as tc:
        resp = tc.get("/demo")
        assert resp.status_code == 200
        assert "Pendant Disconnect" in resp.text

    prod_app = create_app(
        Settings(
            environment="production",
            jwt_secret="super-real-production-jwt-secret-key-at-least-32-chars",
            database_url="postgresql+psycopg://app:real-strong-pass@db:5432/chronis",
        )
    )
    with TestClient(prod_app) as tc:
        assert tc.get("/demo").status_code == 404
