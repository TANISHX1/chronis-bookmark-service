from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from uuid import UUID

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text

from app.core.config import Settings
from app.core.security import build_signed_headers, generate_ed25519_keypair
from tests.conftest import (
    create_and_finalize_bookmark,
    make_event_payload,
    post_signed_json,
    provision_device,
    register_and_login,
)


def test_cross_account_isolation(client: TestClient) -> None:
    user_a = register_and_login(client)
    user_b = register_and_login(client)
    device_a = provision_device(client, user_headers=user_a["headers"])
    raw = b"secret-private-memory-belonging-to-alice"
    bookmark, _ = create_and_finalize_bookmark(client, device=device_a, payload_bytes=raw)
    bid = bookmark["id"]

    # Owner A reads cleanly
    assert client.get(f"/v1/bookmarks/{bid}", headers=user_a["headers"]).status_code == 200
    assert client.get(f"/v1/bookmarks/{bid}/content", headers=user_a["headers"]).content == raw

    # Other account B CANNOT list, read metadata, download bytes, share, grant, delete, or trace
    assert client.get("/v1/bookmarks", headers=user_b["headers"]).json() == []
    assert client.get(f"/v1/bookmarks/{bid}", headers=user_b["headers"]).status_code == 404
    assert client.get(f"/v1/bookmarks/{bid}/content", headers=user_b["headers"]).status_code == 404
    assert (
        client.patch(
            f"/v1/bookmarks/{bid}/sharing",
            headers=user_b["headers"],
            json={"share_with_twin": True},
        ).status_code
        == 404
    )
    assert (
        client.post(
            f"/v1/bookmarks/{bid}/grants",
            headers=user_b["headers"],
            json={"grantee_user_id": user_a["user_id"]},
        ).status_code
        == 404
    )
    assert client.delete(f"/v1/bookmarks/{bid}", headers=user_b["headers"]).status_code == 404
    assert (
        client.get(
            f"/v1/devices/{device_a['device_id']}/events/{bookmark['device_event_id']}/trace",
            headers=user_b["headers"],
        ).status_code
        == 404
    )


def test_postgres_rls_enforced_directly(client: TestClient, test_settings: Settings) -> None:
    """Verify PostgreSQL Row-Level Security blocks User B even with NO WHERE clause."""
    user_a = register_and_login(client)
    user_b = register_and_login(client)
    device_a = provision_device(client, user_headers=user_a["headers"])
    create_and_finalize_bookmark(client, device=device_a)

    engine = create_engine(test_settings.database_url)
    try:
        # Guard against misconfiguration: RLS test MUST run as a non-superuser role.
        with engine.connect() as conn:
            role_row = conn.execute(
                text(
                    "SELECT current_user, rolsuper, rolbypassrls "
                    "FROM pg_roles WHERE rolname = current_user"
                )
            ).mappings().one()
            assert role_row["rolsuper"] is False, (
                f"Expected non-superuser role for RLS test, got {role_row['current_user']}"
            )
            assert role_row["rolbypassrls"] is False, (
                f"Expected NOBYPASSRLS role for RLS test, got {role_row['current_user']}"
            )

        with engine.begin() as conn:
            conn.execute(
                text(
                    "SELECT set_config('app.bypass_rls', 'off', true), "
                    "set_config('app.current_user_id', :uid, true)"
                ),
                {"uid": user_b["user_id"]},
            )
            count_for_b = conn.execute(text("SELECT COUNT(*) FROM bookmarks")).scalar_one()
            assert count_for_b == 0

        with engine.begin() as conn:
            conn.execute(
                text(
                    "SELECT set_config('app.bypass_rls', 'off', true), "
                    "set_config('app.current_user_id', :uid, true)"
                ),
                {"uid": user_a["user_id"]},
            )
            count_for_a = conn.execute(text("SELECT COUNT(*) FROM bookmarks")).scalar_one()
            assert count_for_a == 1
    finally:
        engine.dispose()


def test_device_signature_replay_and_tampering_rejected(client: TestClient) -> None:
    user = register_and_login(client)
    device = provision_device(client, user_headers=user["headers"])
    event, _, _ = make_event_payload()
    raw = json.dumps(event).encode("utf-8")

    # 1. Tampered body after signing
    headers = build_signed_headers(
        private_key=device["private_key"],
        device_id=device["device_id"],
        key_id=device["key_id"],
        method="POST",
        path="/v1/uploads",
        body_bytes=raw,
    )
    headers["Content-Type"] = "application/json"
    tampered = raw.replace(b"decision_marker", b"voice_memo")
    r1 = client.post("/v1/uploads", headers=headers, content=tampered)
    assert r1.status_code == 401
    assert r1.json()["error"]["code"] == "CONTENT_DIGEST_MISMATCH"

    # 2. Stale timestamp outside ±300s replay window
    stale_epoch = int((datetime.now(UTC) - timedelta(minutes=15)).timestamp())
    stale_headers = build_signed_headers(
        private_key=device["private_key"],
        device_id=device["device_id"],
        key_id=device["key_id"],
        method="POST",
        path="/v1/uploads",
        body_bytes=raw,
        timestamp=stale_epoch,
    )
    stale_headers["Content-Type"] = "application/json"
    r2 = client.post("/v1/uploads", headers=stale_headers, content=raw)
    assert r2.status_code == 401
    assert r2.json()["error"]["code"] == "SIGNATURE_EXPIRED"


def test_revoked_device_and_rotated_key_and_revoked_token(client: TestClient) -> None:
    user = register_and_login(client)
    device = provision_device(client, user_headers=user["headers"])

    # Rotate key: old key immediately rejected, new key works
    new_priv, new_pub = generate_ed25519_keypair()
    rot = client.post(
        f"/v1/devices/{device['device_id']}/keys/rotate",
        headers=user["headers"],
        json={"key_id": "key-rotated-v2", "public_key_b64": new_pub},
    )
    assert rot.status_code == 200

    ev1, _, _ = make_event_payload()
    old_resp = post_signed_json(client, path="/v1/uploads", device=device, payload=ev1)
    assert old_resp.status_code == 403
    assert old_resp.json()["error"]["code"] == "DEVICE_KEY_REVOKED"

    device["private_key"] = new_priv
    device["key_id"] = "key-rotated-v2"
    ok_resp = post_signed_json(client, path="/v1/uploads", device=device, payload=ev1)
    assert ok_resp.status_code == 201
    upload_id = ok_resp.json()["upload_id"]

    # Revoke device: immediately blocks PUT /content, /finalize, and new POST /uploads
    rev = client.post(f"/v1/devices/{device['device_id']}/revoke", headers=user["headers"])
    assert rev.status_code == 200
    assert rev.json()["status"] == "revoked"

    ev2, raw2, _ = make_event_payload()
    blocked_new = post_signed_json(client, path="/v1/uploads", device=device, payload=ev2)
    assert blocked_new.status_code == 403
    assert blocked_new.json()["error"]["code"] == "DEVICE_REVOKED"

    put_path = f"/v1/uploads/{upload_id}/content"
    put_headers = build_signed_headers(
        private_key=new_priv,
        device_id=device["device_id"],
        key_id="key-rotated-v2",
        method="PUT",
        path=put_path,
        body_bytes=raw2,
    )
    assert client.put(put_path, headers=put_headers, content=raw2).status_code == 403
    blocked_fin = post_signed_json(
        client, path=f"/v1/uploads/{upload_id}/finalize", device=device
    )
    assert blocked_fin.status_code == 403

    # Logout revokes JWT jti immediately
    assert client.post("/v1/auth/logout", headers=user["headers"]).status_code == 204
    after_logout = client.get("/v1/bookmarks", headers=user["headers"])
    assert after_logout.status_code == 401
    assert after_logout.json()["error"]["code"] == "TOKEN_REVOKED"


def test_revocable_share_grant_and_digital_twin_boundary(client: TestClient) -> None:
    alice = register_and_login(client)
    bob = register_and_login(client)
    device = provision_device(client, user_headers=alice["headers"])

    private_bkm, _ = create_and_finalize_bookmark(
        client, device=device, payload_bytes=b"private-note", share_with_twin=False
    )
    twin_bkm, _ = create_and_finalize_bookmark(
        client, device=device, payload_bytes=b"twin-note", share_with_twin=True
    )

    # Digital twin returns ONLY share_with_twin=True bookmarks for owner
    alice_twin = client.get("/v1/twin/knowledge", headers=alice["headers"]).json()
    assert [b["id"] for b in alice_twin] == [twin_bkm["id"]]
    assert client.get("/v1/twin/knowledge", headers=bob["headers"]).json() == []

    # Grant Bob read access to private_bkm
    grant_resp = client.post(
        f"/v1/bookmarks/{private_bkm['id']}/grants",
        headers=alice["headers"],
        json={"grantee_user_id": bob["user_id"]},
    )
    assert grant_resp.status_code == 201
    grant_id = grant_resp.json()["id"]
    UUID(grant_id)

    # Bob can read, but cannot update sharing or delete
    assert (
        client.get(f"/v1/bookmarks/{private_bkm['id']}", headers=bob["headers"]).status_code
        == 200
    )
    assert (
        client.patch(
            f"/v1/bookmarks/{private_bkm['id']}/sharing",
            headers=bob["headers"],
            json={"share_with_twin": True},
        ).status_code
        == 404
    )

    # Alice revokes grant -> Bob loses access immediately
    del_grant = client.delete(
        f"/v1/bookmarks/{private_bkm['id']}/grants/{grant_id}",
        headers=alice["headers"],
    )
    assert del_grant.status_code == 204
    assert (
        client.get(f"/v1/bookmarks/{private_bkm['id']}", headers=bob["headers"]).status_code
        == 404
    )

    # Alice opts twin_bkm out -> disappears from twin knowledge immediately
    opt_out = client.patch(
        f"/v1/bookmarks/{twin_bkm['id']}/sharing",
        headers=alice["headers"],
        json={"share_with_twin": False},
    )
    assert opt_out.status_code == 200
    assert client.get("/v1/twin/knowledge", headers=alice["headers"]).json() == []
