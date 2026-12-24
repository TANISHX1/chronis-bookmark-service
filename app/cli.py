"""Developer & reviewer CLI for key generation and disconnect-retry demos."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
from datetime import UTC, datetime
from uuid import uuid4

from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from app.core.security import build_signed_headers, generate_ed25519_keypair


def cmd_keygen(_args: argparse.Namespace) -> None:
    private_key, pub_b64 = generate_ed25519_keypair()
    priv_b64 = base64.b64encode(
        private_key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    ).decode("ascii")
    print(json.dumps({"public_key_b64": pub_b64, "private_key_b64": priv_b64}, indent=2))


def cmd_demo(args: argparse.Namespace) -> None:
    import httpx

    base = args.base_url.rstrip("/")
    email = f"demo-{uuid4().hex[:8]}@chronis.example"
    password = "DemoPassword123!"
    priv_key, pub_b64 = generate_ed25519_keypair()
    key_id = f"k-{uuid4().hex[:8]}"
    payload = b"CHRONIS-SIMULATED-OPUS-AUDIO-FRAME-" * 120
    digest = hashlib.sha256(payload).hexdigest()
    device_event_id = str(uuid4())

    with httpx.Client(base_url=base, timeout=15.0) as client:
        # 1. Register & log in owner
        r = client.post("/v1/auth/register", json={"email": email, "password": password})
        r.raise_for_status()
        login = client.post("/v1/auth/login", json={"email": email, "password": password})
        login.raise_for_status()
        token = login.json()["access_token"]
        auth_headers = {"Authorization": f"Bearer {token}"}

        # 2. Register pendant device with Ed25519 public key
        dev = client.post(
            "/v1/devices",
            headers=auth_headers,
            json={
                "hardware_serial": f"PENDANT-{uuid4().hex[:8].upper()}",
                "label": "Demo Pendant",
                "key_id": key_id,
                "public_key_b64": pub_b64,
            },
        )
        dev.raise_for_status()
        device_id = dev.json()["id"]

        # 3. Start upload session
        body = json.dumps(
            {
                "schema_version": "1.0",
                "device_event_id": device_event_id,
                "firmware_version": "1.4.2",
                "sequence_no": 1,
                "bookmark_type": "decision_marker",
                "captured_at": datetime.now(UTC).isoformat(),
                "duration_ms": 4200,
                "content_type": "audio/opus",
                "payload_sha256": digest,
                "expected_bytes": len(payload),
                "transcript_hint": "Decided to keep API idempotent on device_event_id.",
                "telemetry": {"battery_pct": 88, "rssi_dbm": -54},
                "share_with_twin": False,
            }
        ).encode("utf-8")
        headers = build_signed_headers(
            private_key=priv_key,
            device_id=device_id,
            key_id=key_id,
            method="POST",
            path="/v1/uploads",
            body_bytes=body,
        )
        headers["Content-Type"] = "application/json"
        sess = client.post("/v1/uploads", headers=headers, content=body)
        sess.raise_for_status()
        upload_id = sess.json()["upload_id"]
        print(f"[1] Created upload session: {upload_id}")

        # 4. Simulate truncated upload (40% of bytes)
        put_path = f"/v1/uploads/{upload_id}/content"
        partial = payload[: int(len(payload) * 0.4)]
        put_headers = build_signed_headers(
            private_key=priv_key,
            device_id=device_id,
            key_id=key_id,
            method="PUT",
            path=put_path,
            body_bytes=payload,
        )
        bad_put = client.put(put_path, headers=put_headers, content=partial)
        print(f"[2] Truncated upload status={bad_put.status_code} body={bad_put.json()}")

        # 5. Retry full upload
        good_put = client.put(put_path, headers=put_headers, content=payload)
        good_put.raise_for_status()
        print(
            f"[3] Full retry upload status={good_put.status_code} "
            f"status_field={good_put.json()['status']}"
        )

        # 6. Finalize twice (simulating ghost disconnect retry)
        fin_path = f"/v1/uploads/{upload_id}/finalize"
        fin_headers = build_signed_headers(
            private_key=priv_key,
            device_id=device_id,
            key_id=key_id,
            method="POST",
            path=fin_path,
            body_bytes=b"",
        )
        fin1 = client.post(fin_path, headers=fin_headers)
        fin1.raise_for_status()
        fin2 = client.post(fin_path, headers=fin_headers)
        fin2.raise_for_status()
        print(
            f"[4] First finalize  status={fin1.status_code} "
            f"bookmark_id={fin1.json()['bookmark']['id']}"
        )
        print(
            f"[5] Retry finalize  status={fin2.status_code} "
            f"replay={fin2.json()['idempotent_replay']} bookmark_id={fin2.json()['bookmark']['id']}"
        )

        # 7. Verify owner sees exactly 1 bookmark & print audit trace
        bookmarks = client.get("/v1/bookmarks", headers=auth_headers).json()
        print(f"[6] Owner bookmark count: {len(bookmarks)}")

        trace = client.get(
            f"/v1/devices/{device_id}/events/{device_event_id}/trace",
            headers=auth_headers,
        ).json()
        print("[7] Audit trace:")
        for ev in trace["events"]:
            print(f"    - {ev['event_type']} (http {ev['http_status']}, err={ev['error_code']})")


def cmd_reap_expired(args: argparse.Namespace) -> None:
    from app.api.deps import init_blob_store
    from app.core.config import get_settings
    from app.db.session import dispose_engine, init_engine
    from app.services.reconciler import reap_expired_uploads

    settings = get_settings()
    init_engine(settings.database_url)
    store = init_blob_store(settings)
    try:
        stats = reap_expired_uploads(
            blob_store=store, staging_grace_seconds=args.staging_grace_seconds
        )
        print(json.dumps(stats, indent=2))
    finally:
        dispose_engine()


def main() -> None:
    parser = argparse.ArgumentParser(prog="chronis-cli")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("keygen", help="Generate a fresh Ed25519 pendant keypair")
    demo = sub.add_parser("demo-disconnect-upload", help="Run live disconnect/retry demo")
    demo.add_argument("--base-url", default="http://127.0.0.1:8000")
    reap = sub.add_parser(
        "reap-expired", help="Expire stale upload sessions and delete orphaned staging files"
    )
    reap.add_argument("--staging-grace-seconds", type=int, default=300)
    args = parser.parse_args()

    if args.command == "keygen":
        cmd_keygen(args)
    elif args.command == "demo-disconnect-upload":
        cmd_demo(args)
    elif args.command == "reap-expired":
        cmd_reap_expired(args)


if __name__ == "__main__":
    main()
