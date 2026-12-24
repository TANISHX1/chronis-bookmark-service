"""Initial schema with constraints, composite FK, audit ledger, and RLS.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-24
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0001_initial_schema"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE users (
            id            UUID PRIMARY KEY,
            email         TEXT NOT NULL UNIQUE CHECK (position('@' IN email) > 1),
            password_hash TEXT NOT NULL,
            status        TEXT NOT NULL DEFAULT 'active'
                          CHECK (status IN ('active', 'disabled')),
            created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
        );

        CREATE TABLE revoked_tokens (
            jti        UUID PRIMARY KEY,
            user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            revoked_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            expires_at TIMESTAMPTZ NOT NULL
        );

        CREATE INDEX idx_revoked_tokens_expires_at ON revoked_tokens (expires_at);

        CREATE TABLE devices (
            id              UUID PRIMARY KEY,
            owner_user_id   UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            hardware_serial TEXT NOT NULL UNIQUE CHECK (length(trim(hardware_serial)) >= 3),
            label           TEXT NOT NULL DEFAULT '',
            status          TEXT NOT NULL DEFAULT 'active'
                            CHECK (status IN ('active', 'revoked', 'suspended')),
            created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
            revoked_at      TIMESTAMPTZ,
            CONSTRAINT chk_devices_revoked_at
                CHECK ((status = 'revoked') = (revoked_at IS NOT NULL))
        );

        CREATE INDEX idx_devices_owner ON devices (owner_user_id);

        CREATE TABLE device_keys (
            id             UUID PRIMARY KEY,
            device_id      UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
            key_id         TEXT NOT NULL UNIQUE CHECK (length(trim(key_id)) >= 4),
            public_key_b64 TEXT NOT NULL,
            status         TEXT NOT NULL DEFAULT 'active'
                           CHECK (status IN ('active', 'revoked')),
            created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
            revoked_at     TIMESTAMPTZ,
            CONSTRAINT chk_device_keys_revoked_at
                CHECK ((status = 'revoked') = (revoked_at IS NOT NULL))
        );

        CREATE INDEX idx_device_keys_device_active
            ON device_keys (device_id) WHERE status = 'active';

        CREATE TABLE upload_sessions (
            id                UUID PRIMARY KEY,
            device_id         UUID NOT NULL REFERENCES devices(id) ON DELETE RESTRICT,
            owner_user_id     UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            device_event_id   UUID NOT NULL,
            payload_sha256    CHAR(64) NOT NULL
                              CHECK (payload_sha256 ~ '^[0-9a-f]{64}$'),
            expected_bytes    BIGINT NOT NULL
                              CHECK (expected_bytes >= 0 AND expected_bytes <= 10485760),
            received_bytes    BIGINT NOT NULL DEFAULT 0
                              CHECK (received_bytes >= 0),
            content_type      TEXT NOT NULL
                              CHECK (content_type IN (
                                  'audio/opus',
                                  'audio/wav',
                                  'audio/ogg',
                                  'application/json',
                                  'application/octet-stream'
                              )),
            storage_key       TEXT,
            status            TEXT NOT NULL DEFAULT 'pending'
                              CHECK (status IN (
                                  'pending',
                                  'uploaded',
                                  'completed',
                                  'aborted',
                                  'expired'
                              )),
            bookmark_metadata JSONB NOT NULL,
            attempt_count     INTEGER NOT NULL DEFAULT 1 CHECK (attempt_count >= 1),
            expires_at        TIMESTAMPTZ NOT NULL,
            created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
            updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
            completed_at      TIMESTAMPTZ,
            -- Core idempotency guarantee at the staging layer:
            CONSTRAINT uq_upload_sessions_device_event
                UNIQUE (device_id, device_event_id),
            -- Supports composite FK from bookmarks so source attribution cannot diverge:
            CONSTRAINT uq_upload_sessions_identity
                UNIQUE (id, device_id, owner_user_id, device_event_id),
            CONSTRAINT chk_upload_received_le_expected
                CHECK (received_bytes <= expected_bytes),
            CONSTRAINT chk_upload_completed_at
                CHECK ((status = 'completed') = (completed_at IS NOT NULL)),
            CONSTRAINT chk_upload_complete_bytes
                CHECK (status NOT IN ('uploaded', 'completed') OR received_bytes = expected_bytes)
        );

        CREATE INDEX idx_upload_sessions_expirable
            ON upload_sessions (expires_at)
            WHERE status IN ('pending', 'uploaded');

        CREATE TABLE bookmarks (
            id                 UUID PRIMARY KEY,
            upload_session_id  UUID NOT NULL UNIQUE,
            owner_user_id      UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            device_id          UUID NOT NULL REFERENCES devices(id) ON DELETE RESTRICT,
            device_event_id    UUID NOT NULL,
            schema_version     TEXT NOT NULL,
            firmware_version   TEXT NOT NULL,
            sequence_no        BIGINT CHECK (sequence_no IS NULL OR sequence_no >= 0),
            bookmark_type      TEXT NOT NULL
                               CHECK (bookmark_type IN (
                                   'voice_memo',
                                   'decision_marker',
                                   'highlight',
                                   'manual_pin'
                               )),
            captured_at        TIMESTAMPTZ NOT NULL,
            server_received_at TIMESTAMPTZ NOT NULL,
            clock_skew_ms      BIGINT NOT NULL,
            duration_ms        INTEGER NOT NULL
                               CHECK (duration_ms >= 0 AND duration_ms <= 300000),
            content_sha256     CHAR(64) NOT NULL
                               CHECK (content_sha256 ~ '^[0-9a-f]{64}$'),
            byte_length        BIGINT NOT NULL
                               CHECK (byte_length >= 0 AND byte_length <= 10485760),
            content_type       TEXT NOT NULL,
            storage_key        TEXT NOT NULL,
            transcript_hint    TEXT CHECK (transcript_hint IS NULL OR length(transcript_hint) <= 2000),
            telemetry          JSONB NOT NULL DEFAULT '{}'::jsonb,
            visibility         TEXT NOT NULL DEFAULT 'private'
                               CHECK (visibility IN ('private', 'shared')),
            share_with_twin    BOOLEAN NOT NULL DEFAULT FALSE,
            deleted_at         TIMESTAMPTZ,
            created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
            -- Second layer of idempotency: guaranteed at most one bookmark per device event.
            CONSTRAINT uq_bookmarks_device_event
                UNIQUE (device_id, device_event_id),
            -- Composite FK guarantees bookmark owner/device/event match its upload session.
            CONSTRAINT fk_bookmarks_upload_identity
                FOREIGN KEY (upload_session_id, device_id, owner_user_id, device_event_id)
                REFERENCES upload_sessions (id, device_id, owner_user_id, device_event_id)
                ON DELETE RESTRICT
        );

        CREATE INDEX idx_bookmarks_owner_captured
            ON bookmarks (owner_user_id, captured_at DESC)
            WHERE deleted_at IS NULL;

        CREATE INDEX idx_bookmarks_owner_twin
            ON bookmarks (owner_user_id, captured_at DESC)
            WHERE share_with_twin = TRUE AND deleted_at IS NULL;

        CREATE TABLE bookmark_grants (
            id              UUID PRIMARY KEY,
            bookmark_id     UUID NOT NULL REFERENCES bookmarks(id) ON DELETE CASCADE,
            owner_user_id   UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            grantee_user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
            revoked_at      TIMESTAMPTZ,
            CONSTRAINT chk_grant_not_self CHECK (owner_user_id <> grantee_user_id)
        );

        CREATE UNIQUE INDEX uq_bookmark_grants_active
            ON bookmark_grants (bookmark_id, grantee_user_id)
            WHERE revoked_at IS NULL;

        CREATE INDEX idx_bookmark_grants_grantee_active
            ON bookmark_grants (grantee_user_id, bookmark_id)
            WHERE revoked_at IS NULL;

        CREATE TABLE ingestion_events (
            id                BIGSERIAL PRIMARY KEY,
            request_id        UUID NOT NULL,
            device_id         UUID REFERENCES devices(id) ON DELETE SET NULL,
            device_event_id   UUID,
            upload_session_id UUID REFERENCES upload_sessions(id) ON DELETE SET NULL,
            actor_user_id     UUID REFERENCES users(id) ON DELETE SET NULL,
            event_type        TEXT NOT NULL
                              CHECK (event_type IN (
                                  'session_created',
                                  'session_resumed',
                                  'blob_received',
                                  'blob_truncated',
                                  'hash_mismatch',
                                  'size_mismatch',
                                  'finalized',
                                  'idempotent_replay',
                                  'idempotency_conflict',
                                  'auth_failed',
                                  'device_revoked',
                                  'token_revoked',
                                  'validation_failed',
                                  'access_denied',
                                  'grant_created',
                                  'grant_revoked',
                                  'sharing_updated',
                                  'bookmark_read',
                                  'bookmark_deleted',
                                  'twin_read',
                                  'session_expired'
                              )),
            http_status       INTEGER NOT NULL,
            error_code        TEXT,
            details           JSONB NOT NULL DEFAULT '{}'::jsonb,
            created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
        );

        CREATE INDEX idx_ingestion_events_trace
            ON ingestion_events (device_id, device_event_id, created_at ASC)
            WHERE device_event_id IS NOT NULL;

        CREATE INDEX idx_ingestion_events_request
            ON ingestion_events (request_id);

        -- PostgreSQL Row-Level Security (defense-in-depth on bookmarks).
        -- Only owners (or active grantees for SELECT) may access rows unless a verified
        -- system ingestion/reconciler transaction sets app.bypass_rls = 'on' locally.
        ALTER TABLE bookmarks ENABLE ROW LEVEL SECURITY;
        ALTER TABLE bookmarks FORCE ROW LEVEL SECURITY;

        CREATE POLICY bookmarks_select_policy ON bookmarks
            FOR SELECT
            USING (
                current_setting('app.bypass_rls', true) = 'on'
                OR owner_user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
                OR EXISTS (
                    SELECT 1
                    FROM bookmark_grants bg
                    WHERE bg.bookmark_id = bookmarks.id
                      AND bg.grantee_user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
                      AND bg.revoked_at IS NULL
                )
            );

        CREATE POLICY bookmarks_insert_policy ON bookmarks
            FOR INSERT
            WITH CHECK (
                current_setting('app.bypass_rls', true) = 'on'
                OR owner_user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
            );

        CREATE POLICY bookmarks_update_policy ON bookmarks
            FOR UPDATE
            USING (
                current_setting('app.bypass_rls', true) = 'on'
                OR owner_user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
            )
            WITH CHECK (
                current_setting('app.bypass_rls', true) = 'on'
                OR owner_user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
            );

        CREATE POLICY bookmarks_delete_policy ON bookmarks
            FOR DELETE
            USING (
                current_setting('app.bypass_rls', true) = 'on'
                OR owner_user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
            );

        -- Grant privileges to non-superuser runtime role if present.
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'chronis_app') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO chronis_app;
                GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO chronis_app;
            END IF;
        END
        $$;
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DROP POLICY IF EXISTS bookmarks_select_policy ON bookmarks;
        DROP POLICY IF EXISTS bookmarks_insert_policy ON bookmarks;
        DROP POLICY IF EXISTS bookmarks_update_policy ON bookmarks;
        DROP POLICY IF EXISTS bookmarks_delete_policy ON bookmarks;
        DROP TABLE IF EXISTS ingestion_events;
        DROP TABLE IF EXISTS bookmark_grants;
        DROP TABLE IF EXISTS bookmarks;
        DROP TABLE IF EXISTS upload_sessions;
        DROP TABLE IF EXISTS device_keys;
        DROP TABLE IF EXISTS devices;
        DROP TABLE IF EXISTS revoked_tokens;
        DROP TABLE IF EXISTS users;
        """
    )
