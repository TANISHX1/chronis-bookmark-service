# Chronis Bookmark Ingestion Service

Backend service for the **Chronis AI Pendant SDE Intern assignment**: reliable, disconnect-safe, idempotent bookmark ingestion with strict PostgreSQL constraints, Row-Level Security, Ed25519 device authentication, revocable sharing, digital twin opt-in controls, and a privacy-safe synthetic ML event generator.

Read **[PROBLEM.md](PROBLEM.md)** first for the deep problem analysis, concrete failure examples, and walkthrough of how our solution handles each disconnect scenario.

## Key Features

- **Exactly-once observable bookmarks** over unreliable networks (`UNIQUE (device_id, device_event_id)` + two-phase staged upload + atomic PostgreSQL commit + SHA-256 fingerprint replay/conflict detection).
- **Hardware bookmark contract v1.0** exported as JSON Schema ([schemas/bookmark_event.v1.json](schemas/bookmark_event.v1.json)) and documented in [docs/bookmark_contract.md](docs/bookmark_contract.md).
- **Ed25519 device signing** (zero symmetric secrets stored on the server) + replay protection window (`±300s`) + immediate device/key revocation.
- **Defense-in-depth user isolation**: Argon2id passwords, revocable JWT `jti`s, explicit `owner_user_id` scoping, and **PostgreSQL Row-Level Security (RLS)** enforced under a non-superuser role (`chronis_app`).
- **Digital twin opt-in boundary**: `GET /v1/twin/knowledge` returns only non-deleted bookmarks with `share_with_twin = true`.
- **Content-addressed object storage** (`LocalBlobStore` default with atomic staging rename, plus optional `S3BlobStore` via Docker Compose `--profile s3` + MinIO).
- **Standardized error envelope** with `code`, `request_id`, and `retryable` guidance for firmware clients.
- **End-to-end event trace**: `GET /v1/devices/{device_id}/events/{device_event_id}/trace`.
- **Privacy-safe synthetic ML generator**: standalone CLI with zero database imports.

## Quick Start (Docker Compose)

```bash
# Start PostgreSQL 16, run Alembic migrations, and wait until the API is healthy on :8000
docker compose up --build -d --wait

# Check health & readiness
curl http://localhost:8000/healthz
curl http://localhost:8000/readyz

# Run the live disconnect-and-retry demo (from host) or reap expired uploads (in container)
python3 -m app.cli demo-disconnect-upload --base-url http://localhost:8000
docker compose exec api python -m app.cli reap-expired
```

To enable the optional S3-compatible MinIO container:

```bash
docker compose --profile s3 up -d minio
```

Interactive UI & docs:
- **Visual Demo Console (dev-only):** `http://localhost:8000/demo` (click **Run Full Story** to watch disconnect recovery, replay, Bob's `404` isolation, twin opt-in, revocation `403`, and synthetic ML output live!)
- **OpenAPI / Swagger UI:** `http://localhost:8000/docs`

## Local Development & Testing

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# Point at a PostgreSQL 16 database
cp .env.example .env
docker compose up -d db
alembic upgrade head

# Quality checks
ruff check app tests
mypy app
pytest -v
```

## Generate Synthetic Events for the ML Team

```bash
python -m app.synthetic.generator --count 50 --seed 42 --with-audio --out ./data/synthetic
```

This writes `synthetic_events.jsonl` (100% validated against `schemas/bookmark_event.v1.json`) and optional pure sine-wave WAV clips under `./data/synthetic/audio/`.

## Project Layout

```text
├── PROBLEM.md                     # Problem statement, concrete examples, solution walkthrough
├── alembic/                       # Explicit raw PostgreSQL DDL migrations (constraints + RLS)
├── app/
│   ├── api/                       # FastAPI auth dependencies & thin route handlers
│   ├── core/                      # Config, RFC-7807-style error envelope, Ed25519 + JWT security
│   ├── db/                        # Engine/session + RLS helpers + parameterized SQL repositories
│   ├── schemas/                   # Pydantic v2 contracts & JSON Schema exporter
│   ├── services/                  # Ingestion state machine & orphan reconciler
│   ├── storage/                   # BlobStore protocol + LocalBlobStore (CAS) + S3BlobStore
│   ├── synthetic/                 # Standalone DB-isolated synthetic ML event generator
│   ├── cli.py                     # Keypair generator & live disconnect-retry demo CLI
│   └── main.py                    # FastAPI app factory & request-ID middleware
├── docs/
│   ├── architecture.md            # Deep architecture, failure-mode matrix, RLS rationale
│   ├── bookmark_contract.md       # Hardware/ML data contract v1.0
│   └── interview_notes.md         # Design tradeoffs & live walkthrough guide
├── schemas/bookmark_event.v1.json # Exported JSON Schema for hardware & ML teams
├── docker/init-db.sql             # Creates non-superuser chronis_app role for RLS
├── docker-compose.yml             # API + PostgreSQL 16 + migrate + optional MinIO
└── tests/                         # Disconnect, race, validation, auth, RLS & synthetic tests
```
