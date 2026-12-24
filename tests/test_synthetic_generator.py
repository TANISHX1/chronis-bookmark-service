from __future__ import annotations

import ast
import hashlib
import json
import wave
from pathlib import Path

import jsonschema

from app.synthetic.generator import generate_synthetic_dataset


def test_synthetic_generator_deterministic_and_schema_valid(tmp_path: Path) -> None:
    out_a = generate_synthetic_dataset(
        count=40, seed=42, output_dir=tmp_path / "run_a", with_audio=True
    )
    out_b = generate_synthetic_dataset(
        count=40, seed=42, output_dir=tmp_path / "run_b", with_audio=True
    )

    text_a = out_a.read_text(encoding="utf-8")
    text_b = out_b.read_text(encoding="utf-8")
    assert text_a == text_b

    schema_path = Path(__file__).resolve().parents[1] / "schemas" / "bookmark_event.v1.json"
    validator = jsonschema.Draft202012Validator(json.loads(schema_path.read_text(encoding="utf-8")))

    records = [json.loads(line) for line in text_a.splitlines() if line.strip()]
    assert len(records) == 40
    assert any(r["synthetic_scenario"] == "retry_duplicate" for r in records)

    for rec in records:
        assert rec["is_synthetic"] is True
        event = rec["event"]
        validator.validate(event)
        assert event["transcript_hint"].startswith("[SYNTHETIC]")

        wav_path = tmp_path / "run_a" / rec["payload_file"]
        raw = wav_path.read_bytes()
        assert len(raw) == event["expected_bytes"]
        assert hashlib.sha256(raw).hexdigest() == event["payload_sha256"]
        with wave.open(str(wav_path), "rb") as wf:
            assert wf.getnchannels() == 1
            assert wf.getframerate() == 8000
            actual_duration_ms = round((wf.getnframes() / wf.getframerate()) * 1000)
            assert event["duration_ms"] == actual_duration_ms


def test_synthetic_generator_has_no_database_or_storage_imports() -> None:
    gen_path = Path(__file__).resolve().parents[1] / "app" / "synthetic" / "generator.py"
    tree = ast.parse(gen_path.read_text(encoding="utf-8"))
    forbidden_prefixes = ("app.db", "app.storage", "app.api", "sqlalchemy", "psycopg", "boto3")

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith(forbidden_prefixes), alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert not node.module.startswith(forbidden_prefixes), node.module
