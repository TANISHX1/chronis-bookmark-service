"""Standalone synthetic bookmark event generator for the ML team.

Structurally isolated from the database and blob storage: this module imports
ONLY the public JSON Schema contract and Python standard library (plus
``jsonschema`` for validation). It can never access private user recordings.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import math
import random
import struct
import wave
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID

import jsonschema

_SCHEMA_PATH = Path(__file__).resolve().parents[2] / "schemas" / "bookmark_event.v1.json"

_BOOKMARK_TYPES = ("voice_memo", "decision_marker", "highlight", "manual_pin")
_FIRMWARE_VERSIONS = ("1.3.0", "1.4.1", "1.4.2", "1.5.0-rc1")
_SYNTHETIC_TRANSCRIPTS = (
    "[SYNTHETIC] Decided to ship the v1 schema before enabling streaming audio.",
    "[SYNTHETIC] Follow up with firmware team about RTC drift after deep sleep.",
    "[SYNTHETIC] Remember to pick up coffee beans and notebooks after standup.",
    "[SYNTHETIC] Agreed on weekly benchmark review using synthetic audio tones.",
    "[SYNTHETIC] Marked architecture tradeoff: return 404 instead of 403 for IDOR safety.",
    "[SYNTHETIC] Reminder to test reconnect backoff under weak subway signal.",
    "[SYNTHETIC] Candidate idea: tag decisions with owner-only visibility by default.",
    "[SYNTHETIC] Hardware note: test battery drain during continuous BLE retries.",
)


def _seeded_uuid(rng: random.Random) -> UUID:
    return UUID(int=rng.getrandbits(128), version=4)


def synthesize_tone_wav(
    *, duration_ms: int, freq_hz: float, sample_rate: int = 8000
) -> tuple[bytes, int]:
    """Create a pure synthetic sine-wave WAV clip (zero recorded speech).

    Returns ``(wav_bytes, actual_duration_ms)`` so event metadata always matches
    the real frame count written to disk.
    """
    capped_ms = min(max(duration_ms, 100), 2000)
    num_samples = int(sample_rate * (capped_ms / 1000.0))
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        frames = bytearray()
        amplitude = 12000
        for i in range(num_samples):
            sample = int(amplitude * math.sin(2.0 * math.pi * freq_hz * (i / sample_rate)))
            frames.extend(struct.pack("<h", sample))
        wf.writeframes(bytes(frames))
    actual_duration_ms = round((num_samples / sample_rate) * 1000)
    return buf.getvalue(), actual_duration_ms


def generate_synthetic_dataset(
    *,
    count: int,
    seed: int,
    output_dir: Path,
    with_audio: bool = False,
) -> Path:
    if count < 1:
        raise ValueError("count must be >= 1")

    schema = json.loads(_SCHEMA_PATH.read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(schema)

    rng = random.Random(seed)
    output_dir.mkdir(parents=True, exist_ok=True)
    audio_dir = output_dir / "audio"
    if with_audio:
        audio_dir.mkdir(parents=True, exist_ok=True)

    # Fixed synthetic device IDs (never queried from any DB)
    device_ids = [_seeded_uuid(rng) for _ in range(max(2, min(5, count // 5 + 1)))]
    seq_counters = {d: 0 for d in device_ids}
    base_time = datetime(2026, 12, 1, 9, 0, 0, tzinfo=UTC)

    records: list[dict[str, Any]] = []
    last_event_by_device: dict[UUID, tuple[dict[str, Any], str | None]] = {}

    for idx in range(count):
        device_id = rng.choice(device_ids)
        scenario_roll = rng.random()

        # ~12% duplicate retry events to let ML/data pipelines practice deduping
        if idx > 0 and device_id in last_event_by_device and scenario_roll < 0.12:
            prev_event, prev_audio_file = last_event_by_device[device_id]
            event_copy = dict(prev_event)
            validator.validate(event_copy)
            records.append(
                {
                    "is_synthetic": True,
                    "synthetic_scenario": "retry_duplicate",
                    "event": event_copy,
                    "payload_file": prev_audio_file,
                }
            )
            continue

        scenario = "normal"
        capture_ts = base_time + timedelta(minutes=idx * 7 + rng.randint(0, 4))

        if 0.12 <= scenario_roll < 0.22:
            scenario = "clock_skew"
            capture_ts = capture_ts - timedelta(minutes=rng.randint(8, 25))
        elif 0.22 <= scenario_roll < 0.30 and seq_counters[device_id] >= 2:
            scenario = "out_of_order_seq"

        seq_counters[device_id] += 1
        sequence_no = (
            max(0, seq_counters[device_id] - rng.randint(2, 3))
            if scenario == "out_of_order_seq"
            else seq_counters[device_id]
        )

        duration_ms = rng.randint(800, 45_000)
        event_id = _seeded_uuid(rng)
        payload_file: str | None = None

        if with_audio:
            freq_hz = rng.choice((261.63, 329.63, 392.00, 440.00, 523.25))
            raw_bytes, actual_duration_ms = synthesize_tone_wav(
                duration_ms=duration_ms, freq_hz=freq_hz
            )
            duration_ms = actual_duration_ms
            content_type = "audio/wav"
            rel_path = f"audio/{event_id}.wav"
            (output_dir / rel_path).write_bytes(raw_bytes)
            payload_file = rel_path
        else:
            raw_bytes = json.dumps(
                {"synthetic_marker": idx, "seed": seed, "event_id": str(event_id)},
                sort_keys=True,
            ).encode("utf-8")
            content_type = "application/json"

        payload_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        event: dict[str, Any] = {
            "schema_version": "1.0",
            "device_id": str(device_id),
            "device_event_id": str(event_id),
            "firmware_version": rng.choice(_FIRMWARE_VERSIONS),
            "sequence_no": sequence_no,
            "bookmark_type": rng.choice(_BOOKMARK_TYPES),
            "captured_at": capture_ts.isoformat().replace("+00:00", "Z"),
            "duration_ms": duration_ms,
            "content_type": content_type,
            "payload_sha256": payload_sha256,
            "expected_bytes": len(raw_bytes),
            "transcript_hint": rng.choice(_SYNTHETIC_TRANSCRIPTS),
            "telemetry": {
                "battery_pct": rng.randint(15, 100),
                "rssi_dbm": rng.randint(-95, -35),
            },
            "share_with_twin": rng.random() < 0.25,
        }

        # Fail loudly if any generated record drifts from the v1 hardware contract.
        validator.validate(event)
        last_event_by_device[device_id] = (event, payload_file)

        records.append(
            {
                "is_synthetic": True,
                "synthetic_scenario": scenario,
                "event": event,
                "payload_file": payload_file,
            }
        )

    out_file = output_dir / "synthetic_events.jsonl"
    with out_file.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")

    return out_file


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate privacy-safe synthetic Chronis bookmark events for ML."
    )
    parser.add_argument("--count", type=int, default=50, help="Number of events to generate.")
    parser.add_argument("--seed", type=int, default=42, help="Deterministic RNG seed.")
    parser.add_argument("--out", type=Path, default=Path("./data/synthetic"), help="Output dir.")
    parser.add_argument(
        "--with-audio",
        action="store_true",
        help="Also generate pure sine-wave synthetic WAV files with matching SHA-256 digests.",
    )
    args = parser.parse_args()
    out_file = generate_synthetic_dataset(
        count=args.count,
        seed=args.seed,
        output_dir=args.out,
        with_audio=args.with_audio,
    )
    print(f"Generated {args.count} schema-valid synthetic events at {out_file}")


if __name__ == "__main__":
    main()
