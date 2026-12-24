"""Export the canonical JSON Schema for hardware and ML teams."""

from __future__ import annotations

import json
from pathlib import Path

from app.schemas.contracts import BookmarkEventContractV1


def export_bookmark_schema(output_path: Path | None = None) -> Path:
    default_target = Path(__file__).resolve().parents[2] / "schemas" / "bookmark_event.v1.json"
    target = output_path or default_target
    target.parent.mkdir(parents=True, exist_ok=True)
    schema = BookmarkEventContractV1.model_json_schema()
    schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    schema["$id"] = "https://chronis.example/schemas/bookmark_event.v1.json"
    target.write_text(json.dumps(schema, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return target


if __name__ == "__main__":
    written = export_bookmark_schema()
    print(f"Exported schema to {written}")
