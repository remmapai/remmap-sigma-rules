#!/usr/bin/env python3
"""Validate all RemMap Sigma 2.0 rules and compile them to Splunk, Elastic, and Sentinel."""

from __future__ import annotations

import argparse
import json
import re
import sys
import uuid
from pathlib import Path

import yaml
from sigma.backends.elasticsearch import LuceneBackend
from sigma.backends.kusto import KustoBackend
from sigma.backends.splunk import SplunkBackend
from sigma.collection import SigmaCollection

REPO_ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = REPO_ROOT / "rules"
REQUIRED_FIELDS = (
    "title",
    "id",
    "status",
    "description",
    "references",
    "author",
    "date",
    "tags",
    "logsource",
    "detection",
    "falsepositives",
    "level",
)
VALID_STATUSES = {"stable", "test", "experimental"}
VALID_LEVELS = {"critical", "high", "medium", "low", "informational"}
FORBIDDEN_PATTERNS = (
    re.compile(r"\bLane\s+[12]\b", re.IGNORECASE),
    re.compile(r"\bJasper\b", re.IGNORECASE),
)


def discover_rules(rules_dir: Path = RULES_DIR) -> list[Path]:
    return sorted(rules_dir.rglob("*.yml"))


def validate_rule_metadata(path: Path, data: dict, seen_ids: set[str]) -> list[str]:
    errors: list[str] = []
    rel = path.relative_to(REPO_ROOT)

    for field in REQUIRED_FIELDS:
        if field not in data or data[field] in (None, "", []):
            errors.append(f"{rel}: missing required field '{field}'")

    rule_id = str(data.get("id", ""))
    try:
        parsed = uuid.UUID(rule_id)
        if parsed.version != 4:
            errors.append(f"{rel}: id '{rule_id}' is not UUIDv4")
    except ValueError:
        errors.append(f"{rel}: invalid UUID '{rule_id}'")

    if rule_id in seen_ids:
        errors.append(f"{rel}: duplicate id '{rule_id}'")
    seen_ids.add(rule_id)

    if data.get("status") not in VALID_STATUSES:
        errors.append(f"{rel}: invalid status '{data.get('status')}'")
    if data.get("level") not in VALID_LEVELS:
        errors.append(f"{rel}: invalid level '{data.get('level')}'")
    if data.get("author") != "RemMap":
        errors.append(f"{rel}: author must be 'RemMap'")

    raw = path.read_text(encoding="utf-8")
    for pat in FORBIDDEN_PATTERNS:
        if pat.search(raw):
            errors.append(f"{rel}: forbidden term matched '{pat.pattern}'")

    return errors


def validate_and_compile(export_dir: Path | None = None) -> dict:
    paths = discover_rules()
    if not paths:
        raise RuntimeError(f"No .yml rules found under {RULES_DIR}")

    backends = {
        "splunk": SplunkBackend(),
        "elastic": LuceneBackend(),
        "sentinel": KustoBackend(),
    }

    seen_ids: set[str] = set()
    errors: list[str] = []
    category_counts: dict[str, int] = {}
    compiled_counts = {name: 0 for name in backends}
    exported: dict[str, list[dict]] = {name: [] for name in backends}

    for path in paths:
        category = path.parent.name
        category_counts[category] = category_counts.get(category, 0) + 1
        raw = path.read_text(encoding="utf-8")

        try:
            data = yaml.safe_load(raw)
        except yaml.YAMLError as exc:
            errors.append(f"{path}: invalid YAML: {exc}")
            continue

        if not isinstance(data, dict):
            errors.append(f"{path}: YAML root must be a mapping")
            continue

        errors.extend(validate_rule_metadata(path, data, seen_ids))

        try:
            collection = SigmaCollection.from_yaml(raw)
        except Exception as exc:
            errors.append(f"{path}: SigmaCollection parse error: {exc}")
            continue

        for backend_name, backend in backends.items():
            try:
                queries = backend.convert(collection)
                if not queries:
                    errors.append(f"{path}: {backend_name} produced empty output")
                else:
                    compiled_counts[backend_name] += 1
                    exported[backend_name].append(
                        {
                            "id": data.get("id"),
                            "title": data.get("title"),
                            "category": category,
                            "level": data.get("level"),
                            "queries": queries,
                        }
                    )
            except Exception as exc:
                errors.append(f"{path}: {backend_name} compile error: {exc}")

    if export_dir is not None and not errors:
        export_dir.mkdir(parents=True, exist_ok=True)
        for backend_name, items in exported.items():
            out_file = export_dir / f"{backend_name}.json"
            out_file.write_text(json.dumps(items, indent=2) + "\n", encoding="utf-8")

    return {
        "total_rules": len(paths),
        "categories": category_counts,
        "compiled": compiled_counts,
        "errors": errors,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate and compile RemMap Sigma rules.")
    parser.add_argument("--export", type=Path, default=None, help="Optional directory to export compiled SIEM packs.")
    args = parser.parse_args()

    result = validate_and_compile(export_dir=args.export)
    print(json.dumps(result, indent=2))
    if result["errors"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
