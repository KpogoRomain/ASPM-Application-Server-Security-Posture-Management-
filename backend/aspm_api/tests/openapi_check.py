"""TEST HELPER: validates data against the schemas of contracts/openapi.yaml.

A small validator for the OpenAPI 3.0 subset the contract uses (object, array, string, integer, number,
boolean, nullable, enum, required, additionalProperties, pattern, minimum, $ref, date and date-time).
No third-party validator is needed. Nullable fields must be PRESENT: `required` is enforced.
"""
from __future__ import annotations

import re
from datetime import date, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from aspm_api.tests.conftest import CONTRACTS


@lru_cache(maxsize=1)
def load_openapi() -> dict:
    path = CONTRACTS / "openapi.yaml"
    assert path.is_file(), f"contracts/openapi.yaml is missing from the project root ({path}); copy the WP0 file there"
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _resolve(doc: dict, schema: dict) -> dict:
    while "$ref" in schema:
        node: Any = doc
        for part in schema["$ref"].lstrip("#/").split("/"):
            node = node[part]
        schema = node
    return schema


def validate(instance: Any, schema: dict, doc: dict | None = None, path: str = "$") -> list[str]:
    doc = doc or load_openapi()
    schema = _resolve(doc, schema)
    if instance is None:
        return [] if schema.get("nullable") else [f"{path}: null is not allowed"]
    errors: list[str] = []
    t = schema.get("type")
    if t == "object":
        if not isinstance(instance, dict):
            return [f"{path}: expected object, got {type(instance).__name__}"]
        props = schema.get("properties", {})
        for name in schema.get("required", []):
            if name not in instance:
                errors.append(f"{path}.{name}: required field is missing")
        extra = schema.get("additionalProperties", True)
        for k, v in instance.items():
            if k in props:
                errors += validate(v, props[k], doc, f"{path}.{k}")
            elif extra is False:
                errors.append(f"{path}.{k}: unexpected field")
            elif isinstance(extra, dict):
                errors += validate(v, extra, doc, f"{path}.{k}")
    elif t == "array":
        if not isinstance(instance, list):
            return [f"{path}: expected array, got {type(instance).__name__}"]
        for i, v in enumerate(instance):
            errors += validate(v, schema.get("items", {}), doc, f"{path}[{i}]")
    elif t == "string":
        if not isinstance(instance, str):
            return [f"{path}: expected string, got {type(instance).__name__}"]
        if "pattern" in schema and not re.search(schema["pattern"], instance):
            errors.append(f"{path}: {instance!r} does not match {schema['pattern']}")
        fmt = schema.get("format")
        try:
            if fmt == "date-time":
                if not instance.endswith("Z"):
                    errors.append(f"{path}: date-time must end with Z, got {instance!r}")
                datetime.fromisoformat(instance[:-1] + "+00:00" if instance.endswith("Z") else instance)
            elif fmt == "date":
                date.fromisoformat(instance)
        except ValueError:
            errors.append(f"{path}: {instance!r} is not a valid {fmt}")
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            errors.append(f"{path}: longer than {schema['maxLength']}")
    elif t == "integer":
        if isinstance(instance, bool) or not isinstance(instance, int):
            return [f"{path}: expected integer, got {type(instance).__name__}"]
    elif t == "number":
        if isinstance(instance, bool) or not isinstance(instance, (int, float)):
            return [f"{path}: expected number, got {type(instance).__name__}"]
    elif t == "boolean":
        if not isinstance(instance, bool):
            return [f"{path}: expected boolean, got {type(instance).__name__}"]
    if "enum" in schema and instance not in schema["enum"]:
        errors.append(f"{path}: {instance!r} is not one of {schema['enum']}")
    if "minimum" in schema and isinstance(instance, (int, float)) and instance < schema["minimum"]:
        errors.append(f"{path}: below minimum {schema['minimum']}")
    return errors


def check_schema(instance: Any, name: str) -> list[str]:
    return validate(instance, {"$ref": f"#/components/schemas/{name}"})


def assert_conforms(instance: Any, name: str) -> None:
    errors = check_schema(instance, name)
    assert not errors, f"does not match openapi schema {name}:\n  " + "\n  ".join(errors[:12])
