from __future__ import annotations

import json
import re
from pathlib import Path, PurePosixPath
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

SCHEMA_VERSION = "1.0"
ALLOWED_CAPABILITIES = frozenset(
    {
        "health_check",
        "collect_diagnostics",
        "repository_security_rescan",
        "ci_validation",
        "prepare_release",
        "deploy_approved_release",
        "rollback_approved_release",
        "restart_service",
        "maintenance_mode",
        "rotate_integration_credential",
        "isolate_service",
    }
)
_SENSITIVE_KEY_PARTS = (
    "secret",
    "token",
    "password",
    "private_key",
    "privatekey",
    "api_key",
    "apikey",
    "client_secret",
)
_PRIVATE_KEY_MARKERS = (
    "-----BEGIN PRIVATE KEY-----",
    "-----BEGIN RSA PRIVATE KEY-----",
    "-----BEGIN EC PRIVATE KEY-----",
)
_REPOSITORY_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ControlContractRepository(StrictModel):
    full_name: str
    default_branch: str = "main"

    @field_validator("full_name")
    @classmethod
    def validate_full_name(cls, value: str) -> str:
        if not _REPOSITORY_RE.fullmatch(value):
            raise ValueError("repository full_name must use owner/name format")
        return value


class ControlContractSecurity(StrictModel):
    tier: Literal["A", "B", "C"]
    required_gates: list[str] = Field(default_factory=list)


class ControlContractRuntime(StrictModel):
    mode: Literal[
        "persistent-service",
        "deployment-observed",
        "release-observed",
        "repository-library",
        "agent-managed",
        "serverless",
    ]
    integration_id: str | None = None
    version_source: str | None = None
    capabilities: list[str] = Field(default_factory=list)
    telemetry: list[str] = Field(default_factory=list)

    @field_validator("capabilities")
    @classmethod
    def validate_capabilities(cls, values: list[str]) -> list[str]:
        if len(values) != len(set(values)):
            raise ValueError("duplicate runtime capability")
        unknown = sorted(set(values) - ALLOWED_CAPABILITIES)
        if unknown:
            raise ValueError(f"unsupported runtime capability: {', '.join(unknown)}")
        return values


class ControlContractRelease(StrictModel):
    artifact_types: list[str] = Field(default_factory=list)
    requires_sbom: bool = False
    requires_provenance: bool = False


class ControlContractOwnership(StrictModel):
    owner: str
    third_party_licenses: str | None = None

    @field_validator("third_party_licenses")
    @classmethod
    def validate_license_path(cls, value: str | None) -> str | None:
        if value is None:
            return None
        path = PurePosixPath(value)
        if path.is_absolute() or ".." in path.parts:
            raise ValueError("license path must stay inside the repository")
        return value


class ControlContract(StrictModel):
    schema_version: Literal["1.0"]
    product_id: str
    name: str
    repository: ControlContractRepository
    security: ControlContractSecurity
    runtime: ControlContractRuntime
    release: ControlContractRelease
    ownership: ControlContractOwnership


def _walk_for_credentials(value: Any, path: str = "$") -> list[str]:
    errors: list[str] = []
    if isinstance(value, dict):
        for key, child in value.items():
            key_l = str(key).lower()
            if any(part in key_l for part in _SENSITIVE_KEY_PARTS):
                errors.append(f"credential-like field is forbidden at {path}.{key}")
            errors.extend(_walk_for_credentials(child, f"{path}.{key}"))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            errors.extend(_walk_for_credentials(child, f"{path}[{index}]"))
    elif isinstance(value, str):
        if any(marker in value for marker in _PRIVATE_KEY_MARKERS):
            errors.append(f"private credential material is forbidden at {path}")
    return errors


def validate_control_contract_document(document: dict[str, Any]) -> list[str]:
    if not isinstance(document, dict):
        return ["control contract must be a JSON object"]
    errors = _walk_for_credentials(document)
    try:
        ControlContract.model_validate(document)
    except ValidationError as exc:
        for item in exc.errors(include_url=False):
            loc = ".".join(str(part) for part in item.get("loc", ())) or "$"
            errors.append(f"{loc}: {item.get('msg', 'invalid value')}")
    return errors


def load_control_contract(path: Path) -> ControlContract:
    document = json.loads(path.read_text(encoding="utf-8"))
    errors = validate_control_contract_document(document)
    if errors:
        raise ValueError("invalid DPN control contract: " + "; ".join(errors))
    return ControlContract.model_validate(document)
