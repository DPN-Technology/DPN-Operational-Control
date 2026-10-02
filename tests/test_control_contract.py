import json
from importlib import import_module
from pathlib import Path

import pytest


def control_contract_module():
    return import_module("app.control_contract")


def valid_document():
    return {
        "schema_version": "1.0",
        "product_id": "DPN-OPERATIONAL-CONTROL",
        "name": "DPN Operational Control",
        "repository": {
            "full_name": "DevelopPioneerNavigate/DPN-Operational-Control",
            "default_branch": "main",
        },
        "security": {
            "tier": "A",
            "required_gates": [
                "ci",
                "sast",
                "secret_scan",
                "dependencies",
                "workflow_security",
                "release_integrity",
                "sbom",
                "licenses",
            ],
        },
        "runtime": {
            "mode": "persistent-service",
            "integration_id": "DPN-OC",
            "version_source": "app.main.VERSION",
            "capabilities": ["health_check", "collect_diagnostics"],
            "telemetry": ["health", "version", "release"],
        },
        "release": {
            "artifact_types": ["source"],
            "requires_sbom": True,
            "requires_provenance": True,
        },
        "ownership": {
            "owner": "DPN Technology",
            "third_party_licenses": "THIRD_PARTY_LICENSES.md",
        },
    }


def test_valid_control_contract_loads(tmp_path: Path):
    module = control_contract_module()
    path = tmp_path / "operational-control.json"
    path.write_text(json.dumps(valid_document()), encoding="utf-8")

    contract = module.load_control_contract(path)

    assert contract.schema_version == "1.0"
    assert contract.product_id == "DPN-OPERATIONAL-CONTROL"
    assert contract.security.tier == "A"
    assert contract.runtime.integration_id == "DPN-OC"


@pytest.mark.parametrize(
    "field,value",
    [
        ("secret", "integration-secret"),
        ("token", "ghp_not-a-real-token"),
        ("password", "do-not-store-me"),
        ("private_key", "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"),
    ],
)
def test_contract_rejects_credential_fields(field: str, value: str):
    module = control_contract_module()
    document = valid_document()
    document["runtime"][field] = value

    errors = module.validate_control_contract_document(document)

    assert any("credential" in error.lower() or field in error.lower() for error in errors)


def test_contract_rejects_invalid_tier():
    module = control_contract_module()
    document = valid_document()
    document["security"]["tier"] = "PURPLE"

    errors = module.validate_control_contract_document(document)

    assert any("tier" in error.lower() for error in errors)


def test_contract_rejects_duplicate_capability():
    module = control_contract_module()
    document = valid_document()
    document["runtime"]["capabilities"] = ["health_check", "health_check"]

    errors = module.validate_control_contract_document(document)

    assert any("duplicate" in error.lower() for error in errors)


def test_contract_rejects_parent_path_escape():
    module = control_contract_module()
    document = valid_document()
    document["ownership"]["third_party_licenses"] = "../THIRD_PARTY_LICENSES.md"

    errors = module.validate_control_contract_document(document)

    assert any("path" in error.lower() or ".." in error for error in errors)


def test_validator_cli_runs_from_repository_root(tmp_path: Path):
    import subprocess
    import sys

    path = tmp_path / "operational-control.json"
    path.write_text(json.dumps(valid_document()), encoding="utf-8")
    result = subprocess.run(
        [sys.executable, "tools/validate_control_contract.py", str(path)],
        cwd=Path(__file__).resolve().parents[1],
        text=True,
        capture_output=True,
    )

    assert result.returncode == 0, result.stderr
    assert "DPN control contract OK" in result.stdout
