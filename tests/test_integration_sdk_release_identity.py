from pathlib import Path

import pytest

from sdk.dpn_integration import DPNIntegrationClient


class CapturingClient(DPNIntegrationClient):
    def __init__(self):
        super().__init__("http://127.0.0.1:8844", "INT-TEST", "test-secret")
        self.calls = []

    def _post(self, path, payload, operation):
        self.calls.append((path, payload, operation))
        return {"status": "accepted"}


def test_python_heartbeat_includes_optional_release_identity():
    client = CapturingClient()
    release = {
        "commit_sha": "a" * 40,
        "release_id": "v1.2.3",
        "artifact_digest": "sha256:" + "b" * 64,
        "build_id": "build-123",
    }

    client.heartbeat(health=97, version="1.2.3", details={"queue_depth": 2}, release=release)

    path, payload, operation = client.calls[0]
    assert path == "/api/v1/integration-bus/events"
    assert operation == "events"
    assert payload["payload"] == {"telemetry": {"queue_depth": 2}, "release": release}


def test_python_heartbeat_without_release_keeps_legacy_payload_shape():
    client = CapturingClient()

    client.heartbeat(health=100, version="1.0.0", details={"cpu": 10})

    assert client.calls[0][1]["payload"] == {"telemetry": {"cpu": 10}}


@pytest.mark.parametrize(
    "release",
    [
        {"commit_sha": "not-a-sha"},
        {"artifact_digest": "sha256:short"},
        {"commit_sha": "a" * 40, "secret": "must-not-be-sent"},
    ],
)
def test_python_heartbeat_rejects_malformed_release_before_network(release):
    client = CapturingClient()

    with pytest.raises(ValueError):
        client.heartbeat(release=release)

    assert client.calls == []


def test_typescript_sdk_declares_release_identity_without_changing_event_signature_contract():
    source = Path("sdk/dpn_integration.ts").read_text(encoding="utf-8")

    assert "export type DPNReleaseIdentity" in source
    assert "release?: DPNReleaseIdentity" in source
    assert "commit_sha" in source
    assert "artifact_digest" in source
    assert "payload:{telemetry:payload" in source.replace(" ", "")
