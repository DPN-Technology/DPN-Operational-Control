import hashlib
import hmac
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from agent import dpn_agent as agent


def signed_command(key="test-key", **overrides):
    cmd = {"command_id": "CMD-1", "asset_id": "HOST-1", "action": "PING",
           "parameters_json": "{}", "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()}
    cmd.update(overrides)
    canonical = "|".join(str(cmd[k]) for k in ("command_id", "asset_id", "action", "parameters_json", "expires_at"))
    cmd["signature"] = hmac.new(key.encode(), canonical.encode(), hashlib.sha256).hexdigest()
    return cmd


@pytest.mark.parametrize("updates,error", [
    ({"asset_id": "OTHER-HOST"}, "wrong asset"),
    ({"expires_at": ""}, "expiry"),
    ({"command_id": ""}, "command id"),
])
def test_signed_command_requires_target_expiry_and_id(updates, error):
    result = agent.run_command({"agent_key": "test-key", "asset_id": "HOST-1"}, signed_command(**updates), asset_id="HOST-1")
    assert error in result["error"]


def test_non_object_signed_parameters_fail_without_service_execution(monkeypatch):
    monkeypatch.setattr(agent, "windows_service_action", lambda *args: pytest.fail("must not execute malformed command"))
    cmd = signed_command(action="STOP_SERVICE", parameters_json="[]")
    result = agent.run_command({"agent_key": "test-key", "asset_id": "HOST-1", "allow_privileged_commands": True}, cmd, asset_id="HOST-1")
    assert "parameters" in result["error"]


def test_critical_spawn_error_becomes_failed_result(monkeypatch):
    monkeypatch.setattr(agent.platform, "system", lambda: "Windows")
    monkeypatch.setattr(agent.subprocess, "Popen", lambda *args, **kwargs: (_ for _ in ()).throw(OSError("denied")))
    result = agent.run_command({"agent_key": "test-key", "asset_id": "HOST-1", "allow_critical_commands": True},
                               signed_command(action="REBOOT_HOST"), asset_id="HOST-1")
    assert result["error"] == "denied"


def test_windows_service_controls_wait_for_actual_state(monkeypatch):
    statuses = iter(["stopped", "start_pending", "running"])
    calls = []
    class Service:
        def status(self):
            return next(statuses)
    monkeypatch.setattr(agent.platform, "system", lambda: "Windows")
    monkeypatch.setattr(agent.psutil, "win_service_get", lambda name: Service(), raising=False)
    monkeypatch.setattr(agent.subprocess, "run", lambda args, **kw: (calls.append((args, kw)) or SimpleNamespace(returncode=0, stdout="", stderr="")))
    monkeypatch.setattr(agent.time, "sleep", lambda _: None)
    result = agent.windows_service_action("START_SERVICE", "Spooler")
    assert result["status"] == "running"
    assert calls[0][0] == ["sc.exe", "start", "Spooler"]


def test_windows_service_rejects_invalid_name_without_side_effects(monkeypatch):
    monkeypatch.setattr(agent.platform, "system", lambda: "Windows")
    monkeypatch.setattr(agent.subprocess, "run", lambda *a, **kw: pytest.fail("service control must not run"))
    assert "error" in agent.windows_service_action("STOP_SERVICE", r"\\otherhost\service")


def test_command_completion_survives_lost_response_and_is_not_reexecuted(tmp_path, monkeypatch):
    journal = tmp_path / "pending.json"
    command = signed_command(action="START_SERVICE", parameters_json='{"service_name":"Spooler"}')
    cfg = {"agent_key": "test-key", "asset_id": "HOST-1", "allow_privileged_commands": True}
    executed = []
    posted = []
    monkeypatch.setattr(agent, "windows_service_action", lambda action, name: (executed.append(name) or {"status": "running"}))
    def failed_post(config, method, path, body=None, agent_auth=True):
        posted.append(body)
        raise OSError("lost completion response")
    monkeypatch.setattr(agent, "request", failed_post)
    with pytest.raises(OSError):
        agent.complete_command(cfg, command, "HOST-1", journal)
    assert json.loads(journal.read_text())["CMD-1"]["status"] == "COMPLETED"
    assert executed == ["Spooler"]
    monkeypatch.setattr(agent, "request", lambda config, method, path, body=None, agent_auth=True: posted.append(body) or {})
    agent.complete_command(cfg, command, "HOST-1", journal)
    assert executed == ["Spooler"]
    assert not journal.exists()


def test_pending_completion_retries_without_polling_command(tmp_path, monkeypatch):
    journal = tmp_path / "pending.json"
    journal.write_text(json.dumps({"CMD-1": {"status": "COMPLETED", "result": {"status": "running"}}}))
    posted = []
    monkeypatch.setattr(agent, "request", lambda config, method, path, body=None, agent_auth=True: posted.append((path, body)) or {})
    agent.flush_completions({"agent_key": "test-key"}, journal)
    assert posted == [("/api/v1/agents/commands/CMD-1/complete", {"status": "COMPLETED", "result": {"status": "running"}})]
    assert not journal.exists()


def test_failed_prior_completion_does_not_block_later_result(tmp_path, monkeypatch):
    journal = tmp_path / "pending.json"
    journal.write_text(json.dumps({"CMD-1": {"status": "COMPLETED", "result": {}}, "CMD-2": {"status": "FAILED", "result": {"error": "bad"}}}))
    posted = []
    def post(config, method, path, body=None, agent_auth=True):
        posted.append(path)
        if "CMD-1" in path:
            raise OSError("server unavailable for first completion")
        return {}
    monkeypatch.setattr(agent, "request", post)
    agent.flush_completions({"agent_key": "test-key"}, journal, continue_on_error=True)
    assert posted == ["/api/v1/agents/commands/CMD-1/complete", "/api/v1/agents/commands/CMD-2/complete"]
    assert list(json.loads(journal.read_text())) == ["CMD-1"]


def test_desktop_client_uses_loopback_for_wildcard_bind(monkeypatch):
    import sys
    monkeypatch.setitem(sys.modules, "webview", SimpleNamespace())
    import desktop
    monkeypatch.setattr(desktop, "HOST", "0.0.0.0")
    assert desktop._health_url() == "http://127.0.0.1:8844/api/v1/health"


def test_desktop_uses_persisted_server_bind_config(tmp_path, monkeypatch):
    import desktop
    (tmp_path / "control_config.json").write_text('{"bind_host":"0.0.0.0","bind_port":9123}')
    monkeypatch.setenv("DPN_OC_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("DPN_OC_HOST", raising=False)
    monkeypatch.delenv("DPN_OC_PORT", raising=False)
    assert desktop.bind_address() == ("0.0.0.0", 9123)
