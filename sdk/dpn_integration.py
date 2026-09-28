from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
import urllib.request
from typing import Any


class DPNIntegrationClient:
    """Standard-library client for the signed DPN Operational Control bus."""

    def __init__(self, server: str, integration_id: str, secret: str, timeout: int = 10):
        self.server = server.rstrip('/')
        self.integration_id = integration_id
        self.secret = secret
        self.timeout = timeout

    def _signed_headers(self, body: bytes, operation: str = "events") -> dict[str, str]:
        timestamp = str(time.time())
        nonce = secrets.token_urlsafe(18)
        body_hash = hashlib.sha256(body).hexdigest()
        canonical = f"{self.integration_id}|{timestamp}|{nonce}|{body_hash}" if operation == "events" else f"{self.integration_id}|{timestamp}|{nonce}|{operation}|{body_hash}"
        signature = hmac.new(self.secret.encode(), canonical.encode(), hashlib.sha256).hexdigest()
        return {
            "Content-Type": "application/json",
            "X-DPN-Integration-ID": self.integration_id,
            "X-DPN-Timestamp": timestamp,
            "X-DPN-Nonce": nonce,
            "X-DPN-Signature": signature,
        }

    def _post(self, path: str, payload: dict[str, Any], operation: str) -> dict[str, Any]:
        body = json.dumps(payload, separators=(',', ':')).encode()
        req = urllib.request.Request(self.server + path, data=body, headers=self._signed_headers(body, operation), method="POST")
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode())

    def event(self, event_type: str, topic: str, payload: dict[str, Any] | None = None, severity: str = "INFO", latency_ms: int = 0, health: int | None = None, status: str | None = None, version: str | None = None) -> dict[str, Any]:
        return self._post("/api/v1/integration-bus/events", {
            "event_type": event_type,
            "topic": topic,
            "payload": payload or {},
            "severity": severity,
            "latency_ms": latency_ms,
            "health": health,
            "status": status,
            "version": version,
        }, "events")

    def heartbeat(self, health: int = 100, version: str | None = None, details: dict[str, Any] | None = None) -> dict[str, Any]:
        return self.event("HEARTBEAT", "integration.heartbeat", {"telemetry": details or {}}, health=health, status="ONLINE", version=version)

    def inbox(self, limit: int = 100) -> dict[str, Any]:
        """Claim pending destination deliveries using the inbox signature domain."""
        return self._post("/api/v1/integration-bus/inbox", {"limit": max(1, min(int(limit), 500))}, "inbox")

    def acknowledge(self, delivery_id: str) -> dict[str, Any]:
        """Consume one destination-bound delivery; repeated calls are idempotent."""
        return self._post("/api/v1/integration-bus/ack", {"delivery_id": delivery_id}, "ack")
