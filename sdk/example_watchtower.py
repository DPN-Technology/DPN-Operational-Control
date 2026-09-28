from dpn_integration import DPNIntegrationClient

client = DPNIntegrationClient("http://127.0.0.1:8844", "INT-WATCHTOWER", "PASTE_SECRET_HERE")
client.heartbeat(health=100, version="2.2.0")
client.event("ANOMALY_DETECTED", "operations.alerts", {"message":"Example anomaly","confidence":0.94}, severity="WARNING", latency_ms=14)
