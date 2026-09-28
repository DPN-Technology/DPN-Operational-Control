import { createHash, createHmac, randomBytes } from "node:crypto";

export type DPNIntegrationEvent = {
  event_type: string;
  severity?: string;
  topic?: string;
  latency_ms?: number;
  payload?: Record<string, unknown>;
  health?: number | null;
  status?: string | null;
  version?: string | null;
};

export type DPNIntegrationDelivery = {
  delivery_id: string;
  route_id: string;
  event_id: string;
  from_integration: string;
  to_integration: string;
  event_type: string;
  severity: string;
  topic: string;
  latency_ms: number;
  payload: Record<string, unknown>;
  created_at: string;
  status: string;
};

export class DPNIntegrationClient {
  constructor(public server: string, public integrationId: string, private secret: string) {
    this.server = server.replace(/\/$/, "");
  }

  private signedHeaders(body: string, operation: "events" | "inbox" | "ack") {
    const timestamp = String(Date.now() / 1000);
    const nonce = randomBytes(18).toString("base64url");
    const bodyHash = createHash("sha256").update(body).digest("hex");
    const canonical = operation === "events"
      ? `${this.integrationId}|${timestamp}|${nonce}|${bodyHash}`
      : `${this.integrationId}|${timestamp}|${nonce}|${operation}|${bodyHash}`;
    const signature = createHmac("sha256", this.secret).update(canonical).digest("hex");
    return {"Content-Type":"application/json","X-DPN-Integration-ID":this.integrationId,"X-DPN-Timestamp":timestamp,"X-DPN-Nonce":nonce,"X-DPN-Signature":signature};
  }

  private async post<T>(path: string, payload: Record<string, unknown>, operation: "events" | "inbox" | "ack"): Promise<T> {
    const body = JSON.stringify(payload);
    const response = await fetch(`${this.server}${path}`, {method:"POST", body, headers:this.signedHeaders(body, operation)});
    if(!response.ok) throw new Error(`DPN Integration Bus rejected request: ${response.status} ${await response.text()}`);
    return response.json() as Promise<T>;
  }

  event(event: DPNIntegrationEvent) {
    return this.post<{status:string;event_id:string}>("/api/v1/integration-bus/events", {severity:"INFO",topic:"general",latency_ms:0,payload:{},...event}, "events");
  }

  heartbeat(health=100, version?:string, payload:Record<string,unknown>={}) {
    return this.event({event_type:"HEARTBEAT",topic:"integration.heartbeat",health,status:"ONLINE",version,payload:{telemetry:payload}});
  }

  inbox(limit=100) {
    return this.post<{integration_id:string;deliveries:DPNIntegrationDelivery[]}>("/api/v1/integration-bus/inbox", {limit:Math.max(1, Math.min(500, Math.trunc(limit)))}, "inbox");
  }

  acknowledge(deliveryId:string) {
    return this.post<{status:string;delivery_id:string;idempotent:boolean}>("/api/v1/integration-bus/ack", {delivery_id:deliveryId}, "ack");
  }
}
