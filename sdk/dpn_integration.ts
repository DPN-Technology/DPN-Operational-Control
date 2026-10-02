import { createHash, createHmac, randomBytes } from "node:crypto";

export type DPNReleaseIdentity = {
  commit_sha?: string;
  release_id?: string;
  artifact_digest?: string;
  build_id?: string;
};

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

function validateReleaseIdentity(release?: DPNReleaseIdentity): DPNReleaseIdentity | undefined {
  if(!release) return undefined;
  const allowed = new Set(["commit_sha","release_id","artifact_digest","build_id"]);
  for(const key of Object.keys(release)) {
    if(!allowed.has(key)) throw new Error(`Unsupported release identity field: ${key}`);
  }
  if(release.commit_sha && !/^[0-9a-fA-F]{40}$/.test(release.commit_sha)) throw new Error("commit_sha must be a 40-character hexadecimal Git commit SHA");
  if(release.artifact_digest && !/^sha256:[0-9a-fA-F]{64}$/.test(release.artifact_digest)) throw new Error("artifact_digest must be sha256:<64 hexadecimal characters>");
  for(const value of [release.release_id, release.build_id]) {
    if(value && (value.length > 200 || /[\r\n\0]/.test(value))) throw new Error("release identity contains invalid characters or is too long");
  }
  return {...release};
}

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

  heartbeat(health=100, version?:string, payload:Record<string,unknown>={}, release?: DPNReleaseIdentity) {
    const releaseIdentity = validateReleaseIdentity(release);
    return this.event({event_type:"HEARTBEAT",topic:"integration.heartbeat",health,status:"ONLINE",version,payload:{telemetry:payload,...(releaseIdentity?{release:releaseIdentity}:{})}});
  }

  inbox(limit=100) {
    return this.post<{integration_id:string;deliveries:DPNIntegrationDelivery[]}>("/api/v1/integration-bus/inbox", {limit:Math.max(1, Math.min(500, Math.trunc(limit)))}, "inbox");
  }

  acknowledge(deliveryId:string) {
    return this.post<{status:string;delivery_id:string;idempotent:boolean}>("/api/v1/integration-bus/ack", {delivery_id:deliveryId}, "ack");
  }
}
