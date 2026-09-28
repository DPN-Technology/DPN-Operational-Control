from __future__ import annotations
import base64, hashlib, hmac, json, os, platform, re, secrets, socket, time, urllib.request, urllib.error, subprocess
from datetime import datetime, timezone
from pathlib import Path
import psutil

VERSION = "0.13.0"
BASE = Path(__file__).resolve().parent
DATA_DIR = Path(os.getenv("PROGRAMDATA", str(BASE))) / "DPN Technology" / "Operational Agent" if platform.system() == "Windows" else BASE
CONFIG_PATH = Path(os.getenv("DPN_AGENT_CONFIG", DATA_DIR / "agent_config.json"))
SAFE_COMMANDS = {"PING", "HEALTH_CHECK", "COLLECT_DIAGNOSTICS", "LIST_SERVICES"}
PRIVILEGED_SERVICE_COMMANDS = {"START_SERVICE", "STOP_SERVICE", "RESTART_SERVICE"}
CRITICAL_COMMANDS = {"REBOOT_HOST", "SHUTDOWN_HOST", "ISOLATE_HOST"}


def load_config():
    if not CONFIG_PATH.exists():
        raise SystemExit(f"Agent config missing: {CONFIG_PATH}")
    return json.loads(CONFIG_PATH.read_text(encoding="utf-8"))


def save_config(cfg):
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp = CONFIG_PATH.with_name(CONFIG_PATH.name + ".tmp")
    tmp.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    os.replace(tmp, CONFIG_PATH)


def primary_ip():
    try:
        s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.connect(("8.8.8.8",80)); ip=s.getsockname()[0]; s.close(); return ip
    except OSError: return "127.0.0.1"


last_net={"rx":0,"tx":0,"t":0.0}
def metrics(asset_id):
    now=time.time(); net=psutil.net_io_counters(); dt=max(.1,now-last_net["t"]) if last_net["t"] else 1
    rx=max(0,(net.bytes_recv-last_net["rx"])/dt) if last_net["t"] else 0; tx=max(0,(net.bytes_sent-last_net["tx"])/dt) if last_net["t"] else 0
    last_net.update(rx=net.bytes_recv,tx=net.bytes_sent,t=now)
    root=os.getenv("SystemDrive","C:")+"\\" if platform.system()=="Windows" else "/"
    try: disk=psutil.disk_usage(root).percent
    except Exception: disk=0
    return {"asset_id":asset_id,"hostname":socket.gethostname(),"asset_type":"WINDOWS_HOST" if platform.system()=="Windows" else "HOST","os_name":platform.system(),"os_version":platform.version(),"ip_address":primary_ip(),"status":"ONLINE","health":100,"cpu":psutil.cpu_percent(interval=None),"memory":psutil.virtual_memory().percent,"disk":disk,"network_rx_bps":rx,"network_tx_bps":tx,"uptime_seconds":int(now-psutil.boot_time()),"agent_version":VERSION,"metadata":{"platform":platform.platform(),"cpu_count":psutil.cpu_count(logical=True) or 0,"memory_total":psutil.virtual_memory().total}}


def request(cfg, method, path, body=None, agent_auth=True):
    data=json.dumps(body,separators=(",",":"),sort_keys=True).encode() if body is not None else None
    headers={"Content-Type":"application/json"}
    if agent_auth:
        key=cfg.get("agent_key")
        if not key:
            raise ValueError("Agent credential missing")
        headers["X-DPN-Agent-Key"]=key
        if cfg.get("agent_id"):
            headers["X-DPN-Agent-Id"]=cfg["agent_id"]
            headers["X-DPN-Nonce"]=secrets.token_urlsafe(18)
    req=urllib.request.Request(cfg["server"].rstrip("/")+path,data=data,method=method,headers=headers)
    with urllib.request.urlopen(req,timeout=10) as r: return json.loads(r.read().decode() or "{}")


def enroll_if_needed(cfg, asset_id):
    if cfg.get("agent_id") and cfg.get("agent_key"):
        return cfg
    token=cfg.get("enrollment_token")
    if not token:
        # Legacy shared key remains supported during migration when explicitly configured.
        if cfg.get("agent_key"):
            return cfg
        raise ValueError("No agent identity or enrollment token configured")
    result=request(cfg,"POST","/api/v1/agents/enroll",{"token":token,"asset_id":asset_id,"hostname":socket.gethostname()},agent_auth=False)
    cfg["agent_id"]=result["agent_id"]; cfg["agent_key"]=result["agent_key"]; cfg.pop("enrollment_token",None); save_config(cfg)
    print(f"[DPN Agent] enrolled {asset_id} as {cfg['agent_id']}")
    return cfg


def verify_command_signature(cfg, cmd):
    sig=cmd.get("signature") or ""
    if not sig:
        return cmd.get("action","").upper() in SAFE_COMMANDS and bool(cfg.get("allow_legacy_unsigned_safe_commands",False))
    canonical="|".join([str(cmd.get("command_id") or ""),str(cmd.get("asset_id") or ""),str(cmd.get("action") or ""),str(cmd.get("parameters_json") or "{}"),str(cmd.get("expires_at") or "")])
    expected=hmac.new(str(cfg["agent_key"]).encode(),canonical.encode(),hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig,expected)


def parse_params(cmd):
    raw=cmd.get("parameters_json") or "{}"
    if isinstance(raw,dict): return raw
    try: parsed=json.loads(raw)
    except (TypeError,ValueError): return None
    return parsed if isinstance(parsed,dict) else None


def windows_service_action(action, service_name):
    if platform.system() != "Windows": return {"error":"Windows service controls require Windows"}
    if not isinstance(service_name, str) or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_. -]{0,255}", service_name) or service_name != service_name.strip():
        return {"error":"invalid service_name parameter","action":action}
    if action not in PRIVILEGED_SERVICE_COMMANDS:
        return {"error":"unsupported service action","action":action}
    try:
        def wait_for(target):
            deadline = time.monotonic() + 30
            while True:
                status = psutil.win_service_get(service_name).status()
                if status == target: return status
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"service did not reach {target} (last status: {status})")
                time.sleep(.25)
        def control(verb):
            proc = subprocess.run(["sc.exe", verb, service_name], capture_output=True, text=True, timeout=15)
            if proc.returncode:
                raise RuntimeError((proc.stderr or proc.stdout or f"sc.exe {verb} failed").strip()[:500])
        initial = psutil.win_service_get(service_name).status()
        final = initial
        if action in {"STOP_SERVICE", "RESTART_SERVICE"} and initial != "stopped":
            control("stop"); final = wait_for("stopped")
        if action in {"START_SERVICE", "RESTART_SERVICE"}:
            if action == "RESTART_SERVICE" or initial != "running":
                control("start"); final = wait_for("running")
        return {"service":service_name,"action":action,"status":final}
    except Exception as exc: return {"error":str(exc),"service":service_name,"action":action}


def run_command(cfg, cmd, asset_id=None):
    action=cmd.get("action","").upper(); params=parse_params(cmd)
    if not verify_command_signature(cfg,cmd): return {"error":"command signature verification failed","action":action}
    if params is None: return {"error":"invalid command parameters","action":action}
    if not cmd.get("command_id"): return {"error":"command id required","action":action}
    if cmd.get("asset_id") != (asset_id or cfg.get("asset_id")): return {"error":"command targets wrong asset","action":action}
    if not cmd.get("expires_at"): return {"error":"command expiry required","action":action}
    try:
        exp=datetime.fromisoformat(str(cmd["expires_at"]).replace("Z","+00:00")); exp=exp if exp.tzinfo else exp.replace(tzinfo=timezone.utc)
        if exp <= datetime.now(timezone.utc): return {"error":"command expired","action":action}
    except Exception: return {"error":"invalid command expiry","action":action}
    if action=="PING": return {"hostname":socket.gethostname(),"reachable":True,"time":time.time()}
    if action=="HEALTH_CHECK": return {"cpu":psutil.cpu_percent(interval=.2),"memory":psutil.virtual_memory().percent,"disk":metrics("tmp")["disk"]}
    if action=="LIST_SERVICES":
        if platform.system()=="Windows":
            try:
                out=subprocess.run(["sc","query","state=","all"],capture_output=True,text=True,timeout=12).stdout
                names=[ln.split(":",1)[1].strip() for ln in out.splitlines() if ln.strip().startswith("SERVICE_NAME:")]
                return {"services":names[:250],"count":len(names)}
            except Exception as e: return {"error":str(e)}
        return {"services":[],"note":"Windows service enumeration only"}
    if action=="COLLECT_DIAGNOSTICS":
        vm=psutil.virtual_memory(); return {"platform":platform.platform(),"cpu_count":psutil.cpu_count(),"memory_total":vm.total,"memory_available":vm.available,"boot_time":psutil.boot_time(),"interfaces":list(psutil.net_if_addrs().keys())}
    if action in PRIVILEGED_SERVICE_COMMANDS:
        if not cfg.get("allow_privileged_commands",False): return {"error":"privileged command execution disabled by agent policy","action":action}
        return windows_service_action(action,str(params.get("service_name") or ""))
    if action in CRITICAL_COMMANDS:
        if not cfg.get("allow_critical_commands",False): return {"error":"critical command execution disabled by agent policy","action":action}
        if action=="REBOOT_HOST" and platform.system()=="Windows":
            try:
                subprocess.Popen(["shutdown","/r","/t","30","/c","DPN Operational Control authorized reboot"])
            except OSError as exc:
                return {"error":str(exc),"action":action}
            return {"status":"reboot scheduled","delay_seconds":30}
        if action=="SHUTDOWN_HOST" and platform.system()=="Windows":
            try:
                subprocess.Popen(["shutdown","/s","/t","30","/c","DPN Operational Control authorized shutdown"])
            except OSError as exc:
                return {"error":str(exc),"action":action}
            return {"status":"shutdown scheduled","delay_seconds":30}
        return {"error":"critical action not implemented on this agent build","action":action}
    return {"error":"unsupported command","action":action}


def _read_completions(path):
    if not path.exists(): return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict): raise ValueError("Agent completion journal is invalid")
    return data


def _write_completions(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    if not data:
        path.unlink(missing_ok=True)
        return
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, sort_keys=True), encoding="utf-8")
    os.replace(tmp, path)


def flush_completions(cfg, journal_path, *, continue_on_error=False, only=None):
    journal = _read_completions(journal_path)
    for command_id, payload in list(journal.items()):
        if only is not None and command_id != only: continue
        try:
            request(cfg, "POST", f"/api/v1/agents/commands/{command_id}/complete", payload)
        except (urllib.error.URLError, OSError, ValueError) as exc:
            if not continue_on_error: raise
            print(f"[DPN Agent] completion {command_id} awaiting retry: {exc}")
            continue
        del journal[command_id]
        _write_completions(journal_path, journal)


def complete_command(cfg, cmd, asset_id, journal_path):
    command_id = str(cmd.get("command_id") or "")
    if not command_id or "/" in command_id or "?" in command_id or "#" in command_id:
        raise ValueError("Invalid command id")
    journal = _read_completions(journal_path)
    if command_id not in journal:
        result = run_command(cfg, cmd, asset_id)
        journal[command_id] = {"status": "FAILED" if result.get("error") else "COMPLETED", "result": result}
        _write_completions(journal_path, journal)
    flush_completions(cfg, journal_path, only=command_id)


def discover_services():
    if platform.system() != "Windows": return []
    items=[]
    try:
        for svc in psutil.win_service_iter():
            info=svc.as_dict(); items.append({"name":info.get("name") or "","display_name":info.get("display_name") or "","status":(info.get("status") or "UNKNOWN").upper(),"start_type":info.get("start_type") or "","pid":int(info.get("pid") or 0)})
    except Exception as e: print(f"[DPN Agent] service discovery failed: {e}")
    return items


def collect_windows_events(minutes=3,max_events=40):
    if platform.system() != "Windows": return []
    ps="$start=(Get-Date).AddMinutes(-%d); Get-WinEvent -FilterHashtable @{LogName='System','Application'; StartTime=$start; Level=1,2,3} -MaxEvents %d -ErrorAction SilentlyContinue | Select-Object RecordId,LogName,ProviderName,Id,LevelDisplayName,TimeCreated,Message | ConvertTo-Json -Compress"%(int(minutes),int(max_events))
    try:
        proc=subprocess.run(["powershell","-NoProfile","-NonInteractive","-Command",ps],capture_output=True,text=True,timeout=15); raw=(proc.stdout or "").strip()
        if not raw:return []
        data=json.loads(raw); data=[data] if isinstance(data,dict) else data; out=[]
        for e in data:
            occurred=str(e.get("TimeCreated") or ""); rid=e.get("RecordId") or 0; provider=e.get("ProviderName") or ""; log=e.get("LogName") or "System"
            out.append({"event_key":f"{socket.gethostname()}:{log}:{provider}:{rid}","channel":log,"provider":provider,"event_id":int(e.get("Id") or 0),"level":str(e.get("LevelDisplayName") or "INFORMATION").upper(),"message":str(e.get("Message") or "")[:4000],"occurred_at":occurred or time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime())})
        return out
    except Exception as e: print(f"[DPN Agent] Windows event collection failed: {e}"); return []


def run(stop_event=None):
    cfg=load_config(); asset_id=cfg.get("asset_id") or f"DPN-{socket.gethostname().upper()}"
    if asset_id == "DPN-CONTROL-SERVER": raise ValueError("Reserved control-server asset id cannot be used by an endpoint agent")
    journal_path = CONFIG_PATH.with_name("pending_completions.json")
    interval=max(3,int(cfg.get("interval_seconds",10))); discovery_interval=max(30,int(cfg.get("discovery_interval_seconds",60))); event_interval=max(30,int(cfg.get("event_interval_seconds",60))); next_discovery=0.0; next_events=0.0
    while True:
        now=time.time()
        try:
            cfg=enroll_if_needed(cfg,asset_id)
            flush_completions(cfg,journal_path,continue_on_error=True)
            request(cfg,"POST","/api/v1/agents/telemetry",metrics(asset_id))
            if cfg.get("service_discovery_enabled",True) and now>=next_discovery:
                request(cfg,"POST","/api/v1/agents/discovery",{"asset_id":asset_id,"services":discover_services()}); next_discovery=now+discovery_interval
            if cfg.get("event_log_enabled",True) and now>=next_events:
                events=collect_windows_events(cfg.get("event_lookback_minutes",3),cfg.get("event_max_records",40))
                if events: request(cfg,"POST","/api/v1/agents/events",{"asset_id":asset_id,"events":events})
                next_events=now+event_interval
            commands=request(cfg,"GET",f"/api/v1/agents/{asset_id}/commands")
            for cmd in commands:
                complete_command(cfg,cmd,asset_id,journal_path)
        except (urllib.error.URLError,urllib.error.HTTPError,TimeoutError,OSError,ValueError,json.JSONDecodeError) as e: print(f"[DPN Agent] control server unavailable: {e}")
        if stop_event is not None:
            if stop_event.wait(interval): break
        else: time.sleep(interval)


def main(): run()
if __name__=="__main__": main()
