"""Standalone Python driver for the NetHat HTTP/SSE Platform API.

Works inside the Alpine Linux Terminal and from any external Python script.
"""

import json
import os
import urllib.request

BASE = os.environ.get("NETHAT_API", "http://127.0.0.1:8080").rstrip("/")


def _req(method, path, body=None, base_url=None):
    url = (base_url or BASE).rstrip("/") + path
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


# Capture & Analytics
def status(base_url=None): return _req("GET", "/api/status", base_url=base_url)
def stats(base_url=None): return _req("GET", "/api/stats", base_url=base_url)
def interfaces(base_url=None): return _req("GET", "/api/interfaces", base_url=base_url)
def presets(base_url=None): return _req("GET", "/api/filters/presets", base_url=base_url)
def packets(since=0, limit=100, base_url=None): return _req("GET", f"/api/packets?since={since}&limit={limit}", base_url=base_url)
def start_capture(source, mode="live", bpf="", base_url=None): return _req("POST", "/api/capture/start", {"source": source, "mode": mode, "filter": bpf}, base_url=base_url)
def stop_capture(base_url=None): return _req("POST", "/api/capture/stop", {}, base_url=base_url)
def apply_filter(bpf, base_url=None): return _req("POST", "/api/capture/filter", {"filter": bpf}, base_url=base_url)
def clear_packets(base_url=None): return _req("POST", "/api/capture/clear", {}, base_url=base_url)

# Rules & .bedins Schemas
def bedins(base_url=None): return _req("GET", "/api/bedins", base_url=base_url)
def inject_schemas(base_url=None): return _req("GET", "/api/inject/schemas", base_url=base_url)
def inject_schema(bedcode_id, base_url=None): return _req("GET", f"/api/inject/schema?id={bedcode_id}", base_url=base_url)

# Packet Synthesis & Injection
def inject_build(bedcode_id, fields, base_url=None):
    return _req("POST", "/api/inject/build", {
        "bedcode_id": int(bedcode_id),
        "fields": [{"key": k, "value": str(v)} for k, v in fields.items()],
    }, base_url=base_url)


def inject_send(iface, bedcode_id=0, fields=None, hex_str="", base_url=None):
    return _req("POST", "/api/inject/send", {
        "iface": iface,
        "bedcode_id": int(bedcode_id),
        "fields": [{"key": k, "value": str(v)} for k, v in (fields or {}).items()],
        "hex": hex_str,
    }, base_url=base_url)


def inject_jobs(base_url=None): return _req("GET", "/api/inject/jobs", base_url=base_url)

# Embedded Bedpy Scripting
def bedpy_instances(base_url=None): return _req("GET", "/api/python/instances", base_url=base_url)
def bedpy_exec(inst_id, code, base_url=None): return _req("POST", "/api/python/exec", {"id": inst_id, "input": code}, base_url=base_url)
