"""ieso control plane: incident index (FR-17) and sanitized bundle store in S3-compatible storage (FR-4/FR-9).

Sits behind the nginx mTLS ingress, which verifies the endpoint certificate and forwards its CN/O as
X-Client-CN / X-Client-Org. Identity always comes from the certificate, never from the payload (DESIGN.md §11).
Delivery from the sensor is at-least-once; the index dedupes by CloudEvent id (FR-8).
FR-18: detections carry pseudonymous user/group refs (tenant-keyed HMACs). Only this service holds the key and the
directory, resolves the refs, and writes the resolved detection lines Grafana shows. Identity never enters the fleet
view or anything the investigator (and so the LLM) reads.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import hmac
import io
import json
import os
import re
import sqlite3
import threading
import time
import urllib.request
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Optional, Protocol

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response

INCIDENT_TYPES = {
    "com.ieso.ProcessHangDetected": "hang",
    "com.ieso.ProcessCrashDetected": "crash",
    "com.ieso.ResourceAnomalyDetected": "resource",
    "com.ieso.UserVisibleErrorObserved": "user_visible_error",
    "com.ieso.IncidentBundleReady": "bundle",
    "com.ieso.ProbeResultReady": "probe_result",
    "com.ieso.FileAccessObserved": "file_access",  # FR-19: a process touched a watched file
    "com.ieso.BehaviorObserved": "behavior",       # FR-20: the app reported a device behavior (robot turn)
    "com.ieso.PowerAnomalyDetected": "power",      # all-process mode: sustained CPU / energy per process
    "com.ieso.AiWorkloadStarted": "ai_workload",   # FR-24: a process was classified as AI
    "com.ieso.AiToolUsed": "ai_tool",              # FR-24: an AI workload ran a program it had not used before
    "com.ieso.AiInferenceObserved": "ai_inference",  # FR-24: an AI workload ran an inference (remote or local)
}
AI_KINDS = {"ai_workload", "ai_tool", "ai_inference"}
# FR-25: prompts and replies of AI workloads (sensor --ai-inference-text, tenant opt-in). Kept in their own table, never
# in events: the fleet view, the investigator and the LLM never see them, and they are not Detections rows.
AI_TEXT_TYPE = "com.ieso.AiInferenceText"
AI_TEXT_RETENTION_MS = 7 * 24 * 3600 * 1000
AI_TEXT_MAX_ROWS = 500
AI_TEXT_PREVIEW = 160


# Detections shown in Grafana with the user and group (FR-18); bundles and probe results are not detections.
DETECTION_KINDS = {"hang", "crash", "resource", "user_visible_error", "file_access", "behavior", "power"} | AI_KINDS
IDENTITY_FIELDS = ("user_ref", "group_refs")
# Well-known macOS groups, pre-resolved for every tenant so local memberships show by name without an import.
WELL_KNOWN_GROUPS = ["staff", "admin", "everyone", "localaccounts", "wheel", "_developer", "_lpadmin", "_lpoperator",
                     "_appserverusr", "_appserveradm", "_analyticsusers", "com.apple.access_ssh",
                     "com.apple.access_screensharing", "com.apple.sharepoint.group.1", "access_bpf"]
REF_CHARS = 32
GROUPS_SHOWN = 4  # Grafana shows the primary group and the meaningful ones; the full list stays in groups_all


def short_groups(groups: list[str]) -> str:
    """Display form: primary group first, then non-system groups (macOS service groups `_x` and `com.apple.*` are
    skipped), at most GROUPS_SHOWN, then '+N more'."""
    if not groups:
        return ""
    shown = [groups[0]] + [g for g in groups[1:] if not g.startswith("_") and not g.startswith("com.apple.")
                           and g not in ("everyone", "localaccounts")]
    extra = len(groups) - len(shown[:GROUPS_SHOWN])
    return ", ".join(shown[:GROUPS_SHOWN]) + (f" +{extra} more" if extra > 0 else "")


def identity_ref(key: bytes, tenant: str, label: str, value: str) -> str:
    """Same as the sensor's user_ref()/group_ref(): HMAC-SHA256(key, tenant|label|value), 32 hex chars."""
    if label == "user":
        value = value.lower()
    return hmac.new(key, f"{tenant}|{label}|{value}".encode(), hashlib.sha256).hexdigest()[:REF_CHARS]


def load_identity_keys(path: str) -> dict[str, bytes]:
    """Reads an identity key file (tenant= / key=<hex>) into {tenant: key}; empty when absent or malformed."""
    if not path or not os.path.exists(path):
        return {}
    fields: dict[str, str] = {}
    for line in open(path, encoding="utf-8").read().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            fields[k.strip()] = v.strip()
    try:
        return {fields["tenant"]: bytes.fromhex(fields["key"])} if fields.get("tenant") and fields.get("key") else {}
    except ValueError:
        return {}


def _event_ns(iso: str) -> int:
    """Event time in ns (the marker sits where the detection happened, even if it was delivered late)."""
    try:
        return int(datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp() * 1e9)
    except ValueError:
        return time.time_ns()


NETWORK_WORDS = re.compile(r"reach server|network|certificate|tls|ssl|connection|offline|timed out", re.IGNORECASE)
PERMISSION_WORDS = re.compile(r"permission|denied|not permitted", re.IGNORECASE)


def detection_category(kind: str, data: dict) -> str:
    """Marker category (and color) in Grafana: crash, hang, resource, network, permission or error."""
    if kind == "file_access":
        return "file"
    if kind == "behavior":
        return "behavior"
    if kind == "power":
        return "power"
    if kind in AI_KINDS:
        return "ai"
    if kind != "user_visible_error":
        return kind
    text = f"{data.get('window_title', '')} {data.get('dialog_text', '')}"
    if PERMISSION_WORDS.search(text):
        return "permission"
    return "network" if NETWORK_WORDS.search(text) else "error"


def detection_summary(kind: str, data: dict) -> str:
    """One-line description of a detection, as the Grafana markers show it."""
    text = _summary(kind, data)
    proc = data.get("process") or ""
    if data.get("scope") == "system" and proc and kind != "power" and kind not in AI_KINDS \
            and not text.startswith(proc):
        text = f"{proc}: {text}"  # all-process mode: say which process
    return text


def _ai_summary(kind: str, data: dict) -> str:
    """FR-24 lines: "Claude Code started (agent; signing:...)", "... used a new tool: git (cli)", inferences."""
    if kind == "ai_workload":
        return f"{data.get('product') or data.get('process') or 'AI workload'} started " \
               f"({data.get('category', 'ai')}; {data.get('reasons') or 'no evidence recorded'})"
    who = data.get("workload") or data.get("process") or "AI workload"
    if kind == "ai_tool":
        return f"{who} used a new tool: {data.get('tool', 'unknown')} ({data.get('tool_kind', 'cli')})"
    secs = int(data.get("duration_ms") or 0) / 1000
    span = f"{secs:.1f} s" if secs else "a moment"
    mode = data.get("mode", "")
    if mode == "local_gpu":
        return f"{who}: local GPU inference, {span}, peak {int(data.get('gpu_peak_centi') or 0) / 100:.0f}% GPU"
    sizes = f"{human_bytes(int(data.get('bytes_out') or 0))} out / {human_bytes(int(data.get('bytes_in') or 0))} in"
    if mode == "local_runtime":
        return f"{who}: local inference via {data.get('provider') or 'a model server'}, {sizes}, {span}"
    return f"{who}: remote inference, {data.get('provider') or 'AI'} API, {sizes}, {span}"


def _summary(kind: str, data: dict) -> str:
    if kind in AI_KINDS:
        return _ai_summary(kind, data)
    if kind == "power":
        proc = data.get("process") or "a process"
        if data.get("phase") == "ended":
            mins = max(1, round(int(data.get("duration_s") or 0) / 60))
            return f"{proc} back to normal after ~{mins} min"
        watts = float(data.get("energy_mw") or 0) / 1000
        extra = (", on battery" if data.get("on_battery") else "") + (f", ~{watts:.1f} W" if watts > 0 else "")
        return (f"{proc} {float(data.get('cpu_pct_avg') or 0):.0f}% CPU for {int(data.get('window_s') or 0)} s "
                f"(peak {float(data.get('cpu_pct_peak') or 0):.0f}%{extra})")
    if kind == "crash":
        return data.get("signature") or f"{data.get('exception_type', '')} {data.get('signal', '')}".strip()
    if kind == "hang":
        return f"main thread unresponsive {data.get('duration_ms', 0)} ms"
    if kind == "resource":
        return f"{data.get('metric', '')} {data.get('value', '')}".strip()
    if kind == "behavior":
        return "robot: " + str(data.get("action", "unknown")).replace("_", " ")
    if kind == "file_access":
        who = data.get("process") or "unknown"
        who = "an unknown process" if who == "unknown" else who  # kqueue-only: the change is known, not who
        pid = f" (pid {data['pid']})" if int(data.get("pid") or 0) > 0 else ""
        times = f", x{data['coalesced']}" if int(data.get("coalesced") or 1) > 1 else ""
        return f"{data.get('operation', 'access')} by {who}{pid}{times}: {data.get('path', '')}"
    return " | ".join(x for x in (data.get("window_title"), data.get("dialog_text")) if x) or "error dialog"


# Asset graph (FR-23)
GRAPH_RETENTION_MS = 24 * 3600 * 1000
GRAPH_MAX_BYTES = 2 * 1024 * 1024
GRAPH_INCIDENT_WINDOW_MS = 15 * 60 * 1000
GRAPH_PERIOD_MS = 60 * 1000  # the sensor's snapshot cadence
EDGE_COLORS = {"parent": "#8E8E8E", "unix": "#A352CC", "pipe": "#5794F2", "loopback": "#2EC4B6",
               "network": "#FF9830", "file": "#73BF69", "owner": "#FADE2A", "ai_file": "#2EC4B6"}
NODE_COLORS = {"process": "#5794F2", "remote": "#FF9830", "file": "#73BF69", "user": "#FADE2A",
               "incident": "#E02F44"}
NODE_RADIUS = {"user": 55, "remote": 45, "file": 35}  # non-process nodes: an icon instead of the name inside
NODE_ICONS = {"user": "user", "remote": "cloud", "file": "file-alt"}  # Grafana icon names
DEFAULT_NODE_RADIUS = 40


GRAPH_LABEL_MAX = 14  # characters that fit inside a Node Graph circle


def preview(text: str, limit: int = AI_TEXT_PREVIEW) -> str:
    """One line of at most limit characters (FR-25 table cells)."""
    one = " ".join(str(text or "").split())
    return one if len(one) <= limit else one[: limit - 1] + "…"


def match_graph_endpoint(selection: str, known: list[str]) -> tuple[Optional[str], str]:
    """A Grafana endpoint selection -> the one endpoint whose graph to show.

    The endpoint timeline's dropdown defaults to All, which Grafana sends as a regex (".+") or a list ("{a,b}").
    One matching endpoint with graphs is used; several get a reason instead of a guess. Case-insensitive."""
    if selection in known:
        return selection, ""
    same = [e for e in known if e.casefold() == selection.strip().casefold()]
    if len(same) == 1:
        return same[0], ""
    s = selection.strip()
    if s in ("", "$__all", "All"):
        s = ".*"
    if s[:1] in "{(" and s[-1:] in "})":
        s = s[1:-1]
    patterns = []
    for p in re.split(r"[,|]", s):
        try:
            patterns.append(re.compile(p, re.IGNORECASE))
        except re.error:
            patterns.append(re.compile(re.escape(p), re.IGNORECASE))
    hits = [e for e in known if any(p.fullmatch(e) for p in patterns)]
    if len(hits) == 1:
        return hits[0], ""
    if not hits:
        return None, "no snapshot for this endpoint"
    return None, f"{len(hits)} endpoints have graphs: pick one in the Endpoint dropdown"


def graph_size(graph: dict) -> tuple[int, int]:
    """(processes, links) of a snapshot, for the timeline."""
    return (sum(1 for n in graph.get("nodes", []) if n.get("kind") == "process"), len(graph.get("edges", [])))


def iso_ms(text: str) -> int:
    """An event time (ISO 8601, "Z" or offset) as Unix ms; 0 when unparsable."""
    try:
        return int(datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp() * 1000)
    except ValueError:
        return 0


def short_label(name: str, kind: str = "process") -> str:
    """A node name short enough for the circle (full name stays in detail__name)."""
    if name.startswith("/"):  # file node: its basename
        name = name.rsplit("/", 1)[-1] or name
    elif kind == "remote" and "." in name and not name.startswith("ip:"):  # host name: its domain
        name = ".".join(name.rsplit(".", 2)[-2:])
    return name if len(name) <= GRAPH_LABEL_MAX else name[:GRAPH_LABEL_MAX - 1] + "…"


def is_person_uid(uid: Any) -> bool:
    """A person's account (macOS: 501 and up), not root, a system daemon account or nobody (uid -2 = 4294967294).
    Same rule as the sensor's PII filter."""
    return isinstance(uid, int) and 500 <= uid <= 0x7FFFFFFF


def human_bytes(n: float) -> str:
    """1536 -> "1.5 KB" (powers of 1024)."""
    for unit in ("B", "KB", "MB", "GB"):
        if abs(n) < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"


def node_metrics(n: dict, kind: str) -> dict:
    """Node-menu lines for a process's resource use over the last pass (sensor: integers, -1 or absent = unknown).
    CPU is % of one core and GPU % of one GPU, so either can exceed 100 %. Power: watts where the Mac bills
    energy per process (Apple silicon), and macOS's Energy Impact score (powermetrics, root sensor) on any Mac."""
    if kind != "process":
        return {"detail__cpu": "", "detail__memory": "", "detail__disk": "", "detail__network": "",
                "detail__gpu": "", "detail__power": ""}
    get = lambda k: n[k] if isinstance(n.get(k), int) and n[k] >= 0 else None
    cpu, mem, dr, dw, ni, no, gpu, pw, ei = (get(k) for k in ("cpu", "mem", "dr", "dw", "ni", "no", "gpu", "pw", "ei"))
    rate = lambda v: "n/a" if v is None else human_bytes(v) + "/s"
    power = " · ".join(p for p in (None if pw is None else (f"{pw / 1000:.2f} W" if pw >= 1000 else f"{pw} mW"),
                                   None if ei is None else f"energy impact {ei / 100:.1f}") if p)
    return {"detail__cpu": "n/a (from the next snapshot)" if cpu is None else f"{cpu / 100:.1f} %",
            "detail__memory": "n/a" if mem is None else human_bytes(mem),
            "detail__disk": "n/a" if dr is None and dw is None else f"read {rate(dr)} · write {rate(dw)}",
            "detail__network": "n/a" if ni is None and no is None else f"in {rate(ni)} · out {rate(no)}",
            "detail__gpu": "n/a" if gpu is None else f"{gpu / 100:.1f} %",
            "detail__power": power or "n/a"}


MODULE_ROWS = 12      # node-menu lines for loaded modules: Grafana's menu doesn't wrap, so one long line breaks it
MODULE_ROW_CHARS = 48


AI_FILES_MAX_ROWS = 2000
AI_FILE_OPS = ["delete", "rename", "create", "write", "truncate", "read", "open"]  # strongest first, as the sensor


def merge_ops(text: str) -> str:
    """"write,read,read,create" -> "create,write,read": each op once, strongest first."""
    seen = {o for o in (text or "").split(",") if o}
    return ",".join([o for o in AI_FILE_OPS if o in seen] + sorted(seen - set(AI_FILE_OPS)))


def ai_file_rows(graph: dict) -> list[tuple]:
    """A snapshot's ai_file edges (FR-24) as (workload, process, pid, gone, path, ops, count) rows."""
    nodes = {n.get("id"): n for n in graph.get("nodes", [])}
    rows = []
    for e in graph.get("edges", []):
        if e.get("kind") != "ai_file":
            continue
        p, f = nodes.get(e.get("source")) or {}, nodes.get(e.get("target")) or {}
        rows.append((str(p.get("ai") or ""), str(p.get("name") or e.get("source")), int(p.get("pid") or 0),
                     1 if p.get("gone") else 0, str(f.get("name") or str(e.get("target"))[2:]),
                     str(e.get("label") or ""), int(e.get("count") or 1)))
    return rows


def node_ai(n: dict, kind: str) -> dict:
    """Node-menu lines for a process in an AI workload (FR-24): the workload and its role, then the libraries and
    modules it has loaded (names from the sensor, never paths) as a count and up to MODULE_ROWS short lines.
    Empty for other nodes; Grafana leaves empty lines out of the menu."""
    out = {"detail__ai": "", "detail__modules": ""} | {f"detail__modules_{k:02d}": "" for k in range(1, MODULE_ROWS + 1)}
    if kind != "process" or not n.get("ai"):
        return out
    role = str(n.get("air") or "")
    out["detail__ai"] = f"member of {n['ai']}" if role == "member" else f"{n['ai']} ({role})" if role else str(n["ai"])
    names, more = [], 0
    for m in (str(x) for x in (n.get("mods") or []) if x):
        tail = re.fullmatch(r"\+(\d+) more", m)  # the sensor's cap marker, always last
        if tail:
            more = int(tail.group(1))
        else:
            names.append(m)
    if not names:
        out["detail__modules"] = "none readable"
        return out
    out["detail__modules"] = f"{len(names) + more} loaded"
    rows: list[str] = []
    for i, name in enumerate(names):
        if len(rows) == MODULE_ROWS and len(rows[-1]) + len(name) + 2 > MODULE_ROW_CHARS:
            more += len(names) - i
            break
        if rows and len(rows[-1]) + len(name) + 2 <= MODULE_ROW_CHARS:
            rows[-1] += ", " + name
        elif len(rows) < MODULE_ROWS:
            rows.append(name)
        else:
            more += len(names) - i
            break
    if more:
        rows[-1] += f", +{more} more"
    for k, row in enumerate(rows, 1):
        out[f"detail__modules_{k:02d}"] = row
    return out


def detection_link(inc: Optional[dict], name: str, ts: int) -> dict:
    """Node-menu fields for "open in Detections": a node's latest incident (filter = its id, range around it),
    or, without one, its process name over the day before the snapshot."""
    if inc and inc.get("id"):
        t = iso_ms(inc.get("time", "")) or ts
        at = datetime.fromtimestamp(t / 1000, timezone.utc).strftime("%H:%M UTC")
        return {"link_detection": inc["id"], "link_detection_title": f"Open the detection: {inc['kind']} at {at}",
                "link_det_from": t - 30 * 60_000, "link_det_to": t + 15 * 60_000}
    return {"link_detection": name, "link_detection_title": f"Detections for {name}" if name else "Detections",
            "link_det_from": ts - GRAPH_RETENTION_MS, "link_det_to": ts + 5 * 60_000}


def node_title(name: str, kind: str, links: int) -> str:
    """Line under a node: the name for icon nodes (a file by its basename), the link count for processes."""
    if kind == "process":
        return f"{links} link" + ("" if links == 1 else "s")
    if kind == "file":
        return name.rsplit("/", 1)[-1] or name
    return name


def node_role(n: dict, kind: str, hot: bool) -> str:
    """Second line under a Node Graph node: what it is, in words."""
    if hot:
        return "INCIDENT (15 min)"
    if kind == "remote":
        return "remote host"
    if kind == "file":
        return "shared file"
    uid = n.get("uid")
    if kind == "user":
        return "person" if is_person_uid(uid) else "account"
    return "root" if uid == 0 else ("user" if is_person_uid(uid) else "system")


MAX_WORKLOAD_NODES = 200  # processes of one AI workload pulled into a detection's view


def detection_parties(graph: dict, inc: dict) -> tuple[set, dict, list]:
    """Everything a detection involves in one snapshot: its process (by pid; by name when it has none); for AI detections
    (FR-24) the workload's root and every process under it (the root pid is in the workload id, "ai-<pid>-<ms>");
    for a watched file (FR-19) the file, added with an edge to the process when the snapshot doesn't have it.
    Returns (seed node ids, extra nodes by id, extra edges)."""
    d, kind = inc.get("data") or {}, inc.get("kind", "")
    fold = lambda v: str(v or "").strip().casefold()
    nodes = {n["id"]: n for n in graph.get("nodes", [])}
    procs = {i: n for i, n in nodes.items() if n.get("kind") == "process"}
    pid = int(d.get("pid") or 0)
    name = fold(d.get("process") or (d.get("workload") if kind == "ai_tool" else ""))
    seeds = {i for i, n in procs.items() if pid and int(n.get("pid") or 0) == pid}
    if not pid and name:  # by name only without a pid: a gone pid must not pull in every namesake
        seeds = {i for i, n in procs.items() if fold(n.get("name")) == name}
    if kind in AI_KINDS:
        m = re.fullmatch(r"ai-(\d+)-\d+", str(d.get("workload_id") or ""))
        root = f"p:{m.group(1)}" if m else ""
        if root in procs:
            children: dict[str, list[str]] = {}
            for e in graph.get("edges", []):
                if e.get("kind") == "parent":
                    children.setdefault(e["source"], []).append(e["target"])
            queue, seen = [root], {root}
            while queue and len(seen) < MAX_WORKLOAD_NODES:  # iterative, bounded
                for c in children.get(queue.pop(), []):
                    if c not in seen and c in procs:
                        seen.add(c)
                        queue.append(c)
            seeds |= seen
    extra_nodes: dict[str, dict] = {}
    extra_edges: list[dict] = []
    if kind == "file_access" and d.get("path"):
        fid = f"f:{d['path']}"
        if fid not in nodes:
            extra_nodes[fid] = {"id": fid, "kind": "file", "name": str(d["path"])}
        for s in sorted(seeds):
            extra_edges.append({"source": s, "target": fid, "kind": "file", "label": str(d.get("operation") or ""),
                                "count": 1})
        seeds.add(fid)
    return seeds, extra_nodes, extra_edges


def flatten_graph(graph: dict, incidents: list[dict], kinds: Optional[set] = None, focus: str = "",
                  hide_parent: bool = False, resolve_user: Optional[Callable[[str], str]] = None,
                  people_only: bool = False, user_processes: bool = False, incidents_only: int = 0,
                  detection: Optional[dict] = None, show_files: bool = True) -> dict:
    """Snapshot -> the two tables Grafana's Node Graph wants (nodes, edges), with the incident overlay and filters.

    User nodes (one per account) get an "owner" edge to each process shown that they own, so they never pull
    processes into the view by themselves. people_only: user nodes for people only, not system accounts.
    user_processes: only processes people own; remote hosts and files left without an edge go with them.
    incidents_only: 1 = only processes with an incident in the window (and the edges between them), 2 = those
    and their direct neighbours. Names (focus, kinds, incident processes) match case-insensitively.
    detection: one incident; shows everyone it involves (detection_parties) with their direct neighbours and owners,
    over every edge kind, and the other filters are ignored.
    show_files: False hides every file node and its edges (the dashboard's file switch), detection view included."""
    nodes = {n["id"]: n for n in graph.get("nodes", [])}
    hot_pids = {int(i["data"].get("pid") or 0) for i in incidents}
    fold = lambda v: str(v or "").strip().casefold()
    hot_names = {fold(i["data"].get("process")) for i in incidents if i["data"].get("process")}
    hot_ids = {i for i, n in nodes.items() if n.get("kind") == "process"
               and (int(n.get("pid") or 0) in hot_pids or fold(n.get("name")) in hot_names)}
    latest: dict[str, dict] = {}  # node id -> its latest incident with a detection (the node menu opens it)
    for inc in sorted((i for i in incidents if i.get("kind") in DETECTION_KINDS), key=lambda i: i.get("time", "")):
        d = inc["data"]
        for i in hot_ids:
            n = nodes[i]
            if int(n.get("pid") or 0) == int(d.get("pid") or -1) or (d.get("process") and fold(n.get("name")) == fold(d["process"])):
                latest[i] = inc
    ts = int(graph.get("ts") or 0)
    system_procs = {i for i, n in nodes.items() if n.get("kind") == "process" and not is_person_uid(n.get("uid"))} \
        if user_processes else set()
    kinds = {fold(k) for k in kinds} if kinds else kinds
    edges = [e for e in graph.get("edges", []) if (not kinds or e["kind"] in kinds)
             and not (hide_parent and e["kind"] == "parent")
             and e["source"] not in system_procs and e["target"] not in system_procs]
    if detection is not None:
        seeds, extra_nodes, extra_edges = detection_parties(graph, detection)
        nodes.update(extra_nodes)
        hot_ids |= {i for i in seeds if nodes[i].get("kind") == "process"}
        for i in hot_ids & seeds:
            latest[i] = detection
        kinds = None
        edges = [e for e in list(graph.get("edges", [])) + extra_edges if e["source"] in seeds or e["target"] in seeds]
        used = seeds | {e["source"] for e in edges} | {e["target"] for e in edges}
    else:
        if focus:  # a process (by name or pid) and its direct neighbours
            want = fold(focus)
            seeds = {i for i, n in nodes.items()
                     if fold(n.get("name")) == want or str(n.get("pid")) == want or fold(i) == want}
            edges = [e for e in edges if e["source"] in seeds or e["target"] in seeds]
        used = {e["source"] for e in edges} | {e["target"] for e in edges}
        if not hide_parent and not kinds and not focus:
            used |= {i for i, n in nodes.items() if n.get("kind") == "process" and i not in system_procs}
        if incidents_only:
            seeds = hot_ids - system_procs
            if incidents_only == 1:
                edges = [e for e in edges if e["source"] in seeds and e["target"] in seeds]
            else:
                edges = [e for e in edges if e["source"] in seeds or e["target"] in seeds]
            used = (seeds & used if focus else seeds) | {e["source"] for e in edges} | {e["target"] for e in edges}
    if not show_files:
        is_file = lambda i: (nodes.get(i) or {}).get("kind") == "file"
        edges = [e for e in edges if not is_file(e["source"]) and not is_file(e["target"])]
        used = {i for i in used if not is_file(i)}
    if not kinds or "owner" in kinds:
        for i in sorted(used):
            n = nodes.get(i)
            if n is None or n.get("kind") != "process" or int(n.get("uid", -1)) < 0:
                continue
            owner = f"u:{n['uid']}"
            if owner in nodes and not (people_only and not is_person_uid(n.get("uid"))):
                edges.append({"source": owner, "target": i, "kind": "owner", "label": "", "count": 1})
        used |= {e["source"] for e in edges if e["kind"] == "owner"}
    degree: dict[str, int] = {}
    for e in edges:
        degree[e["source"]] = degree.get(e["source"], 0) + 1
        degree[e["target"]] = degree.get(e["target"], 0) + 1
    out_nodes = []
    for i in sorted(used):
        n = nodes.get(i)
        if n is None:
            continue
        hot = i in hot_ids
        kind = n.get("kind", "process")
        name = str(n.get("name", i))
        if kind == "user" and resolve_user is not None:
            name = resolve_user(name)
        links = degree.get(i, 0)
        user = kind == "user"
        out_nodes.append({
            # Node Graph draws mainstat/secondarystat inside the circle and title/subtitle under it.
            "id": i, "mainstat": short_label(name, kind), "secondarystat": node_role(n, kind, hot),
            # Icon nodes (user, remote host, shared file) show their name under the icon instead of inside.
            "title": node_title(name, kind, links),
            "subtitle": (f"owns {links} process" + ("" if links == 1 else "es")) if user
            else f"pid {n['pid']} · exited" if kind == "process" and n.get("gone")
            else f"pid {n['pid']}" if kind == "process"
            else f"{'remote host' if kind == 'remote' else 'shared file'} · {links} link" + ("" if links == 1 else "s"),
            "icon": NODE_ICONS.get(kind, ""), "nodeRadius": NODE_RADIUS.get(kind, DEFAULT_NODE_RADIUS),
            "detail__name": name, "detail__links": links,
            "color": NODE_COLORS["incident"] if hot else NODE_COLORS.get(kind, "#5794F2"),
            "detail__kind": kind, "detail__uid": str(n.get("uid", "")) if kind in ("process", "user") else "",
            "detail__incident": "yes" if hot else "no",  # one type per column: Grafana's parsers require it
            **node_metrics(n, kind), **node_ai(n, kind), **detection_link(latest.get(i), name, ts)})
    out_edges = [{"id": f"e{k}", "source": e["source"], "target": e["target"],
                  "mainstat": e["kind"] + (" " + e["label"] if e.get("label") else "")
                  + (f" x{e['count']}" if int(e.get("count") or 1) > 1 else ""),
                  "color": EDGE_COLORS.get(e["kind"], "#8E8E8E"), "detail__kind": e["kind"]}
                 for k, e in enumerate(edges)]
    return {"ts": graph.get("ts", 0), "truncated": graph.get("truncated", 0), "nodes": out_nodes, "edges": out_edges}


def placeholder_graph(why: str) -> dict:
    """One gray node saying why the graph is empty. Grafana's Node Graph panel fails on an empty result ("id field
    is required"), because Infinity drops every column of an empty array."""
    node = {"id": "none", "mainstat": "no data", "secondarystat": "", "title": why, "subtitle": "",
            "detail__name": why, "detail__links": 0, "icon": "", "nodeRadius": DEFAULT_NODE_RADIUS,
            "color": "#8E8E8E", "detail__kind": "none", "detail__uid": "", "detail__incident": "no",
            **node_metrics({}, "none"), **node_ai({}, "none"), **detection_link(None, "", int(time.time() * 1000))}
    edge = {"id": "e-none", "source": "none", "target": "none", "mainstat": "", "color": "#8E8E8E",
            "detail__kind": "none"}
    return {"ts": 0, "truncated": 0, "nodes": [node], "edges": [edge]}


# Probe allowlist (FR-14, NFR-10): IDs only, never commands. Mirrored in the sensor's compiled-in allowlist.
PROBE_ALLOWLIST = {"net.config", "net.synthetic_tls", "env.extensions", "svc.launchctl"}
PROBES_PER_INCIDENT = 4
PROBES_PER_ENDPOINT_HOUR = int(os.environ.get("PROBES_PER_ENDPOINT_HOUR", "20"))  # sensor enforces 20/h too
PROBE_TTL_S = 120


class ProbeSigner:
    """Signs probe requests with the control plane's ECDSA P-256 key (sensor pins the public key)."""

    def __init__(self, key_pem: Optional[bytes]) -> None:
        self._key = None
        if key_pem:
            from cryptography.hazmat.primitives import serialization  # noqa: PLC0415

            self._key = serialization.load_pem_private_key(key_pem, password=None)

    @staticmethod
    def canonical(req: dict) -> str:
        return "|".join(["v1", req["request_id"], req["endpoint"], req["probe_id"], req["incident_id"],
                         str(req["issued_at"]), str(req["expires_at"])])

    def sign(self, req: dict) -> str:
        if self._key is None:
            raise HTTPException(status_code=503, detail="probe signing key not configured")
        from cryptography.hazmat.primitives import hashes  # noqa: PLC0415
        from cryptography.hazmat.primitives.asymmetric import ec  # noqa: PLC0415

        sig = self._key.sign(self.canonical(req).encode(), ec.ECDSA(hashes.SHA256()))
        return base64.b64encode(sig).decode()


class BundleStore(Protocol):
    """Object storage for sanitized incident bundles."""

    def put(self, key: str, data: bytes) -> None: ...
    def get(self, key: str) -> Optional[bytes]: ...


class MemoryStore:
    """In-process store for tests and local runs without MinIO."""

    def __init__(self) -> None:
        self._data: dict[str, bytes] = {}

    def put(self, key: str, data: bytes) -> None:
        self._data[key] = data

    def get(self, key: str) -> Optional[bytes]:
        return self._data.get(key)


class S3Store:
    """S3-compatible store (SeaweedFS in the demo, S3 at scale). Lazy import so tests need no client library."""

    def __init__(self, endpoint: str, access_key: str, secret_key: str, bucket: str) -> None:
        from minio import Minio  # noqa: PLC0415

        secure = endpoint.startswith("https://")
        host = endpoint.split("://", 1)[-1]
        self._client = Minio(host, access_key=access_key, secret_key=secret_key, secure=secure)
        self._bucket = bucket
        self._ready = False

    def _ensure_bucket(self) -> None:
        if not self._ready:  # the object store may start after us: create the bucket on first use
            if not self._client.bucket_exists(self._bucket):
                self._client.make_bucket(self._bucket)
            self._ready = True

    def put(self, key: str, data: bytes) -> None:
        self._ensure_bucket()
        self._client.put_object(self._bucket, key, io.BytesIO(data), len(data), content_type="application/json")

    def get(self, key: str) -> Optional[bytes]:
        try:
            resp = self._client.get_object(self._bucket, key)
        except Exception:  # noqa: BLE001 - missing object
            return None
        try:
            return resp.read()
        finally:
            resp.close()
            resp.release_conn()


class ReportSink(Protocol):
    def publish(self, report: dict) -> None: ...


def report_line(report: dict) -> dict:
    """Flat JSON line for Grafana: one row per investigation report (table + evidence panels)."""
    fi = report.get("fleet_impact") or {}
    fleet = (f"{fi['attribute']}={fi['value']}: {fi['affected']}/{fi['carriers']} affected, lift {fi['lift']}x, "
             f"{fi.get('endpoints_at_risk', 0)} more at risk") if fi else "no shared attribute stands out"
    probes = ", ".join(f"{p.get('probe_id')} {p.get('status', '?')}" for p in report.get("probes", [])) or "none"
    evidence = report.get("evidence_chain", [])
    return {"incident_id": report.get("incident_id", ""), "endpoint": report.get("endpoint", ""),
            "symptom": report.get("symptom", ""), "reasoner": report.get("reasoner", ""),
            "root_cause": report.get("root_cause", ""), "confidence": report.get("confidence", 0),
            "summary": report.get("summary", ""), "suggested_fix": report.get("suggested_fix", ""),
            "fleet": fleet, "probes": probes, "rounds": len(report.get("rounds", [])),
            "evidence_text": "\n".join(f"{i}. {e}" for i, e in enumerate(evidence, 1)),
            "crash_text": report.get("crash_text") or "", "hang_text": report.get("hang_text") or "",
            # FR-18: resolved by the control plane when publishing; never part of the stored report
            "user": (report.get("identity") or {}).get("user", ""),
            "department": (report.get("identity") or {}).get("department", ""),
            "groups": (report.get("identity") or {}).get("groups", "")}


def round_lines(report: dict) -> list[dict]:
    """One flat JSON line per investigation round for Grafana's trace view (thinking summary, decision, policy)."""
    rounds = report.get("rounds", [])
    out = []
    for r in rounds:
        c = r.get("conclusion") or {}
        out.append({
            "incident_id": report.get("incident_id", ""), "endpoint": report.get("endpoint", ""),
            "round": r.get("round", 0), "rounds_total": len(rounds), "reasoner": report.get("reasoner", ""),
            "engine": r.get("engine", ""), "model": r.get("model", ""), "request_id": r.get("request_id", ""),
            "thinking": r.get("thinking", ""), "rule": r.get("rule", ""), "fallback": r.get("fallback", ""),
            "hypotheses_text": "\n".join(f"  {h.get('cause')} {h.get('confidence', 0):.2f}: {h.get('rationale', '')}"
                                         for h in r.get("hypotheses", [])),
            "proposed": ", ".join(r.get("proposed", [])) or "none", "approved": ", ".join(r.get("approved", [])) or "none",
            "rejected_text": "; ".join(f"{x.get('probe_id')} ({x.get('reason')})" for x in r.get("rejected", [])),
            "guard": r.get("guard", "") or "",
            "probe_text": "\n".join(f"  {t}" for t in r.get("probe_results", [])),
            "conclusion_text": f"{c.get('root_cause', '?')} {c.get('confidence', 0):.2f}: {c.get('summary', '')}",
        })
    return out


class LokiSink:
    """Pushes each stored report to Loki (push API) so Grafana can show it next to the endpoint's telemetry.

    Best effort: the control plane's report store stays the source of truth; a Loki outage only loses the panel row.
    """

    def __init__(self, url: str) -> None:
        self.url = url.rstrip("/") + "/loki/api/v1/push"

    def publish(self, report: dict) -> None:
        line = report_line(report)
        now = time.time_ns()
        rounds = round_lines(report)
        values = [[str(now - (len(rounds) - i) * 1_000_000), json.dumps(r),  # rounds just before the report, in order
                   {"event_type": "com.ieso.InvestigationRound"}] for i, r in enumerate(rounds)]
        values.append([str(now), json.dumps(line),
                       {"event_type": "com.ieso.InvestigationReport", "root_cause": line["root_cause"]}])
        body = {"streams": [{"stream": {"service_name": "ieso-investigator",
                                        "service_instance_id": line["endpoint"] or "unknown"},
                             "values": values}]}
        self._push(body, "report")

    def publish_detection(self, line: dict) -> None:
        """One resolved detection (FR-18): drives the Grafana markers and the Detections table."""
        body = {"streams": [{"stream": {"service_name": "ieso-detections",
                                        "service_instance_id": line.get("endpoint") or "unknown"},
                             "values": [[str(_event_ns(line.get("time", ""))), json.dumps(line),
                                         {"event_type": "com.ieso.Detection",
                                          "category": line.get("category", "")}]]}]}
        self._push(body, "detection")

    def _push(self, body: dict, what: str) -> None:
        req = urllib.request.Request(self.url, data=json.dumps(body).encode(), method="POST",
                                     headers={"Content-Type": "application/json"})
        try:
            urllib.request.urlopen(req, timeout=5).close()
        except (OSError, ValueError) as e:  # URLError/HTTPError are OSErrors
            print(f"control-plane: {what} not pushed to Loki: {e}", flush=True)


class Index:
    """SQLite incident index. One row per CloudEvent id (dedupe), bundles keyed by incident id."""

    def __init__(self, path: str) -> None:
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.executescript(
            """
            CREATE TABLE IF NOT EXISTS events (
              id TEXT PRIMARY KEY, tenant TEXT, endpoint TEXT, type TEXT, kind TEXT, time TEXT,
              signature TEXT, symptom TEXT, incident_id TEXT, data TEXT, received_at TEXT);
            CREATE TABLE IF NOT EXISTS bundles (
              incident_id TEXT PRIMARY KEY, tenant TEXT, endpoint TEXT, key TEXT, sha256 TEXT,
              bytes INTEGER, received_at TEXT);
            CREATE TABLE IF NOT EXISTS counters (name TEXT PRIMARY KEY, value INTEGER);
            CREATE TABLE IF NOT EXISTS endpoints (
              id TEXT PRIMARY KEY, tenant TEXT, attributes TEXT, simulated INTEGER, updated_at TEXT);
            CREATE TABLE IF NOT EXISTS probes (
              request_id TEXT PRIMARY KEY, endpoint TEXT, incident_id TEXT, probe_id TEXT, issued_at INTEGER,
              expires_at INTEGER, signature TEXT, status TEXT, result TEXT, created_ms INTEGER);
            CREATE TABLE IF NOT EXISTS reports (
              id TEXT PRIMARY KEY, incident_id TEXT, created_at TEXT, report TEXT);
            CREATE INDEX IF NOT EXISTS events_by_endpoint ON events(endpoint, time);
            CREATE TABLE IF NOT EXISTS directory (
              tenant TEXT, user_ref TEXT, macos_user TEXT, full_name TEXT, corp_user TEXT, department TEXT,
              groups TEXT, updated_at TEXT, PRIMARY KEY (tenant, user_ref));
            CREATE TABLE IF NOT EXISTS group_names (
              tenant TEXT, group_ref TEXT, name TEXT, PRIMARY KEY (tenant, group_ref));
            CREATE TABLE IF NOT EXISTS graphs (
              endpoint TEXT, ts INTEGER, data BLOB, PRIMARY KEY (endpoint, ts));
            CREATE TABLE IF NOT EXISTS graph_sizes (
              endpoint TEXT, ts INTEGER, processes INTEGER, links INTEGER, PRIMARY KEY (endpoint, ts));
            CREATE TABLE IF NOT EXISTS ai_files (
              endpoint TEXT, ts INTEGER, workload TEXT, process TEXT, pid INTEGER, gone INTEGER, path TEXT,
              ops TEXT, count INTEGER);
            CREATE INDEX IF NOT EXISTS ai_files_by_time ON ai_files (endpoint, ts);
            CREATE TABLE IF NOT EXISTS ai_texts (
              id TEXT PRIMARY KEY, tenant TEXT, endpoint TEXT, ts INTEGER, workload TEXT, process TEXT, pid INTEGER,
              source TEXT, provider TEXT, host TEXT, model TEXT, status INTEGER, tokens_in INTEGER, tokens_out INTEGER,
              duration_ms INTEGER, truncated INTEGER, prompt TEXT, system TEXT, reply TEXT, tool_calls TEXT,
              user_ref TEXT, group_refs TEXT);
            CREATE INDEX IF NOT EXISTS ai_texts_by_time ON ai_texts (endpoint, ts);
            """
        )

    def bump(self, name: str, n: int = 1) -> None:
        self._db.execute(
            "INSERT INTO counters(name, value) VALUES(?, ?) ON CONFLICT(name) DO UPDATE SET value = value + ?",
            (name, n, n),
        )

    def add_event(self, tenant: str, endpoint: str, ev: dict[str, Any]) -> bool:
        data = ev.get("data") or {}
        kind = INCIDENT_TYPES.get(ev["type"], "other")
        signature = data.get("signature") or data.get("metric") or ""
        symptom = data.get("symptom") or kind
        incident_id = data.get("incident_id") or ev["id"]
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            cur = self._db.execute(
                "INSERT OR IGNORE INTO events VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (ev["id"], tenant, endpoint, ev["type"], kind, ev.get("time", now), signature, symptom,
                 incident_id, json.dumps(data), now),
            )
            accepted = cur.rowcount == 1
            self.bump("events_accepted" if accepted else "events_duplicate")
            if accepted and ev["type"] == "com.ieso.ProbeResultReady" and data.get("request_id"):
                refused = int(data.get("exit_status", 0)) == -1 and str(data.get("output", "")).startswith("refused")
                self._db.execute("UPDATE probes SET status = ?, result = ? WHERE request_id = ? AND endpoint = ?",
                                 ("refused" if refused else "done", json.dumps(data), data["request_id"], endpoint))
            self._db.commit()
        return accepted

    # ---- fleet inventory ----
    def upsert_endpoint(self, tenant: str, endpoint: str, attributes: dict, simulated: bool) -> None:
        with self._lock:
            self._db.execute("INSERT OR REPLACE INTO endpoints VALUES(?,?,?,?,?)",
                             (endpoint, tenant, json.dumps(attributes), int(simulated),
                              datetime.now(timezone.utc).isoformat()))
            self._db.commit()

    def fleet(self) -> list[dict]:
        with self._lock:
            eps = {r["id"]: {"id": r["id"], "tenant": r["tenant"], "attributes": json.loads(r["attributes"]),
                             "simulated": bool(r["simulated"]), "incidents": []}
                   for r in self._db.execute("SELECT * FROM endpoints")}
            for r in self._db.execute("SELECT id, endpoint, type, kind, data FROM events WHERE kind != 'bundle'"):
                ep = eps.setdefault(r["endpoint"], {"id": r["endpoint"], "tenant": "", "attributes": {},
                                                    "simulated": False, "incidents": []})
                data = {k: v for k, v in json.loads(r["data"]).items() if k not in IDENTITY_FIELDS}
                ep["incidents"].append({"id": r["id"], "type": r["type"], "kind": r["kind"], "data": data})
        return list(eps.values())

    # ---- probes ----
    def incident_endpoint(self, incident_id: str) -> Optional[str]:
        with self._lock:
            r = self._db.execute("SELECT endpoint FROM events WHERE id = ?", (incident_id,)).fetchone()
        return r["endpoint"] if r else None

    def probe_counts(self, endpoint: str, incident_id: str, since_ms: int) -> tuple[int, int]:
        with self._lock:
            per_incident = self._db.execute("SELECT COUNT(*) FROM probes WHERE incident_id = ?",
                                            (incident_id,)).fetchone()[0]
            per_hour = self._db.execute("SELECT COUNT(*) FROM probes WHERE endpoint = ? AND created_ms >= ?",
                                        (endpoint, since_ms)).fetchone()[0]
        return per_incident, per_hour

    def add_probe(self, req: dict) -> None:
        with self._lock:
            self._db.execute("INSERT INTO probes VALUES(?,?,?,?,?,?,?,?,?,?)",
                             (req["request_id"], req["endpoint"], req["incident_id"], req["probe_id"],
                              req["issued_at"], req["expires_at"], req["signature"], "queued", None,
                              int(time.time() * 1000)))
            self._db.commit()

    def take_pending(self, endpoint: str, now_ms: int) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM probes WHERE endpoint = ? AND status = 'queued' AND expires_at > ? ORDER BY created_ms",
                (endpoint, now_ms)).fetchall()
            for r in rows:  # handed out once; the sensor dedupes replays by request_id as well
                self._db.execute("UPDATE probes SET status = 'sent' WHERE request_id = ?", (r["request_id"],))
            self._db.commit()
        return [{k: r[k] for k in ("request_id", "endpoint", "incident_id", "probe_id", "issued_at", "expires_at",
                                   "signature")} for r in rows]

    def probe(self, request_id: str) -> Optional[dict]:
        with self._lock:
            r = self._db.execute("SELECT * FROM probes WHERE request_id = ?", (request_id,)).fetchone()
        if not r:
            return None
        d = dict(r)
        d["result"] = json.loads(d["result"]) if d["result"] else None
        return d

    # ---- reports ----
    def add_report(self, incident_id: str, report: dict) -> str:
        rid = report.get("id") or str(uuid.uuid4())
        with self._lock:
            self._db.execute("INSERT OR REPLACE INTO reports VALUES(?,?,?,?)",
                             (rid, incident_id, datetime.now(timezone.utc).isoformat(), json.dumps(report)))
            self._db.commit()
        return rid

    def reports(self, incident_id: str = "") -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM reports WHERE (? = '' OR incident_id = ?) ORDER BY created_at DESC",
                (incident_id, incident_id)).fetchall()
        return [{"id": r["id"], "incident_id": r["incident_id"], "created_at": r["created_at"],
                 "report": json.loads(r["report"])} for r in rows]

    def add_bundle(self, tenant: str, endpoint: str, incident_id: str, key: str, sha: str, size: int) -> None:
        with self._lock:
            self._db.execute(
                "INSERT OR REPLACE INTO bundles VALUES(?,?,?,?,?,?,?)",
                (incident_id, tenant, endpoint, key, sha, size, datetime.now(timezone.utc).isoformat()),
            )
            self.bump("bundles_stored")
            self._db.commit()

    def incidents(self, endpoint: str = "", kind: str = "", signature: str = "", limit: int = 100) -> list[dict]:
        sql = ("SELECT e.*, b.key AS bundle_key, b.sha256 AS bundle_sha256 FROM events e "
               "LEFT JOIN bundles b ON b.incident_id = e.id WHERE e.kind != 'bundle'")
        args: list[Any] = []
        for col, val in (("e.endpoint", endpoint), ("e.kind", kind), ("e.signature", signature)):
            if val:
                sql += f" AND {col} = ?"
                args.append(val)
        sql += " ORDER BY e.time DESC LIMIT ?"
        args.append(limit)
        with self._lock:
            rows = self._db.execute(sql, args).fetchall()
        return [_row(r) for r in rows]

    def incident(self, incident_id: str) -> Optional[dict]:
        with self._lock:
            r = self._db.execute(
                "SELECT e.*, b.key AS bundle_key, b.sha256 AS bundle_sha256 FROM events e "
                "LEFT JOIN bundles b ON b.incident_id = e.id WHERE e.id = ?", (incident_id,)).fetchone()
        return _row(r) if r else None

    def bundle(self, incident_id: str) -> Optional[sqlite3.Row]:
        with self._lock:
            return self._db.execute("SELECT * FROM bundles WHERE incident_id = ?", (incident_id,)).fetchone()

    # ---- directory (FR-18): pseudonymous refs -> people; kept apart from the fleet inventory ----
    def seed_groups(self, tenant: str, key: bytes, names: list[str]) -> None:
        with self._lock:
            self._db.executemany("INSERT OR REPLACE INTO group_names VALUES(?,?,?)",
                                 [(tenant, identity_ref(key, tenant, "group", n), n) for n in names])
            self._db.commit()

    def import_directory(self, tenant: str, key: bytes, records: list[dict]) -> int:
        now = datetime.now(timezone.utc).isoformat()
        rows, groups = [], set()
        for rec in records:
            user = str(rec.get("macos_user", "")).strip()
            if not user:
                continue
            gl = [str(g) for g in rec.get("groups", [])]
            groups.update(gl)
            rows.append((tenant, identity_ref(key, tenant, "user", user), user, rec.get("full_name", ""),
                         rec.get("corp_user", ""), rec.get("department", ""), json.dumps(gl), now))
        with self._lock:
            self._db.executemany("INSERT OR REPLACE INTO directory VALUES(?,?,?,?,?,?,?,?)", rows)
            self._db.commit()
        self.seed_groups(tenant, key, sorted(groups))
        return len(rows)

    def resolve_identity(self, tenant: str, user_ref: str, group_refs: str = "") -> dict:
        """People-readable identity for a detection; unresolved refs are shown as such, never guessed."""
        refs = [g for g in (group_refs or "").split(",") if g]
        with self._lock:
            row = self._db.execute("SELECT * FROM directory WHERE tenant = ? AND user_ref = ?",
                                   (tenant, user_ref)).fetchone() if user_ref else None
            names = {r["group_ref"]: r["name"] for r in self._db.execute(
                "SELECT group_ref, name FROM group_names WHERE tenant = ?", (tenant,))} if refs else {}
        groups = [names.get(g, f"group {g[:8]}") for g in refs]
        if not user_ref:
            return {"resolved": False, "user": "no identity", "full_name": "", "corp_user": "", "department": "",
                    "groups": "", "groups_all": ""}
        if row is None:
            return {"resolved": False, "user": f"unknown user (ref {user_ref[:8]})", "full_name": "", "corp_user": "",
                    "department": "", "groups": short_groups(groups), "groups_all": ", ".join(groups)}
        groups = groups or json.loads(row["groups"] or "[]")  # the endpoint's view wins; the directory is the fallback
        return {"resolved": True, "user": row["macos_user"], "full_name": row["full_name"] or "",
                "corp_user": row["corp_user"] or "", "department": row["department"] or "",
                "groups": short_groups(groups), "groups_all": ", ".join(groups)}

    def resolve_graph_user(self, tenant: str, name: str) -> str:
        """Graph user node name -> a person (FR-18): "user-<24 hex>" is a user_ref prefix, resolved from the
        tenant's directory; system accounts and unresolved refs are returned as they are."""
        if not name.startswith("user-") or len(name) != 29 or not tenant:
            return name
        with self._lock:
            row = self._db.execute("SELECT macos_user, full_name FROM directory WHERE tenant = ? AND user_ref LIKE ?",
                                   (tenant, name[5:] + "%")).fetchone()
        if row is None:
            return f"unknown user ({name[5:13]})"
        return f"{row['full_name']} ({row['macos_user']})" if row["full_name"] else row["macos_user"]

    # ---- asset graph (FR-23): one snapshot per endpoint per minute, kept GRAPH_RETENTION_MS ----
    def add_graph(self, endpoint: str, ts: int, graph_json: str) -> None:
        processes, links = graph_size(json.loads(graph_json))
        with self._lock:
            self._db.execute("INSERT OR REPLACE INTO graphs VALUES(?,?,?)",
                             (endpoint, ts, gzip.compress(graph_json.encode())))
            self._db.execute("INSERT OR REPLACE INTO graph_sizes VALUES(?,?,?,?)", (endpoint, ts, processes, links))
            self._db.execute("DELETE FROM graphs WHERE ts < ?", (ts - GRAPH_RETENTION_MS,))
            self._db.execute("DELETE FROM graph_sizes WHERE ts < ?", (ts - GRAPH_RETENTION_MS,))
            self._db.execute("DELETE FROM ai_files WHERE endpoint = ? AND ts = ?", (endpoint, ts))  # a resend
            self._db.executemany("INSERT INTO ai_files VALUES(?,?,?,?,?,?,?,?,?)",
                                 [(endpoint, ts, *row) for row in ai_file_rows(json.loads(graph_json))])
            self._db.execute("DELETE FROM ai_files WHERE ts < ?", (ts - GRAPH_RETENTION_MS,))
            self._db.commit()

    def ai_files(self, endpoint: str, from_ms: int, to_ms: int, match: str = "", limit: int = AI_FILES_MAX_ROWS) -> list[dict]:
        """Files AI workloads touched in [from, to] (FR-24), one row per (workload, process, file): what was done,
        how often, first and last snapshot. match: a workload, process or path substring, case-insensitive."""
        like = f"%{match.strip().casefold()}%"
        with self._lock:
            rows = self._db.execute(
                "SELECT workload, process, path, GROUP_CONCAT(ops) AS ops, SUM(count) AS count, MIN(ts) AS first, "
                "MAX(ts) AS last, MAX(gone) AS gone FROM ai_files WHERE endpoint = ? AND ts >= ? AND ts <= ? "
                "AND (? = '%%' OR lower(workload) LIKE ? OR lower(process) LIKE ? OR lower(path) LIKE ?) "
                "GROUP BY workload, process, path ORDER BY last DESC, path LIMIT ?",
                (endpoint, from_ms, to_ms, like, like, like, like, limit)).fetchall()
        return [{"time": r["last"], "first": r["first"], "workload": r["workload"], "process": r["process"],
                 "file": r["path"], "ops": merge_ops(r["ops"]), "count": r["count"],
                 "exited": "yes" if r["gone"] else ""} for r in rows]

    # ---- inference text (FR-25) ----
    def add_ai_text(self, tenant: str, endpoint: str, ev: dict[str, Any]) -> bool:
        """Stores one AiInferenceText (deduped by event id: the spool resends); keeps AI_TEXT_RETENTION_MS."""
        d = ev.get("data") or {}
        ts = iso_ms(ev.get("time", "")) or int(time.time() * 1000)
        n = lambda k: int(d.get(k) or 0)
        with self._lock:
            cur = self._db.execute(
                "INSERT OR IGNORE INTO ai_texts VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (ev["id"], tenant, endpoint, ts, str(d.get("workload") or ""), str(d.get("process") or ""), n("pid"),
                 str(d.get("source") or ""), str(d.get("provider") or ""), str(d.get("host") or ""),
                 str(d.get("model") or ""), n("status"), n("tokens_in"), n("tokens_out"), n("duration_ms"),
                 1 if d.get("truncated") else 0, str(d.get("prompt") or ""), str(d.get("system") or ""),
                 str(d.get("reply") or ""), str(d.get("tool_calls") or ""), str(d.get("user_ref") or ""),
                 str(d.get("group_refs") or "")))
            self._db.execute("DELETE FROM ai_texts WHERE ts < ?", (ts - AI_TEXT_RETENTION_MS,))
            self.bump("ai_texts_accepted" if cur.rowcount == 1 else "ai_texts_duplicate")
            self._db.commit()
        return cur.rowcount == 1

    def ai_text_endpoints(self) -> list[str]:
        with self._lock:
            return [r[0] for r in self._db.execute("SELECT DISTINCT endpoint FROM ai_texts ORDER BY endpoint")]

    def ai_texts(self, endpoint: str, from_ms: int, to_ms: int, match: str = "",
                 limit: int = AI_TEXT_MAX_ROWS) -> list[dict]:
        """Exchanges in [from, to], newest first, with one-line previews. match: a workload, process, model or text
        substring, case-insensitive."""
        like = f"%{match.strip().casefold()}%"
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM ai_texts WHERE endpoint = ? AND ts >= ? AND ts <= ? AND (? = '%%' OR "
                "lower(workload) LIKE ? OR lower(process) LIKE ? OR lower(model) LIKE ? OR lower(prompt) LIKE ? OR "
                "lower(reply) LIKE ?) ORDER BY ts DESC LIMIT ?",
                (endpoint, from_ms, to_ms, like, like, like, like, like, like, limit)).fetchall()
        out = []
        for r in rows:
            calls = []
            try:
                calls = json.loads(r["tool_calls"]) if r["tool_calls"] else []
            except ValueError:
                pass
            out.append({"time": r["ts"], "id": r["id"], "workload": r["workload"], "process": r["process"],
                        "pid": r["pid"], "provider": r["provider"], "model": r["model"], "source": r["source"],
                        "tokens": f"{r['tokens_in']} / {r['tokens_out']}" if r["tokens_in"] or r["tokens_out"] else "",
                        "status": r["status"] or "", "prompt": preview(r["prompt"]), "reply": preview(r["reply"]),
                        "tools": ", ".join(str(c.get("name") or "?") for c in calls if isinstance(c, dict)),
                        "truncated": "yes" if r["truncated"] else "", "tenant": r["tenant"],
                        "user_ref": r["user_ref"], "group_refs": r["group_refs"]})
        return out

    def ai_text(self, text_id: str) -> Optional[dict]:
        with self._lock:
            r = self._db.execute("SELECT * FROM ai_texts WHERE id = ?", (text_id,)).fetchone()
        return dict(r) if r else None

    def graph_times(self, endpoint: str, from_ms: int, to_ms: int) -> list[tuple[int, int, int]]:
        """(ts, processes, links) of every snapshot in [from, to]; sizes of older snapshots are filled in once."""
        with self._lock:
            rows = self._db.execute(
                "SELECT g.ts, s.processes, s.links FROM graphs g LEFT JOIN graph_sizes s "
                "ON s.endpoint = g.endpoint AND s.ts = g.ts WHERE g.endpoint = ? AND g.ts >= ? AND g.ts <= ? "
                "ORDER BY g.ts", (endpoint, from_ms, to_ms)).fetchall()
            out = []
            for ts, processes, links in rows:
                if processes is None:  # stored before sizes were kept
                    data = self._db.execute("SELECT data FROM graphs WHERE endpoint = ? AND ts = ?",
                                            (endpoint, ts)).fetchone()[0]
                    processes, links = graph_size(json.loads(gzip.decompress(data)))
                    self._db.execute("INSERT OR REPLACE INTO graph_sizes VALUES(?,?,?,?)",
                                     (endpoint, ts, processes, links))
                out.append((ts, processes, links))
            self._db.commit()
        return out

    def graph_step(self, endpoint: str, at_ms: int) -> dict[str, Optional[int]]:
        """The snapshot shown at at_ms and its neighbours: one back/forward, ten minutes back/forward, the latest."""
        one = lambda sql, *a: (lambda r: r[0] if r and r[0] is not None else None)(
            self._db.execute(sql, (endpoint, *a)).fetchone())
        with self._lock:
            cur = one("SELECT MAX(ts) FROM graphs WHERE endpoint = ? AND ts <= ?", at_ms)
            latest = one("SELECT MAX(ts) FROM graphs WHERE endpoint = ?")
            if cur is None:
                return {"current": None, "back1": None, "fwd1": one(
                    "SELECT MIN(ts) FROM graphs WHERE endpoint = ? AND ts > ?", at_ms), "back10": None,
                    "fwd10": None, "latest": latest}
            fwd10 = one("SELECT MAX(ts) FROM graphs WHERE endpoint = ? AND ts <= ?", cur + 600_000)
            return {"current": cur,
                    "back1": one("SELECT MAX(ts) FROM graphs WHERE endpoint = ? AND ts < ?", cur),
                    "fwd1": one("SELECT MIN(ts) FROM graphs WHERE endpoint = ? AND ts > ?", cur),
                    "back10": one("SELECT MAX(ts) FROM graphs WHERE endpoint = ? AND ts <= ?", cur - 600_000),
                    "fwd10": fwd10 if fwd10 is not None and fwd10 > cur else None,
                    "latest": latest}

    def graph_at(self, endpoint: str, at_ms: int) -> Optional[dict]:
        with self._lock:
            row = self._db.execute("SELECT data FROM graphs WHERE endpoint = ? AND ts <= ? ORDER BY ts DESC LIMIT 1",
                                   (endpoint, at_ms)).fetchone()
        return json.loads(gzip.decompress(row[0])) if row else None

    def graph_endpoints(self) -> list[str]:
        with self._lock:
            return [r[0] for r in self._db.execute("SELECT DISTINCT endpoint FROM graphs ORDER BY endpoint")]

    def incidents_between_with_time(self, endpoint: str, start_iso: str, end_iso: str) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT time FROM events WHERE endpoint = ? AND time >= ? AND time <= ? AND kind != 'bundle'",
                (endpoint, start_iso, end_iso)).fetchall()
        return [{"time": r["time"]} for r in rows]

    def incidents_between(self, endpoint: str, start_iso: str, end_iso: str) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT id, time, kind, data FROM events WHERE endpoint = ? AND time >= ? AND time <= ? "
                "AND kind != 'bundle'", (endpoint, start_iso, end_iso)).fetchall()
        return [{"id": r["id"], "time": r["time"], "kind": r["kind"], "data": json.loads(r["data"])} for r in rows]

    def stats(self) -> dict[str, int]:
        with self._lock:
            counters = {r["name"]: r["value"] for r in self._db.execute("SELECT * FROM counters")}
            counters["incidents"] = self._db.execute(
                "SELECT COUNT(*) FROM events WHERE kind != 'bundle'").fetchone()[0]
        return counters


def _row(r: sqlite3.Row) -> dict:
    d = dict(r)
    d["data"] = json.loads(d["data"]) if d.get("data") else {}
    d["has_bundle"] = bool(d.get("bundle_key"))
    return d


class Identity:
    """Endpoint identity proven by the client certificate (forwarded by the mTLS ingress)."""

    def __init__(self, endpoint: str, tenant: str) -> None:
        self.endpoint = endpoint
        self.tenant = tenant


def identity(x_client_cn: str = Header(default=""), x_client_org: str = Header(default="")) -> Identity:
    if not x_client_cn:
        raise HTTPException(status_code=401, detail="client certificate required")
    return Identity(x_client_cn, x_client_org or "default")


def create_app(index: Index, store: BundleStore, signer: Optional[ProbeSigner] = None,
               report_sink: Optional[ReportSink] = None, identity_keys: Optional[dict[str, bytes]] = None) -> FastAPI:
    app = FastAPI(title="ieso control plane", version="0.5.0")
    signer = signer or ProbeSigner(None)
    keys = identity_keys or {}
    for tenant, key in keys.items():
        index.seed_groups(tenant, key, WELL_KNOWN_GROUPS)

    def publish_detection(who: Identity, ev: dict) -> None:
        kind = INCIDENT_TYPES.get(ev["type"], "other")
        publish = getattr(report_sink, "publish_detection", None)
        if kind not in DETECTION_KINDS or publish is None:
            return
        data = ev.get("data") or {}
        ident = index.resolve_identity(who.tenant, data.get("user_ref", ""), data.get("group_refs", ""))
        publish({"incident_id": ev["id"], "endpoint": who.endpoint, "type": ev["type"], "kind": kind,
                 "category": detection_category(kind, data), "time": ev.get("time", ""),
                 "process": data.get("process") or data.get("workload")
                 or ("" if data.get("scope") == "system" else "watched app"),
                 "scope": "system" if kind == "power" else (data.get("scope") or "target"),
                 "summary": detection_summary(kind, data), **ident})

    @app.get("/healthz")
    def healthz() -> dict:
        return {"ok": True}

    @app.post("/v1/events")
    async def post_events(request: Request, who: Identity = Depends(identity)) -> dict:
        body = await request.json()
        events = body if isinstance(body, list) else [body]
        accepted = duplicates = 0
        for ev in events:
            if not isinstance(ev, dict) or "id" not in ev or "type" not in ev:
                raise HTTPException(status_code=400, detail="not a CloudEvent")
            claimed = str(ev.get("source", "")).rsplit("/", 1)[-1]
            if claimed and claimed != who.endpoint:
                raise HTTPException(status_code=403, detail=f"source endpoint {claimed} != certificate {who.endpoint}")
            if ev["type"] == AI_TEXT_TYPE:  # FR-25: its own table, never an incident or a fleet-view event
                if index.add_ai_text(who.tenant, who.endpoint, ev):
                    accepted += 1
                else:
                    duplicates += 1
                continue
            if index.add_event(who.tenant, who.endpoint, ev):
                accepted += 1
                publish_detection(who, ev)  # only new events: a retried batch adds no second marker
            else:
                duplicates += 1
        return {"accepted": accepted, "duplicates": duplicates}

    # ---- asset graph (FR-23) ----
    @app.post("/v1/graph")
    async def post_graph(request: Request, who: Identity = Depends(identity)) -> dict:
        raw = await request.body()
        if len(raw) > GRAPH_MAX_BYTES:
            raise HTTPException(status_code=413, detail="graph snapshot too large")
        ev = json.loads(raw)
        claimed = str(ev.get("source", "")).rsplit("/", 1)[-1]
        if claimed and claimed != who.endpoint:
            raise HTTPException(status_code=403, detail=f"source endpoint {claimed} != certificate {who.endpoint}")
        graph_json = (ev.get("data") or {}).get("graph", "")
        graph = json.loads(graph_json) if graph_json else {}
        ts = int(graph.get("ts") or time.time() * 1000)
        graph["tenant"] = who.tenant  # from the certificate: user refs resolve in this tenant's directory only
        index.add_graph(who.endpoint, ts, json.dumps(graph))
        return {"stored": ts, "nodes": len(graph.get("nodes", [])), "edges": len(graph.get("edges", []))}

    @app.get("/v1/admin/graph/endpoints")
    def admin_graph_endpoints() -> list[dict]:
        return [{"endpoint": e} for e in index.graph_endpoints()]  # for the Grafana endpoint variable

    @app.get("/v1/admin/graph/ai_files")
    def admin_graph_ai_files(endpoint: str, start: int = 0, end: int = 0, match: str = "") -> list[dict]:
        """Files AI workloads touched in [start, end] (Unix ms; FR-24, the sensor's --ai-files), for Grafana."""
        endpoint, _ = match_graph_endpoint(endpoint, index.graph_endpoints())
        end = end or int(time.time() * 1000)
        rows = index.ai_files(endpoint, start or end - GRAPH_RETENTION_MS, end,
                              "" if match.strip().lower() in ("$__all", "all") else match) if endpoint else []
        return rows or [{"time": 0, "first": 0, "workload": "", "process": "",  # Infinity drops the columns of []
                         "file": "no AI file activity in this range (the sensor needs --ai-files)", "ops": "",
                         "count": 0, "exited": ""}]

    @app.get("/v1/admin/ai_texts")
    def admin_ai_texts(endpoint: str, start: int = 0, end: int = 0, match: str = "") -> list[dict]:
        """What AI workloads asked remote models in [start, end] (Unix ms; FR-25, --ai-inference-text), for Grafana.
        The person is resolved from user_ref here only, like Detections (FR-18)."""
        endpoint, _ = match_graph_endpoint(endpoint, index.ai_text_endpoints())
        end = end or int(time.time() * 1000)
        rows = index.ai_texts(endpoint, start or end - AI_TEXT_RETENTION_MS, end,
                              "" if match.strip().lower() in ("$__all", "all") else match) if endpoint else []
        for r in rows:
            r["user"] = index.resolve_identity(r.pop("tenant"), r.pop("user_ref"), r.pop("group_refs"))["user"]
        return rows or [{"time": 0, "id": "", "workload": "", "process": "", "pid": 0, "provider": "", "model": "",
                         "source": "", "tokens": "", "status": "", "tools": "", "truncated": "", "user": "",
                         "prompt": "no inference text in this range (the sensor needs --ai-inference-text)",
                         "reply": ""}]  # Infinity drops the columns of []

    @app.get("/v1/admin/ai_texts/{text_id}")
    def admin_ai_text(text_id: str) -> list[dict]:
        """One exchange in full, as rows (part, text) for a Grafana table with wrapped cells."""
        r = index.ai_text(text_id) if text_id and not text_id.startswith("$") else None
        if r is None:
            return [{"part": "", "text": "pick a row in the table above to read the exchange in full"}]
        head = (f"{r['workload']} ({r['process'] or 'unknown process'}, pid {r['pid']}) -> {r['provider']} "
                f"{r['model'] or ''} via {r['source']}" + (f", HTTP {r['status']}" if r["status"] else "") +
                (f", {r['tokens_in']} in / {r['tokens_out']} out tokens" if r["tokens_in"] or r["tokens_out"] else "")
                + (", truncated" if r["truncated"] else ""))
        calls = r["tool_calls"]
        try:
            calls = json.dumps(json.loads(calls), indent=2, ensure_ascii=False) if calls else ""
        except ValueError:
            pass
        rows = [{"part": "Exchange", "text": head}, {"part": "Prompt", "text": r["prompt"]}]
        if r["system"]:
            rows.append({"part": "System prompt", "text": r["system"]})
        rows.append({"part": "Reply", "text": r["reply"]})
        if calls:
            rows.append({"part": "Tool calls", "text": calls})
        return rows

    @app.get("/v1/admin/graph/timeline")
    def admin_graph_timeline(endpoint: str, start: int = 0, end: int = 0) -> list[dict]:
        """One row per snapshot in [start, end] (Unix ms): size, and incidents since the previous snapshot."""
        endpoint, _ = match_graph_endpoint(endpoint, index.graph_endpoints())
        if endpoint is None:
            return []
        end = end or int(time.time() * 1000)
        start = start or end - GRAPH_RETENTION_MS
        times = index.graph_times(endpoint, start, end)
        if not times:
            return []
        iso = lambda ms: datetime.fromtimestamp(ms / 1000, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
        hits = sorted(iso_ms(i.get("time", "")) for i in index.incidents_between_with_time(
            endpoint, iso(times[0][0] - 60_000), iso(times[-1][0]) + "Z"))
        rows, k, prev = [], 0, times[0][0] - 60_000
        for ts, processes, links in times:
            n = 0
            while k < len(hits) and hits[k] <= ts:
                n += hits[k] > prev
                k += 1
            rows.append({"time": ts, "processes": processes, "links": links, "incidents": n})
            prev = ts
        return rows

    @app.get("/v1/admin/graph/step")
    def admin_graph_step(endpoint: str, at: int = 0, pick: str = "") -> list[dict]:
        """The step bar: the snapshot shown and its neighbours (Unix ms, null when there is none)."""
        picked = pick.isdigit()
        at_ms = int(pick) if picked else (at or int(time.time() * 1000))
        endpoint, why = match_graph_endpoint(endpoint, index.graph_endpoints())
        if endpoint is None:
            return [{"back10": None, "back1": None, "current": None, "fwd1": None, "fwd10": None, "latest": None,
                     "mode": why}]
        s = index.graph_step(endpoint, at_ms)
        return [{"back10": s["back10"], "back1": s["back1"], "current": s["current"], "fwd1": s["fwd1"],
                 "fwd10": s["fwd10"], "latest": s["latest"],
                 "mode": "picked moment" if picked else "end of the time range"}]

    @app.get("/v1/admin/graph")
    def admin_graph(endpoint: str, at: int = 0, kinds: str = "", process: str = "", hide_parent: int = 0,
                    table: str = "", people_only: int = 0, user_processes: int = 0, pick: str = "",
                    incidents_only: int = 0, detection: str = "", files: str = "1") -> Any:
        at_ms = int(pick) if pick.isdigit() else (at or int(time.time() * 1000))  # pick: a moment from the timeline
        inc = index.incident(detection.strip()) if detection.strip() and not detection.startswith("$") else None
        if detection.strip() and not detection.startswith("$") and inc is None:
            return placeholder_graph("no such detection")[table] if table in ("nodes", "edges") \
                else {"ts": 0, "truncated": 0, "nodes": [], "edges": []}
        if inc is not None:  # a detection's own moment and endpoint, whatever the dashboard's range and endpoint
            endpoint = inc.get("endpoint") or endpoint
            t = iso_ms(inc.get("time", ""))
            if not pick.isdigit():
                at_ms = t + GRAPH_PERIOD_MS + 30_000  # the first snapshot after it
        endpoint, why = match_graph_endpoint(endpoint, index.graph_endpoints())
        graph = index.graph_at(endpoint, at_ms) if endpoint else None
        if inc is not None and graph is not None and not pick.isdigit() and not detection_parties(graph, inc)[0]:
            before = index.graph_at(endpoint, iso_ms(inc.get("time", "")))  # gone since (a crash): the one before
            graph = before or graph
        if graph is None:  # Grafana tables get a placeholder; API clients an honest empty graph
            why = why or "no snapshot at or before this time"
            return placeholder_graph(why)[table] if table in ("nodes", "edges") \
                else {"ts": 0, "truncated": 0, "nodes": [], "edges": []}
        iso = lambda ms: datetime.fromtimestamp(ms / 1000, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
        incidents = index.incidents_between(endpoint, iso(at_ms - GRAPH_INCIDENT_WINDOW_MS), iso(at_ms) + "Z")
        wanted = {k.strip().lower() for k in kinds.split(",") if k.strip() and k.strip().lower() not in ("$__all", "all")}
        tenant = graph.get("tenant", "")
        flat = flatten_graph(graph, incidents, wanted or None, process if process.strip().lower() not in ("$__all", "all") else "",
                             bool(hide_parent), lambda name: index.resolve_graph_user(tenant, name),
                             bool(people_only), bool(user_processes), incidents_only, inc,
                             files.strip() != "0")  # files=0: the dashboard's "File objects: hide"
        if table in ("nodes", "edges") and not flat["nodes"]:
            flat = placeholder_graph(
                "this detection's process is in no snapshot around it" if inc is not None
                else "no incident in the 15 min before this snapshot" + (" among user processes" if user_processes else "")
                if incidents_only else "nothing matches these filters")
        if table == "edges" and not flat["edges"]:  # an empty edges frame breaks the Node Graph panel too
            nid = flat["nodes"][0]["id"]
            flat["edges"] = [{"id": "e-none", "source": nid, "target": nid, "mainstat": "", "color": "#8E8E8E",
                              "detail__kind": "none"}]
        return flat[table] if table in ("nodes", "edges") else flat

    @app.put("/v1/bundles/{incident_id}")
    async def put_bundle(incident_id: str, request: Request, x_bundle_sha256: str = Header(default=""),
                         who: Identity = Depends(identity)) -> dict:
        data = await request.body()
        digest = hashlib.sha256(data).hexdigest()
        if not x_bundle_sha256 or digest != x_bundle_sha256.lower():
            raise HTTPException(status_code=400, detail="bundle hash mismatch")
        try:
            json.loads(data)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="bundle is not JSON") from exc
        if "/" in incident_id or ".." in incident_id:
            raise HTTPException(status_code=400, detail="bad incident id")
        key = f"bundles/{who.tenant}/{who.endpoint}/{incident_id}.json"
        store.put(key, data)
        index.add_bundle(who.tenant, who.endpoint, incident_id, key, digest, len(data))
        return {"stored": key, "sha256": digest}

    @app.get("/v1/incidents")
    def list_incidents(endpoint: str = "", kind: str = "", signature: str = "", limit: int = 100) -> list[dict]:
        return index.incidents(endpoint, kind, signature, limit)

    @app.get("/v1/incidents/{incident_id}")
    def get_incident(incident_id: str) -> dict:
        inc = index.incident(incident_id)
        if not inc:
            raise HTTPException(status_code=404, detail="no such incident")
        return inc

    @app.get("/v1/incidents/{incident_id}/bundle")
    def get_bundle(incident_id: str) -> Response:
        row = index.bundle(incident_id)
        data = store.get(row["key"]) if row else None
        if data is None:
            raise HTTPException(status_code=404, detail="no bundle")
        return Response(content=data, media_type="application/json", headers={"X-Bundle-SHA256": row["sha256"]})

    @app.get("/v1/stats")
    def stats() -> dict:
        return index.stats()

    # ---- endpoint side: signed probe requests (mTLS through the ingress, scoped to the certificate CN) ----
    @app.get("/v1/probes/pending")
    def pending_probes(who: Identity = Depends(identity)) -> list[dict]:
        return index.take_pending(who.endpoint, int(time.time() * 1000))

    # ---- internal admin API (blocked at the ingress; reached only on the backend network) ----
    @app.post("/v1/admin/import")
    async def admin_import(request: Request) -> dict:
        body = await request.json()
        n_eps = n_events = 0
        for ep in body.get("endpoints", []):
            tenant = ep.get("tenant", "tenant-demo")
            index.upsert_endpoint(tenant, ep["id"], ep.get("attributes", {}), bool(ep.get("simulated", True)))
            n_eps += 1
            for ev in ep.get("incidents", []):
                n_events += int(index.add_event(tenant, ep["id"], ev))
        return {"endpoints": n_eps, "events": n_events}

    @app.put("/v1/admin/endpoints/{endpoint}")
    async def admin_endpoint(endpoint: str, request: Request) -> dict:
        body = await request.json()
        index.upsert_endpoint(body.get("tenant", "tenant-demo"), endpoint, body.get("attributes", {}),
                              bool(body.get("simulated", False)))
        return {"ok": True}

    @app.get("/v1/admin/fleet")
    def admin_fleet() -> list[dict]:
        return index.fleet()

    @app.post("/v1/admin/probes")
    async def admin_request_probe(request: Request) -> dict:
        """Policy layer (DESIGN §10.2 step 3): the investigator proposes, this decides and signs."""
        body = await request.json()
        probe_id, incident_id = body.get("probe_id", ""), body.get("incident_id", "")
        if probe_id not in PROBE_ALLOWLIST:
            raise HTTPException(status_code=403, detail=f"probe {probe_id!r} is not on the allowlist")
        endpoint = index.incident_endpoint(incident_id)
        if endpoint is None:
            raise HTTPException(status_code=404, detail="unknown incident")
        if body.get("endpoint") and body["endpoint"] != endpoint:
            raise HTTPException(status_code=403, detail="probes may only target the incident's own endpoint")
        now_ms = int(time.time() * 1000)
        per_incident, per_hour = index.probe_counts(endpoint, incident_id, now_ms - 3600_000)
        if per_incident >= PROBES_PER_INCIDENT or per_hour >= PROBES_PER_ENDPOINT_HOUR:
            raise HTTPException(status_code=429, detail="probe budget exhausted")
        req = {"request_id": str(uuid.uuid4()), "endpoint": endpoint, "incident_id": incident_id,
               "probe_id": probe_id, "issued_at": now_ms, "expires_at": now_ms + PROBE_TTL_S * 1000}
        req["signature"] = signer.sign(req)
        index.add_probe(req)
        return req

    @app.get("/v1/admin/probes/{request_id}")
    def admin_probe(request_id: str) -> dict:
        p = index.probe(request_id)
        if not p:
            raise HTTPException(status_code=404, detail="no such probe request")
        return p

    @app.get("/v1/admin/incidents/{incident_id}/bundle")
    def admin_bundle(incident_id: str) -> Response:
        return get_bundle(incident_id)

    @app.post("/v1/admin/reports")
    async def admin_post_report(request: Request) -> dict:
        body = await request.json()
        rid = index.add_report(body.get("incident_id", ""), body)
        if report_sink is not None:
            inc = index.incident(body.get("incident_id", "")) or {}
            data = inc.get("data") or {}
            ident = index.resolve_identity(inc.get("tenant", ""), data.get("user_ref", ""), data.get("group_refs", ""))
            report_sink.publish({**body, "identity": ident})  # names only in the Grafana line, not the stored report
        return {"id": rid}

    # ---- FR-18 directory: plaintext people records in, refs computed here with the tenant key ----
    @app.put("/v1/admin/directory")
    async def admin_directory(request: Request) -> dict:
        body = await request.json()
        tenant = body.get("tenant", "tenant-demo")
        if tenant not in keys:
            raise HTTPException(status_code=503, detail=f"no identity key configured for tenant {tenant!r}")
        return {"imported": index.import_directory(tenant, keys[tenant], body.get("users", []))}

    @app.get("/v1/admin/directory/resolve")
    def admin_resolve(user_ref: str, group_refs: str = "", tenant: str = "tenant-demo") -> dict:
        return index.resolve_identity(tenant, user_ref, group_refs)

    @app.get("/v1/admin/reports")
    def admin_reports(incident_id: str = "") -> list[dict]:
        return index.reports(incident_id)

    return app


def _default_app() -> FastAPI:
    db_path = os.environ.get("DB_PATH", "incidents.db")
    if os.environ.get("S3_ENDPOINT"):
        store: BundleStore = S3Store(os.environ["S3_ENDPOINT"], os.environ["S3_ACCESS_KEY"],
                                        os.environ["S3_SECRET_KEY"], os.environ.get("S3_BUCKET", "ieso-bundles"))
    else:
        store = MemoryStore()
    key_path = os.environ.get("PROBE_SIGNING_KEY", "")
    key = open(key_path, "rb").read() if key_path and os.path.exists(key_path) else None
    loki = os.environ.get("LOKI_URL", "")
    keys = load_identity_keys(os.environ.get("IDENTITY_KEY", ""))
    print(f"control-plane: identity resolution {'on for ' + ', '.join(keys) if keys else 'off (no IDENTITY_KEY)'}",
          flush=True)
    return create_app(Index(db_path), store, ProbeSigner(key), LokiSink(loki) if loki else None, keys)


app = _default_app() if os.environ.get("IESO_NO_DEFAULT_APP") is None else None
