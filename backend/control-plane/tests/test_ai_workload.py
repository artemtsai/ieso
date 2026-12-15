"""FR-24: AI workload, tool and inference events are detections with the workload owner's identity, never
investigated."""

import os
import sys

os.environ["IESO_NO_DEFAULT_APP"] = "1"

from fastapi.testclient import TestClient

from app.main import Index, MemoryStore, create_app, detection_summary, identity_ref

CERT = {"X-Client-CN": "ep-demo", "X-Client-Org": "tenant-demo"}
KEY = bytes.fromhex("00112233445566778899aabbccddeeff" * 2)


class Sink:
    def __init__(self) -> None:
        self.detections: list[dict] = []

    def publish(self, report: dict) -> None:
        pass

    def publish_detection(self, line: dict) -> None:
        self.detections.append(line)


def event(eid: str, short: str, **data):
    return {"specversion": "1.0", "id": eid, "source": "ieso://endpoint/ep-demo", "type": f"com.ieso.{short}",
            "time": "2026-12-15T10:00:00.000Z", "data": {"scope": "system", **data}}


def test_ai_events_are_detections(tmp_path):
    sink = Sink()
    client = TestClient(create_app(Index(str(tmp_path / "i.db")), MemoryStore(), report_sink=sink,
                                   identity_keys={"tenant-demo": KEY}))
    client.put("/v1/admin/directory", json={"users": [{"macos_user": "jsmith", "full_name": "Jane Smith",
                                                       "department": "Robotics", "groups": ["staff"]}]})
    ref = identity_ref(KEY, "tenant-demo", "user", "jsmith")
    client.post("/v1/events", headers=CERT, json=[
        event("a1", "AiWorkloadStarted", workload_id="ai-1-1", process="claude", pid=1, category="agent",
              product="Claude Code", reasons="signing:com.anthropic.claude-code", user_ref=ref),
        event("a2", "AiToolUsed", workload_id="ai-1-1", workload="Claude Code", tool="git", tool_kind="cli",
              parent="zsh", pid=2, source="eslogger", user_ref=ref),
        event("a3", "AiInferenceObserved", workload_id="ai-1-1", workload="Claude Code", process="claude", pid=1,
              mode="remote_api", provider="anthropic", duration_ms=4100, bytes_out=12_288, bytes_in=81_920,
              user_ref=ref),
        event("a1", "AiWorkloadStarted", workload_id="ai-1-1", process="claude", pid=1, category="agent",
              product="Claude Code", reasons="x", user_ref=ref),  # a retry: deduped
    ])
    started, tool, inference = sink.detections
    assert {d["category"] for d in sink.detections} == {"ai"}
    assert started["kind"] == "ai_workload" and started["process"] == "claude"
    assert started["summary"] == "Claude Code started (agent; signing:com.anthropic.claude-code)"
    assert tool["process"] == "Claude Code" and tool["summary"] == "Claude Code used a new tool: git (cli)"
    assert inference["summary"] == "Claude Code: remote inference, anthropic API, 12.0 KB out / 80.0 KB in, 4.1 s"
    assert started["user"] == "jsmith" and inference["department"] == "Robotics"
    assert started["scope"] == "system"


def test_local_inference_lines():
    assert detection_summary("ai_inference", {"workload": "Ollama", "mode": "local_gpu", "duration_ms": 6200,
                                              "gpu_peak_centi": 8700, "scope": "system"}) == \
        "Ollama: local GPU inference, 6.2 s, peak 87% GPU"
    assert detection_summary("ai_inference", {"workload": "python3", "mode": "local_runtime", "provider": "ollama",
                                              "bytes_out": 900, "bytes_in": 4096, "duration_ms": 0}) == \
        "python3: local inference via ollama, 900 B out / 4.0 KB in, a moment"


def test_investigator_does_not_classify_ai_events():
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "..", "investigator"))
    from ieso_investigator.fleet_diff import classify
    for t in ("AiWorkloadStarted", "AiToolUsed", "AiInferenceObserved"):
        assert classify(f"com.ieso.{t}", {"scope": "system"}) is None
