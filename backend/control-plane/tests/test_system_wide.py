"""All-process mode (scale plan phases 1-2): power episodes and other processes' crashes are detections that say
which process; they are not investigated yet."""

import os
import sys

os.environ["IESO_NO_DEFAULT_APP"] = "1"

from fastapi.testclient import TestClient

from app.main import Index, MemoryStore, create_app

CERT = {"X-Client-CN": "ep-demo", "X-Client-Org": "tenant-demo"}


class Sink:
    def __init__(self) -> None:
        self.detections: list[dict] = []

    def publish(self, report: dict) -> None:
        pass

    def publish_detection(self, line: dict) -> None:
        self.detections.append(line)


def ev(eid: str, etype: str, **data):
    return {"specversion": "1.0", "id": eid, "source": "ieso://endpoint/ep-demo", "type": etype,
            "time": "2026-12-13T10:00:00.000Z", "data": data}


def test_power_and_system_crash_detections(tmp_path):
    sink = Sink()
    client = TestClient(create_app(Index(str(tmp_path / "i.db")), MemoryStore(), report_sink=sink))
    client.post("/v1/events", headers=CERT, json=[
        ev("p1", "com.ieso.PowerAnomalyDetected", phase="started", scope="system", process="zoom.us", pid=7,
           cpu_pct_avg=34.2, cpu_pct_peak=88.0, window_s=60, energy_mw=2100.0, on_battery=True),
        ev("p2", "com.ieso.PowerAnomalyDetected", phase="ended", scope="system", process="zoom.us", pid=7,
           duration_s=190),
        ev("c1", "com.ieso.ProcessCrashDetected", scope="system", process="bash",
           signature="libsystem_kernel.dylib+0x7312 EXC_CRASH"),
        ev("c2", "com.ieso.ProcessCrashDetected", signature="DemoApp+0x8875 EXC_BAD_ACCESS"),
        ev("r1", "com.ieso.ResourceAnomalyDetected", scope="system", process="mds", metric="crash_loop", value=3)])
    started, ended, crash, target_crash, loop = sink.detections
    assert started["category"] == "power" and started["process"] == "zoom.us"
    assert started["summary"] == "zoom.us 34% CPU for 60 s (peak 88%, on battery, ~2.1 W)"
    assert ended["summary"] == "zoom.us back to normal after ~3 min"
    assert crash["summary"] == "bash: libsystem_kernel.dylib+0x7312 EXC_CRASH" and crash["process"] == "bash"
    assert target_crash["summary"] == "DemoApp+0x8875 EXC_BAD_ACCESS" and target_crash["process"] == "watched app"
    assert loop["summary"] == "mds: crash_loop 3"


def test_investigator_skips_system_scope_and_power():
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "..", "investigator"))
    from ieso_investigator.fleet_diff import classify
    assert classify("com.ieso.PowerAnomalyDetected", {"process": "zoom.us"}) is None
    assert classify("com.ieso.ProcessCrashDetected", {"scope": "system", "signature": "x"}) is None
    assert classify("com.ieso.ResourceAnomalyDetected", {"scope": "system", "metric": "rss_growth"}) is None
    assert classify("com.ieso.ProcessCrashDetected", {"signature": "DemoApp+0x1 EXC_BAD_ACCESS"}) is not None
