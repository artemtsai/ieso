"""FR-20: robot behavior events are detections with the app owner's identity, and are not investigated."""

import os
import sys

os.environ["IESO_NO_DEFAULT_APP"] = "1"

from fastapi.testclient import TestClient

from app.main import Index, MemoryStore, create_app, identity_ref

CERT = {"X-Client-CN": "ep-demo", "X-Client-Org": "tenant-demo"}
KEY = bytes.fromhex("00112233445566778899aabbccddeeff" * 2)


class Sink:
    def __init__(self) -> None:
        self.detections: list[dict] = []

    def publish(self, report: dict) -> None:
        pass

    def publish_detection(self, line: dict) -> None:
        self.detections.append(line)


def behavior(eid: str, action: str, **data):
    return {"specversion": "1.0", "id": eid, "source": "ieso://endpoint/ep-demo", "type": "com.ieso.BehaviorObserved",
            "time": "2026-12-03T00:20:00.000Z",
            "data": {"action": action, "subsystem": "com.ieso.demoapp", "category": "behavior", "pid": 9, **data}}


def test_turns_are_behavior_detections(tmp_path):
    sink = Sink()
    client = TestClient(create_app(Index(str(tmp_path / "i.db")), MemoryStore(), report_sink=sink,
                                   identity_keys={"tenant-demo": KEY}))
    client.put("/v1/admin/directory", json={"users": [{"macos_user": "jsmith", "full_name": "Jane Smith",
                                                       "department": "Robotics", "groups": ["staff"]}]})
    ref = identity_ref(KEY, "tenant-demo", "user", "jsmith")
    client.post("/v1/events", headers=CERT, json=[behavior("b1", "turn_left", user_ref=ref),
                                                   behavior("b2", "turn_right", user_ref=ref)])
    left, right = sink.detections
    assert left["category"] == "behavior" and left["kind"] == "behavior"
    assert left["summary"] == "robot: turn left" and right["summary"] == "robot: turn right"
    assert left["user"] == "jsmith" and left["department"] == "Robotics"
    assert {i["id"] for i in client.get("/v1/incidents?kind=behavior").json()} == {"b1", "b2"}


def test_investigator_does_not_classify_behavior():
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "..", "investigator"))
    from ieso_investigator.fleet_diff import classify
    assert classify("com.ieso.BehaviorObserved", {"action": "turn_left"}) is None
