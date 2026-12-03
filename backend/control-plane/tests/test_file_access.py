"""FR-19: watched-file accesses are detections with the accessor's identity, and are not investigated."""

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


def access(eid: str, **data):
    return {"specversion": "1.0", "id": eid, "source": "ieso://endpoint/ep-demo",
            "type": "com.ieso.FileAccessObserved", "time": "2026-12-03T00:10:00.000Z", "data": data}


def test_file_access_is_a_detection_with_the_accessor(tmp_path):
    sink = Sink()
    client = TestClient(create_app(Index(str(tmp_path / "i.db")), MemoryStore(), report_sink=sink,
                                   identity_keys={"tenant-demo": KEY}))
    client.put("/v1/admin/directory", json={"users": [{"macos_user": "mallory", "full_name": "Mallory M",
                                                       "department": "Contractors", "groups": ["staff"]}]})
    ref = identity_ref(KEY, "tenant-demo", "user", "mallory")
    client.post("/v1/events", headers=CERT, json=[
        access("f1", path="/Users/<user>/Documents/budget.xlsx", operation="read", process="cat", pid=812,
               source="fs_usage", coalesced=3, user_ref=ref),
        access("f2", path="/Users/<user>/Documents/budget.xlsx", operation="delete", process="unknown", pid=0,
               source="kqueue", coalesced=1)])
    read, delete = sink.detections
    assert read["category"] == "file" and read["kind"] == "file_access"
    assert read["summary"] == "read by cat (pid 812), x3: /Users/<user>/Documents/budget.xlsx"
    assert read["user"] == "mallory" and read["department"] == "Contractors"
    assert delete["summary"] == "delete by an unknown process: /Users/<user>/Documents/budget.xlsx"
    assert delete["user"] == "no identity"
    assert client.get("/v1/incidents?kind=file_access").json()[0]["kind"] == "file_access"


def test_investigator_does_not_classify_file_access():
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "..", "investigator"))
    from ieso_investigator.fleet_diff import classify
    assert classify("com.ieso.FileAccessObserved", {"operation": "read"}) is None
