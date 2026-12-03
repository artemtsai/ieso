"""FR-18: pseudonymous user/group refs are resolved here from the directory, and only here."""

import os

os.environ["IESO_NO_DEFAULT_APP"] = "1"

import pytest
from fastapi.testclient import TestClient

from app.main import Index, MemoryStore, create_app, identity_ref, load_identity_keys, report_line

CERT = {"X-Client-CN": "ep-demo", "X-Client-Org": "tenant-demo"}
KEY = bytes.fromhex("00112233445566778899aabbccddeeff" * 2)  # same bytes as the sensor's shared test vector
JSMITH = "2e7a9687eb32cef8c478d47a8ff13341"  # sensor: user_ref(tenant-demo, "jsmith")
STAFF = "0156397ccf2c83073b95b8bcc7025769"   # sensor: group_ref(tenant-demo, "staff")


class Sink:
    """Captures what would go to Loki."""

    def __init__(self) -> None:
        self.detections: list[dict] = []
        self.reports: list[dict] = []

    def publish(self, report: dict) -> None:
        self.reports.append(report_line(report))

    def publish_detection(self, line: dict) -> None:
        self.detections.append(line)


def hang(eid: str, **data):
    return {"specversion": "1.0", "id": eid, "source": "ieso://endpoint/ep-demo",
            "type": "com.ieso.ProcessHangDetected", "time": "2026-11-22T10:00:00.000Z", "data": data}


@pytest.fixture()
def env(tmp_path):
    sink = Sink()
    client = TestClient(create_app(Index(str(tmp_path / "i.db")), MemoryStore(), report_sink=sink,
                                   identity_keys={"tenant-demo": KEY}))
    return client, sink


def test_refs_match_the_sensor():
    assert identity_ref(KEY, "tenant-demo", "user", "jsmith") == JSMITH
    assert identity_ref(KEY, "tenant-demo", "user", "JSmith") == JSMITH  # account names: case-insensitive
    assert identity_ref(KEY, "tenant-demo", "group", "staff") == STAFF
    assert identity_ref(KEY, "tenant-other", "user", "jsmith") != JSMITH


def test_key_file(tmp_path):
    p = tmp_path / "k"
    p.write_text("# demo\ntenant=tenant-demo\nkey=" + KEY.hex() + "\n")
    assert load_identity_keys(str(p)) == {"tenant-demo": KEY}
    p.write_text("tenant=t\nkey=zz\n")
    assert load_identity_keys(str(p)) == {}
    assert load_identity_keys(str(tmp_path / "missing")) == {}


def test_detection_resolved_from_directory(env):
    client, sink = env
    r = client.put("/v1/admin/directory", json={"tenant": "tenant-demo", "users": [
        {"macos_user": "jsmith", "full_name": "Jane Smith", "corp_user": "jane.smith@corp.example",
         "department": "Finance", "groups": ["staff", "CORP\\Finance"]}]})
    assert r.json() == {"imported": 1}
    fin = identity_ref(KEY, "tenant-demo", "group", "CORP\\Finance")
    client.post("/v1/events", headers=CERT, json=[hang("h1", duration_ms=7000, user_ref=JSMITH,
                                                       group_refs=f"{STAFF},{fin}")])
    [d] = sink.detections
    assert d["user"] == "jsmith" and d["full_name"] == "Jane Smith" and d["department"] == "Finance"
    assert d["corp_user"] == "jane.smith@corp.example" and d["groups"] == "staff, CORP\\Finance"
    assert d["groups_all"] == "staff, CORP\\Finance"
    assert d["resolved"] and d["kind"] == "hang" and d["endpoint"] == "ep-demo"
    assert d["summary"] == "main thread unresponsive 7000 ms"


def test_duplicates_add_no_second_detection(env):
    client, sink = env
    batch = [hang("h1", user_ref=JSMITH)]
    client.post("/v1/events", headers=CERT, json=batch)
    client.post("/v1/events", headers=CERT, json=batch)  # retried delivery
    assert len(sink.detections) == 1


def test_unknown_and_missing_identity(env):
    client, sink = env
    client.post("/v1/events", headers=CERT, json=[hang("h1", user_ref="ab" * 16, group_refs=STAFF), hang("h2")])
    unknown, none = sink.detections
    assert unknown["user"] == "unknown user (ref abababab)" and not unknown["resolved"]
    assert unknown["groups"] == "staff"  # well-known groups resolve without an import
    assert none["user"] == "no identity"


def test_probe_results_and_bundles_are_not_detections(env):
    client, sink = env
    client.post("/v1/events", headers=CERT, json=[
        {**hang("p1"), "type": "com.ieso.ProbeResultReady"}, {**hang("b1"), "type": "com.ieso.IncidentBundleReady"}])
    assert sink.detections == []


def test_identity_never_reaches_the_fleet_view(env):
    client, _ = env
    client.post("/v1/events", headers=CERT, json=[hang("h1", user_ref=JSMITH, group_refs=STAFF)])
    for ep in client.get("/v1/admin/fleet").json():
        for inc in ep["incidents"]:
            assert "user_ref" not in inc["data"] and "group_refs" not in inc["data"]


def test_report_line_carries_the_resolved_user_but_store_does_not(env):
    client, sink = env
    client.put("/v1/admin/directory", json={"users": [{"macos_user": "jsmith", "department": "Finance",
                                                       "groups": ["staff"]}]})
    client.post("/v1/events", headers=CERT, json=[hang("h1", user_ref=JSMITH, group_refs=STAFF)])
    client.post("/v1/admin/reports", json={"incident_id": "h1", "endpoint": "ep-demo", "root_cause": "app_bug"})
    [line] = sink.reports
    assert line["user"] == "jsmith" and line["department"] == "Finance" and line["groups"] == "staff"
    [stored] = client.get("/v1/admin/reports?incident_id=h1").json()
    assert "identity" not in stored and "jsmith" not in str(stored)


def test_directory_needs_a_key(tmp_path):
    client = TestClient(create_app(Index(str(tmp_path / "i.db")), MemoryStore()))
    assert client.put("/v1/admin/directory", json={"users": []}).status_code == 503


def test_detection_categories(env):
    client, sink = env
    dialog = lambda eid, text: {**hang(eid, dialog_text=text), "type": "com.ieso.UserVisibleErrorObserved"}
    client.post("/v1/events", headers=CERT, json=[
        dialog("d1", "Sync failed: TLS certificate for app-backend is not trusted"),
        dialog("d2", "Permission denied: cannot open the export folder"),
        dialog("d3", "Something odd happened"), hang("h1"),
        {**hang("c1", signature="DemoApp+0x8875 EXC_BAD_ACCESS"), "type": "com.ieso.ProcessCrashDetected"}])
    assert [d["category"] for d in sink.detections] == ["network", "permission", "error", "hang", "crash"]
    assert sink.detections[-1]["summary"] == "DemoApp+0x8875 EXC_BAD_ACCESS"


def test_short_groups_keep_the_meaningful_ones():
    from app.main import short_groups
    g = ["staff", "everyone", "localaccounts", "_appserverusr", "admin", "com.apple.sharepoint.group.1",
         "_developer", "CORP\\Finance", "CORP\\VPN-Users", "CORP\\All"]
    assert short_groups(g) == "staff, admin, CORP\\Finance, CORP\\VPN-Users +6 more"
    assert short_groups(["staff"]) == "staff" and short_groups([]) == ""
