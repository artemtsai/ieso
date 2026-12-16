"""FR-23: asset-graph snapshots are stored per endpoint, served for Grafana's Node Graph, with time travel,
an incident overlay and filters."""

import json
import os
from datetime import datetime, timezone

os.environ["IESO_NO_DEFAULT_APP"] = "1"

from fastapi.testclient import TestClient

from app.main import Index, MemoryStore, create_app, flatten_graph, match_graph_endpoint

CERT = {"X-Client-CN": "ep-demo", "X-Client-Org": "tenant-demo"}
T0 = 1_765_000_000_000


def snapshot(ts: int, extra_edges=()):
    graph = {"ts": ts, "truncated": 0,
             "nodes": [{"id": "p:1", "kind": "process", "name": "launchd", "pid": 1, "uid": 0},
                       {"id": "p:100", "kind": "process", "name": "DemoApp", "pid": 100, "uid": 501},
                       {"id": "p:200", "kind": "process", "name": "dbserver", "pid": 200, "uid": 501},
                       {"id": "r:ip:abcd1234", "kind": "remote", "name": "ip:abcd1234"}],
             "edges": [{"source": "p:1", "target": "p:100", "kind": "parent", "label": "", "count": 1},
                       {"source": "p:1", "target": "p:200", "kind": "parent", "label": "", "count": 1},
                       {"source": "p:100", "target": "p:200", "kind": "unix", "label": "", "count": 2},
                       {"source": "p:100", "target": "r:ip:abcd1234", "kind": "network", "label": ":443", "count": 1},
                       *extra_edges]}
    return {"specversion": "1.0", "id": f"g{ts}", "source": "ieso://endpoint/ep-demo",
            "type": "com.ieso.ProcessGraphSnapshot", "data": {"graph": json.dumps(graph), "nodes": 4, "edges": 4}}


def iso(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def client(tmp_path):
    return TestClient(create_app(Index(str(tmp_path / "i.db")), MemoryStore()))


def test_store_and_flatten(tmp_path):
    c = client(tmp_path)
    r = c.post("/v1/graph", headers=CERT, json=snapshot(T0))
    assert r.json()["nodes"] == 4
    g = c.get(f"/v1/admin/graph?endpoint=ep-demo&at={T0 + 1000}").json()
    assert {n["id"] for n in g["nodes"]} == {"p:1", "p:100", "p:200", "r:ip:abcd1234"}
    unix = [e for e in g["edges"] if e["source"] == "p:100" and e["target"] == "p:200"][0]
    assert unix["mainstat"] == "unix x2" and unix["color"] == "#A352CC"
    net = [e for e in g["edges"] if e["target"] == "r:ip:abcd1234"][0]
    assert net["mainstat"] == "network :443"
    assert c.get(f"/v1/admin/graph?endpoint=ep-demo&at={T0 + 1000}&table=nodes").json()[0]["id"] == "p:1"


def test_time_travel_and_retention(tmp_path):
    c = client(tmp_path)
    c.post("/v1/graph", headers=CERT, json=snapshot(T0))
    c.post("/v1/graph", headers=CERT, json=snapshot(T0 + 60_000, [
        {"source": "p:100", "target": "p:1", "kind": "pipe", "label": "", "count": 1}]))
    older = c.get(f"/v1/admin/graph?endpoint=ep-demo&at={T0 + 30_000}").json()
    newer = c.get(f"/v1/admin/graph?endpoint=ep-demo&at={T0 + 90_000}").json()
    assert older["ts"] == T0 and newer["ts"] == T0 + 60_000
    assert not any(e["mainstat"] == "pipe" for e in older["edges"])
    assert any(e["mainstat"] == "pipe" for e in newer["edges"])
    assert c.get(f"/v1/admin/graph?endpoint=ep-demo&at={T0 - 1}").json()["nodes"] == []  # before any snapshot
    c.post("/v1/graph", headers=CERT, json=snapshot(T0 + 25 * 3600 * 1000))  # a day later prunes the old ones
    assert c.get(f"/v1/admin/graph?endpoint=ep-demo&at={T0 + 90_000}").json()["nodes"] == []


def test_incident_overlay_and_filters(tmp_path):
    c = client(tmp_path)
    c.post("/v1/graph", headers=CERT, json=snapshot(T0))
    c.post("/v1/events", headers=CERT, json=[{
        "specversion": "1.0", "id": "c1", "source": "ieso://endpoint/ep-demo", "type": "com.ieso.ProcessCrashDetected",
        "time": iso(T0 - 60_000), "data": {"scope": "system", "process": "dbserver", "pid": 200}}])
    g = c.get(f"/v1/admin/graph?endpoint=ep-demo&at={T0 + 1000}").json()
    db = [n for n in g["nodes"] if n["id"] == "p:200"][0]
    assert db["color"] == "#E02F44" and db["secondarystat"].startswith("INCIDENT")
    ipc = c.get(f"/v1/admin/graph?endpoint=ep-demo&at={T0 + 1000}&hide_parent=1").json()
    assert all("parent" not in e["mainstat"] for e in ipc["edges"])
    assert {n["id"] for n in ipc["nodes"]} == {"p:100", "p:200", "r:ip:abcd1234"}
    focus = c.get(f"/v1/admin/graph?endpoint=ep-demo&at={T0 + 1000}&process=dbserver").json()
    assert {n["id"] for n in focus["nodes"]} == {"p:1", "p:100", "p:200"}  # dbserver and its neighbours
    only_net = c.get(f"/v1/admin/graph?endpoint=ep-demo&at={T0 + 1000}&kinds=network").json()
    assert [e["mainstat"] for e in only_net["edges"]] == ["network :443"]


def test_graph_identity_is_the_certificate(tmp_path):
    c = client(tmp_path)
    bad = snapshot(T0)
    bad["source"] = "ieso://endpoint/ep-other"
    assert c.post("/v1/graph", headers=CERT, json=bad).status_code == 403
    assert c.post("/v1/graph", json=snapshot(T0)).status_code == 401


def test_graph_endpoints_list(tmp_path):
    c = client(tmp_path)
    assert c.get("/v1/admin/graph/endpoints").json() == []
    c.post("/v1/graph", headers=CERT, json=snapshot(T0))
    assert c.get("/v1/admin/graph/endpoints").json() == [{"endpoint": "ep-demo"}]


def test_node_labels():
    """Name inside the circle (shortened), link count and pid under it, full name in the details."""
    g = {"ts": 1, "nodes": [{"id": "p:1", "kind": "process", "name": "com.apple.WebKit.Networking", "pid": 1, "uid": 501},
                            {"id": "p:2", "kind": "process", "name": "nc", "pid": 2, "uid": 0},
                            {"id": "f:/Users/<user>/a.txt", "kind": "file", "name": "/Users/<user>/a.txt"}],
         "edges": [{"source": "p:1", "target": "p:2", "kind": "unix", "label": "", "count": 1},
                   {"source": "p:1", "target": "f:/Users/<user>/a.txt", "kind": "file", "label": "", "count": 1}]}
    flat = flatten_graph(g, [])
    n = {x["id"]: x for x in flat["nodes"]}
    assert n["p:1"]["mainstat"] == "com.apple.Web…" and n["p:1"]["detail__name"] == "com.apple.WebKit.Networking"
    assert n["p:1"]["title"] == "2 links" and n["p:1"]["subtitle"] == "pid 1" and n["p:1"]["secondarystat"] == "user"
    assert n["p:2"]["title"] == "1 link" and n["p:2"]["secondarystat"] == "root"
    assert n["f:/Users/<user>/a.txt"]["mainstat"] == "a.txt"


def test_user_nodes():
    """Users: one node per account, owner edges only to processes already shown, refs resolved, distinct style."""
    g = {"ts": 1, "nodes": [{"id": "p:1", "kind": "process", "name": "Notes", "pid": 1, "uid": 501},
                            {"id": "p:2", "kind": "process", "name": "nc", "pid": 2, "uid": 0},
                            {"id": "p:3", "kind": "process", "name": "idle", "pid": 3, "uid": 501},
                            {"id": "u:501", "kind": "user", "name": "user-" + "ab" * 12, "pid": 0, "uid": 501},
                            {"id": "u:0", "kind": "user", "name": "root", "pid": 0, "uid": 0}],
         "edges": [{"source": "p:1", "target": "p:2", "kind": "unix", "label": "", "count": 1}]}
    flat = flatten_graph(g, [], {"unix", "owner"}, "", True, lambda n: "Jane Smith (jsmith)" if n.startswith("user-") else n)
    n = {x["id"]: x for x in flat["nodes"]}
    assert set(n) == {"p:1", "p:2", "u:501", "u:0"}  # p:3 has no IPC: its owner edge does not pull it in
    assert n["u:501"]["title"] == "Jane Smith (jsmith)" and n["u:501"]["icon"] == "user"
    assert n["u:501"]["subtitle"] == "owns 1 process" and n["u:501"]["nodeRadius"] > n["p:1"]["nodeRadius"]
    assert n["u:501"]["color"] != n["p:1"]["color"] and n["p:1"]["icon"] == ""
    owners = [(e["source"], e["target"]) for e in flat["edges"] if e["detail__kind"] == "owner"]
    assert sorted(owners) == [("u:0", "p:2"), ("u:501", "p:1")]
    no_owner = flatten_graph(g, [], {"unix"}, "", True)
    assert not any(x["detail__kind"] == "user" for x in no_owner["nodes"])


def test_resolve_graph_user(tmp_path):
    index = Index(str(tmp_path / "i.db"))
    key = b"k" * 32
    index.import_directory("tenant-demo", key, [{"macos_user": "jsmith", "full_name": "Jane Smith"}])
    from app.main import identity_ref
    ref = identity_ref(key, "tenant-demo", "user", "jsmith")
    assert index.resolve_graph_user("tenant-demo", "user-" + ref[:24]) == "Jane Smith (jsmith)"
    assert index.resolve_graph_user("other-tenant", "user-" + ref[:24]).startswith("unknown user")  # other tenant
    assert index.resolve_graph_user("tenant-demo", "user-" + "0" * 24).startswith("unknown user")
    assert index.resolve_graph_user("tenant-demo", "_windowserver") == "_windowserver"


def test_empty_results_are_placeholders(tmp_path):
    """Grafana's Node Graph fails on an empty frame: no snapshot, or no match, gives one gray node and a self-edge."""
    c = TestClient(create_app(Index(str(tmp_path / "i.db")), MemoryStore()))
    for q in ("endpoint=nope&table=nodes", "endpoint=nope&table=edges"):
        rows = c.get("/v1/admin/graph?" + q).json()
        assert len(rows) == 1 and rows[0]["id"] in ("none", "e-none")
    nodes = c.get("/v1/admin/graph?endpoint=nope&table=nodes").json()
    assert nodes[0]["title"] == "no snapshot for this endpoint"


def test_people_and_user_process_switches():
    g = {"ts": 1, "nodes": [{"id": "p:1", "kind": "process", "name": "Notes", "pid": 1, "uid": 501},
                            {"id": "p:2", "kind": "process", "name": "launchd", "pid": 2, "uid": 0},
                            {"id": "p:3", "kind": "process", "name": "Safari", "pid": 3, "uid": 501},
                            {"id": "p:4", "kind": "process", "name": "nobodyd", "pid": 4, "uid": 4294967294},
                            {"id": "r/1.2.3.4", "kind": "remote", "name": "1.2.3.4"},
                            {"id": "u:501", "kind": "user", "name": "alice", "uid": 501},
                            {"id": "u:0", "kind": "user", "name": "root", "uid": 0}],
         "edges": [{"source": "p:1", "target": "p:2", "kind": "unix", "label": "", "count": 1},
                   {"source": "p:1", "target": "p:3", "kind": "pipe", "label": "", "count": 1},
                   {"source": "p:4", "target": "r/1.2.3.4", "kind": "network", "label": ":443", "count": 1}]}
    kinds = {"owner", "unix", "pipe", "network"}
    ids = lambda f: {x["id"] for x in f["nodes"]}
    everything = flatten_graph(g, [], kinds, "", True)
    assert {"u:0", "u:501", "p:2", "p:4", "r/1.2.3.4"} <= ids(everything)
    people = flatten_graph(g, [], kinds, "", True, people_only=True)
    assert "u:0" not in ids(people) and "u:501" in ids(people) and "p:2" in ids(people)  # root's processes stay
    mine = flatten_graph(g, [], kinds, "", True, people_only=True, user_processes=True)
    assert ids(mine) == {"p:1", "p:3", "u:501"}  # system processes, and the remote only they reached, are gone


def test_remote_host_labels():
    from app.main import short_label
    assert short_label("lb-140-82-112-21-iad.github.com", "remote") == "github.com"
    assert short_label("ip:1a2b3c4d", "remote") == "ip:1a2b3c4d"
    assert short_label("com.apple.WebKit.Networking", "process") == "com.apple.Web…"


def test_timeline_and_step(tmp_path):
    """The timeline lists every snapshot with its size and incidents; the step bar finds the neighbours."""
    c = client(tmp_path)
    for k in range(15):  # a snapshot a minute
        c.post("/v1/graph", headers=CERT, json=snapshot(T0 + k * 60_000))
    c.post("/v1/events", headers=CERT, json=[{
        "specversion": "1.0", "id": "c2", "source": "ieso://endpoint/ep-demo", "type": "com.ieso.ProcessCrashDetected",
        "time": iso(T0 + 3 * 60_000 - 5_000), "data": {"scope": "system", "process": "dbserver", "pid": 200}}])
    rows = c.get(f"/v1/admin/graph/timeline?endpoint=ep-demo&start={T0}&end={T0 + 14 * 60_000}").json()
    assert len(rows) == 15 and rows[0]["time"] == T0 and rows[0]["processes"] == 3 and rows[0]["links"] == 4
    assert [r["incidents"] for r in rows].index(1) == 3 and sum(r["incidents"] for r in rows) == 1

    step = c.get(f"/v1/admin/graph/step?endpoint=ep-demo&pick={T0 + 5 * 60_000 + 30_000}").json()[0]
    assert step["current"] == T0 + 5 * 60_000 and step["mode"] == "picked moment"
    assert step["back1"] == T0 + 4 * 60_000 and step["fwd1"] == T0 + 6 * 60_000
    assert step["back10"] is None and step["fwd10"] == T0 + 14 * 60_000 and step["latest"] == T0 + 14 * 60_000
    end = c.get(f"/v1/admin/graph/step?endpoint=ep-demo&at={T0 + 14 * 60_000}&pick=").json()[0]
    assert end["mode"] == "end of the time range" and end["fwd1"] is None and end["back10"] == T0 + 4 * 60_000

    picked = c.get(f"/v1/admin/graph?endpoint=ep-demo&at={T0 + 14 * 60_000}&pick={T0 + 60_000}").json()
    assert picked["ts"] == T0 + 60_000  # pick wins over the end of the range


def test_endpoint_selection_all(tmp_path):
    """The endpoint timeline defaults to All (".+"): the one endpoint with graphs is shown; several need a pick."""
    from app.main import match_graph_endpoint
    assert match_graph_endpoint(".+", ["ep-demo"]) == ("ep-demo", "")
    assert match_graph_endpoint("$__all", ["ep-demo"]) == ("ep-demo", "")
    assert match_graph_endpoint("{ep-demo,ep-0001}", ["ep-demo"]) == ("ep-demo", "")
    assert match_graph_endpoint(".+", ["ep-a", "ep-b"])[0] is None
    assert match_graph_endpoint("ep-zzz", ["ep-demo"])[0] is None
    c = client(tmp_path)
    c.post("/v1/graph", headers=CERT, json=snapshot(T0))
    assert c.get(f"/v1/admin/graph?endpoint=.%2B&at={T0 + 1000}").json()["ts"] == T0
    assert c.get(f"/v1/admin/graph/step?endpoint=.%2B&at={T0 + 1000}").json()[0]["current"] == T0
    assert len(c.get(f"/v1/admin/graph/timeline?endpoint=.%2B&start={T0}&end={T0 + 1000}").json()) == 1


def test_incidents_only():
    """1 = only processes with an incident (and edges among them); 2 = those and their neighbours."""
    g = {"ts": 1, "nodes": [{"id": "p:1", "kind": "process", "name": "Notes", "pid": 1, "uid": 501},
                            {"id": "p:2", "kind": "process", "name": "helper", "pid": 2, "uid": 501},
                            {"id": "p:3", "kind": "process", "name": "Safari", "pid": 3, "uid": 501},
                            {"id": "r/1.2.3.4", "kind": "remote", "name": "1.2.3.4"},
                            {"id": "u:501", "kind": "user", "name": "alice", "uid": 501}],
         "edges": [{"source": "p:1", "target": "p:2", "kind": "unix", "label": "", "count": 1},
                   {"source": "p:1", "target": "r/1.2.3.4", "kind": "network", "label": ":443", "count": 1},
                   {"source": "p:2", "target": "p:3", "kind": "pipe", "label": "", "count": 1}]}
    crash = [{"kind": "crash", "data": {"process": "Notes", "pid": 1}}]
    kinds = {"owner", "unix", "pipe", "network"}
    ids = lambda f: {x["id"] for x in f["nodes"]}
    assert ids(flatten_graph(g, crash, kinds, "", True, incidents_only=1)) == {"p:1", "u:501"}
    assert ids(flatten_graph(g, crash, kinds, "", True, incidents_only=2)) == {"p:1", "p:2", "r/1.2.3.4", "u:501"}
    assert flatten_graph(g, [], kinds, "", True, incidents_only=1)["nodes"] == []


def test_node_icons():
    """Processes: name inside; users, remote hosts and files: an icon, name under it, each its own color."""
    g = {"ts": 1, "nodes": [{"id": "p:1", "kind": "process", "name": "Notes", "pid": 1, "uid": 501},
                            {"id": "r/1.2.3.4", "kind": "remote", "name": "gitlab.example.net"},
                            {"id": "f:/Users/<user>/a.txt", "kind": "file", "name": "/Users/<user>/a.txt"},
                            {"id": "u:501", "kind": "user", "name": "alice", "uid": 501}],
         "edges": [{"source": "p:1", "target": "r/1.2.3.4", "kind": "network", "label": ":443", "count": 1},
                   {"source": "p:1", "target": "f:/Users/<user>/a.txt", "kind": "file", "label": "", "count": 1}]}
    n = {x["id"]: x for x in flatten_graph(g, [])["nodes"]}
    assert n["p:1"]["icon"] == "" and n["p:1"]["mainstat"] == "Notes"
    assert n["r/1.2.3.4"]["icon"] == "cloud" and n["r/1.2.3.4"]["title"] == "gitlab.example.net"
    assert n["r/1.2.3.4"]["subtitle"] == "remote host · 1 link"
    assert n["f:/Users/<user>/a.txt"]["icon"] == "file-alt" and n["f:/Users/<user>/a.txt"]["title"] == "a.txt"
    assert n["u:501"]["icon"] == "user"
    assert len({n[k]["color"] for k in n}) == 4


def test_detection_link_fields():
    """A red node's menu opens its latest detection (by incident id, time range around it); others their process."""
    g = {"ts": T0, "nodes": [{"id": "p:1", "kind": "process", "name": "Notes", "pid": 1, "uid": 501},
                             {"id": "p:2", "kind": "process", "name": "helper", "pid": 2, "uid": 501}],
         "edges": [{"source": "p:1", "target": "p:2", "kind": "unix", "label": "", "count": 1}]}
    incs = [{"id": "older", "time": iso(T0 - 600_000), "kind": "crash", "data": {"process": "Notes", "pid": 1}},
            {"id": "newer", "time": iso(T0 - 60_000), "kind": "hang", "data": {"process": "Notes", "pid": 1}}]
    n = {x["id"]: x for x in flatten_graph(g, incs)["nodes"]}
    assert n["p:1"]["link_detection"] == "newer" and n["p:1"]["link_detection_title"].startswith("Open the detection: hang")
    assert n["p:1"]["link_det_from"] < T0 - 60_000 < n["p:1"]["link_det_to"]
    assert n["p:2"]["link_detection"] == "helper" and n["p:2"]["link_detection_title"] == "Detections for helper"


def test_node_metrics():
    """A process node's menu shows CPU, memory, disk and network; unknown values say n/a; other nodes are blank."""
    g = {"ts": 1, "nodes": [{"id": "p:1", "kind": "process", "name": "Notes", "pid": 1, "uid": 501,
                             "cpu": 1234, "mem": 512 * 1024 * 1024, "dr": 1536, "dw": 0, "ni": 2048, "no": 10},
                            {"id": "p:2", "kind": "process", "name": "new", "pid": 2, "uid": 501, "mem": 4096},
                            {"id": "r/1.2.3.4", "kind": "remote", "name": "1.2.3.4"}],
         "edges": [{"source": "p:1", "target": "p:2", "kind": "unix", "label": "", "count": 1},
                   {"source": "p:1", "target": "r/1.2.3.4", "kind": "network", "label": ":443", "count": 1}]}
    n = {x["id"]: x for x in flatten_graph(g, [])["nodes"]}
    assert n["p:1"]["detail__cpu"] == "12.3 %" and n["p:1"]["detail__memory"] == "512.0 MB"
    assert n["p:1"]["detail__disk"] == "read 1.5 KB/s · write 0 B/s"
    assert n["p:1"]["detail__network"] == "in 2.0 KB/s · out 10 B/s"
    assert n["p:2"]["detail__cpu"].startswith("n/a") and n["p:2"]["detail__memory"] == "4.0 KB"
    assert n["p:2"]["detail__network"] == "n/a"
    assert n["r/1.2.3.4"]["detail__cpu"] == ""


def test_node_gpu_and_power():
    """GPU as % of a GPU; power as watts (Apple silicon) and/or the Energy Impact score; n/a when unknown."""
    g = {"ts": 1, "nodes": [{"id": "p:1", "kind": "process", "name": "Robot", "pid": 1, "uid": 501,
                             "gpu": 2500, "pw": 1500, "ei": 2345},
                            {"id": "p:2", "kind": "process", "name": "intel", "pid": 2, "uid": 501, "gpu": 0, "ei": 120},
                            {"id": "p:3", "kind": "process", "name": "low", "pid": 3, "uid": 501, "pw": 80},
                            {"id": "p:4", "kind": "process", "name": "none", "pid": 4, "uid": 501, "gpu": -1},
                            {"id": "r/1.2.3.4", "kind": "remote", "name": "1.2.3.4"}],
         "edges": [{"source": "p:1", "target": "p:2", "kind": "unix", "label": "", "count": 1},
                   {"source": "p:3", "target": "p:4", "kind": "unix", "label": "", "count": 1},
                   {"source": "p:1", "target": "r/1.2.3.4", "kind": "network", "label": ":443", "count": 1}]}
    n = {x["id"]: x for x in flatten_graph(g, [])["nodes"]}
    assert n["p:1"]["detail__gpu"] == "25.0 %" and n["p:1"]["detail__power"] == "1.50 W · energy impact 23.4"
    assert n["p:2"]["detail__gpu"] == "0.0 %" and n["p:2"]["detail__power"] == "energy impact 1.2"
    assert n["p:3"]["detail__power"] == "80 mW"
    assert n["p:4"]["detail__gpu"] == "n/a" and n["p:4"]["detail__power"] == "n/a"
    assert n["r/1.2.3.4"]["detail__gpu"] == "" and n["r/1.2.3.4"]["detail__power"] == ""


def test_filters_ignore_case():
    """Focus, kinds, endpoint selection and incident process names match whatever the case."""
    g = {"ts": 1, "nodes": [{"id": "p:1", "kind": "process", "name": "DemoApp", "pid": 1, "uid": 501},
                            {"id": "p:2", "kind": "process", "name": "helper", "pid": 2, "uid": 501},
                            {"id": "p:3", "kind": "process", "name": "other", "pid": 3, "uid": 501}],
         "edges": [{"source": "p:1", "target": "p:2", "kind": "unix", "label": "", "count": 1},
                   {"source": "p:3", "target": "p:2", "kind": "pipe", "label": "", "count": 1}]}
    ids = lambda flat: {n["id"] for n in flat["nodes"]}
    assert ids(flatten_graph(g, [], focus="demoapp")) == {"p:1", "p:2"}
    assert ids(flatten_graph(g, [], focus="  DEMOAPP ")) == {"p:1", "p:2"}
    assert ids(flatten_graph(g, [], kinds={"PIPE"})) == {"p:2", "p:3"}
    inc = [{"id": "i1", "time": "2026-01-01T00:00:00Z", "kind": "crash", "data": {"process": "demoapp"}}]
    hot = {n["id"]: n["detail__incident"] for n in flatten_graph(g, inc)["nodes"]}
    assert hot["p:1"] == "yes" and hot["p:2"] == "no"
    assert match_graph_endpoint("EP-Demo", ["ep-demo", "ep-other"]) == ("ep-demo", "")
    assert match_graph_endpoint("EP-D.*", ["ep-demo", "ep-other"]) == ("ep-demo", "")


def test_ai_workload_nodes():
    """FR-24: AI workload processes show their workload and loaded modules in the node menu; others show nothing."""
    g = {"ts": 1, "nodes": [
        {"id": "p:1", "kind": "process", "name": "claude", "pid": 1, "uid": 501, "ai": "Claude Code", "air": "agent",
         "mods": ["node:@anthropic-ai/sdk", "libggml.dylib", "+40 more"]},
        {"id": "p:2", "kind": "process", "name": "git", "pid": 2, "uid": 501, "ai": "Claude Code", "air": "member"},
        {"id": "p:3", "kind": "process", "name": "Finder", "pid": 3, "uid": 501}],
        "edges": [{"source": "p:1", "target": "p:2", "kind": "parent", "label": "", "count": 1},
                  {"source": "p:3", "target": "p:1", "kind": "unix", "label": "", "count": 1}]}
    n = {x["id"]: x for x in flatten_graph(g, [])["nodes"]}
    assert n["p:1"]["detail__ai"] == "Claude Code (agent)"
    assert n["p:1"]["detail__modules"] == "42 loaded"
    assert n["p:1"]["detail__modules_01"] == "node:@anthropic-ai/sdk, libggml.dylib, +40 more"
    assert n["p:1"]["detail__modules_02"] == ""
    assert n["p:2"]["detail__ai"] == "member of Claude Code" and n["p:2"]["detail__modules"] == "none readable"
    assert n["p:3"]["detail__ai"] == "" and n["p:3"]["detail__modules"] == ""


def test_ai_modules_short_lines():
    """Many modules fold into at most 12 lines of <= 48 characters (plus the "+N more" tail), so the menu stays narrow."""
    mods = [f"python:package_{i:03d}" for i in range(80)]
    n = {x["id"]: x for x in flatten_graph({"ts": 1, "nodes": [
        {"id": "p:1", "kind": "process", "name": "python3", "pid": 1, "uid": 501, "ai": "python3", "air": "runtime",
         "mods": mods + ["+25 more"]}, {"id": "p:2", "kind": "process", "name": "zsh", "pid": 2, "uid": 501}],
        "edges": [{"source": "p:1", "target": "p:2", "kind": "parent", "label": "", "count": 1}]}, [])["nodes"]}
    rows = [n["p:1"][f"detail__modules_{k:02d}"] for k in range(1, 13)]
    assert n["p:1"]["detail__modules"] == "105 loaded"
    assert all(rows) and all(len(r) <= 48 for r in rows[:-1]) and rows[-1].endswith("+81 more")


def _detection_graph(tmp_path):
    client = TestClient(create_app(Index(str(tmp_path / "i.db")), MemoryStore()))
    hdr = {"X-Client-CN": "ep-demo", "X-Client-Org": "tenant-demo"}
    t = int(datetime(2026, 12, 15, 10, 0, tzinfo=timezone.utc).timestamp() * 1000)
    g = {"ts": t + 30_000, "nodes": [
        {"id": "p:1", "kind": "process", "name": "launchd", "pid": 1, "uid": 0},
        {"id": "p:10", "kind": "process", "name": "claude", "pid": 10, "uid": 501, "ai": "Claude Code", "air": "agent"},
        {"id": "p:11", "kind": "process", "name": "zsh", "pid": 11, "uid": 501, "ai": "Claude Code", "air": "member"},
        {"id": "p:12", "kind": "process", "name": "git", "pid": 12, "uid": 501, "ai": "Claude Code", "air": "member"},
        {"id": "p:20", "kind": "process", "name": "Finder", "pid": 20, "uid": 501},
        {"id": "p:30", "kind": "process", "name": "Safari", "pid": 30, "uid": 501},
        {"id": "r/160.79.104.10", "kind": "remote", "name": "160.79.104.10"},
        {"id": "u:501", "kind": "user", "name": "user-abc", "uid": 501}],
        "edges": [{"source": "p:1", "target": "p:10", "kind": "parent", "label": "", "count": 1},
                  {"source": "p:10", "target": "p:11", "kind": "parent", "label": "", "count": 1},
                  {"source": "p:11", "target": "p:12", "kind": "parent", "label": "", "count": 1},
                  {"source": "p:10", "target": "r/160.79.104.10", "kind": "network", "label": ":443", "count": 1},
                  {"source": "p:20", "target": "p:30", "kind": "unix", "label": "", "count": 1}]}
    assert client.post("/v1/graph", headers=hdr, json={
        "specversion": "1.0", "id": "g1", "source": "ieso://endpoint/ep-demo", "type": "com.ieso.ProcessGraphSnapshot",
        "data": {"graph": json.dumps(g)}}).status_code == 200
    iso = "2026-12-15T10:00:00.000Z"
    client.post("/v1/events", headers=hdr, json=[
        {"specversion": "1.0", "id": "tool-1", "source": "ieso://endpoint/ep-demo", "type": "com.ieso.AiToolUsed",
         "time": iso, "data": {"scope": "system", "workload_id": "ai-10-123", "workload": "Claude Code", "tool": "git",
                               "pid": 12}},
        {"specversion": "1.0", "id": "file-1", "source": "ieso://endpoint/ep-demo", "type": "com.ieso.FileAccessObserved",
         "time": iso, "data": {"path": "/Users/<user>/Secrets/plan.txt", "operation": "read", "process": "Finder",
                               "pid": 20}}])
    return client


def test_detection_shows_everyone_involved(tmp_path):
    """A Detections row opens the graph of its detection: an AI tool shows the whole workload (root and every process
    under it) with its neighbours and owner, whatever the dashboard's endpoint, time and filters."""
    client = _detection_graph(tmp_path)
    nodes = {n["id"]: n for n in client.get("/v1/admin/graph", params={
        "endpoint": "$__all", "at": 1, "kinds": "unix", "detection": "tool-1", "table": "nodes"}).json()}
    assert {"p:10", "p:11", "p:12", "r/160.79.104.10", "u:501", "p:1"} <= set(nodes)
    assert "p:20" not in nodes and "p:30" not in nodes
    assert nodes["p:12"]["secondarystat"].startswith("INCIDENT")
    assert nodes["p:12"]["link_detection"] == "tool-1"


def test_detection_watched_file(tmp_path):
    """A watched-file detection shows the file, linked to the process that touched it, and that process's peers."""
    client = _detection_graph(tmp_path)
    flat = client.get("/v1/admin/graph", params={"endpoint": "ep-demo", "detection": "file-1"}).json()
    ids = {n["id"] for n in flat["nodes"]}
    assert {"p:20", "p:30", "f:/Users/<user>/Secrets/plan.txt"} <= ids and "p:10" not in ids
    assert {"source": "p:20", "target": "f:/Users/<user>/Secrets/plan.txt"} in \
        [{"source": e["source"], "target": e["target"]} for e in flat["edges"]]
    missing = client.get("/v1/admin/graph", params={"endpoint": "ep-demo", "detection": "nope", "table": "nodes"}).json()
    assert missing[0]["title"] == "no such detection"


def test_files_switch_hides_file_objects(tmp_path):
    """files=0 (the dashboard's "File objects: hide") drops every file node and its edges, the detection view too;
    processes stay."""
    client = _detection_graph(tmp_path)
    shown = client.get("/v1/admin/graph", params={"endpoint": "ep-demo", "detection": "file-1"}).json()
    hidden = client.get("/v1/admin/graph", params={"endpoint": "ep-demo", "detection": "file-1", "files": "0"}).json()
    fid = "f:/Users/<user>/Secrets/plan.txt"
    assert fid in {n["id"] for n in shown["nodes"]}
    assert fid not in {n["id"] for n in hidden["nodes"]} and "p:20" in {n["id"] for n in hidden["nodes"]}
    assert all(fid not in (e["source"], e["target"]) for e in hidden["edges"])


def test_ai_files_table(tmp_path):
    """FR-24 --ai-files: ai_file edges of each snapshot become rows of the "files touched by AI workloads" table,
    one per (workload, process, file) over the range, ops merged strongest first; exited tools are marked."""
    c = client(tmp_path)

    def snap(ts, edges):
        g = {"ts": ts, "nodes": [
            {"id": "p:10", "kind": "process", "name": "claude", "pid": 10, "uid": 501, "ai": "Claude Code", "air": "agent"},
            {"id": "p:12", "kind": "process", "name": "git", "pid": 12, "uid": -1, "ai": "Claude Code", "air": "member",
             "gone": 1},
            {"id": "f:/Users/<user>/p/main.py", "kind": "file", "name": "/Users/<user>/p/main.py"},
            {"id": "f:/Users/<user>/p/.git/HEAD", "kind": "file", "name": "/Users/<user>/p/.git/HEAD"}],
            "edges": edges}
        return {"specversion": "1.0", "id": f"g{ts}", "source": "ieso://endpoint/ep-demo",
                "type": "com.ieso.ProcessGraphSnapshot", "data": {"graph": json.dumps(g)}}

    assert c.post("/v1/graph", headers=CERT, json=snap(T0, [
        {"source": "p:10", "target": "f:/Users/<user>/p/main.py", "kind": "ai_file", "label": "read", "count": 2},
        {"source": "p:12", "target": "f:/Users/<user>/p/.git/HEAD", "kind": "ai_file", "label": "read", "count": 1},
        {"source": "p:10", "target": "p:12", "kind": "parent", "label": "", "count": 1}])).status_code == 200
    assert c.post("/v1/graph", headers=CERT, json=snap(T0 + 60_000, [
        {"source": "p:10", "target": "f:/Users/<user>/p/main.py", "kind": "ai_file", "label": "write,read",
         "count": 3}])).status_code == 200
    rows = c.get("/v1/admin/graph/ai_files", params={"endpoint": "ep-demo", "start": T0 - 1, "end": T0 + 120_000}).json()
    by_file = {r["file"]: r for r in rows}
    main = by_file["/Users/<user>/p/main.py"]
    assert main["ops"] == "write,read" and main["count"] == 5 and main["workload"] == "Claude Code"
    assert main["time"] == T0 + 60_000 and main["first"] == T0 and main["exited"] == ""
    head = by_file["/Users/<user>/p/.git/HEAD"]
    assert head["process"] == "git" and head["exited"] == "yes"
    assert [r["file"] for r in rows][0] == "/Users/<user>/p/main.py", "latest first"
    only = c.get("/v1/admin/graph/ai_files", params={"endpoint": "ep-demo", "start": T0 - 1, "end": T0 + 120_000,
                                                      "match": "GIT"}).json()
    assert [r["file"] for r in only] == ["/Users/<user>/p/.git/HEAD"]
    empty = c.get("/v1/admin/graph/ai_files", params={"endpoint": "ep-demo", "start": 1, "end": 2}).json()
    assert len(empty) == 1 and empty[0]["count"] == 0 and "--ai-files" in empty[0]["file"]
    nodes = {n["id"]: n for n in c.get("/v1/admin/graph", params={"endpoint": "ep-demo", "at": T0 + 1,
                                                                    "table": "nodes"}).json()}
    assert nodes["p:12"]["subtitle"] == "pid 12 · exited"


def _text_event(eid, iso_time, **data):
    base = {"scope": "system", "workload": "Claude Code", "process": "claude", "pid": 10, "source": "proxy",
            "provider": "anthropic", "model": "claude-opus-5-5", "prompt": "Fix   the\\ntest", "reply": "Done.",
            "tool_calls": '[{"id":"toolu_1","name":"Edit","input":{}}]', "tokens_in": 120, "tokens_out": 30,
            "status": 200, "user_ref": "r" * 32}
    base.update(data)
    return {"specversion": "1.0", "id": eid, "source": "ieso://endpoint/ep-demo", "type": "com.ieso.AiInferenceText",
            "time": iso_time, "data": base}


def test_ai_texts_stored_apart_from_incidents(tmp_path):
    """FR-25: inference text goes to its own table (deduped by id), never to events: the fleet view, the
    investigator's incidents and the Detections stream never see prompts. Listed newest first with previews and
    matched case-insensitively; one exchange reads in full."""
    c = client(tmp_path)
    t0 = "2026-12-15T10:00:00.000Z"
    batch = [_text_event("txt-1", t0), _text_event("txt-2", "2026-12-15T10:01:00.000Z", prompt="x" * 500,
                                                   reply="Second", model="gpt-5.5", provider="openai")]
    assert c.post("/v1/events", headers=CERT, json=batch).json() == {"accepted": 2, "duplicates": 0}
    assert c.post("/v1/events", headers=CERT, json=batch[:1]).json() == {"accepted": 0, "duplicates": 1}
    assert c.get("/v1/incidents", headers=CERT, params={"endpoint": "ep-demo"}).json() == []
    fleet = c.get("/v1/admin/fleet").json()
    assert isinstance(fleet, list)
    assert "txt-1" not in json.dumps(fleet) and "Fix" not in json.dumps(fleet)
    start = int(datetime(2026, 12, 15, 9, tzinfo=timezone.utc).timestamp() * 1000)
    rows = c.get("/v1/admin/ai_texts", params={"endpoint": "$__all", "start": start, "end": start + 7_200_000}).json()
    assert [r["id"] for r in rows] == ["txt-2", "txt-1"]
    first = rows[1]
    assert first["prompt"] == "Fix the\\ntest" or first["prompt"].startswith("Fix the")
    assert first["tools"] == "Edit" and first["tokens"] == "120 / 30" and first["user"].startswith("unknown user")
    assert len(rows[0]["prompt"]) <= 160 and rows[0]["prompt"].endswith("…")
    only = c.get("/v1/admin/ai_texts", params={"endpoint": "ep-demo", "start": start, "end": start + 7_200_000,
                                                "match": "GPT"}).json()
    assert [r["id"] for r in only] == ["txt-2"]
    full = {r["part"]: r["text"] for r in c.get("/v1/admin/ai_texts/txt-2").json()}
    assert full["Prompt"] == "x" * 500 and full["Reply"] == "Second" and "openai gpt-5.5 via proxy" in full["Exchange"]
    assert '"name": "Edit"' in full["Tool calls"]
    assert c.get("/v1/admin/ai_texts/$text").json()[0]["part"] == ""
    empty = c.get("/v1/admin/ai_texts", params={"endpoint": "ep-demo", "start": 1, "end": 2}).json()
    assert len(empty) == 1 and "--ai-inference-text" in empty[0]["prompt"]
