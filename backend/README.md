# backend

Docker Compose stack for the demo (DESIGN.md §11, "demo choice" column). The sensor ships sanitized CloudEvents to it
over **TLS 1.3 + mTLS only**. TLS 1.2 handshakes are refused on every sensor-facing port (4318, 8443, 13133).

```sh
backend/certs/gen_certs.sh ep-demo      # local CA, server cert, endpoint client identity (out/, gitignored)
docker compose -f backend/docker-compose.yml up -d --build
scripts/e2e_backend.sh                  # sensor -> backend end to end: crash, hang, offline drill
```

| Service | Role | Port (localhost) |
| --- | --- | --- |
| `otel-collector` | OTLP/HTTP ingress, **TLS 1.3 + mTLS** (client cert must chain to our CA) → Prometheus + Loki | 4318; health 13133 (TLS 1.3 + mTLS) |
| `ingress` (nginx) | **TLS 1.3-only mTLS** termination for the control plane; forwards the verified cert CN/O | 8443 |
| `control-plane` | FastAPI: incident index (SQLite, dedupe by event id), sanitized bundle store, identity directory (FR-18) | internal 8000 |
| `object-store` | S3-compatible bundle storage (SeaweedFS) | internal |
| `prometheus` | metrics via native OTLP receiver | 9090 |
| `loki` | logs/events via native OTLP; `service_instance_id` label, `event_type` structured metadata | 3100 |
| `grafana` | dashboard "Ieso - endpoint timeline": endpoint telemetry, incident markers and the Detections table with who was affected, investigation reports + evidence chain (anonymous admin, demo only) | 3000 |

Control plane API (all calls through the mTLS ingress):

| Endpoint | Purpose |
| --- | --- |
| `POST /v1/events` | Incident-class CloudEvents; `INSERT OR IGNORE` by id; `source` must match the certificate CN |
| `PUT /v1/bundles/{incident_id}` | Sanitized bundle; `X-Bundle-SHA256` verified; stored under `bundles/<tenant>/<endpoint>/` |
| `GET /v1/incidents?endpoint=&kind=&signature=` | Incident index (FR-17) |
| `GET /v1/incidents/{id}` / `.../bundle` | Incident details / bundle download |
| `GET /v1/stats` | Accepted / duplicate counters (at-least-once delivery check) |

Internal admin API (backend network only; the ingress answers 403), for FR-18:

| Endpoint | Purpose |
| --- | --- |
| `PUT /v1/admin/directory` | Import people: `{"tenant": "tenant-demo", "users": [{"macos_user", "full_name", "corp_user", "department", "groups": [...]}]}`. The control plane computes the refs with the tenant key. |
| `GET /v1/admin/directory/resolve?user_ref=&group_refs=` | Resolve refs to a person (for checks and tests) |

**Asset graph (FR-23).**
- **Ingest:** the sensor sends a process-interaction snapshot every minute to `POST /v1/graph` (mTLS, through the
  ingress). The control plane keeps 24 h per endpoint.
- **Read:** `GET /v1/admin/graph?endpoint=&at=<ms>[&kinds=&process=&hide_parent=1&table=nodes|edges]` returns the
  Node Graph tables. Kinds: `owner` (user → process), `parent`, `unix`, `pipe`, `loopback`, `network`, `file`.
  User nodes' `user-<ref>` names are resolved from the graph tenant's FR-18 directory.
  `people_only=1` keeps user nodes for people only (uid 501 and up); `user_processes=1` keeps only processes people
  own (and what they reach). Both are switches on the dashboards (both on by default).
- **Endpoints and time travel:** `GET /v1/admin/graph/endpoints` lists endpoints that have graphs. `pick=<ms>` on
  `/v1/admin/graph` shows the snapshot at or before that moment. `GET /v1/admin/graph/timeline?endpoint=&start=&end=`
  gives one row per snapshot (processes, links, incidents). `GET /v1/admin/graph/step?endpoint=&at=&pick=` gives the
  shown snapshot and its neighbours (the step bar).
- **Grafana:** the *Ieso - asset graph* dashboard reads both through the **Infinity** data source plugin
  (`yesoreyeram-infinity-datasource` 3.7.1, installed via `GF_INSTALL_PLUGINS`; data source `Ieso API`, allowed host
  `http://control-plane:8000`).

**File accesses and behaviors (FR-19, FR-20).** `com.ieso.FileAccessObserved` (kind `file_access`, category `file`, shown in Grafana as *Data Protection*)
and `com.ieso.BehaviorObserved` (kind `behavior`, category `behavior`, shown as *Behavior*) are detections like the others. They get a
Detection line with identity, a green or blue Grafana marker, and a Detections row. The investigator skips them
(`classify()` returns `None`), because they're observations, not app failures.

**Who was affected (FR-18).**
- **What the Mac sends:** detections carry `user_ref` and `group_refs`, tenant-keyed HMAC refs computed by the
  sensor's PII filter. No names leave the Mac.
- **The key:** `IDENTITY_KEY` (`/certs/identity-hmac.key`, from `gen_certs.sh`; format `tenant=` + `key=<hex>`) is
  the same key the sensor gets with `--identity-key`.
- **Detection lines:** for each new crash, hang, resource anomaly or error dialog, the control plane resolves the
  refs from the `directory` table and pushes one line to Loki:
  `{service_name="ieso-detections"}`, `event_type="com.ieso.Detection"`, with a `category` label and user, full
  name, corporate user, department and groups in the JSON line. Retried deliveries add no second line.
- **What isn't sent:** identity is stripped from `/v1/admin/fleet`, so the investigator never sees it.
- **Without the key:** with no `IDENTITY_KEY`, the directory API answers 503 and detections show `no identity`.

Notes:
- **Transport scope:** the TLS 1.3 + mTLS rule covers every hop between endpoint and backend. Grafana, Prometheus
  and Loki are operator UIs bound to localhost, and the services talk to each other on the internal Docker network;
  both are plain HTTP in this demo.
- **Object store:** DESIGN.md first named MinIO, but MinIO no longer publishes container images. SeaweedFS speaks the
  same S3 API, so production S3 is a configuration change.
- **Identity:** tenant and endpoint come from the client certificate, never from the payload. The collector doesn't
  yet check `service.instance.id` against the certificate; at scale that check lives in the ingress tier.
- **Tests:** `cd backend/control-plane && pip install -r requirements-dev.txt && pytest -q`
