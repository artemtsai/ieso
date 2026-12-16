"""Ieso AI tap (FR-25): a mitmproxy addon that turns AI API traffic into one JSON line per exchange.

The sensor runs it (`mitmdump -s ai_tap.py --allow-hosts <AI provider hosts>` on 127.0.0.1) only with
`--ai-inference-text`, a tenant opt-in. mitmproxy decrypts only the allowed hosts; every other connection is an
opaque tunnel. Lines on stdout, read by the sensor's AI Workload actor:

  {"kind":"conn","port":<client port>,"host":...,"provider":...}       a client opened a tunnel to an AI host
  {"kind":"exchange","port":...,"host":...,"provider":...,"model":...,"prompt":...,"system":...,"reply":...,
   "tool_calls":"<JSON array>","tokens_in":N,"tokens_out":N,"bytes_out":N,"bytes_in":N,"ms":N,"status":N,
   "truncated":bool}

APIs understood: Anthropic Messages, OpenAI Chat Completions and Responses, Gemini generateContent, plus a generic
fallback ("prompt" / "completion" fields). Streams (SSE) are passed through as they arrive and reassembled here, so
the app sees no delay. Nothing is written to disk. The sensor redacts and caps again before anything leaves the Mac.
"""

import json
import sys
import time

try:  # the parsers below are plain functions, testable without mitmproxy
    from mitmproxy import ctx, http  # noqa: F401
except ImportError:  # pragma: no cover
    ctx = None

PROMPT_MAX = 64 * 1024
SYSTEM_MAX = 2 * 1024
REPLY_MAX = 64 * 1024
TOOLS_MAX = 16 * 1024
TOOL_INPUT_MAX = 4096
BODY_MAX = 8 * 1024 * 1024  # response bytes kept per exchange (a stream is still passed through in full)


def _cap(text, limit):
    """Cuts text to limit UTF-8 bytes; returns (text, cut)."""
    raw = text.encode("utf-8", "ignore")
    if len(raw) <= limit:
        return text, False
    return raw[:limit].decode("utf-8", "ignore"), True


def _text_of(content):
    """Text of a content value: a string, or the text parts of a block list (any provider's shape)."""
    if isinstance(content, str):
        return content
    out = []
    if isinstance(content, list):
        for b in content:
            if isinstance(b, str):
                out.append(b)
            elif isinstance(b, dict):
                t = b.get("type")
                if t in (None, "text", "input_text", "output_text") and isinstance(b.get("text"), str):
                    out.append(b["text"])
                elif t == "tool_result":
                    r = _text_of(b.get("content"))
                    if r.strip():
                        out.append("[tool result] " + r)
    return "\n".join(x for x in out if x)


def _tool(id_, name, inp):
    if isinstance(inp, str):
        try:
            inp = json.loads(inp) if inp.strip() else None
        except ValueError:
            pass
    text = json.dumps(inp, ensure_ascii=False)
    if len(text) > TOOL_INPUT_MAX:
        inp = _cap(text, TOOL_INPUT_MAX)[0] + "...[truncated]"
    return {"id": id_ or "", "name": name or "", "input": inp}


def _tools_json(tools):
    """JSON array of tool calls, whole items only, within TOOLS_MAX; returns (json, cut)."""
    out, size, cut = [], 2, False
    for t in tools:
        item = json.dumps(t, ensure_ascii=False)
        if size + len(item) + 1 > TOOLS_MAX:
            cut = True
            break
        out.append(t)
        size += len(item) + 1
    return (json.dumps(out, ensure_ascii=False) if out else ""), cut


# ---------------- requests ----------------

def parse_request(path, body):
    """(model, system, prompt) of a request body. The prompt is the new part: the trailing user / tool turns."""
    try:
        req = json.loads(body) if body else {}
    except ValueError:
        return "", "", ""
    if not isinstance(req, dict):
        return "", "", ""
    model = str(req.get("model") or "")
    if not model and "/models/" in path:  # Gemini: /v1beta/models/<model>:generateContent
        model = path.split("/models/", 1)[1].split(":", 1)[0]
    system = ""
    prompt_parts = []
    if isinstance(req.get("messages"), list):  # Anthropic Messages, OpenAI Chat Completions
        system = _text_of(req.get("system")) if req.get("system") else ""
        msgs = req["messages"]
        for m in msgs:
            if isinstance(m, dict) and m.get("role") in ("system", "developer") and not system:
                system = _text_of(m.get("content"))
        for m in reversed(msgs):  # the trailing user / tool turns, back to the last assistant turn
            if not isinstance(m, dict) or m.get("role") == "assistant":
                break
            if m.get("role") in ("user", "tool"):
                t = _text_of(m.get("content"))
                if m.get("role") == "tool" and t:
                    t = "[tool result] " + t
                if t:
                    prompt_parts.insert(0, t)
    elif "input" in req:  # OpenAI Responses
        system = str(req.get("instructions") or "")
        inp = req["input"]
        if isinstance(inp, str):
            prompt_parts.append(inp)
        elif isinstance(inp, list):
            for item in reversed(inp):
                if not isinstance(item, dict):
                    continue
                if item.get("role") == "assistant" or item.get("type") in ("function_call", "reasoning"):
                    break
                if item.get("type") == "function_call_output":
                    prompt_parts.insert(0, "[tool result] " + _text_of(item.get("output")))
                elif item.get("role") == "user":
                    prompt_parts.insert(0, _text_of(item.get("content")))
    elif isinstance(req.get("contents"), list):  # Gemini
        si = req.get("systemInstruction") or req.get("system_instruction") or {}
        system = _text_of((si or {}).get("parts")) if isinstance(si, dict) else ""
        for c in reversed(req["contents"]):
            if not isinstance(c, dict) or c.get("role") == "model":
                break
            parts = c.get("parts") or []
            text = _text_of([p for p in parts if isinstance(p, dict) and "text" in p])
            for p in parts:
                if isinstance(p, dict) and "functionResponse" in p:
                    text += ("\n" if text else "") + "[tool result] " + json.dumps(p["functionResponse"].get("response"))
            if text:
                prompt_parts.insert(0, text)
    elif isinstance(req.get("prompt"), str):  # generic (claude.ai completion, legacy completions)
        prompt_parts.append(req["prompt"])
    return model, system, "\n\n".join(p for p in prompt_parts if p)


# ---------------- responses ----------------

class Reply:
    """A reply being assembled from a JSON body or SSE events."""

    def __init__(self):
        self.text, self.model, self.tin, self.tout = [], "", 0, 0
        self.tools = {}  # index/id -> {"id","name","args":[]}

    def tool(self, key, id_=None, name=None):
        t = self.tools.setdefault(key, {"id": "", "name": "", "args": []})
        if id_:
            t["id"] = id_
        if name:
            t["name"] = name
        return t

    def calls(self):
        return [_tool(t["id"], t["name"], "".join(a if isinstance(a, str) else json.dumps(a) for a in t["args"]))
                for t in self.tools.values()]


def _anthropic_message(m, r):
    r.model = m.get("model") or r.model
    u = m.get("usage") or {}
    r.tin = max(r.tin, sum(int(u.get(k) or 0) for k in ("input_tokens", "cache_read_input_tokens",
                                                         "cache_creation_input_tokens")))
    r.tout = max(r.tout, int(u.get("output_tokens") or 0))
    for i, b in enumerate(m.get("content") or []):
        if b.get("type") == "text":
            r.text.append(b.get("text") or "")
        elif b.get("type") == "tool_use":
            r.tool(("a", i), b.get("id"), b.get("name"))["args"].append(json.dumps(b.get("input")))


def _openai_response(resp, r):
    r.model = resp.get("model") or r.model
    u = resp.get("usage") or {}
    r.tin = max(r.tin, int(u.get("input_tokens") or 0))
    r.tout = max(r.tout, int(u.get("output_tokens") or 0))
    r.text = []
    r.tools = {}
    for i, item in enumerate(resp.get("output") or []):
        if item.get("type") == "message":
            r.text.append(_text_of(item.get("content")))
        elif item.get("type") in ("function_call", "custom_tool_call"):
            r.tool(("r", i), item.get("call_id"), item.get("name"))["args"].append(
                item.get("arguments") or item.get("input") or "")


def _feed(obj, r):
    """One JSON object: a whole body or one stream event, of any provider."""
    if not isinstance(obj, dict):
        return
    t = obj.get("type", "")
    if t == "message":  # Anthropic body
        _anthropic_message(obj, r)
    elif t == "message_start":
        _anthropic_message(obj.get("message") or {}, r)
    elif t == "content_block_start":
        b = obj.get("content_block") or {}
        if b.get("type") == "tool_use":
            r.tool(("a", obj.get("index")), b.get("id"), b.get("name"))
        elif b.get("type") == "text" and b.get("text"):
            r.text.append(b["text"])
    elif t == "content_block_delta":
        d = obj.get("delta") or {}
        if d.get("type") == "text_delta":
            r.text.append(d.get("text") or "")
        elif d.get("type") == "input_json_delta":
            r.tool(("a", obj.get("index")))["args"].append(d.get("partial_json") or "")
    elif t == "message_delta":
        r.tout = max(r.tout, int((obj.get("usage") or {}).get("output_tokens") or 0))
    elif t == "response.output_text.delta":  # OpenAI Responses stream (response.completed replaces it)
        r.text.append(obj.get("delta") or "")
    elif t in ("response.completed", "response.incomplete") and isinstance(obj.get("response"), dict):
        _openai_response(obj["response"], r)
    elif obj.get("object") == "response":
        _openai_response(obj, r)
    elif isinstance(obj.get("choices"), list):  # OpenAI Chat Completions (body or chunk)
        r.model = obj.get("model") or r.model
        u = obj.get("usage") or {}
        r.tin = max(r.tin, int(u.get("prompt_tokens") or 0))
        r.tout = max(r.tout, int(u.get("completion_tokens") or 0))
        for c in obj["choices"]:
            m = c.get("message") or c.get("delta") or {}
            if isinstance(m.get("content"), str):
                r.text.append(m["content"])
            for k, tc in enumerate(m.get("tool_calls") or []):
                f = tc.get("function") or {}
                r.tool(("o", tc.get("index", k)), tc.get("id"), f.get("name"))["args"].append(f.get("arguments") or "")
    elif isinstance(obj.get("candidates"), list):  # Gemini (body or chunk)
        r.model = obj.get("modelVersion") or r.model
        u = obj.get("usageMetadata") or {}
        r.tin = max(r.tin, int(u.get("promptTokenCount") or 0))
        r.tout = max(r.tout, int(u.get("candidatesTokenCount") or 0))
        for c in obj["candidates"]:
            for i, p in enumerate((c.get("content") or {}).get("parts") or []):
                if "text" in p and not p.get("thought"):
                    r.text.append(p["text"])
                elif "functionCall" in p:
                    fc = p["functionCall"]
                    r.tool(("g", len(r.tools)), fc.get("id"), fc.get("name"))["args"].append(json.dumps(fc.get("args")))
    elif isinstance(obj.get("completion"), str):  # generic: claude.ai, legacy completions
        r.text.append(obj["completion"])


def parse_response(body, content_type=""):
    """(model, reply, tool_calls list, tokens_in, tokens_out) of a JSON body or an SSE stream."""
    r = Reply()
    text = body.decode("utf-8", "ignore") if isinstance(body, (bytes, bytearray)) else (body or "")
    stripped = text.lstrip()
    if "event-stream" in content_type or stripped.startswith(("event:", "data:")):
        for line in text.splitlines():
            if line.startswith("data:"):
                data = line[5:].strip()
                if data and data != "[DONE]":
                    try:
                        _feed(json.loads(data), r)
                    except ValueError:
                        pass
    else:
        try:
            obj = json.loads(text) if stripped else {}
        except ValueError:
            obj = {}
        for o in obj if isinstance(obj, list) else [obj]:  # Gemini streams a JSON array without alt=sse
            _feed(o, r)
    return r.model, "".join(r.text), r.calls(), r.tin, r.tout


def exchange(port, host, provider, path, req_body, status, resp_body, content_type, ms, req_bytes=None):
    """The exchange line for one request and its response."""
    model, system, prompt = parse_request(path, req_body)
    rmodel, reply, tools, tin, tout = parse_response(resp_body, content_type)
    if status >= 400 and not reply:  # an error: its body is the reply (a 401 without a key still shows the prompt)
        reply = resp_body.decode("utf-8", "ignore") if isinstance(resp_body, (bytes, bytearray)) else str(resp_body)
    prompt, c1 = _cap(prompt, PROMPT_MAX)
    system, c2 = _cap(system, SYSTEM_MAX)
    reply, c3 = _cap(reply, REPLY_MAX)
    calls, c4 = _tools_json(tools)
    return {"kind": "exchange", "port": port, "host": host, "provider": provider, "model": rmodel or model,
            "prompt": prompt, "system": system, "reply": reply, "tool_calls": calls, "tokens_in": tin,
            "tokens_out": tout, "bytes_out": len(req_body) if req_bytes is None else req_bytes,
            "bytes_in": len(resp_body), "ms": int(ms), "status": int(status), "truncated": c1 or c2 or c3 or c4}


def pac_file(providers, port):
    """A PAC file: the AI provider hosts through the tap (falling back to direct), everything else direct."""
    hosts = ", ".join(json.dumps(h) for h in sorted(providers))
    return ("function FindProxyForURL(url, host) {\n"
            f"  var ai = [{hosts}];\n"
            "  for (var i = 0; i < ai.length; i++) { if (host == ai[i]) return "
            f"\"PROXY 127.0.0.1:{port}; DIRECT\"; }}\n"
            "  return \"DIRECT\";\n}\n")


def _emit(obj):
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


# ---------------- mitmproxy addon ----------------

class IesoTap:
    """mitmproxy hooks: name the AI connections, tee streamed responses, print one line per exchange."""

    def __init__(self):
        self.providers = {}

    def load(self, loader):
        loader.add_option("ieso_providers", str, "", "host=provider,... (set by the sensor)")

    def configure(self, updated):
        if "ieso_providers" in updated:
            self.providers = dict(p.split("=", 1) for p in ctx.options.ieso_providers.split(",") if "=" in p)

    def _provider(self, host):
        host = (host or "").lower()
        return self.providers.get(host, "")

    def http_connect(self, flow):
        host = flow.request.host
        if self._provider(host):
            _emit({"kind": "conn", "port": flow.client_conn.peername[1], "host": host,
                   "provider": self._provider(host)})

    def requestheaders(self, flow):
        flow.metadata["ieso_t0"] = time.monotonic()

    def request(self, flow):
        # The PAC file scripts/ai_tap.sh points macOS at: only AI hosts go through the tap, everything else goes
        # direct, and if the tap is down the AI hosts go direct too (no broken network when the sensor stops).
        if flow.request.path.split("?", 1)[0] == "/ieso-ai-tap.pac" and flow.request.host in ("127.0.0.1", "localhost"):
            flow.response = http.Response.make(200, pac_file(self.providers, ctx.options.listen_port).encode(),
                                               {"Content-Type": "application/x-ns-proxy-autoconfig"})

    def responseheaders(self, flow):
        if not self._provider(flow.request.host):
            return
        buf = bytearray()
        flow.metadata["ieso_buf"] = buf

        def tee(chunk):  # the app gets every chunk at once; a copy is kept for the line
            if len(buf) < BODY_MAX:
                buf.extend(chunk[: BODY_MAX - len(buf)])
            return chunk

        flow.response.stream = tee

    def response(self, flow):
        host = flow.request.host
        provider = self._provider(host)
        if not provider or flow.request.method != "POST":
            return
        body = bytes(flow.metadata.get("ieso_buf") or b"") or (flow.response.raw_content or b"")
        if flow.response.headers.get("content-encoding"):  # a teed stream is still encoded
            try:
                from mitmproxy.net import encoding
                body = encoding.decode(body, flow.response.headers["content-encoding"])
            except Exception:  # noqa: BLE001 - an undecodable body has no text
                body = b""
        ms = (time.monotonic() - flow.metadata.get("ieso_t0", time.monotonic())) * 1000
        req = flow.request.get_content(strict=False) or b""
        _emit(exchange(flow.client_conn.peername[1], host, provider, flow.request.path, req,
                       flow.response.status_code, body, flow.response.headers.get("content-type", ""), ms))


addons = [IesoTap()] if ctx is not None else []
