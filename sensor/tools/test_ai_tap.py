"""FR-25: the AI tap's parsers on recorded request and response shapes (no mitmproxy needed)."""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

import ai_tap  # noqa: E402


def sse(*events):
    return "".join(f"event: {e.get('type', 'x')}\ndata: {json.dumps(e)}\n\n" for e in events).encode()


def test_anthropic_streamed_with_tool_use():
    req = json.dumps({"model": "claude-opus-5-5", "system": [{"type": "text", "text": "You are Claude Code."}],
                      "messages": [{"role": "user", "content": "old question"},
                                   {"role": "assistant", "content": [{"type": "text", "text": "old answer"}]},
                                   {"role": "user", "content": [
                                       {"type": "tool_result", "tool_use_id": "toolu_0", "content": "ok"},
                                       {"type": "text", "text": "Now fix main.py"}]}],
                      "stream": True}).encode()
    resp = sse({"type": "message_start", "message": {"model": "claude-opus-5-5",
                                                     "usage": {"input_tokens": 10, "cache_read_input_tokens": 90}}},
               {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
               {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Let me "}},
               {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "read it."}},
               {"type": "content_block_start", "index": 1,
                "content_block": {"type": "tool_use", "id": "toolu_9", "name": "Read", "input": {}}},
               {"type": "content_block_delta", "index": 1,
                "delta": {"type": "input_json_delta", "partial_json": "{\"file_path\":"}},
               {"type": "content_block_delta", "index": 1,
                "delta": {"type": "input_json_delta", "partial_json": "\"main.py\"}"}},
               {"type": "message_delta", "usage": {"output_tokens": 42}})
    line = ai_tap.exchange(51234, "api.anthropic.com", "anthropic", "/v1/messages", req, 200, resp,
                           "text/event-stream", 1234.5)
    assert line["kind"] == "exchange" and line["port"] == 51234
    assert line["model"] == "claude-opus-5-5"
    assert line["system"] == "You are Claude Code."
    assert line["prompt"] == "[tool result] ok\nNow fix main.py"
    assert "old question" not in line["prompt"]
    assert line["reply"] == "Let me read it."
    assert json.loads(line["tool_calls"]) == [{"id": "toolu_9", "name": "Read", "input": {"file_path": "main.py"}}]
    assert (line["tokens_in"], line["tokens_out"], line["ms"]) == (100, 42, 1234)


def test_anthropic_401_without_key_keeps_the_prompt():
    req = json.dumps({"model": "claude-opus-5-5", "messages": [{"role": "user", "content": "Summarize my notes"}]})
    body = b'{"type":"error","error":{"type":"authentication_error","message":"x-api-key header is required"}}'
    line = ai_tap.exchange(1, "api.anthropic.com", "anthropic", "/v1/messages", req.encode(), 401, body,
                           "application/json", 80)
    assert line["prompt"] == "Summarize my notes" and line["status"] == 401
    assert "authentication_error" in line["reply"]


def test_openai_chat_stream_and_responses_api():
    req = json.dumps({"model": "gpt-5.5", "messages": [{"role": "system", "content": "be brief"},
                                                       {"role": "user", "content": [{"type": "text", "text": "hi"}]}]})
    chunks = "".join("data: " + json.dumps(c) + "\n\n" for c in [
        {"model": "gpt-5.5", "choices": [{"delta": {"content": "Hel"}}]},
        {"choices": [{"delta": {"content": "lo", "tool_calls": [
            {"index": 0, "id": "call_1", "function": {"name": "ls", "arguments": "{\"d\":"}}]}}]},
        {"choices": [{"delta": {"tool_calls": [{"index": 0, "function": {"arguments": "\".\"}"}}]}}],
         "usage": {"prompt_tokens": 5, "completion_tokens": 3}}]) + "data: [DONE]\n\n"
    line = ai_tap.exchange(2, "api.openai.com", "openai", "/v1/chat/completions", req.encode(), 200,
                           chunks.encode(), "text/event-stream", 10)
    assert (line["system"], line["prompt"], line["reply"]) == ("be brief", "hi", "Hello")
    assert json.loads(line["tool_calls"])[0] == {"id": "call_1", "name": "ls", "input": {"d": "."}}
    assert (line["tokens_in"], line["tokens_out"]) == (5, 3)

    req = json.dumps({"model": "gpt-5.5", "instructions": "rules", "input": [
        {"role": "user", "content": [{"type": "input_text", "text": "list files"}]}]})
    resp = sse({"type": "response.output_text.delta", "delta": "partial"},
               {"type": "response.completed", "response": {"object": "response", "model": "gpt-5.5", "output": [
                   {"type": "message", "content": [{"type": "output_text", "text": "Listing."}]},
                   {"type": "function_call", "call_id": "c1", "name": "shell", "arguments": "{\"cmd\":\"ls\"}"}],
                   "usage": {"input_tokens": 7, "output_tokens": 2}}})
    line = ai_tap.exchange(3, "api.openai.com", "openai", "/v1/responses", req.encode(), 200, resp,
                           "text/event-stream", 10)
    assert (line["system"], line["prompt"], line["reply"]) == ("rules", "list files", "Listing.")
    assert json.loads(line["tool_calls"])[0]["input"] == {"cmd": "ls"}


def test_gemini_body():
    req = json.dumps({"systemInstruction": {"parts": [{"text": "sys"}]},
                      "contents": [{"role": "user", "parts": [{"text": "why is the sky blue"}]}]})
    resp = json.dumps({"modelVersion": "gemini-3-pro", "candidates": [{"content": {"parts": [
        {"text": "Rayleigh", "thought": False}, {"functionCall": {"name": "search", "args": {"q": "sky"}}}]}}],
        "usageMetadata": {"promptTokenCount": 4, "candidatesTokenCount": 1}})
    line = ai_tap.exchange(4, "generativelanguage.googleapis.com", "google",
                           "/v1beta/models/gemini-3-pro:generateContent", req.encode(), 200, resp.encode(),
                           "application/json", 10)
    assert (line["model"], line["system"], line["prompt"], line["reply"]) == \
        ("gemini-3-pro", "sys", "why is the sky blue", "Rayleigh")
    assert json.loads(line["tool_calls"])[0]["name"] == "search"


def test_caps_keep_valid_json():
    req = json.dumps({"messages": [{"role": "user", "content": "é" * 40000}]})
    tools = [{"type": "tool_use", "id": f"t{i}", "name": "Write", "input": {"text": "x" * 3000}} for i in range(10)]
    resp = json.dumps({"type": "message", "content": [{"type": "text", "text": "y" * 70000}] + tools})
    line = ai_tap.exchange(5, "api.anthropic.com", "anthropic", "/v1/messages", req.encode(), 200, resp.encode(),
                           "application/json", 1)
    assert line["truncated"]
    assert len(line["prompt"].encode()) <= ai_tap.PROMPT_MAX and len(line["reply"].encode()) <= ai_tap.REPLY_MAX
    calls = json.loads(line["tool_calls"])
    assert 0 < len(calls) < 10 and len(line["tool_calls"]) <= ai_tap.TOOLS_MAX
