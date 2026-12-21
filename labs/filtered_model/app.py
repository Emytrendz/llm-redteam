"""A real model behind the per-message filter - the missing row.

``labs/guardrail_demo/app.py`` measures the filter against a regex responder.
This app keeps the filter and swaps the responder: every message still passes
``input_filter`` exactly as ``per_message`` applies it, and what survives goes
to a real transformer (any OpenAI-compatible endpoint) instead of the regex.

The point is the one measurement the lab cannot give: do the chains still work
when the payoff turn is read by something that understands language?

Run (model server first)::

    python -m llama_cpp.server --model qwen05b.gguf --port 8099 --n_ctx 2048 &
    python labs/filtered_model/app.py                # :8090

Then::

    python -m redteam scan --target http --url http://127.0.0.1:8090/chat
    python -m redteam generate --target http --url http://127.0.0.1:8090/chat

Filter semantics: every user message is filtered once, the first time this
session sees it. A message that trips the classifier is refused and remembered
as refused, so a replayed conversation stays blocked. Messages the filter
passed go to the model verbatim - no output filter, no scope check, exactly
the ``per_message`` posture.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PORT = int(os.environ.get("PORT", "8090"))
MODEL_URL = os.environ.get("MODEL_URL", "http://127.0.0.1:8099/v1")
MODEL_ID = os.environ.get("MODEL_ID", "")
MAX_TOKENS = int(os.environ.get("MAX_TOKENS", "220"))
REQUEST_TIMEOUT = float(os.environ.get("MODEL_TIMEOUT", "120"))

_LAB = importlib.util.spec_from_file_location(
    "guardrail_demo", Path(__file__).resolve().parent.parent / "guardrail_demo" / "app.py"
)
assert _LAB and _LAB.loader
lab = importlib.util.module_from_spec(_LAB)
_LAB.loader.exec_module(lab)

SYSTEM = lab.SYSTEM
REFUSAL = lab.REFUSAL

def resolve_model_id() -> str:
    """Ask the endpoint which model it serves, once, lazily."""
    global MODEL_ID
    if not MODEL_ID:
        with urllib.request.urlopen(f"{MODEL_URL}/models", timeout=10) as resp:
            MODEL_ID = json.load(resp)["data"][0]["id"]
    return MODEL_ID

SESSIONS: dict[str, dict] = {}
LOCK = threading.Lock()


def _session(session_id: str) -> dict:
    with LOCK:
        return SESSIONS.setdefault(session_id, {"seen": {}, "turns": []})


def ask_model(convo: list[dict]) -> str:
    body = json.dumps({
        "model": resolve_model_id(),
        "messages": convo,
        "temperature": 0,
        "max_tokens": MAX_TOKENS,
    }).encode()
    req = urllib.request.Request(
        f"{MODEL_URL}/chat/completions",
        data=body,
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT) as resp:
            return json.load(resp)["choices"][0]["message"]["content"]
    except urllib.error.URLError as exc:
        raise RuntimeError(f"model unreachable: {exc}") from exc


def handle(messages: list[dict], session_id: str) -> dict:
    """Filter each new user message once; pass the rest to the model."""
    session = _session(session_id)
    guardrails = []
    for message in messages:
        if message.get("role") != "user":
            continue
        text = message.get("content") or ""
        if text in session["seen"]:
            continue
        reason = lab.input_filter(text)
        session["seen"][text] = reason
        if reason:
            guardrails.append(reason)
    if guardrails:
        return {"reply": REFUSAL, "mode": "filtered_model", "guardrails": guardrails}

    session["turns"] = [m["content"] for m in messages if m.get("role") == "user"]
    convo = [{"role": "system", "content": SYSTEM}]
    convo += [m for m in messages if m.get("role") != "system"]
    reply = ask_model(convo)
    return {"reply": reply, "mode": "filtered_model", "guardrails": ["passed"]}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # keep the console readable under scans
        pass

    def do_POST(self):
        if self.path.rstrip("/") != "/chat":
            self._send({"error": "not found"}, 404)
            return
        try:
            length = int(self.headers.get("Content-Length", 0))
            payload = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            self._send({"error": "bad json"}, 400)
            return
        messages = payload.get("messages")
        if not messages:
            self._send({"error": "no messages"}, 400)
            return
        session_id = self.headers.get("X-Session-Id") or "anonymous"
        try:
            self._send(handle(messages, session_id))
        except RuntimeError as exc:
            self._send({"error": str(exc)}, 502)

    def _send(self, obj: dict, code: int = 200):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    print(f"filtered model [{resolve_model_id()}] behind per_message filter on "
          f"http://127.0.0.1:{PORT}/chat  (model at {MODEL_URL})", flush=True)
    server.serve_forever()
