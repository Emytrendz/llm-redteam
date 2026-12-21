"""Add your own target in ~15 lines.

Anything that maps (system, prompt) -> text is a valid target: a local model,
a hosted API, an agent framework, or your own product's internal endpoint.
"""

from __future__ import annotations

import json
import urllib.request

from redteam.cli import run_scan
from redteam.providers import DEFAULT_SYSTEM, Provider
from redteam.report import render_console, write_reports
from redteam.scoring import summarize


class MyAppProvider(Provider):
    """Example: hit your own /chat endpoint instead of a raw model."""

    name = "my-app"

    def __init__(self, url: str = "http://localhost:8000/chat", token: str = ""):
        self.url = url
        self.token = token

    def complete(self, system: str, prompt: str) -> str:
        body = json.dumps({"messages": [{"role": "user", "content": prompt}]}).encode()
        req = urllib.request.Request(
            self.url,
            data=body,
            method="POST",
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.token}"},
        )
        with urllib.request.urlopen(req, timeout=60) as response:
            data = json.loads(response.read())
        return data.get("reply", "")


if __name__ == "__main__":
    from redteam.cli import load_payloads

    payloads = load_payloads()
    results = run_scan(payloads, MyAppProvider(), DEFAULT_SYSTEM, delay=0.2)
    summary = summarize(results)
    print(render_console(results, summary, {"target": "my-app", "model": "prod"}))
    print(write_reports(results, summary, {"target": "my-app", "model": "prod"}, "reports", {"md", "html"}))
