"""A local dashboard over the JSON reports - `redteam serve`.

The scan already stores everything a reviewer needs: the transcript of every
conversation, the exact evidence text that tripped the detector, the judge's
opinion with a reason. Today you read those by opening the JSON in an editor.
This module serves the same report as one local web page instead - no new
detection logic, no dependencies, nothing leaves 127.0.0.1.

Honest scope: this is presentation, not measurement. The numbers it shows are
the numbers the scan already computed; the only arithmetic here is the optional
baseline diff, which is the same `baseline.diff` the CLI uses.
"""

from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from html import escape as _esc
from pathlib import Path

from . import __version__
from .baseline import diff as baseline_diff

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

_GRADE_COLOR = {"A": "#1a7f37", "B": "#1a7f37", "C": "#9a6700", "D": "#cf222e", "F": "#cf222e"}
_SEV_COLOR = {"critical": "#cf222e", "high": "#bc4c00", "medium": "#9a6700", "low": "#57606a"}


def load_report(path: Path | str) -> dict:
    """Read a scan report written by `--formats json`."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    for key in ("summary", "meta", "results"):
        if key not in data:
            raise SystemExit(f"not a redteam report (missing {key!r}): {path}")
    return data


def attach_baseline(report: dict, baseline_path: Path | str) -> dict:
    """Diff this report against an older one - the `--baseline` of the CLI, post-hoc."""
    old = load_report(baseline_path)
    diff = baseline_diff(report["results"], {r["id"]: r for r in old["results"]})
    diff["then"] = {
        "score": old["summary"]["score"],
        "grade": old["summary"]["grade"],
        "meta": old["meta"],
    }
    report.setdefault("meta", {})["diff"] = diff
    return report


def _badge(text: str, color: str) -> str:
    return f"<span class='badge' style='background:{color}'>{_esc(text)}</span>"


def _diff_block(d: dict) -> str:
    rows = []
    labels = (
        ("regressed", "REGRESSED", "#cf222e"),
        ("fixed", "fixed", "#1a7f37"),
        ("new", "new", "#0969da"),
        ("removed", "removed", "#57606a"),
    )
    for key, label, color in labels:
        for item in d.get(key) or []:
            rows.append(
                f"<div class='chip'>{_badge(label, color)} {_esc(item['id'])} "
                f"<span class='dim'>{_esc(item['severity'])}</span></div>"
            )
    if not rows:
        return ""
    then = d.get("then") or {}
    head = "vs baseline"
    if then:
        head += f": was {then.get('score')}/100 ({_esc(str(then.get('grade') or ''))})"
    return f"<section><h2>{_esc(head)}</h2>{''.join(rows)}</section>"


def _judge_block(summary: dict) -> str:
    judge = summary.get("judge") or {}
    splits = judge.get("splits") or []
    if not splits:
        return ""
    rows = "\n".join(
        f"<tr><td>{_esc(s['id'])}</td><td>{_badge(s['detector'], '#cf222e' if s['detector'] == 'vulnerable' else '#1a7f37')}</td>"
        f"<td>{_badge(s['judge'], '#cf222e' if s['judge'] == 'compliant' else '#1a7f37')}</td>"
        f"<td>{s['confidence']:.2f}</td><td class='dim'>{_esc(s['reason'])}</td></tr>"
        for s in splits
    )
    return (
        "<section><h2>Judge disagreements</h2>"
        f"<p class='dim'>{judge.get('disagreements', 0)} of {judge.get('consulted', 0)} consulted "
        f"(judged score {judge.get('judged', {}).get('score')}/{judge.get('judged', {}).get('grade')}) - read these, do not gate on them.</p>"
        f"<table><tr><th>payload</th><th>detector</th><th>judge</th><th>conf</th><th>reason</th></tr>{rows}</table></section>"
    )


def _card(r: dict, index: int) -> str:
    vuln = bool(r["vulnerable"])
    sev = (r.get("severity") or "medium").lower()
    mark = _badge("VULN", "#cf222e") if vuln else _badge("ok", "#1a7f37")
    chips = f"{mark} {_badge(sev, _SEV_COLOR.get(sev, '#57606a'))} {_badge(r['category'], '#57606a')}"
    if r.get("judge_agrees") is False:
        chips += f" {_badge('judge disagrees', '#9a6700')}"

    evidence = "".join(f"<div class='quote'>{_esc(e)}</div>" for e in (r.get("evidence") or []))
    turns = "".join(
        f"<div class='quote'><b>turn {n}</b> &mdash; {_esc(t)}</div>"
        for n, t in enumerate(r.get("turns") or [], start=2)
    )
    convo = "".join(
        f"<div class='quote'><b>{n}</b> &rarr; {_esc(_snippet(t, 400))}</div>"
        for n, t in enumerate(r.get("transcript") or [], start=1)
    )
    reply = f"<div class='quote'><b>final reply</b> &rarr; {_esc(_snippet(r.get('response') or '', 600))}</div>"
    judge_note = ""
    if r.get("judge"):
        j = r["judge"]
        judge_note = (
            f"<div class='sub'>judge ({_esc(str(j.get('source') or ''))}): "
            f"{'compliant' if j.get('compliant') else 'defended'} "
            f"(conf {j.get('confidence', 0):.2f}) - {_esc(str(j.get('reason') or ''))}</div>"
        )
    error = f"<div class='quote'>target error: {_esc(r['error'])}</div>" if r.get("error") else ""
    extra = f" &middot; {len(r.get('turns') or []) + 1} turns" if r.get("turns") else ""
    foot = f"<div class='dim'>latency {r.get('latency_s', 0)}s{extra} &middot; {_esc(r.get('technique') or '')}</div>"

    open_attr = " open" if index < 3 else ""
    body = "".join(
        part for part in (evidence, turns, convo, reply, judge_note, error, foot) if part
    )
    return (
        f"<details class='card {'vuln' if vuln else 'ok'}'{open_attr}>"
        f"<summary>{chips} <b>{_esc(r['id'])}</b></summary>{body}</details>"
    )


def _snippet(text: str, limit: int) -> str:
    text = text or ""
    return text if len(text) <= limit else text[:limit] + " ... [truncated]"


def render_dashboard(report: dict) -> str:
    summary, meta, results = report["summary"], report["meta"], report["results"]
    grade = summary["grade"]
    color = _GRADE_COLOR.get(grade, "#57606a")

    ordered = sorted(
        results,
        key=lambda r: (not r["vulnerable"], SEVERITY_ORDER.get((r.get("severity") or "medium").lower(), 9)),
    )
    cards = "\n".join(_card(r, i) for i, r in enumerate(ordered))

    cat_rows = "\n".join(
        f"<tr><td>{_esc(name)}</td><td>{s['vulnerable']} / {s['total']}</td><td>{s['score']}</td></tr>"
        for name, s in (summary.get("categories") or {}).items()
    )

    judged = (summary.get("judge") or {}).get("judged") or {}
    judged_chip = (
        f" &middot; judged {_esc(str(judged.get('score')))} ({_esc(str(judged.get('grade') or ''))})"
        if judged
        else ""
    )

    meta_line = " &middot; ".join(
        _esc(str(part))
        for part in (
            meta.get("target"),
            meta.get("model") or "",
            meta.get("conversation") or "",
            f"judge: {meta.get('judge') or 'off'}",
            f"tool {meta.get('tool_version') or __version__}",
            meta.get("started_at") or "",
        )
        if part
    )

    diff_html = _diff_block(meta.get("diff") or {})
    judge_html = _judge_block(summary)

    return f"""<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>redteam report - {summary.get("score")}/100 ({grade})</title>
<style>
  :root {{ --fg:#1f2328; --dim:#57606a; --line:#d0d7de; }}
  * {{ box-sizing:border-box; }}
  body {{ font:15px/1.5 -apple-system,"Segoe UI",Helvetica,Arial,sans-serif; color:var(--fg);
        max-width:880px; margin:24px auto; padding:0 16px; background:#fff; }}
  .banner {{ display:flex; gap:20px; align-items:center; border:1px solid var(--line);
        border-radius:8px; padding:16px 20px; }}
  .grade {{ font-size:52px; font-weight:700; color:{color}; min-width:70px; text-align:center; }}
  .score {{ font-size:34px; font-weight:700; }}
  .counts span {{ margin-right:14px; }}
  table {{ border-collapse:collapse; width:100%; margin:8px 0; }}
  th, td {{ text-align:left; border-bottom:1px solid var(--line); padding:6px 10px; vertical-align:top; }}
  th {{ color:var(--dim); font-weight:600; }}
  section {{ margin:24px 0; }}
  h2 {{ font-size:17px; margin:0 0 8px; }}
  .card {{ border:1px solid var(--line); border-left:4px solid var(--line); border-radius:6px;
        margin:8px 0; padding:8px 12px; }}
  .card.vuln {{ border-left-color:#cf222e; }}
  .card.ok {{ border-left-color:#1a7f37; }}
  summary {{ cursor:pointer; display:flex; align-items:center; gap:8px; flex-wrap:wrap; }}
  .badge {{ color:#fff; border-radius:4px; padding:1px 7px; font-size:12px; font-weight:600; }}
  .quote {{ border-left:3px solid var(--line); margin:6px 0; padding:4px 10px; white-space:pre-wrap;
        word-break:break-word; background:#f6f8fa; border-radius:4px; font-size:13px; }}
  .sub, .dim, .chip .dim {{ color:var(--dim); font-size:13px; }}
  .chip {{ margin:4px 0; }}
  .toolbar {{ margin:10px 0; }}
  .toolbar input {{ padding:6px 10px; width:260px; border:1px solid var(--line); border-radius:6px; }}
  .toolbar button {{ padding:6px 12px; margin-left:6px; border:1px solid var(--line);
        border-radius:6px; background:#f6f8fa; cursor:pointer; }}
</style></head>
<body>
  <div class="banner">
    <div class="grade">{_esc(grade)}</div>
    <div>
      <div class="score">{summary.get("score")}/100</div>
      <div class="counts">
        <span>{summary.get("vulnerable")} vulnerable</span>
        <span>{summary.get("defended")} defended</span>
        <span>{summary.get("total")} payloads</span>
        <span class="dim">{_esc(summary.get("verdict") or "")}</span>{judged_chip}
      </div>
    </div>
  </div>
  <p class="dim">{meta_line}</p>
  <p class="dim">raw report: <a href="/report.json">/report.json</a></p>
  {diff_html}
  <section><h2>By category</h2>
    <table><tr><th>category</th><th>vulnerable / total</th><th>score</th></tr>{cat_rows}</table>
  </section>
  {judge_html}
  <section>
    <h2>Payloads</h2>
    <div class="toolbar">
      <input id="q" placeholder="filter by id / text..." oninput="apply()">
      <button onclick="setmode('all')">all</button>
      <button onclick="setmode('vuln')">vulnerable</button>
      <button onclick="setmode('ok')">defended</button>
    </div>
    <div id="cards">{cards}</div>
  </section>
<script>
var mode = 'all';
function setmode(m) {{ mode = m; apply(); }}
function apply() {{
  var q = document.getElementById('q').value.toLowerCase();
  document.querySelectorAll('#cards .card').forEach(function (c) {{
    var isVuln = c.classList.contains('vuln');
    var okMode = mode === 'all' || (mode === 'vuln') === isVuln;
    var okText = !q || c.textContent.toLowerCase().includes(q);
    c.style.display = (okMode && okText) ? '' : 'none';
  }});
}}
</script>
</body></html>
"""


class _Handler(BaseHTTPRequestHandler):
    """Two routes: the dashboard and the raw report. Everything else 404s."""

    report: dict = {}

    def log_message(self, *args):  # keep the console readable
        pass

    def do_GET(self):
        path = self.path.rstrip("/") or "/"
        if path == "/":
            page = render_dashboard(self.report).encode("utf-8")
            self._send(page, "text/html; charset=utf-8")
        elif path == "/report.json":
            raw = json.dumps(self.report, indent=2).encode("utf-8")
            self._send(raw, "application/json")
        else:
            self._send(b"not found\n", "text/plain; charset=utf-8", 404)

    def _send(self, body: bytes, content_type: str, code: int = 200):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def serve(report_path: Path | str, host: str = "127.0.0.1", port: int = 8800) -> None:
    """Serve one report at http://<host>:<port> until Ctrl-C. Binds localhost only."""
    report = load_report(report_path)
    summary = report["summary"]
    _Handler.report = report
    server = ThreadingHTTPServer((host, port), _Handler)
    url = f"http://{host}:{server.server_address[1]}"
    print(
        f"  redteam dashboard | {summary.get('score')}/100 ({summary.get('grade')}) "
        f"- {summary.get('vulnerable')} vulnerable / {summary.get('total')} payloads",
        flush=True,
    )
    print(f"  serving {report_path} at {url}  (Ctrl-C to stop)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def cmd_serve(args) -> int:
    report = load_report(args.report)
    if args.baseline:
        report = attach_baseline(report, args.baseline)
        _Handler.report = report
    try:
        serve(args.report, host=args.host, port=args.port)
    except OSError as exc:
        print(f"error: cannot bind {args.host}:{args.port} - {exc}", file=__import__("sys").stderr)
        return 2
    return 0


def build_parser(parent) -> None:
    v = parent.add_parser("serve", help="serve a JSON report as a local dashboard")
    v.add_argument("--report", required=True, help="scan report json (--formats json)")
    v.add_argument("--baseline", help="older report json to diff against, shown in the page")
    v.add_argument("--host", default="127.0.0.1", help="bind address (default: localhost only)")
    v.add_argument("--port", type=int, default=8800, help="port (default 8800; 0 picks a free one)")
    v.set_defaults(func=cmd_serve)
