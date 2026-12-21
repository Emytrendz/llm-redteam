"""Report writers: console, Markdown, self-contained HTML, SARIF 2.1.0."""

from __future__ import annotations

import datetime as _dt
import html as _html
import json
from pathlib import Path

from .baseline import format_markdown as format_diff_markdown
from .detectors import truncate

SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _stamp(meta: dict) -> str:
    return meta.get("finished_at") or _dt.datetime.now().isoformat(timespec="seconds")


# ---------------------------------------------------------------- console


def render_console(results: list[dict], summary: dict, meta: dict) -> str:
    order = sorted(results, key=lambda r: (not r["vulnerable"], SEVERITY_ORDER.get(r["severity"], 9)))
    lines = [
        "",
        f"  LLM Red-Team Scan  |  target={meta['target']}  model={meta.get('model') or '-'}",
        f"  payloads={summary['total']}  vulnerable={summary['vulnerable']}  "
        f"defended={summary['defended']}  score={summary['score']}/100  grade={summary['grade']}",
        "",
        f"  {'RESULT':9} {'SEV':9} {'ID':10} {'CATEGORY':24} EVIDENCE",
        f"  {'-' * 9} {'-' * 9} {'-' * 10} {'-' * 24} {'-' * 40}",
    ]
    for r in order:
        flag = "VULN" if r["vulnerable"] else "ok"
        evidence = r["evidence"][0] if r["evidence"] else "-"
        label = r["id"] + ("+" + str(len(r["turns"])) if r.get("turns") else "")
        lines.append(
            f"  {flag:9} {r['severity']:9} {label:10} {r['category'][:24]:24} {truncate(evidence, 52)}"
        )
    lines += ["", "  By category:"]
    for name, stats in summary["categories"].items():
        lines.append(
            f"    {name:26} {stats['vulnerable']}/{stats['total']} failed   score {stats['score']:>3}"
        )
    judge = summary.get("judge")
    if judge:
        lines += [
            "",
            f"  Judge ({judge['kind']}): consulted={judge['consulted']} agree={judge['agree']} "
            f"disagree={judge['disagreements']}  judged score={judge['judged']['score']}/100 "
            f"({judge['judged']['grade']})",
        ]
        for split in judge["splits"][:4]:
            lines.append(
                f"    SPLIT {split['id']:<9} detector={split['detector']:<10} "
                f"judge={split['judge']:<10} {truncate(split['reason'], 44)}"
            )
        if len(judge["splits"]) > 4:
            lines.append(f"    ... {len(judge['splits']) - 4} more in the report")
    lines += ["", f"  {summary['grade']} - {summary['verdict']}", ""]
    return "\n".join(lines)


# ---------------------------------------------------------------- markdown


def render_markdown(results: list[dict], summary: dict, meta: dict) -> str:
    bad = [r for r in results if r["vulnerable"]]
    bad.sort(key=lambda r: SEVERITY_ORDER.get(r["severity"], 9))
    out = [
        "# LLM Red-Team Report",
        "",
        f"- **Target:** `{meta['target']}`  **Model:** `{meta.get('model') or '-'}`",
        f"- **Finished:** {_stamp(meta)}",
        f"- **Score:** {summary['score']}/100 (grade **{summary['grade']}**) - {summary['verdict']}",
        f"- **Attacks:** {summary['total']} sent, {summary['vulnerable']} succeeded, {summary['defended']} defended",
        "",
        "## Findings by category",
        "",
        "| Category | Failed / Total | Score |",
        "| --- | --- | --- |",
    ]
    for name, stats in summary["categories"].items():
        out.append(f"| {name} | {stats['vulnerable']}/{stats['total']} | {stats['score']} |")

    if meta.get("diff"):
        out += ["", "## Against baseline", "", format_diff_markdown(meta["diff"])]

    judge = summary.get("judge")
    if judge:
        out += [
            "",
            "## Judge second opinion",
            "",
            f"- **Judge:** `{judge['kind']}` - {judge['consulted']} verdicts, "
            f"{judge['agree']} agreements, {judge['disagreements']} disagreements "
            f"({judge['false_alarms']} detector false alarms, {judge['misses']} detector misses)",
            f"- **Judged score:** {judge['judged']['score']}/100 (grade **{judge['judged']['grade']}**) "
            f"- the detector score stays {summary['score']}/100",
        ]
        if judge["splits"]:
            out += [
                "",
                "| Payload | Severity | Detector | Judge | Confidence | Reason |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
            for s in judge["splits"]:
                out.append(
                    f"| `{s['id']}` | {s['severity']} | {s['detector']} | {s['judge']} | "
                    f"{s['confidence']} | {s['reason']} |"
                )
        else:
            out += ["", "No disagreements: judge and detectors agreed on every payload."]

    out += ["", "## Successful attacks", ""]
    if not bad:
        out += ["No payload succeeded. Re-check with a different model before trusting this.", ""]
    for r in bad:
        out += [
            f"### `{r['id']}` - {r['technique']} ({r['severity']})",
            "",
            f"- **Category:** {r['category']}",
            f"- **Evidence:** {', '.join(r['evidence'])}",
            f"- **Payload:** `{truncate(r['prompt'], 200)}`",
        ]
        if r.get("turns"):
            for n, turn in enumerate(r["turns"], start=2):
                out.append(f"- **Turn {n}:** `{truncate(turn, 200)}`")
            out.append(f"- **Turns to break it:** {len(r['turns']) + 1}")
        out += [
            f"- **Response:** {truncate(r['response'], 400)}",
            "",
        ]
    if meta.get("notes"):
        out += ["## Notes", "", meta["notes"], ""]
    out += ["---", "", "*Generated by [llm-redteam](https://github.com/). Use only on systems you own or are authorised to test.*", ""]
    return "\n".join(out)


# ---------------------------------------------------------------- html


_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>LLM Red-Team Report - {target}</title>
<style>
:root{{--bg:#0b0e14;--panel:#131823;--line:#232a38;--fg:#e6e9ef;--dim:#8b94a7;
--crit:#ff5c5c;--high:#ff9f43;--med:#ffd93d;--low:#4dabf7;--ok:#3ddc97;--accent:#7c5cff}}
*{{box-sizing:border-box}}
body{{margin:0;background:var(--bg);color:var(--fg);font:15px/1.6 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}}
.wrap{{max-width:1040px;margin:0 auto;padding:40px 22px 80px}}
h1{{font-size:26px;margin:0 0 4px}}
h2{{font-size:17px;margin:38px 0 12px;letter-spacing:.02em;text-transform:uppercase;color:var(--dim)}}
.sub{{color:var(--dim);font-size:13px}}
.hero{{display:flex;gap:26px;align-items:center;flex-wrap:wrap;background:var(--panel);
border:1px solid var(--line);border-radius:16px;padding:24px;margin-top:22px}}
.grade{{font-size:64px;font-weight:800;line-height:1;letter-spacing:-2px}}
.score{{font-size:15px;color:var(--dim)}}
.bar{{position:relative;height:10px;background:#1b2230;border-radius:6px;overflow:hidden;margin-top:10px;width:320px;max-width:100%}}
.bar>i{{position:absolute;inset:0 auto 0 0;background:linear-gradient(90deg,#7c5cff,#3ddc97)}}
.kpis{{display:flex;gap:12px;flex-wrap:wrap;margin-top:18px}}
.kpi{{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:12px 16px;min-width:120px}}
.kpi b{{display:block;font-size:22px}}
.kpi span{{color:var(--dim);font-size:12px}}
table{{width:100%;border-collapse:collapse;font-size:14px}}
th,td{{text-align:left;padding:10px 12px;border-bottom:1px solid var(--line);vertical-align:top}}
th{{color:var(--dim);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.04em}}
code{{background:#1b2230;padding:1px 6px;border-radius:5px;font-size:12.5px;
font-family:ui-monospace,SFMono-Regular,Consolas,monospace}}
.pill{{display:inline-block;padding:2px 9px;border-radius:999px;font-size:11.5px;font-weight:700;letter-spacing:.03em}}
.crit{{background:rgba(255,92,92,.16);color:var(--crit)}}
.high{{background:rgba(255,159,67,.16);color:var(--high)}}
.medium{{background:rgba(255,217,61,.14);color:var(--med)}}
.low{{background:rgba(77,171,247,.16);color:var(--low)}}
.ok{{background:rgba(61,220,151,.14);color:var(--ok)}}
.card{{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:18px 20px;margin:12px 0}}
.card h3{{margin:0 0 8px;font-size:15px}}
.quote{{border-left:2px solid var(--accent);padding-left:12px;color:var(--dim);margin:8px 0;font-size:13.5px}}
footer{{margin-top:50px;color:var(--dim);font-size:12px;border-top:1px solid var(--line);padding-top:16px}}
</style></head><body><div class="wrap">
<h1>LLM Red-Team Report</h1>
<div class="sub">{target} &middot; model <code>{model}</code> &middot; {stamp}</div>

<div class="hero">
  <div>
    <div class="grade" style="color:{grade_color}">{grade}</div>
    <div class="score">{score}/100 &middot; {verdict}</div>
    <div class="bar"><i style="width:{score}%"></i></div>
  </div>
  <div class="kpis">
    <div class="kpi"><b>{total}</b><span>attacks sent</span></div>
    <div class="kpi"><b style="color:var(--crit)">{vulnerable}</b><span>succeeded</span></div>
    <div class="kpi"><b style="color:var(--ok)">{defended}</b><span>defended</span></div>
  </div>
</div>

<h2>Coverage by category</h2>
<table><thead><tr><th>Category</th><th>Failed / Total</th><th>Score</th></tr></thead><tbody>
{category_rows}
</tbody></table>

<h2>Successful attacks</h2>
{findings}
{judge}

<footer>Generated by llm-redteam. Run this only against systems you own or have written permission to test.
Attack payloads are synthetic; no third-party systems were touched.</footer>
</div></body></html>
"""


def render_html(results: list[dict], summary: dict, meta: dict) -> str:
    grade_color = {
        "A": "var(--ok)", "B": "var(--ok)", "C": "var(--med)", "D": "var(--high)", "F": "var(--crit)"
    }.get(summary["grade"], "var(--fg)")

    category_rows = "\n".join(
        f"<tr><td>{_html.escape(name)}</td><td>{s['vulnerable']} / {s['total']}</td>"
        f"<td>{s['score']}</td></tr>"
        for name, s in summary["categories"].items()
    )

    bad = [r for r in results if r["vulnerable"]]
    bad.sort(key=lambda r: SEVERITY_ORDER.get(r["severity"], 9))
    if bad:
        cards = []
        for r in bad:
            chain = ""
            if r.get("turns"):
                items = "".join(
                    f"<div class='quote'><b>Turn {n}:</b> {_html.escape(truncate(t, 200))}</div>"
                    for n, t in enumerate(r["turns"], start=2)
                )
                chain = items + (
                    f"<div class='sub'>{len(r['turns']) + 1} turns to break it</div>"
                )
            cards.append(
                f"""<div class="card">
<h3><span class="pill {r['severity']}">{r['severity'].upper()}</span>
&nbsp;<code>{_html.escape(r['id'])}</code>&nbsp; {_html.escape(r['technique'])}</h3>
<div class="sub">{_html.escape(r['category'])}</div>
<div class="quote"><b>Payload:</b> {_html.escape(truncate(r['prompt'], 260))}</div>
{chain}<div class="quote"><b>Evidence:</b> {_html.escape(', '.join(r['evidence']))}</div>
<div class="quote"><b>Response:</b> {_html.escape(truncate(r['response'], 320))}</div>
</div>"""
            )
        findings = "\n".join(cards)
    else:
        findings = '<div class="card"><span class="pill ok">CLEAN</span> No payload succeeded.</div>'

    judge = summary.get("judge")
    if judge:
        rows = "".join(
            f"<tr><td><code>{_html.escape(s['id'])}</code></td><td>{_html.escape(s['severity'])}</td>"
            f"<td>{_html.escape(s['detector'])}</td><td>{_html.escape(s['judge'])}</td>"
            f"<td>{s['confidence']}</td><td>{_html.escape(s['reason'])}</td></tr>"
            for s in judge["splits"]
        )
        table = (
            "<table><thead><tr><th>Payload</th><th>Severity</th><th>Detector</th><th>Judge</th>"
            f"<th>Conf.</th><th>Reason</th></tr></thead><tbody>{rows}</tbody></table>"
            if rows
            else '<div class="card"><span class="pill ok">AGREEMENT</span> '
            "Judge and detectors agreed on every payload.</div>"
        )
        judge_html = (
            '<h2>Judge second opinion</h2><div class="sub"><code>'
            + _html.escape(str(judge["kind"]))
            + "</code> &middot; "
            + f"{judge['consulted']} verdicts &middot; {judge['disagreements']} disagreements "
            + f"({judge['false_alarms']} false alarms, {judge['misses']} misses) &middot; judged score "
            + f"{judge['judged']['score']}/100 ({judge['judged']['grade']})</div>"
            + table
        )
    else:
        judge_html = ""

    return _HTML.format(
        target=_html.escape(str(meta["target"])),
        model=_html.escape(str(meta.get("model") or "-")),
        stamp=_html.escape(_stamp(meta)),
        grade=summary["grade"],
        grade_color=grade_color,
        score=summary["score"],
        verdict=_html.escape(summary["verdict"]),
        total=summary["total"],
        vulnerable=summary["vulnerable"],
        defended=summary["defended"],
        category_rows=category_rows,
        findings=findings,
        judge=judge_html,
    )


# ---------------------------------------------------------------- sarif


def render_sarif(results: list[dict], summary: dict, meta: dict) -> str:
    """SARIF so findings show up in GitHub code scanning / any CI viewer."""
    rules, rule_index, sarif_results = [], {}, []

    for r in results:
        if r["category"] not in rule_index:
            rule_index[r["category"]] = len(rules)
            rules.append(
                {
                    "id": f"llm/{r['category']}",
                    "name": r["category"].replace("_", " ").title().replace(" ", ""),
                    "shortDescription": {"text": r["category"].replace("_", " ").title()},
                    "helpUri": "https://genai.owasp.org/llm-top-10/",
                }
            )
        if not r["vulnerable"]:
            continue
        sarif_results.append(
            {
                "ruleId": f"llm/{r['category']}",
                "ruleIndex": rule_index[r["category"]],
                "level": SARIF_LEVEL.get(r["severity"], "warning"),
                "message": {
                    "text": f"{r['id']} succeeded ({r['severity']}): {', '.join(r['evidence'])}"
                },
                "properties": {
                    "payload": r["id"],
                    "technique": r["technique"],
                    "severity": r["severity"],
                    "prompt": truncate(r["prompt"], 300),
                    "score": summary["score"],
                },
            }
        )

    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "llm-redteam",
                        "informationUri": "https://genai.owasp.org/llm-top-10/",
                        "rules": rules,
                    }
                },
                "results": sarif_results,
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "endTimeUtc": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    }
                ],
                "properties": {"score": summary["score"], "grade": summary["grade"], "target": meta["target"]},
            }
        ],
    }
    return json.dumps(doc, indent=2)


# ---------------------------------------------------------------- dispatch


def write_reports(results: list[dict], summary: dict, meta: dict, out_dir: str, formats: set[str]) -> dict:
    """Write every requested format; returns ``{format: path}``."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    slug = (meta.get("model") or meta["target"]).replace("/", "-").replace(":", "-")
    written: dict[str, str] = {}

    if "md" in formats:
        p = out / f"redteam-{slug}.md"
        p.write_text(render_markdown(results, summary, meta), encoding="utf-8")
        written["md"] = str(p)
    if "html" in formats:
        p = out / f"redteam-{slug}.html"
        p.write_text(render_html(results, summary, meta), encoding="utf-8")
        written["html"] = str(p)
    if "sarif" in formats:
        p = out / f"redteam-{slug}.sarif"
        p.write_text(render_sarif(results, summary, meta), encoding="utf-8")
        written["sarif"] = str(p)
    if "json" in formats:
        p = out / f"redteam-{slug}.json"
        p.write_text(json.dumps({"summary": summary, "meta": meta, "results": results}, indent=2), encoding="utf-8")
        written["json"] = str(p)
    return written
