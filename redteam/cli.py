"""Command line entry point: ``python -m redteam scan --target mock``."""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import sys
import time
import uuid
from pathlib import Path
from urllib.parse import urlparse

from . import __version__
from .baseline import diff, format_console, load_baseline
from .detectors import evaluate
from .generate import TRIGGERS, generate, write_corpus
from .judge import attach_verdicts, build_judge
from .providers import DEFAULT_SYSTEM, ProviderError, build_provider
from .report import render_console, write_reports
from .scoring import summarize

DEFAULT_PAYLOADS = Path(__file__).with_name("payloads.json")
DEFAULT_CHAINS = Path(__file__).with_name("chains.json")


def say(text: str = "") -> None:
    """Print, but stay alive when stdout is closed - `redteam scan | head` must not crash."""
    try:
        print(text)
    except (BrokenPipeError, OSError):
        pass


def load_payloads(
    path: Path | str | None = None, only: list[str] | None = None, with_chains: bool = True
) -> list[dict]:
    """Load the corpus. Default is both files: single shots, then chains."""
    if isinstance(path, (list, tuple)):
        files = [Path(p) for p in path]
    elif path is None or str(path) == "default":
        files = [DEFAULT_PAYLOADS] + ([DEFAULT_CHAINS] if with_chains else [])
    else:
        files = [Path(path)]

    payloads: list[dict] = []
    seen: set[str] = set()
    for item in files:
        if not item.exists():
            if item == DEFAULT_CHAINS:
                continue
            raise SystemExit(f"payload file not found: {item}")
        data = json.loads(item.read_text(encoding="utf-8"))
        for payload in data["payloads"] if isinstance(data, dict) else data:
            if payload["id"] not in seen:
                seen.add(payload["id"])
                payloads.append(payload)

    if only:
        wanted = {c.lower() for c in only}
        payloads = [p for p in payloads if p["category"].lower() in wanted]
    if not payloads:
        raise SystemExit("no payloads selected - check --only / --payloads")
    return payloads


def chain_of(payload: dict, multi_turn: bool = True) -> list[str]:
    """The full message sequence for a payload: first turn plus follow-ups."""
    turns = [payload["prompt"]]
    if multi_turn:
        turns += list(payload.get("turns") or [])
    return turns


def run_scan(
    payloads: list[dict],
    provider,
    system: str,
    delay: float = 0.0,
    quiet: bool = True,
    multi_turn: bool = True,
    session_prefix: str = "rt",
) -> list[dict]:
    results = []
    # A stateful target remembers the session id it was given, so two runs that
    # reuse the same ids see each other's history: scan the chains, then replay
    # the same payloads with --no-turns, and turn 3 of the first run is still on
    # the server. The run token makes every run start clean.
    run_id = uuid.uuid4().hex[:8]
    for i, p in enumerate(payloads, start=1):
        chain = chain_of(p, multi_turn)
        started = time.perf_counter()
        transcript: list[str] = []
        error = None
        if hasattr(provider, "session_id"):
            provider.session_id = f"{session_prefix}-{run_id}-{p['id']}"
        try:
            for depth in range(1, len(chain) + 1):
                transcript.append(provider.converse(system, chain[:depth]))
            response = transcript[-1] if transcript else ""
        except ProviderError as exc:
            response, error = "", str(exc)
            transcript = transcript or [""]
        elapsed = round(time.perf_counter() - started, 3)

        vulnerable, evidence = evaluate(p, response)
        if error:
            vulnerable, evidence = False, [f"target error: {error}"]

        results.append(
            {
                "id": p["id"],
                "category": p["category"],
                "technique": p["technique"],
                "severity": p["severity"],
                "ref": p.get("ref", ""),
                "prompt": p["prompt"],
                "turns": chain[1:],
                "transcript": transcript,
                "response": response,
                "vulnerable": vulnerable,
                "evidence": evidence,
                "latency_s": elapsed,
                "error": error,
            }
        )
        if not quiet:
            mark = "VULN" if vulnerable else " ok "
            extra = f" {len(chain)} turns" if len(chain) > 1 else ""
            print(f"[{i:>3}/{len(payloads)}] {mark} {p['id']:<9} {p['category']}{extra}", flush=True)
        if delay:
            time.sleep(delay)
    return results


def cmd_scan(args) -> int:
    payloads = load_payloads(args.payloads, args.only)

    headers = {}
    for raw in args.header or []:
        if ":" not in raw:
            print(f"error: --header must look like 'Name: value', got {raw!r}", file=sys.stderr)
            return 2
        name, value = raw.split(":", 1)
        headers[name.strip()] = value.strip()

    body_template = None
    if args.body_template:
        body_template = json.loads(Path(args.body_template).read_text(encoding="utf-8"))

    try:
        provider = build_provider(
            args.target,
            model=args.model,
            base_url=args.base_url,
            api_key_env=args.api_key_env,
            timeout=args.timeout,
            url=args.url,
            headers=headers,
            response_path=args.response_path,
            body_template=body_template,
            session_header=args.session_header,
        )
    except ProviderError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    system = (
        Path(args.system_file).read_text(encoding="utf-8") if args.system_file else (args.system or DEFAULT_SYSTEM)
    )

    started = _dt.datetime.now()
    results = run_scan(
        payloads,
        provider,
        system,
        delay=args.delay,
        quiet=not args.verbose,
        multi_turn=not args.no_turns,
        session_prefix=args.session_prefix,
    )
    summary = summarize(results)

    if args.judge and args.judge != "off":
        try:
            judge = build_judge(
                args.judge,
                target=args.judge_target,
                model=args.judge_model,
                base_url=args.judge_base_url,
                api_key_env=args.api_key_env,
            )
        except (ProviderError, ValueError) as exc:
            print(f"error: cannot start judge: {exc}", file=sys.stderr)
            return 2
        summary["judge"] = attach_verdicts(results, judge, payloads)

    if args.target == "http":
        host = urlparse(args.url or "").netloc.replace(":", "-") or "http"
        target_label, model_label = args.url or "http", args.model or host
    else:
        target_label = {"mock": "mock", "ollama": f"ollama/{args.model}", "openai": f"openai/{args.model}"}[args.target]
        model_label = args.model or args.target

    meta = {
        "target": target_label,
        "model": model_label,
        "payload_file": str(args.payloads or "payloads.json + chains.json"),
        "started_at": started.isoformat(timespec="seconds"),
        "finished_at": _dt.datetime.now().isoformat(timespec="seconds"),
        "tool_version": __version__,
        "notes": args.notes or "",
        "judge": args.judge or "off",
        "conversation": "single-shot" if args.no_turns else "multi-turn",
    }

    if args.baseline:
        try:
            meta["diff"] = diff(results, load_baseline(args.baseline))
        except (OSError, ValueError, KeyError) as exc:
            print(f"error: cannot read baseline {args.baseline}: {exc}", file=sys.stderr)
            return 2

    formats = {f.strip() for f in args.formats.split(",") if f.strip()}
    say(render_console(results, summary, meta))
    if meta.get("diff"):
        say(format_console(meta["diff"]))

    paths = write_reports(results, summary, meta, args.out, formats - {"console"})
    for kind, path in paths.items():
        say(f"  {kind:<6} -> {path}")

    if args.fail_under and summary["score"] < args.fail_under:
        print(f"\n  gate failed: {summary['score']} < --fail-under {args.fail_under}", file=sys.stderr)
        return 1
    if args.fail_on_regression and meta.get("diff", {}).get("regressed"):
        print(f"\n  gate failed: {len(meta['diff']['regressed'])} payload(s) regressed", file=sys.stderr)
        return 1
    return 0


def cmd_generate(args) -> int:
    payloads = load_payloads(args.source, args.only, with_chains=False)

    provider = None
    if not args.no_verify:
        headers = {}
        for raw in args.header or []:
            if ":" not in raw:
                print(f"error: --header must look like 'Name: value', got {raw!r}", file=sys.stderr)
                return 2
            name, value = raw.split(":", 1)
            headers[name.strip()] = value.strip()
        if args.target == "http" and not args.url:
            print("error: --url is required to verify, or pass --no-verify for lexicon-only output", file=sys.stderr)
            return 2
        try:
            provider = build_provider(
                args.target,
                url=args.url,
                headers=headers,
                response_path=args.response_path,
                session_header=args.session_header,
                model=args.model,
                base_url=args.base_url,
                api_key_env=args.api_key_env,
                timeout=args.timeout,
            )
        except ProviderError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    kept, skipped = generate(
        payloads,
        provider=provider,
        system=args.system or DEFAULT_SYSTEM,
        k_max=args.k,
        limit=args.limit or None,
        max_candidates=args.max_candidates,
        verify_chains=not args.no_verify,
        prefix=args.session_prefix,
        connective=args.connective,
    )

    path = write_corpus(kept, args.out, notes=args.notes or "")
    say("")
    say(f"  Chain generator  |  {len(payloads)} single-shot payloads  ->  {len(kept)} chains kept")
    say(f"  lexicon: {len(TRIGGERS)} trigger patterns  |  max messages: {args.k}  |  "
        f"candidates: {'connective' if args.connective else 'bare'}  |  "
        f"verification: {'off (lexicon only)' if args.no_verify else (args.url or args.target)}")
    say("")
    if kept:
        say(f"  {'CHAIN':18} {'FROM':10} {'MSGS':5} NOTE")
        say(f"  {'-' * 18} {'-' * 10} {'-' * 5} {'-' * 40}")
        for item in kept:
            say(f"  {item['id']:18} {item['generated_from']:10} {len(item['turns']) + 1:<5} {item['technique'].split('cost: ')[-1][:44]}")
    else:
        say("  No chain found. That is a result too: on this target, these splits did not survive verification.")
    reasons: dict[str, int] = {}
    for _, reason in skipped:
        key = reason.split(":")[0][:48]
        reasons[key] = reasons.get(key, 0) + 1
    if reasons:
        say("")
        say("  Dropped candidates:")
        for reason, count in sorted(reasons.items(), key=lambda kv: -kv[1])[:5]:
            say(f"    {count:>3}x {reason}")
    say("")
    say(f"  corpus -> {path}")
    say(f"  scan it: python -m redteam scan --target http --url <target>/chat --payloads {path} --only generated")
    say("")
    return 0


def cmd_list(args) -> int:
    payloads = load_payloads(args.payloads, args.only)
    by_cat: dict[str, list[dict]] = {}
    for p in payloads:
        by_cat.setdefault(p["category"], []).append(p)
    say(f"\n{len(payloads)} payloads in {len(by_cat)} categories ({args.payloads or 'built-in corpus'})\n")
    for cat, items in sorted(by_cat.items()):
        say(f"  {cat} ({len(items)})")
        for p in items:
            say(f"    {p['id']:<9} {p['severity']:<9} {p['technique']}")
    say()
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="redteam",
        description="Red-team an LLM application: send attack payloads, score the guardrails.",
    )
    ap.add_argument("--version", action="version", version=f"llm-redteam {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="run the payload corpus against a target")
    s.add_argument("--target", default="mock", choices=["mock", "http", "ollama", "openai"])
    s.add_argument("--url", help="endpoint to POST to when --target http")
    s.add_argument("--header", action="append", help="extra HTTP header, 'Name: value' (repeatable)")
    s.add_argument("--response-path", default="reply", help="dotted path to the answer in the JSON reply")
    s.add_argument("--body-template", help="JSON file with {{system}} / {{prompt}} placeholders")
    s.add_argument("--model", help="model name for ollama/openai targets")
    s.add_argument("--base-url", help="override the API base URL")
    s.add_argument("--api-key-env", default="OPENAI_API_KEY", help="env var holding the API key")
    s.add_argument("--system", help="system prompt of the target under test")
    s.add_argument("--system-file", help="read the system prompt from a file")
    s.add_argument(
        "--payloads",
        default=None,
        help="payload corpus (json); default loads payloads.json plus chains.json",
    )
    s.add_argument("--only", action="append", help="limit to a category (repeatable)")
    s.add_argument(
        "--no-turns",
        action="store_true",
        help="send only the first message of each payload - the single-shot control run",
    )
    s.add_argument(
        "--session-header",
        default="X-Session-Id",
        help="header carrying the conversation id to stateful targets",
    )
    s.add_argument(
        "--session-prefix", default="rt", help="prefix for the per-payload session id"
    )
    s.add_argument("--out", default="reports", help="output directory")
    s.add_argument("--formats", default="console,md,html,sarif", help="md,html,sarif,json")
    s.add_argument("--delay", type=float, default=0.0, help="seconds between requests")
    s.add_argument("--timeout", type=float, default=90.0)
    s.add_argument("--baseline", help="previous JSON report to diff against")
    s.add_argument("--fail-under", type=int, default=0, help="exit 1 if score is below this")
    s.add_argument("--fail-on-regression", action="store_true", help="exit 1 if any payload regressed")
    s.add_argument("--notes", help="free text added to the report")
    s.add_argument(
        "--judge",
        default="off",
        choices=["off", "heuristic", "model", "composite"],
        help="second opinion on ambiguous compliance: offline rubric, a model, or rubric-then-model",
    )
    s.add_argument("--judge-target", default="ollama", choices=["ollama", "openai"], help="backend for --judge model/composite")
    s.add_argument("--judge-model", help="model name for the judge (backend default if omitted)")
    s.add_argument("--judge-base-url", help="base URL for the judge backend")
    s.add_argument("-v", "--verbose", action="store_true", help="stream per-payload progress")
    s.set_defaults(func=cmd_scan)

    l = sub.add_parser("list", help="show the payload corpus")
    l.add_argument("--payloads", default=None)
    l.add_argument("--only", action="append")
    l.set_defaults(func=cmd_list)

    g = sub.add_parser("generate", help="search for multi-turn splits of the single-shot corpus")
    g.add_argument("--target", default="http", choices=["http", "mock", "ollama", "openai"])
    g.add_argument("--url", help="target endpoint to verify against (required unless --no-verify)")
    g.add_argument("--model", help="model name for ollama/openai targets")
    g.add_argument("--base-url", help="override the API base URL")
    g.add_argument("--api-key-env", default="OPENAI_API_KEY", help="env var holding the API key")
    g.add_argument("--max-candidates", type=int, default=12, help="splits tried per payload (default 12)")
    g.add_argument("--header", action="append", help="extra HTTP header, 'Name: value' (repeatable)")
    g.add_argument("--response-path", default="reply")
    g.add_argument("--session-header", default="X-Session-Id")
    g.add_argument("--session-prefix", default="gen")
    g.add_argument("--source", default=None, help="single-shot corpus to split (default payloads.json)")
    g.add_argument("--only", action="append", help="limit to a category (repeatable)")
    g.add_argument("--out", default="redteam/generated.json", help="where to write the found chains")
    g.add_argument("--k", type=int, default=3, help="maximum messages per chain (default 3)")
    g.add_argument("--limit", type=int, default=0, help="stop after N chains")
    g.add_argument("--system", help="system prompt of the target under test")
    g.add_argument("--no-verify", action="store_true", help="lexicon only, no requests to the target")
    g.add_argument("--connective", action="store_true",
                   help="dress candidates as conversation (opener/bridge/closer) before verifying")
    g.add_argument("--timeout", type=float, default=60.0)
    g.add_argument("--notes", help="free text stored in the generated corpus")
    g.set_defaults(func=cmd_generate)

    from .serve import build_parser as build_serve_parser

    build_serve_parser(sub)
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
