"""Command line entry point."""
from __future__ import annotations

import argparse
import sys


def _utf8_stdio() -> None:
    """The evaluate report uses box-drawing/check characters that the
    default Windows console encoding (cp1252) cannot encode, which crashed
    `prism evaluate` with UnicodeEncodeError. Force UTF-8 output."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError):
                pass


def main(argv: list[str] | None = None) -> int:
    _utf8_stdio()
    p = argparse.ArgumentParser(prog="prism", description="LLM-enriched alert triage pipeline")
    sub = p.add_subparsers(dest="cmd", required=True)

    srv = sub.add_parser("serve", help="run the API and dashboard")
    srv.add_argument("--host", default=None)
    srv.add_argument("--port", type=int, default=None)
    srv.add_argument("--provider", default=None, help="heuristic|anthropic|openai|ollama")
    srv.add_argument("--model", default=None)
    srv.add_argument("--rate", type=float, default=None, help="synthetic alerts per second")
    srv.add_argument("--no-generator", action="store_true")
    srv.add_argument("--reload", action="store_true")

    ev = sub.add_parser("evaluate", help="score triage quality against the labelled set")
    ev.add_argument("--provider", default=None)
    ev.add_argument("--model", default=None)
    ev.add_argument("--json", action="store_true")
    ev.add_argument("--adversarial", action="store_true",
                    help="replace the model with one that obeys injected instructions, "
                         "to measure the pipeline's guarantee rather than the model's")

    args = p.parse_args(argv)

    if args.cmd == "serve":
        import uvicorn
        from .config import settings
        if args.host:
            settings.host = args.host
        if args.port:
            settings.port = args.port
        if args.provider:
            settings.provider = args.provider
        if args.model:
            settings.model = args.model
        if args.rate is not None:
            settings.ingest_rate_per_s = args.rate
        if args.no_generator:
            settings.generator_enabled = False
        print(f"PRISM on http://{settings.host}:{settings.port}  "
              f"provider={settings.provider} gate={settings.gate_min_score}")
        uvicorn.run("prism.api.app:app", host=settings.host, port=settings.port,
                    log_level="warning", access_log=False, reload=args.reload)
        return 0

    if args.cmd == "evaluate":
        from .evaluate import run_cli
        return run_cli(args.provider, args.model, args.json, args.adversarial)

    return 1


if __name__ == "__main__":
    sys.exit(main())
