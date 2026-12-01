"""Command line entry point."""
from __future__ import annotations

import argparse
import sys


def _utf8_output() -> None:
    """Reports use box-drawing and check-mark characters. Windows consoles and
    pipes often default to a legacy code page (cp1252) that cannot encode them,
    which would crash `prism evaluate`; switch to UTF-8 and never fail on output."""
    for stream in (sys.stdout, sys.stderr):
        enc = (getattr(stream, "encoding", None) or "").lower().replace("-", "")
        if enc != "utf8" and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def main(argv: list[str] | None = None) -> int:
    _utf8_output()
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
        import os

        import uvicorn
        from .config import settings
        from .llm.base import LLMError
        from .llm.providers import build_provider

        # Flags are mirrored into the environment as well as the live settings
        # object, so they survive --reload (which re-imports the app in a
        # fresh process that only sees the environment).
        overrides = {
            "PRISM_HOST": args.host,
            "PRISM_PORT": str(args.port) if args.port else None,
            "PRISM_PROVIDER": args.provider,
            "PRISM_MODEL": args.model,
            "PRISM_RATE": str(args.rate) if args.rate is not None else None,
            "PRISM_GENERATOR": "0" if args.no_generator else None,
        }
        for key, val in overrides.items():
            if val is not None:
                os.environ[key] = val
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

        # Fail fast with a readable message instead of a stack trace from
        # inside uvicorn's import of the app.
        try:
            build_provider(settings.provider, settings.model, settings.api_key,
                           settings.ollama_host, settings.llm_timeout_s)
        except LLMError as e:
            print(f"prism: configuration error: {e}", file=sys.stderr)
            return 2

        print(f"PRISM on http://{settings.host}:{settings.port}  "
              f"provider={settings.provider} gate={settings.gate_min_score}")
        uvicorn.run("prism.api.app:app", host=settings.host, port=settings.port,
                    log_level="warning", access_log=False, reload=args.reload)
        return 0

    if args.cmd == "evaluate":
        from .evaluate import run_cli
        from .llm.base import LLMError
        try:
            return run_cli(args.provider, args.model, args.json, args.adversarial)
        except LLMError as e:
            print(f"prism: configuration error: {e}", file=sys.stderr)
            return 2

    return 1


if __name__ == "__main__":
    sys.exit(main())
