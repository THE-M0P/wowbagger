"""Argparse construction for the engage CLI (moved out of engage.py, R-01).

Parser groups only — dispatch lives in engage.main(). Config defaults are
imported under the same private aliases engage uses so help-text values stay
identical.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from wowbagger_evals.config import AUDIT_TURNS as _AUDIT_TURNS_DEFAULT
from wowbagger_evals.config import CONTEXT_WINDOW as _CONTEXT_WINDOW_DEFAULT
from wowbagger_evals.config import DISABLE_STREAMING as _DISABLE_STREAMING_DEFAULT
from wowbagger_evals.config import EXPLORE_TURNS as _EXPLORE_TURNS_DEFAULT
from wowbagger_evals.config import LLM as _LLM_DEFAULT
from wowbagger_evals.config import LLM_API_BASE as _LLM_API_BASE_DEFAULT
from wowbagger_evals.config import LLM_API_KEY as _LLM_API_KEY_DEFAULT
from wowbagger_evals.config import SANDBOX_IMAGE as _SANDBOX_IMAGE_DEFAULT
from wowbagger_evals.config import STRIX_BIN as _STRIX_DEFAULT
from wowbagger_evals.config import WRAP_UP_AT_PRESSURE as _WRAP_UP_AT_PRESSURE_DEFAULT


def _add_run_args(p: argparse.ArgumentParser) -> None:
    # Chain config
    p.add_argument(
        "--engagement",
        default=None,
        type=Path,
        metavar="CHAIN_DIR",
        help=(
            "engagement chain directory (created if absent; default: "
            "<runs_dir>/engagements/<label>/chain-NNN, where <label> is the "
            "target host, artifact stem, or codebase name — plus the "
            "specialist key for --specialist runs)"
        ),
    )
    p.add_argument(
        "--rounds",
        "--max-rounds",
        type=int,
        default=5,
        metavar="N",
        dest="rounds",
        help="maximum explore+audit rounds to run (default: 5)",
    )
    p.add_argument(
        "--explore-turns",
        type=int,
        default=_EXPLORE_TURNS_DEFAULT,
        metavar="N",
        help=f"max LLM turns per explore run (default: {_EXPLORE_TURNS_DEFAULT}, config: explore_turns)",
    )
    p.add_argument(
        "--audit-turns",
        type=int,
        default=_AUDIT_TURNS_DEFAULT,
        metavar="N",
        help=f"max LLM turns per audit run (default: {_AUDIT_TURNS_DEFAULT}, config: audit_turns)",
    )
    p.add_argument(
        "--stop-on-dry-runs",
        type=int,
        default=2,
        metavar="N",
        help="stop early after N consecutive explore runs with no new findings (default: 2)",
    )
    p.add_argument(
        "--resume",
        action="store_true",
        help=(
            "resume this engagement's chain from the last completed round instead of "
            "starting over: restores the dry-run streak and round count, and retries "
            "a pending audit when the previous run's explore completed but its audit "
            "did not. Without this, a failed chain restarts at round 1."
        ),
    )
    p.add_argument(
        "--no-notify",
        action="store_true",
        help="suppress desktop notifications on completion / abort",
    )

    # Input source: at least one of --target / --codebase / --artifact is required.
    p.add_argument(
        "--target",
        metavar="URL",
        help=(
            "target URL — running app to test (e.g. http://localhost:3000 or "
            "https://app.example.com). Optional when --codebase or --artifact is given."
        ),
    )
    p.add_argument(
        "--instructions",
        type=Path,
        metavar="FILE",
        help="path to the per-engagement instructions.md (required)",
    )

    # Source / artifact inputs (optional; at least one input required)
    src = p.add_argument_group("Source / artifact (at least one input required)")
    src.add_argument(
        "--codebase",
        type=Path,
        metavar="DIR",
        help=(
            "path to the target's source code directory; mounted at "
            "/workspace/codebase (whitebox). Omit for black-box."
        ),
    )
    src.add_argument(
        "--artifact",
        type=Path,
        metavar="FILE",
        help=(
            "path to an artifact file (APK, firmware, binary blob) to analyze; "
            "wrapped in a directory and mounted at /workspace/artifact/<name>. "
            "For decompile-style analysis with no running app."
        ),
    )

    # Strix + model
    p.add_argument(
        "--strix",
        type=Path,
        default=_STRIX_DEFAULT,
        help=f"path to strix binary (default: {_STRIX_DEFAULT})",
    )
    p.add_argument(
        "--specialist-pack",
        type=Path,
        default=None,
        metavar="DIR",
        help="specialist pack directory (defaults to the configured pack)",
    )
    p.add_argument(
        "--specialist",
        metavar="SPECIALIST",
        default=None,
        help=(
            "run this specialist's explorer+auditor chain directly, skipping the "
            "coordinator (see 'engage specialists' for available keys)"
        ),
    )
    p.add_argument(
        "--llm",
        metavar="MODEL_ID",
        default=_LLM_DEFAULT,
        help="LiteLLM model id override",
    )
    p.add_argument(
        "--llm-api-base",
        metavar="URL",
        default=_LLM_API_BASE_DEFAULT,
        help="LLM API base URL",
    )
    p.add_argument(
        "--llm-api-key",
        metavar="KEY",
        default=_LLM_API_KEY_DEFAULT,
        help="LLM API key or local placeholder",
    )
    p.add_argument(
        "--context-window",
        type=int,
        metavar="TOKENS",
        default=_CONTEXT_WINDOW_DEFAULT,
        help="explicit provider context window token count",
    )
    p.add_argument(
        "--wrap-up-at-pressure",
        dest="wrap_up_at_pressure",
        type=float,
        metavar="FRACTION",
        default=_WRAP_UP_AT_PRESSURE_DEFAULT,
        help=(
            "Inject a wrap-up directive when context pressure reaches this fraction "
            "(e.g. 0.85). Passed to strix as STRIX_CONTEXT_WRAP_UP_PRESSURE. "
            "Config: wrap_up_at_pressure."
        ),
    )
    p.add_argument(
        "--scan-mode",
        default="standard",
        choices=["quick", "standard", "deep"],
        help="strix scan depth (default: standard)",
    )
    p.add_argument(
        "--sandbox-network", metavar="NETWORK", help="Docker network for strix sandbox"
    )
    p.add_argument(
        "--sandbox-image",
        metavar="IMAGE",
        # Apply the ENGAGE_SANDBOX_IMAGE / config sandbox_image default here:
        # the parser used to default to None and nothing ever filled it in,
        # so specialist image resolution silently got no base and strix fell
        # back to its own default image (the 2026-12-09 audit-on-base bug).
        default=_SANDBOX_IMAGE_DEFAULT,
        help=(
            "Docker image for strix sandbox "
            "(default: ENGAGE_SANDBOX_IMAGE env / config sandbox_image"
            + (f" / {_SANDBOX_IMAGE_DEFAULT}" if _SANDBOX_IMAGE_DEFAULT else "")
            + ")"
        ),
    )
    p.add_argument(
        "--disable-streaming",
        action="store_true",
        default=_DISABLE_STREAMING_DEFAULT,
        help="disable streamed LLM responses",
    )
    p.add_argument(
        "--inject-header",
        metavar="NAME:VALUE",
        action="append",
        dest="inject_headers",
        default=[],
        help="inject a request header into every proxied request (repeatable, e.g. --inject-header 'X-hackerone:your-username')",
    )
    p.add_argument(
        "--block-host",
        metavar="DOMAIN",
        action="append",
        dest="block_hosts",
        default=[],
        help="null-route a domain inside the sandbox so it is unreachable (repeatable, use for out-of-scope domains)",
    )


def _add_smoke_args(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--output",
        type=Path,
        default=None,
        metavar="DIR",
        help="directory for this run (default: <runs dir>/smoke/smoke-<timestamp>; ENGAGE_RUNS_DIR / config runs_dir)",
    )
    p.add_argument(
        "--max-turns",
        type=int,
        default=999,
        metavar="N",
        help='max LLM turns for the smoke run (default: 999 — effectively "stop on context pressure")',
    )
    p.add_argument(
        "--no-notify", action="store_true", help="suppress desktop notifications"
    )
    p.add_argument(
        "--strix",
        type=Path,
        default=_STRIX_DEFAULT,
        help=f"path to strix binary (default: {_STRIX_DEFAULT})",
    )
    p.add_argument(
        "--specialist-pack",
        type=Path,
        default=None,
        metavar="DIR",
        help="specialist pack containing smoke-test.md (default: multi-specialist pack)",
    )
    p.add_argument(
        "--sandbox-network", metavar="NETWORK", help="Docker network for strix sandbox"
    )
    p.add_argument(
        "--sandbox-image",
        metavar="IMAGE",
        default=_SANDBOX_IMAGE_DEFAULT,
        help=(
            "Docker image to smoke-test "
            "(default: ENGAGE_SANDBOX_IMAGE env / config sandbox_image"
            + (f" / {_SANDBOX_IMAGE_DEFAULT}" if _SANDBOX_IMAGE_DEFAULT else "")
            + ")"
        ),
    )
    p.add_argument(
        "--llm", metavar="MODEL_ID", default=_LLM_DEFAULT, help="LiteLLM model id"
    )
    p.add_argument(
        "--llm-api-base",
        metavar="URL",
        default=_LLM_API_BASE_DEFAULT,
        help="LLM API base URL",
    )
    p.add_argument(
        "--llm-api-key", metavar="KEY", default=_LLM_API_KEY_DEFAULT, help="LLM API key"
    )
    p.add_argument(
        "--context-window", type=int, metavar="TOKENS", default=_CONTEXT_WINDOW_DEFAULT
    )
    p.add_argument(
        "--wrap-up-at-pressure",
        dest="wrap_up_at_pressure",
        type=float,
        metavar="FRACTION",
        default=None,
    )
    p.add_argument(
        "--disable-streaming", action="store_true", default=_DISABLE_STREAMING_DEFAULT
    )
    p.add_argument(
        "--max-smoke-loops",
        dest="max_smoke_loops",
        type=int,
        default=5,
        metavar="N",
        help=(
            "run the smoke test up to N times, skipping already-tested tools each loop "
            "(default: 5). Stops early once no new tools are tested. "
            "Results accumulate in smoke-master-report.md."
        ),
    )


def _add_orchestrate_args(p: argparse.ArgumentParser) -> None:
    """Add arguments for the orchestrate subcommand.

    Shares most flags with 'run' (all the strix/model/sandbox flags), but replaces
    --rounds with --rounds-per-specialist and adds coordinator-specific options.
    """
    _add_run_args(p)
    # Replace --rounds semantics for orchestrate
    p.set_defaults(rounds=999)  # fallback if rounds_per_specialist not used directly

    orch = p.add_argument_group("Orchestrate options")
    orch.add_argument(
        "--rounds-per-specialist",
        type=int,
        default=None,
        metavar="N",
        help="hard cap on rounds per specialist (default: unlimited — actual termination is --stop-on-dry-runs)",
    )
    orch.add_argument(
        "--parallel",
        type=int,
        default=1,
        metavar="N",
        help=(
            "run up to N non-conflicting specialists in parallel per batch (1-3, opt-in; "
            "default 1). Each specialist in a batch gets its own container and live "
            "workspace; keep it low — shared targets can contend on test accounts, "
            "rate limits, and state-changing requests."
        ),
    )
    orch.add_argument(
        "--start-with",
        metavar="SPECIALIST",
        default=None,
        help="run this specialist first instead of letting the coordinator choose",
    )
    orch.add_argument(
        "--coordinator-llm",
        metavar="MODEL_ID",
        default=None,
        help="model for coordinator calls (default: same as --llm)",
    )


def _add_watch_args(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "engagement",
        type=Path,
        nargs="?",
        default=None,
        metavar="ENGAGEMENT_DIR",
        help=(
            "engagement directory to watch (the dir passed to --engagement). "
            "Omit to auto-follow the newest run under the runs dir."
        ),
    )
    p.add_argument(
        "--interval",
        type=float,
        default=2.0,
        metavar="SECONDS",
        help="polling interval in seconds (default: 2)",
    )


def _add_build_args(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--for",
        dest="specialists",
        nargs="*",
        metavar="SPECIALIST",
        help="build images for these specialists (default: all known specialists)",
    )
    p.add_argument(
        "--all",
        action="store_true",
        help="build the base image plus every variant",
    )
    p.add_argument(
        "--base-only",
        action="store_true",
        help="build only the base image",
    )
    p.add_argument(
        "--registry",
        default=None,
        metavar="REGISTRY/ORG",
        help="image prefix (default: ghcr.io/<owner from git remote, else THE-M0P>)",
    )
    p.add_argument(
        "--pull-base",
        action="store_true",
        help="pull the published base image instead of building it locally",
    )
    p.add_argument(
        "--no-cache",
        action="store_true",
        help="pass --no-cache to docker build",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="engage",
        description="Automated multi-round bug bounty chain runner (explore→audit×N)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  # The mode is derived from the inputs — at least one of --target / --codebase /
  # --artifact is required; --instructions always is.

  # Whitebox (source code + running container):
  engage run \\
      --codebase ~/src/myapp \\
      --target http://localhost:3000 \\
      --instructions ~/engagements/myapp/instructions.md \\
      --engagement ~/wowbagger-runs/engagements/myapp/chain-001 \\
      --rounds 5 --stop-on-dry-runs 2

  # Black-box target (H1, CTF, lab):
  engage run --target https://app.example.com \\
      --instructions ~/programs/example/instructions.md \\
      --engagement ~/wowbagger-runs/engagements/example/chain-001

  # Artifact-only (APK / firmware — no running app):
  engage run --artifact ~/samples/app.apk \\
      --instructions ~/engagements/samples/instructions.md

  # Multi-specialist orchestration (coordinator picks specialists):
  engage orchestrate \\
      --codebase ~/src/myapp --target http://localhost:3000 \\
      --instructions ~/engagements/myapp/instructions.md \\
      --engagement ~/wowbagger-runs/engagements/myapp/chain-001

  # One specialist directly, no coordinator (see 'engage specialists' for keys):
  engage run --specialist decompile --artifact ~/samples/firmware.bin \\
      --instructions ~/engagements/samples/instructions.md
""",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    run_p = sub.add_parser(
        "run",
        help="run a single explore→audit chain (one specialist)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    _add_run_args(run_p)
    orch_p = sub.add_parser(
        "orchestrate",
        help="run all specialists sequentially, coordinator-driven",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    _add_orchestrate_args(orch_p)
    smoke_p = sub.add_parser(
        "smoke",
        help=(
            "verify every tool in the sandbox image(s) (one-shot, no engagement "
            "needed). Without --sandbox-image this smokes every known image that "
            "is built locally (matrix) and skips unbuilt ones."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    _add_smoke_args(smoke_p)
    watch_p = sub.add_parser(
        "watch",
        help="live terminal dashboard for a running engage orchestrate/run",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    _add_watch_args(watch_p)
    build_p = sub.add_parser(
        "build",
        help="build the layered sandbox images (base + per-specialist variants)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    _add_build_args(build_p)
    spec_p = sub.add_parser(
        "specialists",
        help=(
            "list a pack's specialists — keys, images, trigger rules, and "
            "profile-file checks"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    spec_p.add_argument(
        "--specialist-pack",
        type=Path,
        default=None,
        metavar="DIR",
        help="specialist pack directory (defaults to the configured pack)",
    )
    spec_p.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="machine-readable JSON output",
    )
    pause_p = sub.add_parser(
        "pause",
        help=(
            "request a clean stop of the newest engagement after its current "
            "explore+audit round (no Ctrl-C, no leaked container)"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    pause_p.add_argument(
        "--engagement",
        type=Path,
        default=None,
        metavar="CHAIN_DIR",
        help="engagement chain directory to pause (default: newest)",
    )
    resume_p = sub.add_parser(
        "resume",
        help=(
            "clear the pause token and resume the newest engagement from its "
            "last completed round"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    resume_p.add_argument(
        "--engagement",
        type=Path,
        default=None,
        metavar="CHAIN_DIR",
        help="engagement chain directory to resume (default: newest)",
    )
    return parser
