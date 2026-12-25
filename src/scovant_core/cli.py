"""`scovant` CLI: argparse entry point wired to `scovant_core.engine.scan` and
the text/JSON renderers, with a stable exit-code contract for CI use.

Exit codes: 0 ok; 1 `--min-score`/`--require-canonical`/`--fail-on`
triggered (the first two read Technical Readiness, `readiness.technical`); 2 invalid input;
3 network fatal (entry unreachable); 4 security block (entry blocked by the
SSRF guard — private/reserved/localhost target); 5 internal error (an
unexpected exception — `scan()` itself never raises for a bad/blocked URL,
so reaching this path means a genuine bug); 6 `--fail-on-security` triggered
(a SECURITY-category finding FAILed at or above the given severity — a WARN
never gates this, since `Report.security` is never scored; see
`_threshold_exit_code`).
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import httpx

import scovant_core
from scovant_core.context import ScanOptions
from scovant_core.contribute import build_payload, send
from scovant_core.engine import UnknownSelector, scan, validate_selectors
from scovant_core.models import Category, CheckStatus, Report
from scovant_core.profiles import PROFILES
from scovant_core.r2.adapter import SITE_TYPES
from scovant_core.report.html import render_html
from scovant_core.report.json import render_json
from scovant_core.report.markdown import render_markdown
from scovant_core.report.text import render_text, score_line
from scovant_core.security.url_safety import has_userinfo

__all__ = ["main"]

# Test-injection hooks. Production leaves both `None` — `scan()` then dials
# the real network (`transport=None`) and uses its own wall-clock default
# (`clock=None`). Tests monkeypatch `_TRANSPORT_FACTORY` to return a
# `FixtureTransport`/`httpx.MockTransport` instance (and may set `_CLOCK` to
# pin timestamps for deterministic output).
def _default_transport_factory() -> httpx.BaseTransport | None:
    return None


_TRANSPORT_FACTORY: Callable[[], httpx.BaseTransport | None] = _default_transport_factory
_CLOCK: Callable[[], str] | None = None

# The Cloud crawler's own UA identity token, assembled at runtime rather than
# written as a literal, so the full string never appears in this package's
# source or tests. `--user-agent` is rejected when it contains this token
# (case-insensitively) so a Core user can never impersonate the Cloud
# crawler's identity from the OSS CLI.
_CLOUD_CRAWLER_TOKEN = "Scovant" + "Bot"

_EXIT_OK = 0
_EXIT_THRESHOLD = 1
_EXIT_INVALID_INPUT = 2
_EXIT_NETWORK = 3
_EXIT_SECURITY = 4
_EXIT_INTERNAL = 5
_EXIT_SECURITY_GATE = 6

_PROFILES = PROFILES
_FORMATS = ("text", "json", "markdown", "html")
_FAIL_ON = ("fail", "warn", "never")
_FAIL_ON_SECURITY = ("critical", "high", "medium", "never")

# Optional interview line (see README "Talk to us"). One static line after a
# fully successful plain-text scan, shown only to a person at a terminal and
# only until `_INTERVIEW_UNTIL`. It is decided here, at the command level, and
# never enters the report object or any renderer, so JSON/Markdown/HTML, the
# MCP server, the library API and the GitHub Action cannot carry it. Nothing
# is sent or stored: the URL is a constant and the user opens it or not.
_INTERVIEW_URL = "https://scovant.com/contact?subject=Core-CLI-WooCommerce"
_INTERVIEW_LINE = f"WooCommerce teams · Optional interview: {_INTERVIEW_URL}"
_INTERVIEW_UNTIL = datetime(2027, 3, 1, tzinfo=UTC)
_INTERVIEW_OPT_OUT = "SCOVANT_NO_INTERVIEW"
# A CI runner can allocate a pseudo-terminal, so `isatty()` alone is not
# enough to tell a person from a pipeline.
_CI_ENV_VARS = (
    "CI", "CONTINUOUS_INTEGRATION", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE",
    "CIRCLECI", "JENKINS_URL", "TEAMCITY_VERSION", "TF_BUILD", "TRAVIS",
    "BITBUCKET_BUILD_NUMBER", "CODEBUILD_BUILD_ID", "DRONE", "APPVEYOR",
)


def _interview_now() -> datetime:
    return datetime.now(UTC)


# Test-injection hook for the expiry check, like `_CLOCK` above.
_INTERVIEW_NOW: Callable[[], datetime] = _interview_now

# Marker attribute so `_enable_verbose_logging` never attaches a second
# handler to the `scovant_core` logger when `main()` is called more than
# once in the same process (every CLI test does exactly this).
_VERBOSE_HANDLER_MARK = "_scovant_cli_verbose_handler"


def _score_range(value: str) -> int:
    try:
        n = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid int value: {value!r}") from exc
    if not 0 <= n <= 100:
        raise argparse.ArgumentTypeError("--min-score must be between 0 and 100")
    return n


def _positive_timeout(value: str) -> float:
    try:
        n = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid float value: {value!r}") from exc
    if n <= 0:
        raise argparse.ArgumentTypeError("--timeout must be > 0")
    return n


def _positive_max_pages(value: str) -> int:
    try:
        n = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid int value: {value!r}") from exc
    if n < 1:
        raise argparse.ArgumentTypeError("--max-pages must be >= 1")
    return n


def _positive_token_chars_ratio(value: str) -> int:
    try:
        n = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid int value: {value!r}") from exc
    if n < 1:
        raise argparse.ArgumentTypeError("--token-chars-ratio must be >= 1")
    return n


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scovant", description="Scovant Core — passive AI-agent readiness scanner.",
    )
    parser.add_argument("--version", action="store_true", help="print the version and exit")
    sub = parser.add_subparsers(dest="command")

    scan_p = sub.add_parser("scan", aliases=["check"], help="scan a URL and print a readiness report")
    scan_p.add_argument("url", help="the entry URL to scan (http:// or https://)")
    scan_p.add_argument(
        "--profile", choices=_PROFILES, default="auto",
        help="site profile to score against (default: auto-detect)",
    )
    scan_p.add_argument(
        "--site-type", choices=sorted(SITE_TYPES), default=None, dest="site_type",
        help="site type for Technical Readiness (default: derived from the detected profile)",
    )
    scan_p.add_argument(
        "--format", choices=_FORMATS, default="text", help="output format (default: text)",
    )
    scan_p.add_argument("--output", default=None, help="write the rendered report to PATH instead of stdout")
    scan_p.add_argument(
        "--min-score", type=_score_range, default=None,
        help="exit 1 if Technical Readiness is below this value, or has no number (0..100)",
    )
    scan_p.add_argument(
        "--fail-on", choices=_FAIL_ON, default="never",
        help="exit 1 when any finding reaches this status or worse (default: never)",
    )
    scan_p.add_argument(
        "--require-canonical", action="store_true", dest="require_canonical",
        help="exit 1 unless Technical Readiness status is OK",
    )
    scan_p.add_argument(
        "--fail-on-security", choices=_FAIL_ON_SECURITY, default="never", dest="fail_on_security",
        help="exit 6 when a security finding FAILs at or above this severity (WARN never gates)",
    )
    scan_p.add_argument(
        "--timeout", type=_positive_timeout, default=60.0, help="total scan time budget in seconds (default: 60)",
    )
    scan_p.add_argument(
        "--max-pages", type=_positive_max_pages, default=5, help="max pages to sample beyond the entry URL (default: 5)",
    )
    scan_p.add_argument(
        "--user-agent", default=None, dest="user_agent",
        help="suffix appended to the Scovant Core user agent string",
    )
    scan_p.add_argument("--no-color", action="store_true", help="disable ANSI colour in text output")
    scan_p.add_argument("--verbose", action="store_true", help="enable debug logging for scovant_core")
    scan_p.add_argument("--quiet", action="store_true", help="text format only: print just the Technical Readiness headline line")
    scan_p.add_argument(
        "--include", action="append", default=[], metavar="ID|CATEGORY",
        help="run only checks matching this id or category (repeatable)",
    )
    scan_p.add_argument(
        "--exclude", action="append", default=[], metavar="ID|CATEGORY",
        help="skip checks matching this id or category (repeatable)",
    )
    scan_p.add_argument("--page", action="append", default=[], metavar="URL",
                        help="with --experimental: also compare this page's Markdown/consolidated versions (repeatable)")
    scan_p.add_argument("--experimental", action="store_true", help="run the experimental checks too (scope CUSTOM; never contributed)")
    scan_p.add_argument(
        "--token-chars-ratio", type=_positive_token_chars_ratio, default=4, dest="token_chars_ratio",
        help="characters-per-token estimate used for CORE-OPERABILITY-005's page-cost evidence (default: 4)",
    )
    scan_p.add_argument(
        "--allow-private-networks", action="store_true", dest="allow_private_networks",
        help=(
            "allow targets that resolve to private, loopback or link-local addresses "
            "(you assert the target is yours; all other protections stay on)"
        ),
    )
    scan_p.add_argument(
        "--contribute", action="store_true",
        help=(
            "send an anonymous, aggregate-only measurement of this PUBLIC site to "
            "Scovant's community index (see docs/security.md)"
        ),
    )

    sub.add_parser("mcp", help="run the stdio MCP server (needs scovant-core[mcp])")
    for name, helptext in (("rules", "list every readiness rule (no network)"),
                           ("checks", "list every diagnostic check (no network)")):
        cat_p = sub.add_parser(name, help=helptext)
        cat_p.add_argument("--json", action="store_true", help="print the machine-readable catalog")
    return parser


def _validate_url(raw: str) -> bool:
    parts = urlsplit(raw)
    return parts.scheme in ("http", "https") and bool(parts.hostname)


def _invalid_input(message: str) -> int:
    print(f"INVALID_INPUT: {message}", file=sys.stderr)
    return _EXIT_INVALID_INPUT


def _enable_verbose_logging() -> None:
    """`--verbose` attaches a `StreamHandler(sys.stderr)` to the
    `scovant_core` logger ONLY and raises its level to DEBUG (`propagate`
    left at its default). It never calls `logging.basicConfig` — that
    configures the ROOT logger (and, transitively, every third-party
    library's logger) for the rest of the process, which is both far wider
    than "debug scovant_core's own scan" and, in a long-lived host process
    embedding this CLI, a global side effect the caller never asked for."""
    logger = logging.getLogger("scovant_core")
    logger.setLevel(logging.DEBUG)
    if not any(getattr(h, _VERBOSE_HANDLER_MARK, False) for h in logger.handlers):
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
        setattr(handler, _VERBOSE_HANDLER_MARK, True)
        logger.addHandler(handler)


def _entry_error_kind(report: Report) -> str | None:
    """The entry-URL fetch error kind from `report.metrics["entry_error"]` —
    populated by the engine from the "http" evidence regardless of which
    checks were selected (`--include`/`--exclude`), so exit 3/4 never
    depends on whether CORE-ACCESS-001 itself happened to run."""
    entry_error = report.metrics.get("entry_error")
    return entry_error["kind"] if entry_error else None


_SECURITY_SEVERITY_ORDER = {"critical": 3, "high": 2, "medium": 1}


def _technical_gate_failure(report: Report, *, min_score: int | None, require_canonical: bool) -> str | None:
    """The one-line reason the Technical Readiness gate fails, or None.

    A report without a `readiness` block (Technical raised — recorded in
    `metrics.technical_readiness_error` — or was not computed) and a block
    without a number (INSUFFICIENT_EVIDENCE) both fail `--min-score`: no
    number never passes a numeric gate. `--require-canonical` passes only on
    status OK."""
    technical = report.readiness.technical if report.readiness is not None else None
    if require_canonical:
        if technical is None:
            return "Technical Readiness not computed; --require-canonical fails"
        if technical.status != "OK":
            return f"Technical Readiness status {technical.status} is not OK; --require-canonical fails"
    if min_score is not None:
        if technical is None:
            return "Technical Readiness has no number (not computed); --min-score fails"
        if technical.rating is None:
            return f"Technical Readiness has no number (status {technical.status}); --min-score fails"
        if technical.rating < min_score:
            return f"Technical Readiness {technical.rating} < --min-score {min_score}"
    return None


def _threshold_exit_code(
    report: Report, *, min_score: int | None, fail_on: str, require_canonical: bool = False,
    fail_on_security: str = "never",
) -> int:
    reason = _technical_gate_failure(report, min_score=min_score, require_canonical=require_canonical)
    if reason is not None:
        print(reason, file=sys.stderr)
        return _EXIT_THRESHOLD
    if fail_on != "never":
        # Readiness-only: `Report.security` is never rated (see
        # `Report.security.scored`), so a SECURITY-category finding must
        # never trip the readiness gate — that's what `--fail-on-security`
        # is for, below.
        statuses = {f.status for f in report.findings if f.category != Category.SECURITY}
        if CheckStatus.FAIL in statuses:
            return _EXIT_THRESHOLD
        if fail_on == "warn" and CheckStatus.WARN in statuses:
            return _EXIT_THRESHOLD
    # Evaluated AFTER the readiness thresholds above — a readiness exit 1
    # wins over a security exit 6 when both would apply, so the CI-facing
    # meaning of "1" (the readiness gate itself is bad) never gets
    # masked by a passive, never-scored security signal.
    if fail_on_security != "never":
        floor = _SECURITY_SEVERITY_ORDER[fail_on_security]
        for f in report.findings:
            if (
                f.category == Category.SECURITY
                and f.status == CheckStatus.FAIL
                and _SECURITY_SEVERITY_ORDER.get(f.severity.value, 0) >= floor
            ):
                return _EXIT_SECURITY_GATE
    return _EXIT_OK


def _is_interactive_terminal() -> bool:
    """Both ends are a terminal. Anything we cannot determine counts as no."""
    try:
        return bool(sys.stdin.isatty()) and bool(sys.stdout.isatty())
    except Exception:  # noqa: BLE001 — closed/absent/replaced streams
        return False


def _should_offer_interview(args: argparse.Namespace, report: Report, exit_code: int) -> bool:
    if exit_code != _EXIT_OK or report.metrics.get("entry_error") is not None:
        return False
    if args.format != "text" or args.output or args.quiet or args.contribute:
        return False
    if (
        args.min_score is not None or args.require_canonical
        or args.fail_on != "never" or args.fail_on_security != "never"
    ):
        return False
    if os.environ.get(_INTERVIEW_OPT_OUT) or any(os.environ.get(name) for name in _CI_ENV_VARS):
        return False
    if _INTERVIEW_NOW() >= _INTERVIEW_UNTIL:
        return False
    return _is_interactive_terminal()


def _print_interview_line() -> None:
    print(_INTERVIEW_LINE)


def _maybe_offer_interview(args: argparse.Namespace, report: Report, exit_code: int) -> None:
    """Never raises and never changes the exit code — the scan already succeeded."""
    try:
        if _should_offer_interview(args, report, exit_code):
            _print_interview_line()
    except Exception:  # noqa: BLE001 — an optional line must not fail a scan
        pass


def _run_scan(args: argparse.Namespace) -> int:
    if not _validate_url(args.url):
        return _invalid_input("URL must start with http:// or https:// and include a host")

    if has_userinfo(args.url):
        return _invalid_input("URL must not contain credentials (user:password@host)")

    # The fragment is never sent to the server and never needed downstream —
    # drop it before it can reach any output surface (it isn't redacted like
    # a query value, so keeping it around would be a leak, not a display
    # choice).
    args.url = urlunsplit(urlsplit(args.url)._replace(fragment=""))

    if args.user_agent and _CLOUD_CRAWLER_TOKEN.lower() in args.user_agent.lower():
        return _invalid_input("--user-agent must not contain the Cloud crawler's identity")

    if args.contribute and args.allow_private_networks:
        return _invalid_input("--contribute cannot be combined with --allow-private-networks")

    if args.verbose:
        _enable_verbose_logging()

    options = ScanOptions(
        profile=args.profile,
        max_pages=args.max_pages,
        timeout=args.timeout,
        user_agent_suffix=args.user_agent,
        experimental=args.experimental,
        include=tuple(args.include),
        exclude=tuple(args.exclude),
        token_chars_ratio=args.token_chars_ratio,
        allow_private_networks=args.allow_private_networks,
        site_type=args.site_type,
        representation_pages=tuple(args.page),
    )

    # Validated up front, before any network I/O — `scan()` itself validates
    # again (defense in depth for direct library callers), but the CLI needs
    # to distinguish THIS specific, typed failure from any other exception
    # `scan()` might raise (which is an internal error, exit 5 — see main()).
    try:
        validate_selectors(options)
    except UnknownSelector:
        return _invalid_input("unknown --include/--exclude check id or category")

    report = scan(args.url, options, transport=_TRANSPORT_FACTORY(), clock=_CLOCK)

    kind = _entry_error_kind(report)
    if kind == "security":
        print("SECURITY_BLOCK", file=sys.stderr)
        exit_code = _EXIT_SECURITY
    elif kind in ("network", "timeout"):
        print("NETWORK_ERROR", file=sys.stderr)
        exit_code = _EXIT_NETWORK
    else:
        exit_code = _threshold_exit_code(
            report, min_score=args.min_score, fail_on=args.fail_on,
            require_canonical=args.require_canonical, fail_on_security=args.fail_on_security,
        )

    color = args.format == "text" and not args.no_color and not args.output and sys.stdout.isatty()
    if args.format == "json":
        rendered = render_json(report)
    elif args.format == "markdown":
        rendered = render_markdown(report, utm_medium="cli")
    elif args.format == "html":
        rendered = render_html(report, utm_medium="html")
    else:
        rendered = render_text(report, color=color)
    if not rendered.endswith("\n"):
        rendered += "\n"

    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
    elif args.quiet and args.format == "text":
        print(score_line(report))
    else:
        print(rendered, end="")

    if args.contribute and report.metrics.get("entry_error") is None:
        # Only the canonical selection is comparable across sites; Cloud's
        # accept gate refuses the rest anyway, so never send them.
        scope = report.provenance.get("scan_scope")
        technical = report.readiness.technical if report.readiness is not None else None
        if scope != "CANONICAL":
            print(
                f"contributed: skipped (scan is {scope}; only canonical scans are accepted)",
                file=sys.stderr,
            )
        elif technical is None or technical.status != "OK":
            state = "not computed" if technical is None else f"is {technical.status}"
            print(
                f"contributed: skipped (Technical Readiness {state}; only Technical-OK scans are accepted)",
                file=sys.stderr,
            )
        else:
            payload = build_payload(report)
            result = send(payload)
            print(f"contributed: {payload['domain']} ({result.message})", file=sys.stderr)

    _maybe_offer_interview(args, report, exit_code)
    return exit_code


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)  # a bad option value/choice exits 2 here — argparse's own contract

    if args.version:
        print(f"scovant-core {scovant_core.__version__}")
        return _EXIT_OK

    if not getattr(args, "command", None):
        parser.print_usage(sys.stderr)
        return _invalid_input("no command given (use 'scovant scan URL')")

    if args.command == "mcp":
        from scovant_core import mcp_server  # noqa: PLC0415

        return mcp_server.run_stdio()

    if args.command in ("rules", "checks"):
        from scovant_core import catalog  # noqa: PLC0415

        if args.json:
            print(json.dumps(catalog.build_catalog(), indent=2))
        else:
            sys.stdout.write(catalog.render_text(args.command))
        return _EXIT_OK

    try:
        return _run_scan(args)
    except Exception as exc:  # noqa: BLE001 — last-resort guard: `scan()` itself never
        # raises for a bad/blocked URL (see the module docstring), and
        # `UnknownSelector` is caught explicitly above, so reaching here means
        # a genuine, unanticipated bug. Never let it crash the CLI with a raw
        # traceback; report it and exit 5 instead.
        print(f"INTERNAL_ERROR: {type(exc).__name__}", file=sys.stderr)
        return _EXIT_INTERNAL


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
