"""The optional interview line after an interactive `scan` (CORE-01…05).

One static line, printed only to a person at a terminal after a fully
successful plain-text scan, until 2027-03-01 UTC. Every automated or
machine-readable path must stay byte-identical to a run with the line
switched off — that is what most of this file pins.
"""
from __future__ import annotations

import re
import sys
from datetime import UTC, datetime

import pytest

from scovant_core import cli
from tests.conftest import FIXTURES, FixtureTransport

CLOCK = lambda: "2026-09-04T00:00:00Z"  # noqa: E731 — deterministic report clock
URL = "https://scovant.com/contact?subject=Core-CLI-WooCommerce"
LINE = f"WooCommerce teams · Optional interview: {URL}\n"
INSIDE = datetime(2027, 1, 15, 12, 0, tzinfo=UTC)
SCAN = ["scan", "https://example.com/"]


def _setup(monkeypatch, *, fixture: str = "commerce-good", tty_in: bool = True, tty_out: bool = True,
           now: datetime = INSIDE) -> None:
    monkeypatch.setattr(cli, "_TRANSPORT_FACTORY", lambda: FixtureTransport(FIXTURES / "sites" / fixture, "example.com"))
    monkeypatch.setattr(cli, "_CLOCK", CLOCK)
    monkeypatch.setattr(cli, "_INTERVIEW_NOW", lambda: now)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: tty_in, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: tty_out, raising=False)
    for name in cli._CI_ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.delenv("SCOVANT_NO_INTERVIEW", raising=False)


# Two runs of one scan differ only in two random tokens (the soft-404 probe
# path and the local scan id); everything else must match byte for byte.
_RANDOM = re.compile(r"scovant-core-probe-[0-9a-f]{8}|local-[0-9a-f]{16}")


def _norm(text: str) -> str:
    return _RANDOM.sub("<random>", text)


def _run(capsys, argv: list[str]) -> tuple[int, str, str]:
    code = cli.main(argv)
    captured = capsys.readouterr()
    return code, _norm(captured.out), _norm(captured.err)


def _baseline(monkeypatch, capsys, argv: list[str]) -> tuple[int, str, str]:
    """The same run with the line switched off."""
    monkeypatch.setenv("SCOVANT_NO_INTERVIEW", "1")
    result = _run(capsys, argv)
    monkeypatch.delenv("SCOVANT_NO_INTERVIEW")
    return result


def test_core_01_interactive_text_scan_appends_exactly_one_line(monkeypatch, capsys):
    _setup(monkeypatch)
    base_code, base_out, base_err = _baseline(monkeypatch, capsys, SCAN)
    code, out, err = _run(capsys, SCAN)
    assert base_code == 0 and code == 0
    assert out == base_out + LINE
    assert err == base_err
    assert URL not in base_out


def test_the_existing_cloud_link_is_still_printed(monkeypatch, capsys):
    _setup(monkeypatch)
    _, out, _ = _run(capsys, SCAN)
    assert "https://scovant.com/scan?" in out


@pytest.mark.parametrize("flags", [
    ["--quiet"],
    ["--format", "json"],
    ["--format", "markdown"],
    ["--format", "html"],
    ["--min-score", "1"],
    ["--fail-on", "fail"],
    ["--fail-on", "warn"],
    ["--require-canonical"],
    ["--fail-on-security", "critical"],
], ids=lambda f: " ".join(f))
def test_core_02_03_04_flagged_runs_are_byte_identical(monkeypatch, capsys, flags):
    _setup(monkeypatch, fixture="commerce-good")
    argv = SCAN + flags
    assert _run(capsys, argv) == _baseline(monkeypatch, capsys, argv)
    assert URL not in _run(capsys, argv)[1]


def test_core_02_output_file_is_untouched_and_stdout_silent(monkeypatch, capsys, tmp_path):
    _setup(monkeypatch)
    target = tmp_path / "report.txt"
    code, out, _ = _run(capsys, SCAN + ["--output", str(target)])
    assert code == 0
    assert URL not in out
    assert URL not in target.read_text(encoding="utf-8")


@pytest.mark.parametrize("tty_in,tty_out", [(False, True), (True, False), (False, False)])
def test_core_02_pipes_and_redirects_get_no_line(monkeypatch, capsys, tty_in, tty_out):
    _setup(monkeypatch, tty_in=tty_in, tty_out=tty_out)
    code, out, _ = _run(capsys, SCAN)
    assert code == 0
    assert URL not in out


def test_core_02_a_stream_that_cannot_answer_isatty_gets_no_line(monkeypatch, capsys):
    _setup(monkeypatch)

    def _boom() -> bool:
        raise ValueError("I/O operation on closed file")

    monkeypatch.setattr(sys.stdin, "isatty", _boom, raising=False)
    code, out, _ = _run(capsys, SCAN)
    assert code == 0
    assert URL not in out


def test_core_02_missing_stdin_gets_no_line(monkeypatch, capsys):
    _setup(monkeypatch)
    monkeypatch.setattr(sys, "stdin", None)
    code, out, _ = _run(capsys, SCAN)
    assert code == 0
    assert URL not in out


@pytest.mark.parametrize("name", ["CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "JENKINS_URL", "TF_BUILD"])
def test_core_02_ci_with_a_pseudo_terminal_gets_no_line(monkeypatch, capsys, name):
    _setup(monkeypatch)
    monkeypatch.setenv(name, "true")
    code, out, _ = _run(capsys, SCAN)
    assert code == 0
    assert URL not in out


def test_core_04_a_failed_scan_gets_no_line(monkeypatch, capsys):
    _setup(monkeypatch)
    import httpx

    def _refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("simulated network failure", request=request)

    monkeypatch.setattr(cli, "_TRANSPORT_FACTORY", lambda: httpx.MockTransport(_refuse))
    code, out, _ = _run(capsys, SCAN)
    assert code == 3
    assert URL not in out


def test_core_04_contribute_gets_no_line_and_keeps_its_own_message(monkeypatch, capsys):
    _setup(monkeypatch)
    sent = []

    class _Result:
        message = "accepted"

    monkeypatch.setattr(cli, "send", lambda payload: sent.append(payload) or _Result())
    argv = SCAN + ["--contribute"]
    base = _baseline(monkeypatch, capsys, argv)
    assert _run(capsys, argv) == base
    assert URL not in base[1]
    assert "contributed:" in base[2]


@pytest.mark.parametrize("argv", [["--version"], ["checks"], ["rules"]])
def test_core_04_other_commands_get_no_line(monkeypatch, capsys, argv):
    _setup(monkeypatch)
    code, out, _ = _run(capsys, argv)
    assert code == 0
    assert URL not in out


@pytest.mark.parametrize("value", ["1", "true", "0", "no"])
def test_core_05_any_non_empty_opt_out_value_hides_the_line(monkeypatch, capsys, value):
    _setup(monkeypatch)
    monkeypatch.setenv("SCOVANT_NO_INTERVIEW", value)
    _, out, _ = _run(capsys, SCAN)
    assert URL not in out


def test_core_05_an_empty_opt_out_value_does_not_hide_it(monkeypatch, capsys):
    _setup(monkeypatch)
    monkeypatch.setenv("SCOVANT_NO_INTERVIEW", "")
    _, out, _ = _run(capsys, SCAN)
    assert out.endswith(LINE)


@pytest.mark.parametrize("now,shown", [
    (datetime(2027, 2, 28, 23, 59, 59, tzinfo=UTC), True),
    (datetime(2027, 3, 1, 0, 0, 0, tzinfo=UTC), False),
    (datetime(2027, 6, 1, tzinfo=UTC), False),
])
def test_core_05_the_line_expires_on_1_march_2027_utc(monkeypatch, capsys, now, shown):
    _setup(monkeypatch, now=now)
    _, out, _ = _run(capsys, SCAN)
    assert (URL in out) is shown


def test_core_05_the_url_is_static_whatever_was_scanned(monkeypatch, capsys):
    _setup(monkeypatch, fixture="saas-mixed")
    _, out, _ = _run(capsys, ["scan", "https://example.com/"])
    assert out.endswith(LINE)
    assert out.count("Core-CLI-WooCommerce") == 1


def test_core_05_the_line_opens_no_connection_and_writes_no_file(monkeypatch, capsys, tmp_path):
    _setup(monkeypatch)
    requests: list[str] = []
    inner = FixtureTransport(FIXTURES / "sites" / "commerce-good", "example.com")

    import httpx

    def _handler(request: httpx.Request) -> httpx.Response:
        requests.append(_norm(str(request.url)))
        return inner.handle_request(request)

    monkeypatch.setattr(cli, "_TRANSPORT_FACTORY", lambda: httpx.MockTransport(_handler))
    monkeypatch.chdir(tmp_path)
    _baseline(monkeypatch, capsys, SCAN)
    without = list(requests)
    requests.clear()
    _, out, _ = _run(capsys, SCAN)
    assert out.endswith(LINE)
    assert requests == without
    assert not any("scovant.com" in u for u in requests)
    assert list(tmp_path.iterdir()) == []


def test_a_print_failure_never_changes_the_exit_code(monkeypatch, capsys):
    _setup(monkeypatch)

    def _boom(*a, **k):
        raise UnicodeEncodeError("cp1252", "·", 0, 1, "nope")

    monkeypatch.setattr(cli, "_print_interview_line", _boom)
    code, out, _ = _run(capsys, SCAN)
    assert code == 0
    assert URL not in out


# --- README: the same invitation, and how to switch the CLI line off ---------

def _readme() -> str:
    from pathlib import Path

    return (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")


def test_the_readme_carries_the_invitation_with_its_own_subject():
    text = _readme()
    assert "https://scovant.com/contact?subject=Core-README-WooCommerce" in text
    assert "No store access or customer data needed" in text
    # after the example output, before the check list
    assert text.index("## Example output") < text.index("Core-README-WooCommerce") < text.index("## What Core checks")


def test_the_readme_documents_the_cli_line_its_expiry_and_the_opt_out():
    text = _readme()
    assert cli._INTERVIEW_OPT_OUT + "=1" in text
    assert "1 March 2027" in text
    assert datetime(2027, 3, 1, tzinfo=UTC) == cli._INTERVIEW_UNTIL
    assert "sends nothing" in text


def test_the_invitation_promises_no_service_or_free_audit():
    block = _readme().split("## Example output")[1].split("## What Core checks")[0].lower()
    assert "free audit" not in block
