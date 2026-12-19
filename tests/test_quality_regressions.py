"""Quality regressions: scheme validation and CLI error handling."""

import pytest

from cors_hunter import cli, scanner
from cors_hunter.scanner import InvalidTargetError, validate_target_url


@pytest.mark.parametrize("url", [
    "file:///etc/passwd",
    "ftp://example.com/x",
    "example.com/no-scheme",
    "https://",
    "",
])
def test_non_http_targets_rejected(url):
    with pytest.raises(InvalidTargetError):
        validate_target_url(url)


def test_http_targets_accepted():
    assert validate_target_url("https://api.example.com/x")
    assert validate_target_url("http://127.0.0.1:8080/")


def test_fetch_refuses_file_scheme_before_any_io():
    with pytest.raises(InvalidTargetError):
        scanner.fetch("file:///etc/passwd")


def test_cli_file_scheme_exit_2_no_traceback(capsys):
    assert cli.main(["file:///etc/passwd"]) == 2
    assert "only absolute http" in capsys.readouterr().err


def test_cli_missing_targets_file_exit_2(capsys):
    assert cli.main(["--file", "/nonexistent/targets.txt"]) == 2
    assert "cannot read targets file" in capsys.readouterr().err


def test_cli_unwritable_output_exit_2(monkeypatch, capsys):
    monkeypatch.setattr(
        scanner, "fetch",
        lambda url, headers, method: scanner.Response(200, {}, ""))
    code = cli.main(["https://api.example.com/",
                     "--output", "/nonexistent-dir/report.txt"])
    assert code == 2
    assert "cannot write" in capsys.readouterr().err


def test_duplicate_targets_scanned_once(monkeypatch):
    calls = []

    def _fetch(url, headers, method):
        calls.append(url)
        return scanner.Response(200, {}, "")

    monkeypatch.setattr(scanner, "fetch", _fetch)
    assert cli.main(["https://api.example.com/"]) == 0
    single = len(calls)
    calls.clear()
    assert cli.main(["https://api.example.com/",
                     "https://api.example.com/"]) == 0
    # Duplicate target adds no extra requests.
    assert len(calls) == single


def test_cli_rejects_nonpositive_timeout():
    with pytest.raises(SystemExit):
        cli.main(["https://api.example.com/", "--timeout", "0"])
