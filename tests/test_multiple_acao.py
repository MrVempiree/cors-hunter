"""Duplicate / multi-value ACAO detection (mocked HTTP, offline)."""

import email.message

from cors_hunter import scanner
from cors_hunter.scanner import Response

URL = "https://api.example.com/data"


def make_fetch(acao=None, acac=None):
    def _fetch(url, headers, method):
        resp_headers = {}
        if acao is not None:
            resp_headers["Access-Control-Allow-Origin"] = acao
        if acac is not None:
            resp_headers["Access-Control-Allow-Credentials"] = acac
        return Response(status=200, headers=resp_headers, body="{}")
    return _fetch


def test_comma_joined_acao_flagged():
    finding = scanner.check_multiple_acao(
        URL, make_fetch("https://app.example.com, https://evil.example.com"))
    assert finding is not None
    assert finding.check == "multiple-acao"
    assert finding.severity == "low"


def test_multiple_acao_with_credentials_is_medium():
    finding = scanner.check_multiple_acao(
        URL, make_fetch("*, https://app.example.com", acac="true"))
    assert finding is not None
    assert finding.severity == "medium"


def test_single_origin_not_flagged():
    assert scanner.check_multiple_acao(
        URL, make_fetch("https://app.example.com")) is None


def test_wildcard_not_flagged():
    assert scanner.check_multiple_acao(URL, make_fetch("*")) is None


def test_absent_acao_not_flagged():
    assert scanner.check_multiple_acao(URL, make_fetch(None)) is None


def test_headers_dict_joins_duplicates_instead_of_dropping():
    msg = email.message.Message()
    msg["Access-Control-Allow-Origin"] = "https://app.example.com"
    msg["Access-Control-Allow-Origin"] = "https://evil.example.com"
    joined = scanner._headers_dict(msg)
    assert joined["Access-Control-Allow-Origin"] == (
        "https://app.example.com, https://evil.example.com")
