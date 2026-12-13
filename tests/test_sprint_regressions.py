import unittest
from cors_hunter.scanner import (ATTACKER_ORIGIN, FetchError, Response,
    TargetUnreachableError, check_missing_vary_origin, check_preflight, scan_url)

class TestSprintRegressions(unittest.TestCase):
    def test_preflight_wildcard_allow_headers_flagged(self):
        def fetch(url, headers, method):
            return Response(200, {"Access-Control-Allow-Origin": ATTACKER_ORIGIN,
                "Access-Control-Allow-Headers": "*",
                "Access-Control-Allow-Credentials": "true"})
        self.assertIsNotNone(check_preflight("https://x.example", fetch))
    def test_vary_star_is_not_missing_vary(self):
        def fetch(url, headers, method):
            return Response(200, {"Access-Control-Allow-Origin": headers["Origin"], "Vary": "*"})
        self.assertIsNone(check_missing_vary_origin("https://x.example", fetch))
    def test_partial_findings_survive_later_fetch_error(self):
        calls = [0]
        def fetch(url, headers, method):
            calls[0] += 1
            if calls[0] > 1:
                raise FetchError("boom")
            return Response(200, {"Access-Control-Allow-Origin": ATTACKER_ORIGIN,
                "Access-Control-Allow-Credentials": "true"})
        with self.assertRaises(TargetUnreachableError) as ctx:
            scan_url("https://x.example", fetch)
        self.assertEqual(len(ctx.exception.findings), 1)
if __name__ == "__main__":
    unittest.main()
