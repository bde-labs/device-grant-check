import io
import json
import os
import subprocess
import sys
import unittest

from device_grant_check.cli import main

from .helpers import body, transcript

STRENGTH = ("info: USER_CODE_STRENGTH: user_code: base20, 8 significant characters, 34.575 bits, attempt budget 5"
            " (RFC 8628 Section 5.1)")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def project_opener(path, mode):
    return open(os.path.join(ROOT, path), mode)


def run(argv, opener=project_opener):
    out = io.StringIO()
    err = io.StringIO()
    code = main(argv, out, err, opener)
    return code, out.getvalue(), err.getvalue()


def bytes_opener(data):
    def opener(path, mode):
        return io.BytesIO(data)
    return opener


def failing_opener(path, mode):
    raise OSError("no such file")


class CliTests(unittest.TestCase):
    maxDiff = None

    def test_sample_outputs(self):
        table = [
            ("clean-run.json", 0, [
                STRENGTH,
                "\"samples/clean-run.json\": PASS (0 errors, 0 warnings, 1 info)",
            ]),
            ("form-encoded.json", 0, [
                "warning: DA_CONTENT_TYPE: device_authorization: content type is application/x-www-form-urlencoded, not application/json (RFC 8628 Section 3.2); GitHub's docs say its default device response is form-encoded unless the request sends Accept: application/json",
                STRENGTH,
                "\"samples/form-encoded.json\": PASS (0 errors, 1 warnings, 1 info)",
            ]),
            ("ignores-slow-down.json", 1, [
                STRENGTH,
                "error: POLL_TOO_SOON: polls[2]: sent 5 s after the previous poll; the interval is 10 s (5 s short) (RFC 8628 Section 3.5)",
                "\"samples/ignores-slow-down.json\": FAIL (1 errors, 0 warnings, 1 info)",
            ]),
            ("metadata-mismatch.json", 1, [
                STRENGTH,
                "error: META_GRANT_TYPE_MISSING: metadata: device_authorization_endpoint is set but grant_types_supported does not include urn:ietf:params:oauth:grant-type:device_code (RFC 8628 Section 4)",
                "warning: META_ENDPOINT_NOT_HTTPS: metadata: device_authorization_endpoint does not use https",
                "\"samples/metadata-mismatch.json\": FAIL (1 errors, 1 warnings, 1 info)",
            ]),
            ("numeric-code.json", 0, [
                "info: DA_DEFAULT_INTERVAL: device_authorization: no interval; the client must use the 5-second default (RFC 8628 Section 3.2)",
                "info: USER_CODE_STRENGTH: user_code: digits, 9 significant characters, 29.897 bits, attempt budget 0 (RFC 8628 Section 5.1)",
                "warning: USER_CODE_WEAK: user_code: 29.897 bits is below 32 bits; no attempt budget keeps a random guess at or below 2^-32, so rate limits alone cannot meet the 2^-32 example target of RFC 8628 Section 5.1",
                "\"samples/numeric-code.json\": PASS (0 errors, 1 warnings, 2 info)",
            ]),
            ("poll-after-denied.json", 1, [
                STRENGTH,
                "error: POLL_AFTER_STOP: polls[2]: poll after the \"access_denied\" error at polls[1]; the client MUST stop polling (RFC 8628 Section 3.5)",
                "\"samples/poll-after-denied.json\": FAIL (1 errors, 0 warnings, 1 info)",
            ]),
            ("rfc-example.json", 0, [
                STRENGTH,
                "\"samples/rfc-example.json\": PASS (0 errors, 0 warnings, 1 info)",
            ]),
            ("timeout-no-backoff.json", 1, [
                STRENGTH,
                "error: BACKOFF_MISSING: polls[1]: gap of 5 s after a connection timeout is not larger than the previous gap of 5 s; the client MUST reduce its polling frequency (RFC 8628 Section 3.5)",
                "error: BACKOFF_MISSING: polls[2]: gap of 5 s after a connection timeout is not larger than the previous gap of 5 s; the client MUST reduce its polling frequency (RFC 8628 Section 3.5)",
                "\"samples/timeout-no-backoff.json\": FAIL (2 errors, 0 warnings, 1 info)",
            ]),
        ]
        for name, expected_code, lines in table:
            with self.subTest(name=name):
                code, out, err = run(["samples/" + name])
                self.assertEqual((code, out, err), (expected_code, "\n".join(lines) + "\n", ""))

    def test_json_report(self):
        code, out, err = run(["samples/ignores-slow-down.json", "--json"])
        self.assertEqual((code, err), (1, ""))
        self.assertTrue(out.endswith("\n"))
        self.assertEqual(json.loads(out), {
            "errors": 1,
            "file": "samples/ignores-slow-down.json",
            "findings": [
                {"code": "USER_CODE_STRENGTH", "message": "base20, 8 significant characters, 34.575 bits,"
                 " attempt budget 5 (RFC 8628 Section 5.1)", "severity": "info", "where": "user_code"},
                {"code": "POLL_TOO_SOON", "message": "sent 5 s after the previous poll; the interval is 10 s"
                 " (5 s short) (RFC 8628 Section 3.5)", "severity": "error", "where": "polls[2]"},
            ],
            "info": 1,
            "result": "FAIL",
            "strict": False,
            "warnings": 0,
        })
        self.assertEqual(out, json.dumps(json.loads(out), sort_keys=True, ensure_ascii=True, indent=2) + "\n")

    def test_strict_mode(self):
        code, out, err = run(["--strict", "samples/numeric-code.json"])
        self.assertEqual(code, 1)
        self.assertIn("error: USER_CODE_WEAK: user_code: 29.897 bits", out)
        self.assertTrue(out.endswith('"samples/numeric-code.json": FAIL (1 errors, 0 warnings, 2 info)\n'))
        code, out, err = run(["samples/clean-run.json", "--strict", "--json"])
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertEqual((report["strict"], report["result"]), (True, "PASS"))
        code, out, err = run(["samples/form-encoded.json", "--strict"])
        self.assertEqual(code, 1)
        self.assertTrue(out.startswith("error: DA_CONTENT_TYPE: device_authorization: "))

    def test_usage_errors(self):
        for argv in ([], ["--json"], ["a.json", "b.json"], ["a.json", "--unknown"], ["a.json", "--js"],
                     ["a.json", "--stric"]):
            with self.subTest(argv=argv):
                code, out, err = run(argv, failing_opener)
                self.assertEqual((code, out), (2, ""))
                self.assertIn("usage: device-grant-check", err)
        code, out, err = run(["--help"], failing_opener)
        self.assertEqual((code, err), (0, ""))
        self.assertIn("usage: device-grant-check", out)
        self.assertIn("--strict", out)

    def test_input_errors(self):
        table = [
            (failing_opener, "cannot read the transcript file"),
            (bytes_opener(b" " * 1048577), "the transcript file is larger than 1048576 bytes"),
            (bytes_opener(b"not json"), "the transcript file is not valid JSON"),
            (bytes_opener(transcript(status=True)), "device_authorization.status must be an integer from 100 to 599"),
            (bytes_opener(b'{"a\\u2028\\n": 1}'), 'unknown key "a\\u2028\\n" in the transcript'),
        ]
        for opener, reason in table:
            with self.subTest(reason=reason):
                code, out, err = run(["input.json"], opener)
                self.assertEqual((code, out, err), (2, "", "device-grant-check: error: " + reason + "\n"))
        code, out, err = run(["input.json", "--json"], bytes_opener(b"[1"))
        self.assertEqual((code, out, err), (2, "", "device-grant-check: error: the transcript file is not valid JSON\n"))
        code, out, err = run(["input.json"], bytes_opener(b" " * 1048576 + b"{}"))
        self.assertEqual(err, "device-grant-check: error: the transcript file is larger than 1048576 bytes\n")
        code, out, err = run(["input.json"], bytes_opener(transcript()))
        self.assertEqual(code, 0)
        self.assertTrue(out.endswith('"input.json": PASS (0 errors, 0 warnings, 1 info)\n'))
        code, out, err = run(["in\nput\u00e9.json"], bytes_opener(transcript(da_body=body(interval=None))))
        self.assertTrue(out.endswith('"in\\nput\\u00e9.json": PASS (0 errors, 0 warnings, 2 info)\n'))

    def test_readme_quickstart(self):
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as handle:
            readme = handle.read()
        for command in (
            "uvx --from git+https://github.com/bde-labs/device-grant-check device-grant-check"
            " samples/numeric-code.json",
            "pipx install git+https://github.com/bde-labs/device-grant-check",
            "python3 -B -m device_grant_check samples/numeric-code.json",
        ):
            self.assertIn(command, readme)
        code, out, err = run(["samples/numeric-code.json"])
        self.assertIn("```text\n" + out + "```\n", readme)

    def test_subprocess_module_entry(self):
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        for module in ("device_grant_check", "device_grant_check.cli"):
            with self.subTest(module=module):
                proc = subprocess.run(
                    [sys.executable, "-B", "-m", module, "samples/poll-after-denied.json"],
                    cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    universal_newlines=True, check=False,
                )
                self.assertEqual(proc.returncode, 1)
                self.assertEqual(proc.stderr, "")
                self.assertTrue(proc.stdout.endswith('"samples/poll-after-denied.json": FAIL (1 errors, 0 warnings, 1 info)\n'))


if __name__ == "__main__":
    unittest.main()
