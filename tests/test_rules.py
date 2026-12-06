import json
import unittest

from device_grant_check.rules import check
from device_grant_check.transcript import load

from .helpers import DC, URN, body, request, response, timeout, transcript

PENDING = "authorization_pending"
STRENGTH = ("info", "USER_CODE_STRENGTH", "user_code")


def codes(data):
    return [(f.severity, f.code, f.where) for f in check(load(data))]


class RulesTests(unittest.TestCase):
    def test_rfc_example_is_clean(self):
        da = body(verification_uri_complete="https://example.com/device?user_code=WDJB-MJHT")
        self.assertEqual(codes(transcript(da_body=da)), [STRENGTH])

    def test_device_response_table(self):
        table = [
            (transcript(status=400), [("error", "DA_STATUS", "device_authorization"), STRENGTH]),
            (transcript(content_type="application/json; charset=utf-8"), [STRENGTH]),
            (transcript(content_type="Application/JSON"), [STRENGTH]),
            (transcript(content_type="text/plain"),
             [("warning", "DA_CONTENT_TYPE", "device_authorization"), STRENGTH]),
            (transcript(da_body=body(device_code=None, expires_in=None)),
             [("error", "DA_MISSING_FIELD", "device_authorization"),
              ("error", "DA_MISSING_FIELD", "device_authorization"), STRENGTH]),
            (transcript(da_body=dict(body(), device_code=None)),
             [("error", "DA_BAD_FIELD", "device_authorization"), STRENGTH]),
            (transcript(da_body=body(user_code=None, verification_uri=None)),
             [("error", "DA_MISSING_FIELD", "device_authorization"),
              ("error", "DA_MISSING_FIELD", "device_authorization")]),
            (transcript(da_body=body(user_code="", verification_uri_complete=7)),
             [("error", "DA_BAD_FIELD", "device_authorization"),
              ("error", "DA_BAD_FIELD", "device_authorization")]),
            (transcript(da_body=body(user_code="- -")), [("error", "DA_BAD_FIELD", "device_authorization")]),
            (transcript(da_body=body(user_code="B" * 65)), [("error", "DA_BAD_FIELD", "device_authorization")]),
            (transcript(da_body=body(expires_in=0, interval="5")),
             [("error", "DA_BAD_NUMBER", "device_authorization"),
              ("error", "DA_BAD_NUMBER", "device_authorization"), STRENGTH]),
            (transcript(da_body=body(expires_in=True, interval=5.0)),
             [("error", "DA_BAD_NUMBER", "device_authorization"),
              ("error", "DA_BAD_NUMBER", "device_authorization"), STRENGTH]),
            (transcript(da_body=body(verification_uri="http://example.com/device")),
             [("warning", "DA_URI_NOT_HTTPS", "device_authorization"), STRENGTH]),
            (transcript(da_body=body(verification_uri="HTTPS://example.com/device")), [STRENGTH]),
            (transcript(da_body=body(verification_uri="https://example.com/device?code=wdjb-mjht")),
             [("warning", "DA_URI_HAS_USER_CODE", "device_authorization"), STRENGTH]),
            (transcript(da_body=body(user_code="DEVICE", verification_uri="https://example.com/device")),
             [("warning", "DA_URI_HAS_USER_CODE", "device_authorization"), STRENGTH,
              ("warning", "USER_CODE_WEAK", "user_code")]),
            (transcript(da_body=body(user_code="VICE", verification_uri="https://example.com/device")),
             [STRENGTH, ("warning", "USER_CODE_WEAK", "user_code")]),
            (transcript(da_body=body(interval=None)),
             [("info", "DA_DEFAULT_INTERVAL", "device_authorization"), STRENGTH]),
            (transcript(da_body="device_code=abc&user_code=WDJB-MJHT&verification_uri=https%3A%2F%2Fexample.com"
                                "&expires_in=900&interval=5",
                        content_type="application/x-www-form-urlencoded"),
             [("warning", "DA_CONTENT_TYPE", "device_authorization"), STRENGTH]),
            (transcript(da_body="device_code=abc&user_code=WDJB-MJHT&verification_uri=https%3A%2F%2Fexample.com"
                                "&expires_in=%2B900&interval=05"),
             [("error", "DA_BAD_NUMBER", "device_authorization"), STRENGTH]),
        ]
        for data, expected in table:
            with self.subTest(data=data[:160]):
                self.assertEqual(codes(data), expected)

    def test_user_code_findings(self):
        table = [
            ("019-450-730", [("info", "USER_CODE_STRENGTH", "user_code"), ("warning", "USER_CODE_WEAK", "user_code")]),
            ("AB23-CD45", [STRENGTH]),
            ("AB10-CD34", [STRENGTH, ("warning", "USER_CODE_CONFUSABLE", "user_code")]),
            ("ABOI-DLMN", [STRENGTH]),
            ("wdjb-mjht", [STRENGTH, ("info", "USER_CODE_LOWERCASE", "user_code")]),
            ("abl1-cdef-gh", [STRENGTH, ("warning", "USER_CODE_CONFUSABLE", "user_code"),
                              ("info", "USER_CODE_LOWERCASE", "user_code")]),
            ("ab1", [STRENGTH, ("warning", "USER_CODE_WEAK", "user_code"),
                     ("warning", "USER_CODE_CONFUSABLE", "user_code"), ("info", "USER_CODE_LOWERCASE", "user_code")]),
            ("WDJB_MJHT", [("warning", "USER_CODE_CHARSET", "user_code")]),
        ]
        for code, expected in table:
            with self.subTest(code=code):
                self.assertEqual(codes(transcript(da_body=body(user_code=code))), expected)

    def test_polling_fixtures(self):
        clean = [response(5, PENDING), response(10, PENDING), response(15, "slow_down"),
                 response(25, PENDING), response(35)]
        self.assertEqual(codes(transcript(polls=clean)), [STRENGTH])
        keeps_gap = [response(5, PENDING), response(10, "slow_down"), response(15, PENDING), response(25)]
        self.assertEqual(codes(transcript(polls=keeps_gap)), [STRENGTH, ("error", "POLL_TOO_SOON", "polls[2]")])
        denied = [response(5, PENDING), response(10, "access_denied"), response(15, PENDING)]
        self.assertEqual(codes(transcript(polls=denied)), [STRENGTH, ("error", "POLL_AFTER_STOP", "polls[2]")])
        timeouts = [timeout(5), timeout(10), response(15)]
        self.assertEqual(codes(transcript(polls=timeouts)),
                         [STRENGTH, ("error", "BACKOFF_MISSING", "polls[1]"), ("error", "BACKOFF_MISSING", "polls[2]")])

    def test_polling_table(self):
        table = [
            ([response(0, PENDING), response(5)], [STRENGTH]),
            ([response(5, PENDING), response(9.999)], [STRENGTH, ("error", "POLL_TOO_SOON", "polls[1]")]),
            ([response(5, "slow_down"), response(15, "slow_down"), response(29, PENDING)],
             [STRENGTH, ("error", "POLL_TOO_SOON", "polls[2]")]),
            ([response(5, "slow_down"), response(15, "slow_down"), response(30)], [STRENGTH]),
            ([response(5, "expired_token"), response(10), response(15)],
             [STRENGTH, ("error", "POLL_AFTER_STOP", "polls[1]"), ("error", "POLL_AFTER_STOP", "polls[2]")]),
            ([response(5, "invalid_grant"), response(10)], [STRENGTH, ("error", "POLL_AFTER_STOP", "polls[1]")]),
            ([response(5, "server_busy"), response(10)],
             [STRENGTH, ("info", "UNKNOWN_ERROR_CODE", "polls[0]"), ("error", "POLL_AFTER_STOP", "polls[1]")]),
            ([dict(response(5), status=500, body={}), response(10)],
             [STRENGTH, ("warning", "RESPONSE_NOT_OAUTH", "polls[0]")]),
            ([response(5, "slow_down"), response(15, PENDING), response(20, PENDING)],
             [STRENGTH, ("error", "POLL_TOO_SOON", "polls[2]")]),
            ([response(5, PENDING), response(10), response(11)],
             [STRENGTH, ("warning", "POLL_AFTER_SUCCESS", "polls[2]")]),
            ([response(5), response(10, "access_denied"), response(15)],
             [STRENGTH, ("warning", "POLL_AFTER_SUCCESS", "polls[1]"), ("warning", "POLL_AFTER_SUCCESS", "polls[2]")]),
            ([response(5, "access_denied"), timeout(6), response(7)],
             [STRENGTH, ("error", "POLL_AFTER_STOP", "polls[1]"), ("error", "POLL_AFTER_STOP", "polls[2]")]),
            ([dict(response(5), body={"error": 7}), response(10)],
             [STRENGTH, ("warning", "POLL_AFTER_SUCCESS", "polls[1]")]),
            ([response(5), response(10)], [STRENGTH, ("warning", "POLL_AFTER_SUCCESS", "polls[1]")]),
            ([response(1800, PENDING), response(1805)], [STRENGTH, ("warning", "POLL_AFTER_EXPIRY", "polls[1]")]),
            ([timeout(5), response(15)], [STRENGTH]),
            ([timeout(5), response(14)], [STRENGTH, ("info", "BACKOFF_NOT_DOUBLED", "polls[1]")]),
            ([timeout(5), response(10)], [STRENGTH, ("error", "BACKOFF_MISSING", "polls[1]")]),
            ([response(5, PENDING), timeout(12.5), response(27.5)], [STRENGTH]),
            ([response(5, PENDING), timeout(12.5), response(24.5)],
             [STRENGTH, ("info", "BACKOFF_NOT_DOUBLED", "polls[2]")]),
        ]
        for polls, expected in table:
            with self.subTest(polls=json.dumps(polls)[:160]):
                self.assertEqual(codes(transcript(polls=polls)), expected)

    def test_token_request_table(self):
        table = [
            (request(grant_type=None), [("error", "TOKEN_GRANT_TYPE", "polls[0]")]),
            (request(grant_type="device_code"), [("error", "TOKEN_GRANT_TYPE", "polls[0]")]),
            (request(grant_type=URN.upper()), [("error", "TOKEN_GRANT_TYPE", "polls[0]")]),
            (request(device_code=None), [("error", "TOKEN_DEVICE_CODE", "polls[0]")]),
            (request(device_code=DC + "x"), [("error", "TOKEN_DEVICE_CODE", "polls[0]")]),
            (request(client_id=None), [("error", "TOKEN_NO_CLIENT_ID", "polls[0]")]),
            (request(client_id=""), [("error", "TOKEN_NO_CLIENT_ID", "polls[0]")]),
            (request(client_id=None, client_authenticated=False), [("error", "TOKEN_NO_CLIENT_ID", "polls[0]")]),
            (request(client_id=None, client_authenticated=True), []),
            (request(), []),
        ]
        for req, expected in table:
            with self.subTest(req=req):
                self.assertEqual(codes(transcript(polls=[response(5, req=req)])), [STRENGTH] + expected)
        missing = transcript(da_body=body(device_code=None), polls=[response(5, req=request(device_code="other"))])
        self.assertEqual(codes(missing), [("error", "DA_MISSING_FIELD", "device_authorization"), STRENGTH])

    def test_metadata_table(self):
        table = [
            ({}, []),
            ({"device_authorization_endpoint": "https://example.com/da", "grant_types_supported": [URN]}, []),
            ({"device_authorization_endpoint": "https://example.com/da", "grant_types_supported": ["implicit"]},
             [("error", "META_GRANT_TYPE_MISSING", "metadata")]),
            ({"device_authorization_endpoint": "https://example.com/da"},
             [("error", "META_GRANT_TYPE_MISSING", "metadata")]),
            ({"grant_types_supported": [URN]}, [("warning", "META_ENDPOINT_MISSING", "metadata")]),
            ({"device_authorization_endpoint": "http://example.com/da", "grant_types_supported": [URN]},
             [("warning", "META_ENDPOINT_NOT_HTTPS", "metadata")]),
            ({"device_authorization_endpoint": "", "grant_types_supported": []},
             [("error", "META_GRANT_TYPE_MISSING", "metadata"), ("warning", "META_ENDPOINT_NOT_HTTPS", "metadata")]),
        ]
        for metadata, expected in table:
            with self.subTest(metadata=metadata):
                self.assertEqual(codes(transcript(metadata=metadata)), [STRENGTH] + expected)

    def test_finding_messages(self):
        def messages(data):
            return ["%s: %s" % (f.code, f.message) for f in check(load(data))]

        self.assertEqual(messages(transcript(
            status=403, content_type="application/x-www-form-urlencoded",
            da_body="user_code=wdjb%20mjht&verification_uri=http%3A%2F%2Fexample.com%2FWDJB%20MJHT&expires_in=0")), [
            "DA_STATUS: status is 403, not 200 (RFC 8628 Section 3.2)",
            "DA_CONTENT_TYPE: content type is application/x-www-form-urlencoded, not application/json"
            " (RFC 8628 Section 3.2); GitHub's docs say its default device response is form-encoded unless the"
            " request sends Accept: application/json",
            "DA_MISSING_FIELD: missing required field device_code (RFC 8628 Section 3.2)",
            "DA_BAD_NUMBER: expires_in is not a positive integer (RFC 8628 Section 3.2)",
            "DA_URI_NOT_HTTPS: verification_uri does not use https",
            "DA_URI_HAS_USER_CODE: verification_uri contains the user_code (NOT RECOMMENDED, RFC 8628 Section 3.3)",
            "DA_DEFAULT_INTERVAL: no interval; the client must use the 5-second default (RFC 8628 Section 3.2)",
            "USER_CODE_STRENGTH: base20, 8 significant characters, 34.575 bits, attempt budget 5"
            " (RFC 8628 Section 5.1)",
            "USER_CODE_LOWERCASE: lowercase letters; the server should uppercase input (RFC 8628 Section 6.1)",
        ])
        self.assertEqual(messages(transcript(content_type="", da_body=body(user_code="", verification_uri=None)))[:3], [
            "DA_CONTENT_TYPE: content type is (empty), not application/json (RFC 8628 Section 3.2)",
            "DA_MISSING_FIELD: missing required field verification_uri (RFC 8628 Section 3.2)",
            "DA_BAD_FIELD: user_code is not a non-empty string",
        ])
        self.assertEqual(messages(transcript(content_type="text/\u00e9\n", da_body=body(user_code="-")))[:2], [
            "DA_CONTENT_TYPE: content type is text/\\u00e9, not application/json (RFC 8628 Section 3.2)",
            "DA_BAD_FIELD: user_code has no characters other than dashes and spaces",
        ])
        self.assertEqual(messages(transcript(da_body=body(user_code="C" * 65)))[0],
                         "DA_BAD_FIELD: user_code has more than 64 significant characters")
        self.assertEqual(messages(transcript(da_body=body(user_code="019-450-730")))[1],
                         "USER_CODE_WEAK: 29.897 bits is below 32 bits; no attempt budget keeps a random guess at"
                         " or below 2^-32, so rate limits alone cannot meet the 2^-32 example target of RFC 8628 Section 5.1")
        self.assertEqual(messages(transcript(da_body=body(user_code="AB10-CD34")))[1],
                         "USER_CODE_CONFUSABLE: letters and digits mixed with a confusable character"
                         " (0, O, 1, I or l) (RFC 8628 Section 6.1)")
        self.assertEqual(messages(transcript(da_body=body(user_code="AB+CD")))[0],
                         "USER_CODE_CHARSET: 5 significant characters, some outside A-Z and 0-9; entropy not"
                         " computed (RFC 8628 Section 6.1)")
        polls = [
            response(5, "slow_down", req=request(grant_type="client_credentials", device_code="short", client_id=None)),
            response(12.25, "bad\nerror", req=request(grant_type=None, device_code=None)),
            response(1801),
        ]
        self.assertEqual(messages(transcript(polls=polls))[1:], [
            "TOKEN_GRANT_TYPE: grant_type is not urn:ietf:params:oauth:grant-type:device_code (RFC 8628 Section 3.4)",
            'TOKEN_DEVICE_CODE: device_code (5 characters) is not the device_code from the device authorization'
            ' response ("GmRh...", 41 characters)',
            "TOKEN_NO_CLIENT_ID: client_id is missing and the client is not authenticated (RFC 8628 Section 3.4)",
            "TOKEN_GRANT_TYPE: grant_type is missing (RFC 8628 Section 3.4)",
            "TOKEN_DEVICE_CODE: device_code is missing (RFC 8628 Section 3.4)",
            "POLL_TOO_SOON: sent 7.25 s after the previous poll; the interval is 10 s (2.75 s short)"
            " (RFC 8628 Section 3.5)",
            'UNKNOWN_ERROR_CODE: error "bad\\nerror" is not an RFC 8628 or RFC 6749 Section 5.2 error code',
            'POLL_AFTER_STOP: poll after the "bad\\nerror" error at polls[1]; the client MUST stop polling'
            " (RFC 8628 Section 3.5)",
            "POLL_AFTER_EXPIRY: sent at 1801 s, after expires_in (1800 s)",
        ])
        tail = [response(5, PENDING), timeout(10), response(19.5, PENDING), timeout(25), response(28, PENDING),
                dict(response(40), status=503, body={}), response(41), response(50, "e" * 70), response(60)]
        self.assertEqual(messages(transcript(polls=tail))[1:], [
            "BACKOFF_NOT_DOUBLED: gap of 9.5 s after a connection timeout is larger than 5 s but not doubled"
            " (RECOMMENDED, RFC 8628 Section 3.5)",
            "POLL_TOO_SOON: sent 3 s after the previous poll; the interval is 5 s (2 s short) (RFC 8628 Section 3.5)",
            "BACKOFF_MISSING: gap of 3 s after a connection timeout is not larger than the previous gap of 5.5 s;"
            " the client MUST reduce its polling frequency (RFC 8628 Section 3.5)",
            "RESPONSE_NOT_OAUTH: status 503 response has no error code; RFC 8628 Section 3.5 does not say whether"
            " to keep polling",
            "POLL_TOO_SOON: sent 1 s after the previous poll; the interval is 5 s (4 s short) (RFC 8628 Section 3.5)",
            "POLL_AFTER_SUCCESS: poll after the token was issued at polls[6]",
            'UNKNOWN_ERROR_CODE: error "' + "e" * 64 + '" is not an RFC 8628 or RFC 6749 Section 5.2 error code',
            "POLL_AFTER_SUCCESS: poll after the token was issued at polls[6]",
        ])
        meta = {"device_authorization_endpoint": "http://example.com/da"}
        self.assertEqual(messages(transcript(metadata=meta))[1:], [
            "META_GRANT_TYPE_MISSING: device_authorization_endpoint is set but grant_types_supported does not"
            " include urn:ietf:params:oauth:grant-type:device_code (RFC 8628 Section 4); when"
            " grant_types_supported is absent, RFC 8414 defaults it to authorization_code and implicit",
            "META_ENDPOINT_NOT_HTTPS: device_authorization_endpoint does not use https",
        ])
        self.assertEqual(messages(transcript(metadata={"grant_types_supported": [URN]}))[1:], [
            "META_ENDPOINT_MISSING: grant_types_supported includes urn:ietf:params:oauth:grant-type:device_code"
            " but device_authorization_endpoint is absent (RFC 8628 Section 4)",
        ])

    def test_device_code_never_printed(self):
        marker = "MARKERdeviceCODE0123456789zz"
        polls = [response(5, req=request(device_code=marker + "different"))]
        for data in (transcript(da_body=body(device_code=marker), polls=polls),
                     transcript(da_body=body(device_code=marker),
                                polls=[response(5, req=request(device_code=marker[:-1]))])):
            text = json.dumps([list(f) for f in check(load(data))])
            self.assertNotIn(marker, text)
            self.assertNotIn(marker[:10], text)
            self.assertIn("TOKEN_DEVICE_CODE", text)


if __name__ == "__main__":
    unittest.main()
