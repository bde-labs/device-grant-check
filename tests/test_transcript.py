import json
import os
import unittest
from decimal import Decimal

from device_grant_check.transcript import InputError, depth_ok, load, parse_form

from .helpers import body, request, response, timeout, transcript

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(os.path.dirname(HERE), "samples")


def raw(data):
    return json.dumps(data).encode("utf-8")


class TranscriptTests(unittest.TestCase):
    def test_loads_every_sample(self):
        names = sorted(os.listdir(SAMPLES))
        self.assertEqual(len(names), 8)
        for name in names:
            with self.subTest(name=name):
                with open(os.path.join(SAMPLES, name), "rb") as handle:
                    t = load(handle.read())
                self.assertIsInstance(t.polls, list)

    def test_shape(self):
        t = load(transcript(polls=[response(5, "authorization_pending"), timeout(10.5)]))
        self.assertEqual(t.status, 200)
        self.assertFalse(t.form_encoded)
        self.assertEqual(t.polls[0].status, 400)
        self.assertEqual(t.polls[1].result, "timeout")
        self.assertIsNone(t.polls[1].status)
        self.assertEqual(t.polls[1].sent_at, Decimal("10.5"))
        self.assertIsNone(t.metadata)

    def test_form_body(self):
        fields = parse_form("device_code=A%2BB&user_code=WDJB-MJHT&note=two+words&empty=")
        self.assertEqual(fields, {"device_code": "A+B", "user_code": "WDJB-MJHT",
                                  "note": "two words", "empty": ""})
        self.assertEqual(parse_form(""), {})
        t = load(transcript(da_body="expires_in=900&interval=5", content_type="text/plain"))
        self.assertTrue(t.form_encoded)
        self.assertEqual(t.body, {"expires_in": "900", "interval": "5"})

    def test_depth_scan(self):
        self.assertTrue(depth_ok("[" * 8 + "]" * 8))
        self.assertFalse(depth_ok("[" * 9 + "]" * 9))
        self.assertTrue(depth_ok('["' + "[" * 20 + '"]'))
        self.assertTrue(depth_ok('["\\"' + "[" * 20 + '"]'))

    def test_input_errors_table(self):
        good_da = {"status": 200, "content_type": "application/json", "body": body()}
        table = [
            (b"\xff", "the transcript file is not UTF-8"),
            (b"{", "the transcript file is not valid JSON"),
            (b"", "the transcript file is not valid JSON"),
            (b"[" * 9 + b"]" * 9, "the transcript nests deeper than 8 levels"),
            (b'{"a": 1, "a": 2}', 'an object has a duplicate key "a"'),
            (b'{"a": 1234567890123456}', "an integer has more than 15 digits"),
            (b'{"a": 1e3}', "a number has an exponent or more than 3 decimal places"),
            (b'{"a": 1.2345}', "a number has an exponent or more than 3 decimal places"),
            (b'{"a": NaN}', "NaN and Infinity are not allowed"),
            (b'{"a": -Infinity}', "NaN and Infinity are not allowed"),
            (b"[]", "the transcript must be an object"),
            (raw({"polls": []}), 'the transcript is missing "device_authorization"'),
            (raw({"device_authorization": good_da}), 'the transcript is missing "polls"'),
            (raw({"device_authorization": good_da, "polls": [], "extra": 1}),
             'unknown key "extra" in the transcript'),
            (raw({"device_authorization": good_da, "polls": [], "k" * 70: 1}),
             'unknown key "' + "k" * 64 + '" in the transcript'),
            (raw({"device_authorization": [], "polls": []}), "device_authorization must be an object"),
            (raw({"device_authorization": {"status": 200, "body": {}}, "polls": []}),
             'device_authorization is missing "content_type"'),
            (raw({"device_authorization": dict(good_da, headers={}), "polls": []}),
             'unknown key "headers" in device_authorization'),
            (transcript(status=99), "device_authorization.status must be an integer from 100 to 599"),
            (transcript(status=True), "device_authorization.status must be an integer from 100 to 599"),
            (transcript(content_type=None), "device_authorization.content_type must be a string"),
            (transcript(da_body=[]), "device_authorization.body must be an object or a form-encoded string"),
            (transcript(da_body="a=1&b"), "device_authorization.body is not form-encoded: a field has no '='"),
            (transcript(da_body="a=1&"), "device_authorization.body is not form-encoded: a field has no '='"),
            (transcript(da_body="a=1&a=2"), 'device_authorization.body has a duplicate field "a"'),
            (transcript(da_body="a=%FF"), "device_authorization.body is not UTF-8 after percent-decoding"),
            (raw({"device_authorization": good_da, "polls": {}}), "polls must be a list"),
            (raw({"device_authorization": good_da, "polls": [timeout(5)] * 1001}),
             "polls has more than 1000 entries"),
            (transcript(polls=[[]]), "polls[0] must be an object"),
            (transcript(polls=[{"sent_at": 5, "request": request(), "result": "ok"}]),
             'polls[0].result must be "response" or "timeout"'),
            (transcript(polls=[{"sent_at": 5, "request": request()}]),
             'polls[0].result must be "response" or "timeout"'),
            (transcript(polls=[dict(timeout(5), status=200)]), 'unknown key "status" in polls[0]'),
            (transcript(polls=[{"sent_at": 5, "request": request(), "result": "response", "status": 200}]),
             'polls[0] is missing "body"'),
            (transcript(polls=[timeout(-1)]), "polls[0].sent_at must be a number from 0 to 1000000000"),
            (transcript(polls=[timeout(1000000001)]), "polls[0].sent_at must be a number from 0 to 1000000000"),
            (transcript(polls=[timeout(-0.0)]), "polls[0].sent_at must be a number from 0 to 1000000000"),
            (transcript(polls=[timeout(True)]), "polls[0].sent_at must be a number from 0 to 1000000000"),
            (transcript(polls=[timeout("5")]), "polls[0].sent_at must be a number from 0 to 1000000000"),
            (transcript(polls=[response(5, req=[])]), "polls[0].request must be an object"),
            (transcript(polls=[response(5, req=request(scope="x"))]), 'unknown key "scope" in polls[0].request'),
            (transcript(polls=[response(5, req=request(client_id=7))]), "polls[0].request.client_id must be a string"),
            (transcript(polls=[response(5, req=request(client_authenticated="yes"))]),
             "polls[0].request.client_authenticated must be true or false"),
            (transcript(polls=[response(5, status=600)]), "polls[0].status must be an integer from 100 to 599"),
            (transcript(polls=[dict(response(5), body="x")]), "polls[0].body must be an object"),
            (transcript(polls=[timeout(10), timeout(9.5)]), "polls[1].sent_at is earlier than polls[0].sent_at"),
            (transcript(metadata=[]), "metadata must be an object"),
            (transcript(metadata={"device_authorization_endpoint": 1}),
             "metadata.device_authorization_endpoint must be a string"),
            (transcript(metadata={"grant_types_supported": "x"}),
             "metadata.grant_types_supported must be a list of strings"),
            (transcript(metadata={"grant_types_supported": [1]}),
             "metadata.grant_types_supported must be a list of strings"),
        ]
        for data, reason in table:
            with self.subTest(reason=reason, data=data[:60]):
                with self.assertRaises(InputError) as ctx:
                    load(data)
                self.assertEqual(ctx.exception.reason, reason)


if __name__ == "__main__":
    unittest.main()
