# device-grant-check

Check one saved OAuth 2.0 device-code login (RFC 8628) offline: the server's device response, how guessable the user code is, whether the client polled correctly, and the server metadata.

[![Checks](https://github.com/bde-labs/device-grant-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/device-grant-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero dependencies](https://img.shields.io/badge/dependencies-zero-green) ![MIT](https://img.shields.io/badge/license-MIT-green)

## Quickstart

```sh
uvx --from git+https://github.com/bde-labs/device-grant-check device-grant-check samples/numeric-code.json
pipx install git+https://github.com/bde-labs/device-grant-check
python3 -B -m device_grant_check samples/numeric-code.json
```

```text
info: DA_DEFAULT_INTERVAL: device_authorization: no interval; the client must use the 5-second default (RFC 8628 Section 3.2)
info: USER_CODE_STRENGTH: user_code: digits, 9 significant characters, 29.897 bits, attempt budget 0 (RFC 8628 Section 5.1)
warning: USER_CODE_WEAK: user_code: 29.897 bits is below 32 bits; no attempt budget keeps a random guess at or below 2^-32, so rate limits alone cannot meet the 2^-32 example target of RFC 8628 Section 5.1
"samples/numeric-code.json": PASS (0 errors, 1 warnings, 2 info)
```

The RFC's own numeric example `019-450-730` has 29.897 bits, below 32, so no attempt budget keeps a random guess at or below 2^-32.

```sh
python3 -B -m device_grant_check samples/ignores-slow-down.json
```

```text
info: USER_CODE_STRENGTH: user_code: base20, 8 significant characters, 34.575 bits, attempt budget 5 (RFC 8628 Section 5.1)
error: POLL_TOO_SOON: polls[2]: sent 5 s after the previous poll; the interval is 10 s (5 s short) (RFC 8628 Section 3.5)
"samples/ignores-slow-down.json": FAIL (1 errors, 0 warnings, 1 info)
```

## Transcript format

The JSON object has `device_authorization` and `polls` and optional `metadata`. The device authorization has `status`, `content_type` and `body`. Each poll has `sent_at`, `request` and `result`; a `response` also has `status` and an object `body`, while a `timeout` has neither. Request fields are `grant_type`, `device_code`, `client_id` and `client_authenticated`. Metadata may include `device_authorization_endpoint` and `grant_types_supported`.

```json
{"device_authorization":{"status":200,"content_type":"application/x-www-form-urlencoded","body":"device_code=example&user_code=WDJB-MJHT&verification_uri=https%3A%2F%2Fexample.com&expires_in=900"},"polls":[],"metadata":{}}
```

The device response body may instead be a JSON object. Form-encoded bodies use a string as shown above. Times are seconds from the start of the flow.

## What it checks

- Response: `DA_STATUS`, `DA_MISSING_FIELD`, `DA_BAD_FIELD`, and `DA_BAD_NUMBER` are errors; `DA_CONTENT_TYPE`, `DA_URI_NOT_HTTPS`, and `DA_URI_HAS_USER_CODE` are warnings; `DA_DEFAULT_INTERVAL` is info. The default interval is 5 seconds.
- User code: `USER_CODE_CHARSET`, `USER_CODE_WEAK`, and `USER_CODE_CONFUSABLE` are warnings; `USER_CODE_STRENGTH` and `USER_CODE_LOWERCASE` are info. The attempt budget uses the RFC's 2^-32 example target.
- Polling: `POLL_AFTER_STOP`, `POLL_TOO_SOON`, and `BACKOFF_MISSING` are errors; `POLL_AFTER_SUCCESS`, `POLL_AFTER_EXPIRY`, and `RESPONSE_NOT_OAUTH` are warnings; `BACKOFF_NOT_DOUBLED` and `UNKNOWN_ERROR_CODE` are info. Each `slow_down` permanently adds 5 seconds to the interval. Clients must stop after an error other than `authorization_pending` or `slow_down`, and after success. A non-200 reply with no error code is only a warning. After a connection timeout the gap must increase; doubling it is recommended.
- Token request: `TOKEN_GRANT_TYPE`, `TOKEN_DEVICE_CODE`, and `TOKEN_NO_CLIENT_ID` are errors.
- Metadata: `META_GRANT_TYPE_MISSING` is an error; `META_ENDPOINT_MISSING` and `META_ENDPOINT_NOT_HTTPS` are warnings.

`--strict` promotes warnings to errors. `--json` emits a JSON report. Exit status is 0 for a pass, 1 for findings with errors, and 2 for invalid input or usage.

## Safety

Use synthetic transcripts only. The tool never prints a full `device_code` and never fetches anything.

## Scope and non-goals

The tool does not run the flow or fetch metadata. It has no reply times: gaps are measured from send to send. It does not check token refresh, DPoP, PKCE, CIBA or Section 5.4 phishing mitigations. It makes no claims about specific clients or servers beyond GitHub's documented form-encoded default.

## Contributing

Issues, synthetic transcripts as fixtures, and pull requests are welcome. Run `bash check`.
