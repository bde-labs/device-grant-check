import json
import re
from typing import NamedTuple
from .usercode import analyze, significant, has_confusable, has_lowercase

URN = 'urn:ietf:params:oauth:grant-type:device_code'


class Finding(NamedTuple):
    severity: str
    code: str
    where: str
    message: str


def escaped(s):
    return json.dumps(s[:64])[1:-1]


def device_codes(t):
    codes = [t.body.get('device_code')]
    codes.extend(p.request.get('device_code') for p in t.polls)
    return sorted((code for code in codes if isinstance(code, str) and code),
                  key=len, reverse=True)


def safe_escaped(s, devices):
    for device in devices:
        s = s.replace(device, '[redacted]')
    return escaped(s)


def number(value, form):
    if type(value) is int and value >= 1:
        return value
    if form and isinstance(value, str) and re.fullmatch(r'[0-9]{1,15}', value) and int(value) >= 1:
        return int(value)
    return None


def seconds(value):
    s = str(value)
    return s.rstrip('0').rstrip('.') if '.' in s else s


def check_device_response(t):
    out = []
    def add(sev, code, msg):
        out.append(Finding(sev, code, 'device_authorization', msg))
    b = t.body
    if t.status != 200:
        add('error', 'DA_STATUS', 'status is %s, not 200 (RFC 8628 Section 3.2)' % t.status)
    media = t.content_type.split(';', 1)[0].strip().lower()
    if media != 'application/json':
        msg = 'content type is %s, not application/json (RFC 8628 Section 3.2)' % (safe_escaped(media, device_codes(t)) if media else '(empty)')
        if media == 'application/x-www-form-urlencoded':
            msg += "; GitHub's docs say its default device response is form-encoded unless the request sends Accept: application/json"
        add('warning', 'DA_CONTENT_TYPE', msg)
    for key in ('device_code', 'user_code', 'verification_uri', 'expires_in'):
        if key not in b:
            add('error', 'DA_MISSING_FIELD', 'missing required field %s (RFC 8628 Section 3.2)' % key)
    for key in ('device_code', 'user_code', 'verification_uri', 'verification_uri_complete'):
        if key in b and (not isinstance(b[key], str) or not b[key]):
            add('error', 'DA_BAD_FIELD', '%s is not a non-empty string' % key)
    code = b.get('user_code')
    if isinstance(code, str) and code:
        n = len(significant(code))
        if not n:
            add('error', 'DA_BAD_FIELD', 'user_code has no characters other than dashes and spaces')
        elif n > 64:
            add('error', 'DA_BAD_FIELD', 'user_code has more than 64 significant characters')
    for key in ('expires_in', 'interval'):
        if key in b and number(b[key], t.form_encoded) is None:
            add('error', 'DA_BAD_NUMBER', '%s is not a positive integer (RFC 8628 Section 3.2)' % key)
    uri = b.get('verification_uri')
    if isinstance(uri, str) and uri:
        if not uri.lower().startswith('https://'):
            add('warning', 'DA_URI_NOT_HTTPS', 'verification_uri does not use https')
        if isinstance(code, str) and len(code) >= 6 and code.lower() in uri.lower():
            add('warning', 'DA_URI_HAS_USER_CODE', 'verification_uri contains the user_code (NOT RECOMMENDED, RFC 8628 Section 3.3)')
    if 'interval' not in b:
        add('info', 'DA_DEFAULT_INTERVAL', 'no interval; the client must use the 5-second default (RFC 8628 Section 3.2)')
    return out


def check_user_code(t):
    out = []
    def add(sev, code, msg):
        out.append(Finding(sev, code, 'user_code', msg))
    code = t.body.get('user_code')
    if not isinstance(code, str) or not code or not 1 <= len(significant(code)) <= 64:
        return out
    info = analyze(code)
    if info.char_class == 'other':
        add('warning', 'USER_CODE_CHARSET', '%s significant characters, some outside A-Z and 0-9; entropy not computed (RFC 8628 Section 6.1)' % info.length)
    else:
        add('info', 'USER_CODE_STRENGTH', '%s, %s significant characters, %s bits, attempt budget %s (RFC 8628 Section 5.1)' % (info.char_class, info.length, info.bits, info.budget))
        if info.budget == 0:
            add('warning', 'USER_CODE_WEAK', '%s bits is below 32 bits; no attempt budget keeps a random guess at or below 2^-32, so rate limits alone cannot meet the 2^-32 example target of RFC 8628 Section 5.1' % info.bits)
    if info.char_class == 'alnum' and has_confusable(code):
        add('warning', 'USER_CODE_CONFUSABLE', 'letters and digits mixed with a confusable character (0, O, 1, I or l) (RFC 8628 Section 6.1)')
    if has_lowercase(code):
        add('info', 'USER_CODE_LOWERCASE', 'lowercase letters; the server should uppercase input (RFC 8628 Section 6.1)')
    return out


def describe_code(code, devices):
    if len(code) > 8:
        return '"%s...", %s characters' % (safe_escaped(code[:4], devices), len(code))
    return '%s characters' % len(code)


def check_polls(t):
    out = []
    interval = number(t.body.get('interval'), t.form_encoded) or 5
    expiry = number(t.body.get('expires_in'), t.form_encoded)
    device = t.body.get('device_code')
    devices = device_codes(t)
    stopped = None
    success = None
    prev = 0
    prev_gap = 0
    prev_timeout = False
    known = ('authorization_pending', 'slow_down', 'access_denied', 'expired_token', 'invalid_request', 'invalid_client', 'invalid_grant', 'unauthorized_client', 'unsupported_grant_type', 'invalid_scope')
    for i, p in enumerate(t.polls):
        where = 'polls[%d]' % i
        def add(sev, code, msg):
            out.append(Finding(sev, code, where, msg))
        req = p.request
        if 'grant_type' not in req:
            add('error', 'TOKEN_GRANT_TYPE', 'grant_type is missing (RFC 8628 Section 3.4)')
        elif req['grant_type'] != URN:
            add('error', 'TOKEN_GRANT_TYPE', 'grant_type is not %s (RFC 8628 Section 3.4)' % URN)
        if 'device_code' not in req:
            add('error', 'TOKEN_DEVICE_CODE', 'device_code is missing (RFC 8628 Section 3.4)')
        elif isinstance(device, str) and device and req['device_code'] != device:
            add('error', 'TOKEN_DEVICE_CODE', 'device_code (%s) is not the device_code from the device authorization response (%s)' % (describe_code(req['device_code'], devices), describe_code(device, devices)))
        if not req.get('client_id') and not req.get('client_authenticated', False):
            add('error', 'TOKEN_NO_CLIENT_ID', 'client_id is missing and the client is not authenticated (RFC 8628 Section 3.4)')
        if stopped is not None:
            add('error', 'POLL_AFTER_STOP', 'poll after the "%s" error at polls[%s]; the client MUST stop polling (RFC 8628 Section 3.5)' % (safe_escaped(stopped[1], devices), stopped[0]))
        elif success is not None:
            add('warning', 'POLL_AFTER_SUCCESS', 'poll after the token was issued at polls[%s]' % success)
        if expiry is not None and p.sent_at > expiry:
            add('warning', 'POLL_AFTER_EXPIRY', 'sent at %s s, after expires_in (%s s)' % (seconds(p.sent_at), expiry))
        gap = p.sent_at - prev
        if stopped is None and success is None:
            if i and gap < interval:
                add('error', 'POLL_TOO_SOON', 'sent %s s after the previous poll; the interval is %s s (%s s short) (RFC 8628 Section 3.5)' % (seconds(gap), interval, seconds(interval - gap)))
            if prev_timeout:
                if gap <= prev_gap:
                    add('error', 'BACKOFF_MISSING', 'gap of %s s after a connection timeout is not larger than the previous gap of %s s; the client MUST reduce its polling frequency (RFC 8628 Section 3.5)' % (seconds(gap), seconds(prev_gap)))
                elif gap < 2 * prev_gap:
                    add('info', 'BACKOFF_NOT_DOUBLED', 'gap of %s s after a connection timeout is larger than %s s but not doubled (RECOMMENDED, RFC 8628 Section 3.5)' % (seconds(gap), seconds(prev_gap)))
        if p.result == 'response':
            error = p.body.get('error')
            if isinstance(error, str):
                if error not in known:
                    add('info', 'UNKNOWN_ERROR_CODE', 'error "%s" is not an RFC 8628 or RFC 6749 Section 5.2 error code' % safe_escaped(error, devices))
                if stopped is None and success is None:
                    if error == 'slow_down':
                        interval += 5
                    elif error != 'authorization_pending':
                        stopped = (i, error)
            else:
                if p.status == 200 and stopped is None and success is None:
                    success = i
                elif p.status != 200:
                    add('warning', 'RESPONSE_NOT_OAUTH', 'status %s response has no error code; RFC 8628 Section 3.5 does not say whether to keep polling' % p.status)
        prev, prev_gap, prev_timeout = p.sent_at, (gap if i else interval), p.result == 'timeout'
    return out


def check_metadata(t):
    if t.metadata is None:
        return []
    m = t.metadata
    out = []
    def add(sev, code, msg):
        out.append(Finding(sev, code, 'metadata', msg))
    endpoint = 'device_authorization_endpoint' in m
    supported = URN in m.get('grant_types_supported', [])
    if endpoint and not supported:
        msg = 'device_authorization_endpoint is set but grant_types_supported does not include %s (RFC 8628 Section 4)' % URN
        if 'grant_types_supported' not in m:
            msg += '; when grant_types_supported is absent, RFC 8414 defaults it to authorization_code and implicit'
        add('error', 'META_GRANT_TYPE_MISSING', msg)
    if supported and not endpoint:
        add('warning', 'META_ENDPOINT_MISSING', 'grant_types_supported includes %s but device_authorization_endpoint is absent (RFC 8628 Section 4)' % URN)
    if endpoint and not m['device_authorization_endpoint'].lower().startswith('https://'):
        add('warning', 'META_ENDPOINT_NOT_HTTPS', 'device_authorization_endpoint does not use https')
    return out


def check(t):
    return check_device_response(t) + check_user_code(t) + check_polls(t) + check_metadata(t)
