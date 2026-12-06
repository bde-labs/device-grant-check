import json
import re
from decimal import Decimal
from typing import NamedTuple
from urllib.parse import unquote_plus


class InputError(Exception):
    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)


class Poll(NamedTuple):
    sent_at: object
    request: dict
    result: str
    status: object
    body: object


class Transcript(NamedTuple):
    status: int
    content_type: str
    body: dict
    form_encoded: bool
    polls: list
    metadata: object


def depth_ok(text, limit=8):
    depth = 0
    inside = False
    escape = False
    for c in text:
        if inside:
            if escape:
                escape = False
            elif c == '\\':
                escape = True
            elif c == '"':
                inside = False
        elif c == '"':
            inside = True
        elif c in '[{':
            depth += 1
            if depth > limit:
                return False
        elif c in ']}':
            depth -= 1
    return True


def _form_device_codes(text):
    codes = []
    for part in text.split('&'):
        if '=' not in part:
            continue
        key, value = part.split('=', 1)
        try:
            key = unquote_plus(key, errors='strict')
            value = unquote_plus(value, errors='strict')
        except UnicodeDecodeError:
            continue
        if key == 'device_code' and value:
            codes.append(value)
    return codes


def _json_device_codes(text):
    codes = []
    def collect(items):
        for key, value in items:
            if key == 'device_code' and isinstance(value, str) and value:
                codes.append(value)
            elif key == 'body' and isinstance(value, str):
                codes.extend(_form_device_codes(value))
        return None
    try:
        json.loads(text, object_pairs_hook=collect, parse_int=lambda s: 0,
                   parse_float=lambda s: 0, parse_constant=lambda s: 0)
    except (ValueError, RecursionError):
        for match in re.finditer(r'"device_code"\s*:\s*("(?:\\.|[^"\\])*")', text):
            try:
                value = json.loads(match.group(1))
            except ValueError:
                continue
            if isinstance(value, str) and value:
                codes.append(value)
        for match in re.finditer(r'"body"\s*:\s*("(?:\\.|[^"\\])*")', text):
            try:
                value = json.loads(match.group(1))
            except ValueError:
                continue
            if isinstance(value, str):
                codes.extend(_form_device_codes(value))
    return sorted(set(codes), key=len, reverse=True)


def _obj_device_codes(obj):
    codes = []
    def walk(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if key == 'device_code' and isinstance(value, str) and value:
                    codes.append(value)
                elif key == 'body' and isinstance(value, str):
                    codes.extend(_form_device_codes(value))
                else:
                    walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)
    walk(obj)
    return sorted(set(codes), key=len, reverse=True)


def quoted(name, devices=()):
    for device in devices:
        name = name.replace(device, '[redacted]')
    return json.dumps(name[:64])


def parse_json(data):
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError:
        raise InputError('the transcript file is not UTF-8')
    if not depth_ok(text):
        raise InputError('the transcript nests deeper than 8 levels')
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise InputError('an object has a duplicate key ' + quoted(key, _json_device_codes(text)))
            result[key] = value
        return result
    def integer(value):
        if len(value.lstrip('-')) > 15:
            raise InputError('an integer has more than 15 digits')
        return int(value)
    def floating(value):
        if not re.fullmatch(r'-?[0-9]{1,15}\.[0-9]{1,3}', value):
            raise InputError('a number has an exponent or more than 3 decimal places')
        return Decimal(value)
    def constant(value):
        raise InputError('NaN and Infinity are not allowed')
    try:
        return json.loads(text, object_pairs_hook=pairs, parse_int=integer, parse_float=floating, parse_constant=constant)
    except (ValueError, RecursionError):
        raise InputError('the transcript file is not valid JSON')


def parse_form(text, devices=()):
    result = {}
    if not text:
        return result
    for part in text.split('&'):
        if '=' not in part:
            raise InputError("device_authorization.body is not form-encoded: a field has no '='")
        key, value = part.split('=', 1)
        try:
            key, value = unquote_plus(key, errors='strict'), unquote_plus(value, errors='strict')
        except UnicodeDecodeError:
            raise InputError('device_authorization.body is not UTF-8 after percent-decoding')
        if key in result:
            all_codes = sorted(set(devices) | set(_form_device_codes(text)), key=len, reverse=True)
            raise InputError('device_authorization.body has a duplicate field ' + quoted(key, all_codes))
        result[key] = value
    return result


def keys(obj, required, allowed, where, devices=()):
    for key in obj:
        if key not in allowed:
            raise InputError('unknown key ' + quoted(key, devices) + ' in ' + where)
    for key in required:
        if key not in obj:
            raise InputError(where + ' is missing ' + quoted(key))


def status(value, where):
    if type(value) is not int or not 100 <= value <= 599:
        raise InputError(where + ' must be an integer from 100 to 599')


def load(data):
    obj = parse_json(data)
    if not isinstance(obj, dict):
        raise InputError('the transcript must be an object')
    devices = _obj_device_codes(obj)
    keys(obj, ['device_authorization', 'polls'], ['device_authorization', 'polls', 'metadata'], 'the transcript', devices)
    da = obj['device_authorization']
    if not isinstance(da, dict):
        raise InputError('device_authorization must be an object')
    keys(da, ['status', 'content_type', 'body'], ['status', 'content_type', 'body'], 'device_authorization', devices)
    status(da['status'], 'device_authorization.status')
    if not isinstance(da['content_type'], str):
        raise InputError('device_authorization.content_type must be a string')
    body = da['body']
    form = isinstance(body, str)
    if form:
        body = parse_form(body, devices)
    elif not isinstance(body, dict):
        raise InputError('device_authorization.body must be an object or a form-encoded string')
    polls = obj['polls']
    if not isinstance(polls, list):
        raise InputError('polls must be a list')
    if len(polls) > 1000:
        raise InputError('polls has more than 1000 entries')
    result = []
    previous = 0
    for i, poll in enumerate(polls):
        w = 'polls[%d]' % i
        if not isinstance(poll, dict):
            raise InputError(w + ' must be an object')
        kind = poll.get('result')
        if kind not in ('response', 'timeout'):
            raise InputError(w + '.result must be "response" or "timeout"')
        fields = ['sent_at', 'request', 'result'] + (['status', 'body'] if kind == 'response' else [])
        keys(poll, fields, fields, w, devices)
        at = poll['sent_at']
        if type(at) not in (int, Decimal) or not 0 <= at <= 1000000000 or (isinstance(at, Decimal) and at.is_signed()):
            raise InputError(w + '.sent_at must be a number from 0 to 1000000000')
        if i and at < previous:
            raise InputError(w + '.sent_at is earlier than polls[%d].sent_at' % (i - 1))
        previous = at
        req = poll['request']
        if not isinstance(req, dict):
            raise InputError(w + '.request must be an object')
        keys(req, [], ['grant_type', 'device_code', 'client_id', 'client_authenticated'], w + '.request', devices)
        for key, value in req.items():
            if key == 'client_authenticated':
                if type(value) is not bool:
                    raise InputError(w + '.request.' + key + ' must be true or false')
            elif not isinstance(value, str):
                raise InputError(w + '.request.' + key + ' must be a string')
        if kind == 'response':
            status(poll['status'], w + '.status')
            if not isinstance(poll['body'], dict):
                raise InputError(w + '.body must be an object')
        result.append(Poll(at, req, kind, poll.get('status'), poll.get('body')))
    meta = obj.get('metadata')
    if 'metadata' in obj:
        if not isinstance(meta, dict):
            raise InputError('metadata must be an object')
        if 'device_authorization_endpoint' in meta and not isinstance(meta['device_authorization_endpoint'], str):
            raise InputError('metadata.device_authorization_endpoint must be a string')
        if 'grant_types_supported' in meta and (not isinstance(meta['grant_types_supported'], list) or
                not all(isinstance(x, str) for x in meta['grant_types_supported'])):
            raise InputError('metadata.grant_types_supported must be a list of strings')
    return Transcript(da['status'], da['content_type'], body, form, result, meta)
