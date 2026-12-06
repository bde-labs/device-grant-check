import json

URN = "urn:ietf:params:oauth:grant-type:device_code"
DC = "GmRhmhcxhwAzkoEqiMEg_DnyEysNkuNhszIySk9eS"


def body(**changes):
    result = {
        "device_code": DC,
        "user_code": "WDJB-MJHT",
        "verification_uri": "https://example.com/device",
        "expires_in": 1800,
        "interval": 5,
    }
    for key, value in changes.items():
        if value is None:
            result.pop(key, None)
        else:
            result[key] = value
    return result


def request(**changes):
    result = {"grant_type": URN, "device_code": DC, "client_id": "1406020730"}
    for key, value in changes.items():
        if value is None:
            result.pop(key, None)
        else:
            result[key] = value
    return result


def response(sent_at, error=None, status=None, req=None):
    if error is None:
        payload = {"access_token": "synthetic-access-token", "token_type": "Bearer"}
        code = 200 if status is None else status
    else:
        payload = {"error": error}
        code = 400 if status is None else status
    return {"sent_at": sent_at, "request": request() if req is None else req, "result": "response",
            "status": code, "body": payload}


def timeout(sent_at):
    return {"sent_at": sent_at, "request": request(), "result": "timeout"}


def transcript(da_body=None, polls=None, metadata=None, status=200, content_type="application/json"):
    data = {
        "device_authorization": {
            "status": status,
            "content_type": content_type,
            "body": body() if da_body is None else da_body,
        },
        "polls": polls or [],
    }
    if metadata is not None:
        data["metadata"] = metadata
    return json.dumps(data).encode("utf-8")
