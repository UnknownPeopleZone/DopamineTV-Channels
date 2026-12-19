import json
import os


def override():
    raw = os.environ.get("DTV_APP_UPDATE_JSON", "").strip()
    if not raw:
        return None
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError("DTV_APP_UPDATE_JSON must be a JSON object")
    return value


def merge(existing, custom):
    base = existing if isinstance(existing, dict) else {}
    return {**base, **custom}
