import dataclasses
import hashlib
import hmac
import os
import time
import urllib.request

def v2_secret():
    value = os.environ.get("DTV_V2_SECRET", "").strip()
    if not value:
        raise RuntimeError("DTV_V2_SECRET is unset; configure the V2_SECRET repository secret")
    return value.encode("utf-8")
DEFAULT_API_BASE = "https://server.dopaminetv.my.id"
APP_VERSION = os.environ.get("DTV_APP_VERSION", "").strip() or "1.0.9"
USER_AGENT = f"DopamineTV/{APP_VERSION} (Android; ARM) Kodi/21.0"

DEVICE_MODEL = os.environ.get("DTV_DEVICE_MODEL", "").strip()
DEFAULT_ANDROID = "Android 16 (API 36)"
DEVICE_ANDROID = os.environ.get("DTV_DEVICE_ANDROID", DEFAULT_ANDROID).strip() or DEFAULT_ANDROID

CHALLENGE_MARKERS = (
    "just a moment",
    "checking your browser",
    "verify you are human",
    "enable javascript and cookies",
    "_cf_chl_opt",
    "cf_chl_prog",
    "/cdn-cgi/challenge-platform/",
)

BLOCK_MARKERS = (
    "sorry, you have been blocked",
    "cf-error-details",
    "cf.errors.css",
    'data-translate="blocked_why_detail"',
    "you are unable to access",
    "attention required! | cloudflare",
)


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def hmac_sha256(data):
    return hmac.new(v2_secret(), data, hashlib.sha256).digest()


def api_base():
    return os.environ.get("DTV_API_BASE", DEFAULT_API_BASE).rstrip("/")


@dataclasses.dataclass(frozen=True)
class Identity:
    device_id: str
    model: str
    android: str

    @classmethod
    def from_secret(cls, device_id):
        return cls(device_id=device_id, model=DEVICE_MODEL, android=DEVICE_ANDROID)


def build_opener(proxy):
    if proxy is None:
        return urllib.request.build_opener()
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": proxy, "https": proxy})
    )


def headers_common(identity, timestamp_ms=None):
    if timestamp_ms is None:
        timestamp_ms = int(time.time() * 1000)
    return {
        "User-Agent": USER_AGENT,
        "Accept": "application/json",
        "X-Device-Id": identity.device_id,
        "X-Device-Model": identity.model,
        "X-Device-Type": os.environ.get("DTV_DEVICE_TYPE", "Smartphone"),
        "X-Device-Android": identity.android,
        "X-App-Version": APP_VERSION,
        "X-Device-Exposure": "",
        "X-App-Timestamp": str(timestamp_ms),
    }


def signature_headers(identity, timestamp_ms=None):
    headers = headers_common(identity, timestamp_ms)
    headers["X-App-Signature-V2"] = sha256_hex(
        f"{identity.device_id}:{headers['X-App-Timestamp']}:".encode() + v2_secret()
    )
    return headers
