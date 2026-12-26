#!/usr/bin/env python3

import base64
import hashlib
import json
import logging
import os
import random
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter

import app_update
import dtv_api
import secure_store

if hasattr(time, "tzset"):
    time.tzset()

DEVICE_SPLIT = re.compile(r"[;,]+")
DEVICE_IDS = [
    part.strip()
    for part in DEVICE_SPLIT.split(os.environ.get("DTV_DEVICE_ID", ""))
    if part.strip()
]
_seen = set()
DEVICE_IDS = [d for d in DEVICE_IDS if not (d in _seen or _seen.add(d))]

DEVICE_STATE_FILE = os.environ.get("DTV_DEVICE_STATE_FILE", "last_device_id.txt")


PREFERRED_PROXY = os.environ.get("DTV_EGRESS_PROXY", "").strip()
if PREFERRED_PROXY and "://" not in PREFERRED_PROXY:
    PREFERRED_PROXY = f"http://{PREFERRED_PROXY}"


def _proxy_entries():
    entries = [PREFERRED_PROXY] if PREFERRED_PROXY else []
    path = os.environ.get("DTV_PROXY_FILE", "proxies.txt")
    try:
        with open(path, encoding="utf-8") as handle:
            entries.extend(line.strip() for line in handle if line.strip())
    except FileNotFoundError:
        entries.extend(re.split(r"[;,\s]+", os.environ.get("DTV_PROXIES", "")))
    return entries


PROXIES = [
    item if "://" in item else f"http://{item}"
    for item in _proxy_entries()
    if item
]

API_BASE = dtv_api.api_base()
PLAYLIST = os.environ.get("DTV_PLAYLIST", "channels")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S%z",
    stream=sys.stderr,
)
log = logging.getLogger("dtv-channels")

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:
    log.error("cryptography missing; install with: pip install cryptography")
    raise SystemExit(1)


class ApiError(Exception):
    def __init__(self, message, status=None, kind=None, hint=None, stage=None, response=None):
        super().__init__(message)
        self.status = status
        self.kind = kind
        self.hint = hint
        self.stage = stage
        self.response = response


CF_ERROR_HINTS = {
    "1006": ("ip-banned", "Egress IP banned by Cloudflare; needs another IP/ASN."),
    "1007": ("ip-banned", "Egress IP banned (common for public proxies/VPNs); needs another IP."),
    "1008": ("ip-banned", "Access denied for the egress IP; needs another IP."),
    "1009": ("country-block", "Egress country blocked; needs an IP from another country."),
    "1010": ("ua-block", "User-Agent/header rejected; headers must match the app byte for byte."),
    "1011": ("waf-keyword", "A blocked word or phrase in the request tripped the WAF."),
    "1012": ("access-denied", "Access denied by the site settings (not a challenge)."),
    "1013": ("http-version", "HTTP protocol version blocked; test HTTP/1.1 vs HTTP/2."),
    "1015": ("rate-limited", "Rate limited; slow down and honour Retry-After."),
    "1016": ("origin-dns", "Cloudflare could not resolve the origin; server-side problem, not the client."),
    "1020": ("firewall-rule", "Cloudflare firewall rule rejected the request (ASN/path/header)."),
}

CF_ERROR_CODE = re.compile(r"(?:error code|cf-error-code[^>]*>)\s*:?\s*(\d{4})", re.IGNORECASE)

SESSION_EXPIRED = re.compile(
    r"sesi\s*v2\s*(?:kedaluwarsa|tidak\s*cocok)", re.IGNORECASE
)

DEVICE_BLOCKED = re.compile(
    r"perangkat\b.*\bdiblokir|device\b.*\bblocked", re.IGNORECASE | re.DOTALL
)

TRIAL_EXPIRED = re.compile(
    r"\b(?:trial|masa\s*coba|uji\s*coba|percobaan\s*gratis)\b[^.\n]{0,80}?"
    r"\b(?:habis|berakhir|berhenti|selesai|kedaluwarsa|expired|ended|over|"
    r"exhausted|used\s*up)\b",
    re.IGNORECASE,
)

REDACTIONS = (
    (re.compile(r"(ray id:?\s*)[0-9a-f]{8,16}-[A-Z]{2,4}", re.IGNORECASE), r"\1<ray>"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "<ip>"),
    (re.compile(r"\b(?:[0-9a-f]{1,4}:){3,7}[0-9a-f]{0,4}\b", re.IGNORECASE), "<ip6>"),
)

RETRY_STATUS = frozenset({403, 408, 429, 500, 502, 503, 504})
REQUEST_TIMEOUT = float(os.environ.get("DTV_REQUEST_TIMEOUT", "20"))
EGRESS_BUDGET = float(os.environ.get("DTV_EGRESS_BUDGET", "1000"))
SYNC_ATTEMPTS = max(1, int(os.environ.get("DTV_SYNC_ATTEMPTS", "2")))

TELEGRAM_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
TELEGRAM_CHAT = os.environ.get("TELEGRAM_ADMIN_ID", "").strip()
TELEGRAM_TIMEOUT = float(os.environ.get("DTV_TELEGRAM_TIMEOUT", "10"))

IDENTITY_KINDS = frozenset({"device-blocked", "trial-exhausted"})

FINAL_SYNC_KINDS = frozenset({"session-expired", "app-rejected"}) | IDENTITY_KINDS


class RunLog:
    def __init__(self):
        self.attempts = []
        self.sync_failures = 0


def redact(text):
    for device_id in DEVICE_IDS:
        text = text.replace(device_id, "<device-id>")
    for pattern, replacement in REDACTIONS:
        text = pattern.sub(replacement, text)
    return text


def select_device_id():
    try:
        with open(DEVICE_STATE_FILE, encoding="utf-8") as handle:
            last = handle.read().strip()
    except FileNotFoundError:
        last = ""
    except OSError as error:
        log.warning("cannot read %s: %s; starting at device #1", DEVICE_STATE_FILE, error)
        last = ""
    index = DEVICE_IDS.index(last) if last in DEVICE_IDS else -1
    device_id = DEVICE_IDS[(index + 1) % len(DEVICE_IDS)]
    try:
        with open(DEVICE_STATE_FILE, "w", encoding="utf-8") as handle:
            handle.write(device_id + "\n")
    except OSError as error:
        log.warning("cannot write %s: %s; next run will not rotate", DEVICE_STATE_FILE, error)
    return device_id


def run_url():
    server = os.environ.get("GITHUB_SERVER_URL", "")
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    run = os.environ.get("GITHUB_RUN_ID", "")
    if server and repo and run:
        return f"{server}/{repo}/actions/runs/{run}"
    return ""


def send_telegram(text):
    if not TELEGRAM_TOKEN or not TELEGRAM_CHAT:
        return False
    body = urllib.parse.urlencode({
        "chat_id": TELEGRAM_CHAT,
        "text": text[:3900],
        "disable_web_page_preview": "true",
    }).encode("utf-8")
    request = urllib.request.Request(
        f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage",
        data=body,
        method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    try:
        with urllib.request.urlopen(request, timeout=TELEGRAM_TIMEOUT) as response:
            answer = json.loads(response.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as error:
        description = "http error"
        try:
            description = json.loads(
                error.read().decode("utf-8", "replace")
            ).get("description", description)
        except Exception:
            pass
        log.warning("telegram: refused (%s): %s", error.code, description)
        return False
    except Exception as error:
        log.warning("telegram: send failed (%s)", type(error).__name__)
        return False
    if answer.get("ok") is not True:
        log.warning("telegram: refused: %s", answer.get("description", "unknown"))
        return False
    return True


def build_failure_report(error):
    stage = error.stage or "update"
    lines = [f"❌ DopamineTV: {stage} failed"]
    if error.status:
        lines.append(f"status: HTTP {error.status}")
    if error.kind:
        lines.append(f"kind: {error.kind}")
    lines.append("")
    lines.append((error.response or str(error))[:3000])
    url = run_url()
    if url:
        lines.append("")
        lines.append(url)
    return "\n".join(lines)


def send_failure_report(error):
    if not TELEGRAM_TOKEN or not TELEGRAM_CHAT:
        log.info("telegram report skipped: TELEGRAM_BOT_TOKEN/TELEGRAM_ADMIN_ID unset")
        return
    send_telegram(build_failure_report(error))


def classify_rejection(stage, message):
    if DEVICE_BLOCKED.search(message):
        return (
            "device-blocked",
            "Device blocked by the server administrator; run stops without "
            "updating channels.",
        )
    if TRIAL_EXPIRED.search(message):
        return (
            "trial-exhausted",
            "Trial for this device is over; run stops without updating "
            "channels.",
        )
    if stage == "sync" and SESSION_EXPIRED.search(message):
        return (
            "session-expired",
            "V2 session expired or mismatched; next proxy and fresh init.",
        )
    return (
        "app-rejected",
        "API rejected the request (not the WAF); check the device ID or signature.",
    )


def explain_http_error(stage, error):
    status = error.code
    headers = error.headers or {}
    cf_mitigated = headers.get("cf-mitigated", "")
    server = headers.get("server", "")
    retry_after = headers.get("retry-after", "")
    try:
        raw = error.read() or b""
    except Exception:
        raw = b""
    body = raw.decode("utf-8", "replace")

    parsed = None
    stripped = body.strip()
    if stripped.startswith("{"):
        try:
            parsed = json.loads(stripped)
        except ValueError:
            parsed = None

    code = ""
    kind, hint, detail = "", "", ""
    if isinstance(parsed, dict) and parsed.get("success") is False:
        detail = str(parsed.get("message") or parsed)
        kind, hint = classify_rejection(stage, detail)
    else:
        code_match = CF_ERROR_CODE.search(body)
        code = code_match.group(1) if code_match else ""

        body_lower = body.lower()
        if code in CF_ERROR_HINTS:
            kind, hint = CF_ERROR_HINTS[code]
        elif cf_mitigated == "challenge" or any(m in body_lower for m in dtv_api.CHALLENGE_MARKERS):
            kind = "challenge"
            hint = (
                "Cloudflare served a JS challenge; needs a real browser and a "
                "cf_clearance cookie from the same IP."
            )
        elif any(m in body_lower for m in dtv_api.BLOCK_MARKERS):
            kind = "blocked"
            hint = (
                "Cloudflare block page without a numeric code; usually a firewall "
                "rule (1020) refusing this IP/ASN/path. Needs another egress, not "
                "header changes."
            )
        elif status == 429:
            kind = "rate-limited"
            hint = "Rate limited; honour Retry-After and slow the request rate."
        elif status == 403:
            kind = "forbidden"
            hint = "403 without Cloudflare markers; likely refused by the origin, not the WAF."
        elif status >= 500:
            kind = "upstream"
            hint = "Cloudflare/origin is failing; check service status."

        detail = stripped
        detail = re.sub(r"<(script|style)[\s\S]*?</\1>", " ", detail, flags=re.IGNORECASE)
        detail = re.sub(r"<[^>]+>", " ", detail)
        detail = re.sub(r"\s+", " ", detail).strip()

    detail = redact(detail)[:300]

    fields = [f"HTTP {status}"]
    if code:
        fields.append(f"code={code}")
    if kind:
        fields.append(f"kind={kind}")
    if cf_mitigated:
        fields.append(f"cf-mitigated={cf_mitigated}")
    if server:
        fields.append(f"server={server}")
    if retry_after:
        fields.append(f"retry-after={retry_after}")
    log.error("%s failed: %s", stage, " ".join(fields))
    if hint:
        log.error("%s hint: %s", stage, hint)
    if detail:
        log.error("%s body: %s", stage, detail)

    reason = f"{stage}: HTTP {status}"
    if kind:
        reason += f" ({kind})"
    if code:
        reason += f" code {code}"
    if detail and len(detail) <= 80:
        reason += f": {detail}"
    return ApiError(
        reason, status=status, kind=kind, hint=hint, stage=stage, response=detail
    )


def is_timeout_exception(error):
    if isinstance(error, TimeoutError):
        return True
    return (
        isinstance(error, urllib.error.URLError)
        and isinstance(error.reason, TimeoutError)
    )


def post(opener, url, headers, stage, timeout=REQUEST_TIMEOUT):
    request = urllib.request.Request(url, data=b"", headers=headers, method="POST")
    try:
        with opener.open(request, timeout=timeout) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        raise explain_http_error(stage, error) from error
    except Exception as error:
        log.error("%s failed: %s: %s", stage, type(error).__name__, error)
        kind = "timeout" if is_timeout_exception(error) else None
        raise ApiError(
            f"{stage}: {error}",
            kind=kind,
            stage=stage,
            response=f"{type(error).__name__}: {error}",
        ) from error
    if isinstance(payload, dict) and payload.get("success") is False:
        detail = str(payload.get("message", "request failed"))
        kind, hint = classify_rejection(stage, detail)
        log.error("%s rejected (%s): %s", stage, kind, detail)
        raise ApiError(
            f"{stage}: {detail}", status=200, kind=kind, hint=hint,
            stage=stage, response=detail,
        )
    return payload


def init_session(opener, identity, timeout=REQUEST_TIMEOUT):
    timestamp_ms = int(time.time() * 1000)
    headers = dtv_api.signature_headers(identity, timestamp_ms)
    session = post(
        opener, API_BASE + "/api/v2/session/init", headers, "init", timeout
    )
    sid = session.get("sid")
    nonce = session.get("nonce")
    if not sid or not nonce:
        log.error("init response missing sid/nonce: keys=%s", sorted(session.keys()))
        raise ApiError(
            "init: response missing sid/nonce", stage="init",
            response=str(sorted(session.keys())),
        )
    return sid, nonce, timestamp_ms


def decrypt_catalog(envelope, identity, sid, nonce):
    try:
        key = hashlib.sha256(
            b":".join([
                dtv_api.v2_secret(), nonce.encode(),
                identity.device_id.encode(), sid.encode(),
            ])
        ).digest()
        iv = base64.b64decode(envelope["iv"])
        tag = base64.b64decode(envelope["tag"])
        data = base64.b64decode(envelope["d"])
        plaintext = AESGCM(key).decrypt(iv, data + tag, None)
        payload = json.loads(plaintext.decode("utf-8"))
    except Exception as error:
        log.error("decrypt failed: %s: %s", type(error).__name__, error)
        raise ApiError(
            f"decrypt: {error}", stage="sync", response=f"{type(error).__name__}: {error}"
        ) from error
    return payload


def sync_catalog(opener, identity, sid, nonce, timestamp_ms, timeout=REQUEST_TIMEOUT):
    proof = dtv_api.hmac_sha256(f"{sid}:{nonce}:{identity.device_id}:ruby".encode()).hex()
    headers = dtv_api.headers_common(identity, timestamp_ms)
    headers["X-Session-Id"] = sid
    headers["X-Challenge-Proof"] = proof
    envelope = post(
        opener, API_BASE + "/api/v2/catalog/sync", headers, "sync", timeout
    )
    return decrypt_catalog(envelope, identity, sid, nonce)


def sync_retryable(error):
    return error.kind not in FINAL_SYNC_KINDS


def fetch_catalog(run, device_id, device_no):
    total = max(len(PROXIES), 1)
    deadline = time.monotonic() + EGRESS_BUDGET
    errors = []
    proxy_index = 0

    for number in range(1, total + 1):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            log.warning(
                "egress budget %.0fs exhausted after %d attempts", EGRESS_BUDGET, number - 1
            )
            break
        timeout = min(REQUEST_TIMEOUT, remaining)
        proxy = PROXIES[proxy_index % len(PROXIES)] if PROXIES else None
        proxy_no = proxy_index % len(PROXIES) + 1 if PROXIES else 0
        opener = dtv_api.build_opener(proxy)
        proxy_text = "direct" if proxy is None else f"proxy #{proxy_no}"
        identity = dtv_api.Identity.from_secret(device_id)
        attempt = {"device_id": device_id, "identity_error": None}
        run.attempts.append(attempt)
        log.info(
            "egress %d/%d: %s, device #%d/%d (timeout %.1fs)",
            number, total, proxy_text, device_no, len(DEVICE_IDS), timeout,
        )

        try:
            sid, nonce, timestamp_ms = init_session(opener, identity, timeout)
        except ApiError as error:
            errors.append(error)
            if error.kind in IDENTITY_KINDS:
                attempt["identity_error"] = error
                log.error(
                    "%s; stopping without updating %s", error.kind, PLAYLIST
                )
                raise
            log.warning(
                "egress %d/%d (%s, device #%d/%d) init failed: %s; next proxy",
                number, total, proxy_text, device_no, len(DEVICE_IDS), error,
            )
            proxy_index += 1
            continue

        payload = None
        sync_error = None
        for sync_attempt in range(1, SYNC_ATTEMPTS + 1):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                sync_error = ApiError("sync: egress budget exhausted", stage="sync")
                log.warning("sync skipped: egress budget exhausted")
                break
            try:
                payload = sync_catalog(
                    opener, identity, sid, nonce, timestamp_ms,
                    min(REQUEST_TIMEOUT, remaining),
                )
            except ApiError as error:
                sync_error = error
                log.warning(
                    "egress %d/%d (%s, device #%d/%d) sync %d/%d failed: %s",
                    number, total, proxy_text, device_no, len(DEVICE_IDS),
                    sync_attempt, SYNC_ATTEMPTS, error,
                )
                if sync_attempt < SYNC_ATTEMPTS and sync_retryable(error):
                    continue
                run.sync_failures += 1
                if error.kind in IDENTITY_KINDS:
                    attempt["identity_error"] = error
                break
            sync_error = None
            break

        if payload is not None:
            return payload

        if sync_error is not None and sync_error.kind in IDENTITY_KINDS:
            log.error("%s; stopping without updating %s", sync_error.kind, PLAYLIST)
            raise sync_error

        errors.append(sync_error)
        proxy_index += 1

    if not errors:
        raise ApiError("no egress attempted; budget exhausted")
    if len(errors) == 1:
        raise errors[0]
    counts = Counter(error.kind or "transport" for error in errors)
    summary = ", ".join(f"{kind}={count}" for kind, count in counts.most_common())
    log.error("all %d attempts failed: %s", len(errors), summary)
    dominant = counts.most_common(1)[0][0]
    hint = next((error.hint for error in reversed(errors) if error.hint), None)
    raise ApiError(
        f"all {len(errors)} attempts failed ({summary})",
        kind=None if dominant == "transport" else dominant,
        hint=hint,
    )


def unwrap(payload):
    if isinstance(payload, dict) and isinstance(payload.get("channels"), list):
        return payload
    data = payload.get("data") if isinstance(payload, dict) else None
    if isinstance(data, dict) and isinstance(data.get("channels"), list):
        return data
    log.error(
        "unexpected payload keys=%s",
        sorted(payload.keys()) if isinstance(payload, dict) else type(payload).__name__,
    )
    raise ApiError("decrypted response has no channels list")


def write_failure_report(error, run):
    path = os.environ.get("DTV_FAILURE_REPORT_PATH")
    if not path:
        return
    report = {
        "error": error.kind or "update-error",
        "status": error.status,
        "hint": error.hint,
        "attempts": len(run.attempts),
        "sync_failures": run.sync_failures,
    }
    try:
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(report, handle, ensure_ascii=False)
            handle.write("\n")
    except OSError as report_error:
        log.error("failed to write failure report: %s", report_error)


def finish(run, error):
    if error is not None:
        write_failure_report(error, run)
        send_failure_report(error)
    return 0 if error is None else 1


def main():
    run = RunLog()
    try:
        custom_app_update = app_update.override()
        custom_desktop_update = app_update.override("DTV_DESKTOP_UPDATE_JSON")
    except ValueError as error:
        log.error("%s", error)
        return finish(run, ApiError(str(error), kind="configuration-error"))
    if not DEVICE_IDS:
        log.error("DTV_DEVICE_ID is empty; set it from GitHub secret")
        return finish(run, ApiError("missing device ID", kind="configuration-error"))
    if not dtv_api.DEVICE_MODEL:
        log.error("DTV_DEVICE_MODEL is empty; set it from GitHub secret")
        return finish(run, ApiError("missing device model", kind="configuration-error"))

    device_id = select_device_id()
    device_no = DEVICE_IDS.index(device_id) + 1
    log.info("using device #%d/%d", device_no, len(DEVICE_IDS))

    try:
        local = secure_store.read_playlist(PLAYLIST)
    except (OSError, ValueError, RuntimeError) as error:
        log.error("cannot read %s: %s", PLAYLIST, error)
        return finish(run, ApiError(f"cannot read {PLAYLIST}: {error}", kind="local-error"))

    meta = local.get("meta") or {}

    try:
        payload = fetch_catalog(run, device_id, device_no)
        data = unwrap(payload)
        channels = data.get("channels") or []
        if not channels:
            raise ApiError("empty channel list")
    except ApiError as error:
        log.error("update failed: %s", error)
        if error.hint:
            log.error("hint: %s", error.hint)
        log.error(
            "diagnostics: kind=%s status=%s",
            error.kind or "-", error.status or "-",
        )
        log.error("%s unchanged", PLAYLIST)
        return finish(run, error)

    new_meta = data.get("meta") or {}
    for key, value in meta.items():
        if key in ("endpoint", "deviceId"):
            continue
        new_meta.setdefault(key, value)
    new_meta.pop("endpoint", None)
    new_meta.pop("deviceId", None)
    saved_at = time.time() - random.randint(1, 60)
    new_meta["savedAt"] = time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(saved_at))
    new_meta["savedAtMs"] = int(saved_at * 1000)
    new_meta["total"] = len(channels)
    new_meta["lastAutoUpdate"] = {
        "source": "POST /api/v2/catalog/sync",
        "channels": len(channels),
    }
    data["meta"] = new_meta

    if not data.get("appUpdate") and local.get("appUpdate"):
        data["appUpdate"] = local["appUpdate"]
    custom = app_update.replacement(data.get("appUpdate"), custom_app_update)
    if custom is not None:
        data["appUpdate"] = custom
    if not data.get("desktopUpdate") and local.get("desktopUpdate"):
        data["desktopUpdate"] = local["desktopUpdate"]
    custom = app_update.replacement(data.get("desktopUpdate"), custom_desktop_update)
    if custom is not None:
        data["desktopUpdate"] = custom

    try:
        secure_store.write_playlist(PLAYLIST, data)
    except (OSError, RuntimeError, ValueError) as error:
        log.error("cannot write %s: %s", PLAYLIST, error)
        return finish(run, ApiError(f"cannot write {PLAYLIST}: {error}", kind="write-error"))

    log.info("done: wrote %d channels to %s", len(channels), PLAYLIST)
    return finish(run, None)


if __name__ == "__main__":
    raise SystemExit(main())
