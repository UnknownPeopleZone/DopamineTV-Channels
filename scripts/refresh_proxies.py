#!/usr/bin/env python3

import concurrent.futures
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

import dtv_api

LIST_URLS = (
    "https://api.proxyscrape.com/v4/free-proxy-list/get"
    "?request=display_proxies&protocol=http&proxy_format=ipport&format=text",
    "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt",
    "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt",
    "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/http/data.txt",
    "https://raw.githubusercontent.com/zloi-user/hideip.me/main/http.txt",
    "https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/http.txt",
)
TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"
API_BASE = dtv_api.api_base()

ENTRY = re.compile(r"^([A-Za-z0-9.\-]+):(\d{1,5})$")
SPLIT = re.compile(r"[;,\s]+")

CANDIDATE_LIMIT = int(os.environ.get("DTV_PROXY_LIMIT", "5000"))
FETCH_TIMEOUT = float(os.environ.get("DTV_FETCH_TIMEOUT", "30"))
TRACE_TIMEOUT = float(os.environ.get("DTV_TRACE_TIMEOUT", "8"))
API_TIMEOUT = float(os.environ.get("DTV_API_TIMEOUT", "20"))
API_ROUNDS = max(1, int(os.environ.get("DTV_API_ROUNDS", "3")))
MIN_HITS = max(1, int(os.environ.get("DTV_API_MIN_HITS", "1")))
API_MAX_CANDIDATES = int(os.environ.get("DTV_API_MAX_CANDIDATES", "1000"))
API_BUDGET = float(os.environ.get("DTV_API_BUDGET", "600"))
TRACE_WORKERS = int(os.environ.get("DTV_TRACE_WORKERS", "120"))
API_WORKERS = int(os.environ.get("DTV_API_WORKERS", "40"))

PROXY_FILE = os.environ.get("DTV_PROXY_FILE", "proxies.txt")
EGRESS_LOC = os.environ.get("DTV_EGRESS_LOC", "ID").strip() or "ID"
PROBE_DEVICE_ID = "0000000000000000"
PROBE_DEVICE_MODEL = "DopamineTV"


def note(message):
    print(message, file=sys.stderr, flush=True)


def normalize(entry):
    entry = entry.strip()
    if "://" in entry:
        entry = entry.split("://", 1)[1]
    entry = entry.rstrip("/")
    match = ENTRY.match(entry)
    if not match:
        return None
    host, port = match.group(1), int(match.group(2))
    if not 0 < port < 65536:
        return None
    return f"{host}:{port}"


def current_entries():
    try:
        with open(PROXY_FILE, encoding="utf-8") as handle:
            parts = handle.read().splitlines()
    except FileNotFoundError:
        parts = SPLIT.split(os.environ.get("DTV_PROXIES", ""))
    seen = {}
    for part in parts:
        entry = normalize(part)
        if entry:
            seen.setdefault(entry, None)
    return list(seen)


def download(url):
    request = urllib.request.Request(url, headers={"User-Agent": "curl/8.9.0"})
    with urllib.request.urlopen(request, timeout=FETCH_TIMEOUT) as response:
        return response.read(4_000_000).decode("utf-8", "replace")


def collect(limit):
    found = {}
    for url in LIST_URLS:
        source = url.split("/")[2]
        try:
            text = download(url)
        except Exception as error:
            note(f"  {source}: gagal ({type(error).__name__})")
            continue
        before = len(found)
        for line in text.splitlines():
            entry = normalize(line)
            if entry:
                found.setdefault(entry, None)
            if len(found) >= limit:
                break
        note(f"  {source}: +{len(found) - before}")
        if len(found) >= limit:
            break
    return list(found)[:limit]


def trace(proxy):
    request = urllib.request.Request(
        TRACE_URL, headers={"User-Agent": dtv_api.USER_AGENT}
    )
    try:
        with dtv_api.build_opener(f"http://{proxy}").open(
            request, timeout=TRACE_TIMEOUT
        ) as response:
            body = response.read(4096).decode("utf-8", "replace")
    except Exception:
        return None
    fields = dict(line.split("=", 1) for line in body.splitlines() if "=" in line)
    if not fields.get("ip"):
        return None
    return {"loc": fields.get("loc", "-"), "warp": fields.get("warp", "-")}


def classify_body(status, body, parsed):
    low = body.lower()
    if any(marker in low for marker in dtv_api.BLOCK_MARKERS):
        return "BLOCKED"
    if any(marker in low for marker in dtv_api.CHALLENGE_MARKERS):
        return "CHALLENGE"
    if parsed is not None:
        return "APP"
    if not low.strip():
        return "EMPTY"
    return f"HTTP{status}"


def api_attempt(proxy):
    identity = dtv_api.Identity(PROBE_DEVICE_ID, PROBE_DEVICE_MODEL, dtv_api.DEVICE_ANDROID)
    request = urllib.request.Request(
        API_BASE + "/logo/EPL.png",
        data=b"",
        headers=dtv_api.signature_headers(identity),
        method="POST",
    )
    started = time.monotonic()
    status, body = None, ""
    try:
        with dtv_api.build_opener(f"http://{proxy}").open(
            request, timeout=API_TIMEOUT
        ) as response:
            status = response.status
            body = response.read(8192).decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        status = error.code
        try:
            body = error.read(8192).decode("utf-8", "replace")
        except Exception:
            body = ""
    except Exception:
        return "DEAD", None, round((time.monotonic() - started) * 1000)

    parsed = None
    stripped = body.lstrip()
    if stripped.startswith("{"):
        try:
            parsed = json.loads(stripped)
        except ValueError:
            parsed = None
    verdict = classify_body(status, body, parsed)
    return verdict, status, round((time.monotonic() - started) * 1000)


def probe_alive(entries):
    alive = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=TRACE_WORKERS) as pool:
        futures = {pool.submit(trace, proxy): proxy for proxy in entries}
        for done, future in enumerate(concurrent.futures.as_completed(futures), 1):
            identity = future.result()
            if identity and identity["loc"] == EGRESS_LOC:
                alive.append((futures[future], identity))
            if done % 500 == 0:
                note(f"  trace {done}/{len(entries)}, hidup (loc={EGRESS_LOC}) {len(alive)}")
    return alive


def probe_api(fresh):
    ranked = []
    deadline = time.monotonic() + API_BUDGET
    tested = 0
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=API_WORKERS)
    try:
        for start in range(0, len(fresh), API_WORKERS):
            if time.monotonic() >= deadline:
                note(f"budget {API_BUDGET:.0f}s habis; "
                     f"{len(fresh) - tested} kandidat tidak diuji")
                break
            batch = fresh[start:start + API_WORKERS]
            futures = {
                proxy: [pool.submit(api_attempt, proxy) for _ in range(API_ROUNDS)]
                for proxy, _ in batch
            }
            for proxy, identity in batch:
                results = [future.result() for future in futures[proxy]]
                tested += 1
                verdicts = [result[0] for result in results]
                hits = verdicts.count("APP")
                passed = [result[2] for result in results if result[0] == "APP"]
                ranked.append({
                    "proxy": proxy,
                    "loc": identity["loc"],
                    "warp": identity["warp"],
                    "verdicts": verdicts,
                    "hits": hits,
                    "best_ms": min(passed) if passed else None,
                })
    finally:
        pool.shutdown()
    ranked.sort(key=lambda row: (-row["hits"], row["best_ms"] or 999999))
    return ranked


def store_list(entries):
    temporary = PROXY_FILE + ".tmp"
    with open(temporary, "w", encoding="utf-8") as handle:
        for entry in entries:
            handle.write(f"{entry}\n")
    os.replace(temporary, PROXY_FILE)


def main():
    existing = current_entries()
    note(f"daftar sekarang: {len(existing)} proxy")
    note(f"identitas probe: model {PROBE_DEVICE_MODEL}, device id tetap")
    note(f"egress loc yang disimpan: {EGRESS_LOC}")
    note(f"target API: {API_BASE}")

    public = collect(CANDIDATE_LIMIT)
    note(f"kandidat publik unik: {len(public)}")

    pool = list(public)
    known = set(public)
    for entry in existing:
        if entry not in known:
            known.add(entry)
            pool.append(entry)
    note(f"digabung dengan daftar: {len(pool)} entri unik")

    if not pool:
        note("semua sumber gagal dan daftar kosong; tidak ada yang bisa diuji")
        return 1

    traced = probe_alive(pool)
    alive = {proxy for proxy, _ in traced}
    note(f"hidup (loc={EGRESS_LOC}): {len(alive)} dari {len(pool)}")

    if not alive:
        note(f"tidak ada proxy hidup dengan loc={EGRESS_LOC}; proxies.txt tidak diubah")
        return 1

    existing_set = set(existing)
    kept = [entry for entry in existing if entry in alive]
    dropped = len(existing) - len(kept)
    note(f"daftar dipertahankan: {len(kept)}, dibuang karena mati: {dropped}")

    fresh = [row for row in traced if row[0] not in existing_set]
    if len(fresh) > API_MAX_CANDIDATES:
        note(f"kandidat baru dibatasi {API_MAX_CANDIDATES} dari {len(fresh)}")
        fresh = fresh[:API_MAX_CANDIDATES]
    note(f"kandidat baru diuji ke API: {len(fresh)}")

    ranked = probe_api(fresh) if fresh else []
    passed = [row for row in ranked if row["hits"] >= MIN_HITS]

    print("\n== uji ke server Dopamine ==")
    for row in ranked:
        state = "LOLOS" if row["hits"] >= MIN_HITS else "-"
        best = f'{row["best_ms"]}ms' if row["best_ms"] is not None else "-"
        print(
            f'{row["loc"]:<3} warp={row["warp"]:<4} '
            f'APP {row["hits"]}/{len(row["verdicts"])}  {state:<6} {best:<8} '
            f'{row["verdicts"]}'
        )
    if not ranked:
        print("tidak ada kandidat baru")

    merged = list(kept)
    taken = set(merged)
    for row in passed:
        if row["proxy"] not in taken:
            taken.add(row["proxy"])
            merged.append(row["proxy"])

    print("\n== ringkasan ==")
    print(f"kandidat publik : {len(public)}")
    print(f"hidup           : {len(alive)}")
    print(f"daftar lama     : {len(existing)} (hidup {len(kept)}, mati {dropped})")
    print(f"baru diuji      : {len(fresh)}")
    print(f"lolos API       : {len(passed)}")
    print(f"daftar baru     : {len(merged)} proxy")

    if not merged:
        print("\ntidak ada proxy yang lolos; proxies.txt tidak diubah")
        return 1
    if merged == existing:
        print("\nisi daftar sama; tidak ada penulisan")
        return 0

    store_list(merged)
    print(f"\n{PROXY_FILE} diperbarui: {len(merged)} proxy "
          f"({len(merged) - len(existing):+d})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
