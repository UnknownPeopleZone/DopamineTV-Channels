#!/usr/bin/env python3

import base64
import os
import re
import sys
import urllib.parse

PROXY_BIND = "127.0.0.1:25345"


def check_key(label, value):
    try:
        size = len(base64.b64decode(value, validate=True))
    except Exception as error:
        raise ValueError(f"{label} is not valid base64") from error
    if size != 32:
        raise ValueError(f"{label} must be 32 bytes")
    return value


def from_uri(uri):
    parsed = urllib.parse.urlsplit(uri)
    if parsed.scheme.lower() != "wireguard":
        raise ValueError("unsupported scheme")
    if not parsed.hostname or not parsed.port:
        raise ValueError("endpoint missing host or port")

    params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    private_key = urllib.parse.unquote(parsed.username or "")
    private_key = private_key or params.get("privatekey", [""])[0].strip()
    public_key = params.get("publickey", [""])[0].strip()
    preshared_key = params.get("presharedkey", [""])[0].strip()
    address = params.get("address", [""])[0].strip()
    if not private_key or not public_key or not address:
        raise ValueError("incomplete account config")

    host = parsed.hostname
    if ":" in host:
        host = f"[{host}]"
    endpoint = f"{host}:{parsed.port}"

    lines = [
        "[Interface]",
        f"PrivateKey = {check_key('privatekey', private_key)}",
        f"Address = {address}",
        "DNS = 1.1.1.1",
    ]
    mtu = params.get("mtu", [""])[0].strip()
    if mtu:
        if not mtu.isdigit() or not 576 <= int(mtu) <= 65535:
            raise ValueError("invalid mtu")
        lines.append(f"MTU = {mtu}")
    lines.extend([
        "",
        "[Peer]",
        f"PublicKey = {check_key('publickey', public_key)}",
    ])
    if preshared_key:
        lines.append(f"PresharedKey = {check_key('presharedkey', preshared_key)}")
    lines.extend([
        f"Endpoint = {endpoint}",
        "PersistentKeepalive = 25",
    ])
    return "\n".join(lines) + "\n"


def from_ini(text):
    if not re.search(r"^\s*\[Interface\]\s*$", text, re.MULTILINE | re.IGNORECASE):
        raise ValueError("missing [Interface] section")
    if not re.search(r"^\s*\[Peer\]\s*$", text, re.MULTILINE | re.IGNORECASE):
        raise ValueError("missing [Peer] section")
    if not re.search(r"^\s*DNS\s*=", text, re.MULTILINE | re.IGNORECASE):
        text = re.sub(
            r"(^\s*\[Interface\]\s*$)",
            r"\1\nDNS = 1.1.1.1",
            text,
            count=1,
            flags=re.MULTILINE | re.IGNORECASE,
        )
    return re.sub(
        r"^\s*\[http\]\s*$.*?(?=^\s*\[|\Z)",
        "",
        text,
        flags=re.MULTILINE | re.IGNORECASE | re.DOTALL,
    ).rstrip()


def build(secret):
    original = secret.strip()
    if not original:
        raise ValueError("empty config")
    uri = re.search(r"(?im)^\s*(wireguard://\S+)\s*$", original)
    if uri:
        config = from_uri(uri.group(1))
    else:
        config = from_ini(original.replace("\r\n", "\n"))
    return f"{config}\n\n[http]\nBindAddress = {PROXY_BIND}\n"


def main(argv):
    if len(argv) != 2:
        return 2
    try:
        config = build(os.environ.get("DTV_EGRESS", ""))
        path = argv[1]
        temporary = path + ".tmp"
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(config)
        os.replace(temporary, path)
    except (OSError, ValueError):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
