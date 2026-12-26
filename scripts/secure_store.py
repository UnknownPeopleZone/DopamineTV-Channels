import base64
import hashlib
import json
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def secret():
    value = os.environ.get("DTV_V2_SECRET", "").strip()
    if not value:
        raise RuntimeError("DTV_V2_SECRET is unset; configure the V2_SECRET repository secret")
    return value.encode("utf-8")


def key():
    return hashlib.sha256(secret()).digest()


def is_envelope(payload):
    return isinstance(payload, dict) and all(k in payload for k in ("i", "t", "d"))


def decrypt_envelope(envelope):
    iv = base64.b64decode(envelope["i"])
    tag = base64.b64decode(envelope["t"])
    data = base64.b64decode(envelope["d"])
    plaintext = AESGCM(key()).decrypt(iv, data + tag, None)
    return json.loads(plaintext.decode("utf-8"))


def encrypt_payload(payload):
    iv = os.urandom(12)
    plaintext = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ciphertext = AESGCM(key()).encrypt(iv, plaintext, None)
    return {
        "success": True,
        "i": base64.b64encode(iv).decode("ascii"),
        "t": base64.b64encode(ciphertext[-16:]).decode("ascii"),
        "d": base64.b64encode(ciphertext[:-16]).decode("ascii"),
    }


def read_playlist(path):
    with open(path, "r", encoding="utf-8") as handle:
        payload = json.load(handle)
    if is_envelope(payload):
        return decrypt_envelope(payload)
    return payload


def write_playlist(path, payload):
    envelope = encrypt_payload(payload)
    temporary = path + ".tmp"
    with open(temporary, "w", encoding="utf-8") as handle:
        json.dump(envelope, handle, ensure_ascii=False, indent=4)
        handle.write("\n")
    os.replace(temporary, path)
