#!/usr/bin/env python3
"""Fetch the battery status from the Marstek cloud and add it to the encrypted history.

    collect.py <previous data.enc.json (may be missing)> <output data.enc.json>

Secrets come from the environment: MARSTEK_EMAIL, MARSTEK_PASSWORD (the Marstek app
account) and DASH_LOGIN, DASH_PASSWORD (what the dashboard asks for). The output is
AES-GCM encrypted with a key derived from DASH_LOGIN + DASH_PASSWORD, so the public
repository only ever holds ciphertext. Nothing secret or device-specific is printed,
because Actions logs of a public repository are public too.
"""
import base64
import hashlib
import json
import os
import sys
import time
import urllib.parse
import urllib.request

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

API_LOGIN = "https://eu.hamedata.com/app/Solar/v2_get_device.php"
API_DEVICES = "https://eu.hamedata.com/ems/api/v1/getDeviceList"
IGNORED_TYPES = {"HME-3"}  # meters and the like, not batteries
ITERATIONS = 310_000
KEEP_SEC = 14 * 24 * 3600


def b64(data):
    return base64.b64encode(data).decode()


def unb64(text):
    return base64.b64decode(text)


def derive_key(login, password, salt, iterations):
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations)
    return kdf.derive(f"{login}\n{password}".encode())


def encrypt(obj, key, salt, iterations):
    iv = os.urandom(12)
    plain = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode()
    ct = AESGCM(key).encrypt(iv, plain, None)  # ciphertext || 16-byte tag, as WebCrypto expects
    return {"v": 1, "kdf": "PBKDF2-SHA256", "iter": iterations, "salt": b64(salt), "iv": b64(iv), "ct": b64(ct)}


def decrypt(box, key):
    return json.loads(AESGCM(key).decrypt(unb64(box["iv"]), unb64(box["ct"]), None))


def call(url, params, method="GET"):
    req = urllib.request.Request(
        f"{url}?{urllib.parse.urlencode(params)}",
        method=method,
        headers={"User-Agent": "marstek-dashboard/1.0"},
    )
    with urllib.request.urlopen(req, timeout=25) as resp:
        return json.loads(resp.read().decode("utf-8"))


def fetch_devices(email, password):
    login = call(API_LOGIN, {"pwd": hashlib.md5(password.encode()).hexdigest(), "mailbox": email}, "POST")
    token = login.get("token")
    if not token:
        sys.exit(f"Marstek login failed (code {login.get('code')!r}). Check MARSTEK_EMAIL / MARSTEK_PASSWORD.")
    data = call(API_DEVICES, {"token": token})
    if not isinstance(data.get("data"), list):
        sys.exit(f"Marstek device list failed (code {data.get('code')!r}).")
    return [d for d in data["data"] if d.get("type") not in IGNORED_TYPES]


def num(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def report_ts(value, fallback):
    """report_time as unix seconds when it is numeric, else the collection time."""
    v = num(value)
    if v is None or v <= 0:
        return fallback
    return int(v / 1000) if v > 1e12 else int(v)


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    prev_path, out_path = sys.argv[1], sys.argv[2]
    env = os.environ
    missing = [k for k in ("MARSTEK_EMAIL", "MARSTEK_PASSWORD", "DASH_LOGIN", "DASH_PASSWORD") if not env.get(k)]
    if missing:
        sys.exit("Missing repository secrets: " + ", ".join(missing))
    login, password = env["DASH_LOGIN"].strip(), env["DASH_PASSWORD"]

    salt, iterations, payload, key = None, ITERATIONS, None, None
    if os.path.exists(prev_path):
        with open(prev_path) as f:
            box = json.load(f)
        salt, iterations = unb64(box["salt"]), int(box.get("iter", ITERATIONS))
        key = derive_key(login, password, salt, iterations)
        try:
            payload = decrypt(box, key)
        except Exception:
            print("Previous data does not decrypt with the current login/password: starting a new history.")
            salt, payload = None, None
    if salt is None:
        salt, iterations = os.urandom(16), ITERATIONS
        key = derive_key(login, password, salt, iterations)
    payload = payload or {}

    now = int(time.time())
    devices = fetch_devices(env["MARSTEK_EMAIL"].strip(), env["MARSTEK_PASSWORD"])
    print(f"Batteries in the account: {len(devices)}")
    for d in devices:  # field names and value types only, never values (the log is public)
        print("Device fields: " + ", ".join(f"{k}:{type(v).__name__}" for k, v in sorted(d.items())))

    history = payload.get("history", [])
    if devices:
        d = devices[0]
        row = {
            "t": report_ts(d.get("report_time"), now),
            "rt": d.get("report_time"),
            "soc": num(d.get("soc")),
            "chg": num(d.get("charge")),
            "dis": num(d.get("discharge")),
            "load": num(d.get("load")),
            "pv": num(d.get("pv")),
            "grid": num(d.get("grid")),
            "on": num(d.get("status")),
        }
        present = [k for k in ("soc", "chg", "dis", "load", "pv", "grid", "on") if row[k] is not None]
        print("Fields with values: " + (", ".join(present) or "none"))  # names only, never values
        if not history or row["rt"] is None or history[-1].get("rt") != row["rt"]:
            history.append(row)
            print("Added a new reading.")
        else:
            print("Cloud has no newer reading yet.")
    history = [r for r in history if r["t"] >= now - KEEP_SEC]

    payload.update({"v": 1, "checked": now, "devices": devices, "history": history})
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    with open(out_path, "w") as f:
        json.dump(encrypt(payload, key, salt, iterations), f)
    print(f"History: {len(history)} readings.")


if __name__ == "__main__":
    main()
