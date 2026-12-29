#!/usr/bin/python3 -I
"""key.py state|write: whether the Goodix reader has the all-zero key the driver needs, and
writes it. As root. Only the key is ever written, never the firmware, and only when the reader is
in the state where it is known to work: the right chip, bootloader and firmware 10041 (tested by
the authors of the driver) or 10042 (reported working without flashing: issue 24, pull request 6).

The answer is one line: "ready" (it has the key), "missing" (it can be written), "written", or
"stop REASON" / "failed REASON" with exit code 1.
"""
import importlib.util
import json
import os
import struct
import subprocess
import sys

WRITE_KEY = 0xE0
FIRMWARE = "GF3268_RTSEC_APP_10041"
# The same firmware gives either name.
REPORTED = ("GF3208_RTSEC_APP_10042", "GF3268_RTSEC_APP_10042")
# The two writes of tools/capture_dataset_55b4.py (--write-zero-psk): a marker in place of the
# copy sealed by Windows, then the all-zero key as the reader stores it.
MARKER = (0xBB010002, b"AAAABBBBCCCCDD")
ZERO_KEY = (0xBB010003, bytes.fromhex(
    "ec35ae3abb45ed3f12c4751f1e5c2cc05b3c5452e9104d9f2a3118644f37a04b"
    "6fd66b1d97cf80f1345f76c84f03ff30bb51bf308f2a9875c41e6592cd2a2f9e"
    "60809b17b5316037b69bb2fa5d4c8ac31edb3394046ec06bbdacc57da6a756c5"))


def load(path):
    spec = importlib.util.spec_from_file_location("probe_55x4", path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def state(m, r):
    """What to do with this reader: "ready", "missing" or the reason not to touch it."""
    if r["errors"]:
        return "no answer: %s" % r["errors"]
    if not r["firmware"].startswith(m.FIRMWARE_PREFIXES):
        return "firmware %s" % r["firmware"]
    if int(r["chip_id"], 16) & m.CHIP_FAMILY_MASK != m.CHIP_FAMILY:
        return "chip %s" % r["chip_id"]
    if r["psk_hash"] is None:
        return "the key could not be read"
    if bytes.fromhex(r["psk_hash"]) == m.ZERO_PSK_HASH:
        return "ready"
    if r["iap"] != m.EXPECTED_IAP:
        return "bootloader %s" % r["iap"]
    if r["firmware"] not in (FIRMWARE, *REPORTED):
        return "firmware %s" % r["firmware"]
    return "missing"


def write(m, p, tlv, data):
    """One write of the key area, through the probe's framing (which itself refuses writes)."""
    allowed = m.READ_ONLY_COMMANDS
    m.READ_ONLY_COMMANDS = allowed | {WRITE_KEY}
    try:
        reply = p.send(WRITE_KEY, struct.pack("<II", tlv, len(data)) + data)
    finally:
        m.READ_ONLY_COMMANDS = allowed
    if not reply or reply[0] != 0:
        raise m.ProtocolError("the reader refused it: %s" % reply.hex())


def store(m, p, keep, r):
    os.makedirs(keep, mode=0o700, exist_ok=True)
    path = os.path.join(keep, "before.json")
    if not os.path.exists(path):
        ok, _, sealed = p.psk_read(m.TLV_PSK_BLOB)
        with open(path, "w", opener=lambda f, g: os.open(f, g, 0o600)) as f:
            json.dump(dict(r, sealed_key=sealed.hex() if ok else None), f, indent=1)
    for tlv, data in (MARKER, ZERO_KEY):
        write(m, p, tlv, data)
    ok, _, now = p.psk_read(m.TLV_PSK_HASH, 32)
    if not ok or now != m.ZERO_PSK_HASH:
        raise m.ProtocolError("another key was read back: %s" % now.hex())


def main(what, transport=None, keep="/var/lib/libfprint-goodix55b4"):
    m = load(os.path.join(os.path.dirname(os.path.realpath(__file__)), "probe_55x4.py"))
    if transport is None:
        # fprintd may hold the reader; it starts again by itself when somebody asks for it.
        subprocess.run(["systemctl", "stop", "fprintd"], check=False, stderr=subprocess.DEVNULL)
    t = transport or m.UsbTransport()
    try:
        p = m.Probe(t)
        r = m.run(p)
        s = state(m, r)
        if s not in ("ready", "missing"):
            print("stop", s)
            return 1
        if what == "write" and s == "missing":
            try:
                store(m, p, keep, r)
            except (m.ProtocolError, TimeoutError) as e:
                print("failed", e)
                return 1
            s = "written"
        print(s)
        return 0
    finally:
        if hasattr(t, "close"):
            t.close()


if __name__ == "__main__":
    if sys.argv[1:] not in (["state"], ["write"]):
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1]))
