"""key.py against a pretend reader (beside it, probe_55x4.py): test_key.py DIR"""
import contextlib
import importlib.util
import io
import os
import struct
import sys
import tempfile

here = os.path.abspath(sys.argv[1])
spec = importlib.util.spec_from_file_location("key", os.path.join(here, "key.py"))
key = importlib.util.module_from_spec(spec)
spec.loader.exec_module(key)
m = key.load(os.path.join(here, "probe_55x4.py"))


class Reader:
    def __init__(self, fw=key.FIRMWARE, iap=m.EXPECTED_IAP, key=b"\7" * 32, refuse=False, deaf=False):
        self.fw, self.iap, self.key, self.refuse, self.deaf = fw, iap, key, refuse, deaf
        self.out, self.buf, self.writes = [], b"", []

    def write(self, data):
        self.buf += data
        need = 4 + struct.unpack_from("<H", self.buf, 1)[0]
        if len(self.buf) < need:
            return
        _, msg = m.decode_pack(self.buf)
        self.buf = b""
        cmd, p = m.decode_protocol(msg)
        self.reply(m.CMD_ACK, bytes((cmd, 1)))
        if cmd == m.CMD_FIRMWARE_VERSION:
            self.reply(cmd, self.fw.encode() + b"\0")
        elif cmd == m.CMD_GET_IAP_VERSION:
            self.reply(cmd, self.iap.encode() + b"\0")
        elif cmd == m.CMD_PRESET_PSK_READ:
            tlv = struct.unpack_from("<I", p)[0]
            d = self.key if tlv == m.TLV_PSK_HASH else b"sealed"
            self.reply(cmd, b"\0" + struct.pack("<II", tlv, len(d)) + d)
        elif cmd == m.CMD_RESET:
            self.reply(cmd, b"\1" + struct.pack("<H", 1024))
        elif cmd == m.CMD_READ_SENSOR_REGISTER:
            self.reply(cmd, bytes((0x0C, 0xA1, 0x00, 0x22)))
        elif cmd == m.CMD_READ_OTP:
            self.reply(cmd, b"\0" * 32)
        elif cmd == key.WRITE_KEY:
            tlv, n = struct.unpack_from("<II", p)
            assert len(p) == 8 + n, "length"
            self.writes.append(tlv)
            if tlv == key.ZERO_KEY[0] and not self.refuse and not self.deaf:
                self.key = m.ZERO_PSK_HASH
            self.reply(cmd, b"\1" if self.refuse else b"\0")
        elif cmd != m.CMD_NOP:
            raise AssertionError("command 0x%02x" % cmd)

    def reply(self, cmd, payload):
        self.out.append(m.encode_pack(m.encode_protocol(cmd, payload)))

    def read(self, _):
        if not self.out:
            raise TimeoutError("nothing")
        return self.out.pop(0)


def case(name, reader, what, said, code, writes):
    with tempfile.TemporaryDirectory() as d:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            got = key.main(what, reader, d + "/k")
        kept = os.path.exists(d + "/k/before.json")
    out = out.getvalue().strip()
    ok = got == code and out.startswith(said) and "\n" not in out and len(reader.writes) == writes and kept == (writes > 0)
    print("ok  " if ok else "FAIL", name, "->", out)
    return ok


F = "GF3268_RTSEC_APP_"
results = [
    case("state writes nothing", Reader(), "state", "missing", 0, 0),
    case("state with the key", Reader(key=m.ZERO_PSK_HASH), "state", "ready", 0, 0),
    case("writes and reads it back", Reader(), "write", "written", 0, 2),
    case("already there", Reader(key=m.ZERO_PSK_HASH), "write", "ready", 0, 0),
    case("firmware 10042", Reader(fw="GF3208_RTSEC_APP_10042"), "write", "written", 0, 2),
    case("firmware 10042, the other name", Reader(fw=F + "10042"), "write", "written", 0, 2),
    case("firmware 10056", Reader(fw=F + "10056"), "write", "stop firmware", 1, 0),
    case("firmware 10037", Reader(fw=F + "10037"), "write", "stop firmware", 1, 0),
    case("another bootloader", Reader(iap="OTHER"), "write", "stop bootloader", 1, 0),
    case("refused by the reader", Reader(refuse=True), "write", "failed", 1, 1),
    case("accepted but not kept", Reader(deaf=True), "write", "failed", 1, 2),
]
sys.exit(not all(results))
