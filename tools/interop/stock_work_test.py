#!/usr/bin/env python3
"""Check cumulative work against an isolated stock Regtest node, including a shorter winner."""
import argparse
from hashlib import sha256
from pathlib import Path
import tempfile

from tools.interop import stock as interop
from tools.support.paths import ROOT


def block_work(raw):
    # All the Regtest fixtures use exponent >= 3 and a positive mantissa.
    bits = int.from_bytes(raw[104:108], "little")
    mantissa, exponent = bits & 0xFFFFFF, bits >> 24
    assert 0 < mantissa < 0x800000 and 3 <= exponent <= 32
    return (1 << 256) // (1 + (mantissa << (8 * (exponent - 3))))


def harder_block():
    raw = bytearray((ROOT / "src/testdata/regtest/regtest-1.bin").read_bytes())
    assert raw[104:108] == bytes.fromhex("0f0f0f20")
    raw[104:108] = (0x1F07FFFF).to_bytes(4, "little")
    digest = sha256(sha256(raw[:177]).digest()).digest()[::-1].hex()
    assert digest == "adb00c5a3bbdabbb8bd0a99f77d80d9ac79e4640374711208e451e91c279f684"
    return bytes(raw), digest


def exercise(ref):
    ref.wait()
    raw, digest = harder_block()
    assert ref.call("submitblock", raw.hex()) is None
    ref.wait(1)
    assert ref.call("getbestblockhash") == digest
    hashes = [digest, *ref.generate(2)]
    remote = [bytes.fromhex(ref.call("getblock", h, 0)) for h in hashes]
    assert raw == remote[0] and block_work(raw) == 8192
    new_work = sum(map(block_work, remote))
    journal = ref.home / "zig.db"
    interop.zig("init", "regtest", journal, verbose=False)
    local = interop.zig("mine", "regtest", journal, 6, 781, verbose=False)
    old = [bytes.fromhex(r.split()[3]) for r in local.splitlines() if r.startswith("mined ")]
    old_work = sum(map(block_work, old))
    assert len(old) == 6 and len(remote) == 3 and new_work > old_work
    args = ("quic", "regtest", journal, ref.udp, interop.NODE) if ref.udp else (
        "sync", "regtest", journal, ref.tcp)
    response = interop.zig(*args)
    interop.match(response, hashes)
    assert "removed 6" in response
    interop.match(interop.zig("status", "regtest", journal, verbose=False), hashes)
    assert hashes[-1] in interop.zig("verify", "regtest", journal, verbose=False)
    stream = ref.home / "selected.bin"
    interop.zig("dump", "regtest", journal, stream, 1, verbose=False)
    assert stream.read_bytes() == b"".join(len(b).to_bytes(4, "little") + b for b in remote)
    print("PASS", args[0], "shorter Regtest branch, work", old_work, "->", new_work,
          "exact blocks after restart", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, default=interop.BINARY)
    parser.add_argument("--zakurad", type=Path, required=True)
    opt = parser.parse_args()
    interop.BINARY = opt.bin.resolve(strict=True)
    for quic in (False, True):
        with tempfile.TemporaryDirectory(prefix="zig-regtest-work-") as home:
            ref = interop.Reference(opt.zakurad.resolve(strict=True), Path(home), quic=quic)
            try:
                exercise(ref)
            finally:
                interop.terminate(ref.child)


if __name__ == "__main__":
    main()
