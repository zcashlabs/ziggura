#!/usr/bin/env python3
"""Replay disk images around real CLI journal commits in disposable directories.

Use a stock-created modern Regtest recording across NU8. Independently parse the
new records and the alternating decision sector. Reopen each distinct torn sector
with a fresh node process. These are simulated write cuts, not measurements of
drive firmware or the host filesystem's power-loss behavior.
"""
import argparse
from hashlib import blake2b, sha256
from pathlib import Path
from struct import unpack_from
import tempfile

from tools.support.archive import invoke, split
from tools.support.node import serve
from tools.support.paths import ROOT

STREAM = ROOT / "src/testdata/regtest/regtest-nu8.bin"
SECTOR = 512
SLOTS = (0, 4096)
START = 8192
HEADER = 256
SEAL = 64
PROFILE = "modern"


def digest(domain, data):
    return blake2b(data, digest_size=32, person=b"ZakuraJrn" + domain + b"0001").digest()


def slot(image, offset):
    raw = image[offset:offset+SECTOR]
    assert raw[:8] == b"ZKRJRN01" and raw[480:] == digest(b"Sup", raw[:480])
    assert unpack_from("<4I", raw, 8) == (1, 0x38554E52, offset // 4096, 0)
    gen, records, end, tip, height, present = unpack_from("<4Q2I", raw, 40)
    assert end <= len(image) and end % SECTOR == 0 and START <= tip < end
    assert present == 1 and (gen % 2 == 1) == (offset == 0)
    return gen, records, end, height, raw[24:40], raw[112:144]


def change(before, after, height, bodies, kind):
    """Check all newly appended bytes, independent of the Zig reader."""
    assert len(before) < len(after) and before[START:] == after[START:len(before)]
    changed, = [s for s in SLOTS if before[s:s+SECTOR] != after[s:s+SECTOR]]
    same, = [s for s in SLOTS if s != changed]
    assert before[:changed] == after[:changed]
    assert before[changed+SECTOR:START] == after[changed+SECTOR:START]
    gen, count, end, _, journal, previous = slot(before, same)
    assert end == len(before)
    assert slot(before, changed)[0] == gen - 1
    gen2, count2, end2, tip, journal2, last = slot(after, changed)
    assert (gen2, end2, tip, journal2) == (gen+1, len(after), height, journal)
    assert count2 == count + len(bodies) + int(kind != 1)
    records = []
    base_height = height - len(bodies)
    parent = bodies[0][4:36]
    for i in range(count2-count):
        start = end
        hdr = after[start:start+HEADER]
        assert hdr[:8] == b"ZKRREC01" and hdr[8] == (kind if i == 0 else 1)
        assert unpack_from("<I", hdr, 12)[0] == 0x38554E52
        assert hdr[16:32] == journal and hdr[136:168] == previous
        assert unpack_from("<QQ", hdr, 32) == (count+i, start)
        h, size = unpack_from("<II", hdr, 64)
        at = start + HEADER
        body = after[at:at+size]
        if hdr[8] == 1:
            index = i - int(kind != 1)
            assert h == base_height + index + 1 and body == bodies[index]
            assert hdr[104:136] == body[4:36] == parent
            assert body[140] == 36  # Regtest Equihash solution length.
            parent = sha256(sha256(body[:177]).digest()).digest()
            assert hdr[72:104] == parent
        else:
            assert h == base_height and hdr[72:104] == parent
            marker = {2: b"ZIGFORK1", 3: b"ZIGAPPD1"}[kind]
            assert len(body) == 24 and body[:8] == marker
            assert unpack_from("<IIQ", body, 8) == (len(bodies), 0, len(after))
        assert hdr[168:200] == digest(b"Bdy", body)
        assert hdr[224:] == digest(b"Hdr", hdr[:224])
        end = ((at + size + SEAL + SECTOR - 1) // SECTOR) * SECTOR
        assert not any(after[at+size:end-SEAL])
        seal = after[end-SEAL:end]
        assert seal[:8] == b"ZKRSEL01"
        assert unpack_from("<QQII", seal, 8) == (count+i, start, end-start, 0)
        previous = digest(b"Sel", seal[:32] + hdr[224:] + hdr[168:200])
        assert previous == seal[32:]
        records.append((start, at+size, end))
    assert end == len(after) and previous == last
    assert after[changed+80:changed+112] == parent
    return changed, records


def write_cuts(before, after, records, exhaustive):
    """Before the decision, no staged block may become visible."""
    if exhaustive:
        cuts = range(len(before), len(after)+1)
    else:
        boundaries = set(range(len(before), len(after)+1, SECTOR))
        for start, body_end, end in records:
            boundaries.update((start+HEADER, body_end, end-SEAL))
        cuts = sorted({n+d for n in boundaries for d in (-1, 0, 1)
                       if len(before) <= n+d <= len(after)})
    for n in cuts:
        yield f"prefix {n}", before + after[len(before):n]
    # The intent must already be durable before any grouped data can be written.
    first = len(before) if len(records) == 1 else records[0][2]
    for pos in range(first, len(after), SECTOR):
        image = bytearray(before + after[len(before):])
        image[pos:pos+SECTOR] = bytes(SECTOR)
        yield f"absent sector {pos}", bytes(image)


def decisions(before, after, offset):
    """Cover 513 possible prefix lengths, deduplicating only byte-identical images."""
    old = before[offset:offset+SECTOR]
    new = after[offset:offset+SECTOR]
    seen = set()
    for n in range(SECTOR+1):
        sector = new[:n] + old[n:]
        if sector in seen:
            continue
        seen.add(sector)
        if sector not in (old, new):
            assert digest(b"Sup", sector[:480]) != sector[480:]
        yield n, after[:offset] + sector + after[offset+SECTOR:]


def damaged(before, after, records):
    """A confirmed record must never be treated as an incomplete write."""
    yield after[:-1], "TruncatedConfirmedLog"
    yield before + after[len(before):] + b"\0", "StaleGeneration"
    yield after + bytes(SECTOR), None  # garbage beyond the confirmed tip
    for start, body_end, end in records:
        points = [(start, "CorruptHeader"), (start+HEADER, "ChecksumMismatch"),
                  (end-1, "CorruptSeal")]
        if body_end < end-SEAL:
            points.append((body_end, "CorruptRecord"))
        for pos, error in points:
            bad = bytearray(after)
            bad[pos] ^= 1
            yield bytes(bad), error


def exercise(binary, root, label, old, new, height, bodies, kind, exhaustive):
    before, old_report = old
    after, new_report = new
    assert old_report != new_report
    offset, records = change(before, after, height, bodies, kind)
    db = root / "interrupted"
    counts = [0, 0, 0]

    def reopen(image, expected, length, context):
        db.write_bytes(image)
        report = invoke(binary, PROFILE, "verify", db)
        assert report == expected, (label, context, report, expected)
        assert db.read_bytes() == image[:length], (label, context, "unexpected file changes")

    for name, image in write_cuts(before, after, records, exhaustive):
        reopen(image, old_report, len(before), name)
        counts[0] += 1
    for n, image in decisions(before, after, offset):
        expected = new if image == after else old
        reopen(image, expected[1], len(expected[0]), f"decision {n}")
        counts[1] += 1
    for image, error in damaged(before, after, records):
        if error is None:
            reopen(image, new_report, len(after), "unconfirmed garbage")
        else:
            db.write_bytes(image)
            invoke(binary, PROFILE, "verify", db, error=error)
            assert db.read_bytes() == image, (label, error, "failure modified the journal")
        counts[2] += 1
    print(f"PASS {label} at {height}, {counts[0]} data cuts, 513 decision boundaries "
          f"({counts[1]} distinct), {counts[2]} damage cases", flush=True)


def run(binary, root, sockets, exhaustive):
    raw = STREAM.read_bytes()
    ends = split(raw)
    assert len(ends) == 34
    bodies = [raw[a+4:b] for a, b in zip(ends, ends[1:])]

    def snapshot(db):
        data = db.read_bytes()
        report = invoke(binary, PROFILE, "verify", db)
        assert db.read_bytes() == data
        return data, report

    prefix = root / "prefix"
    prefix.write_bytes(raw[:ends[24]])
    base = root / "base"
    invoke(binary, PROFILE, "init", base)
    invoke(binary, PROFILE, "load", base, prefix, 1, 24)
    old = snapshot(base)
    one = root / "one"
    one.write_bytes(old[0])
    prefix.write_bytes(raw[:ends[25]])
    invoke(binary, PROFILE, "load", one, prefix)
    exercise(binary, root, "append", old, snapshot(one), 25, bodies[24:25], 1, exhaustive)

    invoke(binary, PROFILE, "load", base, STREAM, 1, 9)
    new = snapshot(base)
    exercise(binary, root, "group", old, new, 33, bodies[24:], 3, exhaustive)
    if not sockets:
        return
    fork = root / "fork"
    fork.write_bytes(old[0])
    invoke(binary, PROFILE, "mine", fork, 5, 771)
    losing = snapshot(fork)
    assert "modern height 29 " in losing[1]
    with serve(binary, base, network=PROFILE) as peer:
        invoke(binary, PROFILE, "sync", fork, peer.peer, 33)
    picked = snapshot(fork)
    assert picked[1].split(" records ")[0] == new[1].split(" records ")[0]
    exercise(binary, root, "replace", losing, picked, 33, bodies[24:], 2, exhaustive)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, default=ROOT / "zig-out/bin/zakura-zig")
    parser.add_argument("--sockets", action="store_true", help="add a loopback branch switch")
    parser.add_argument("--all-cuts", action="store_true", help="test every staged byte prefix")
    args = parser.parse_args()
    if not __debug__:
        parser.error("run without -O so validation checks remain enabled")
    with tempfile.TemporaryDirectory(prefix="zig-recovery-") as work:
        run(args.bin.resolve(strict=True), Path(work), args.sockets, args.all_cuts)


if __name__ == "__main__":
    main()
