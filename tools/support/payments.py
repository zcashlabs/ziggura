"""Load signed payments and check delivery on both nodes."""
import collections
import json
import shutil
import time


def wait_for(api, name, expected, timeout=30):
    deadline = time.monotonic() + timeout
    while True:
        actual = api.call(name)
        if isinstance(expected, set):
            actual = set(actual)
        if actual == expected:
            return
        if time.monotonic() >= deadline:
            if isinstance(expected, set):
                raise TimeoutError(name, len(actual), len(expected), sorted(expected - actual)[:8])
            raise TimeoutError(name, actual, expected)
        time.sleep(0.1)


def recording(base, home, per_kind):
    source = base / "prefix-1800"
    hashes = json.loads((source / "chain.json").read_text())["hashes"]
    assert len(hashes) == 1800
    proofs = base / "payment-proof-set"
    assert json.loads((proofs / "generation.json").read_text())["source"] == hashes[-1]
    disk = source / "disk"
    if disk.is_symlink() or any(p.is_symlink() for p in disk.rglob("*")):
        raise ValueError("unexpected symlink in recording")
    if not (disk / "state/v35/regtest").is_dir():
        raise ValueError("expected private Regtest state")
    shutil.copytree(disk, home / "db")
    txs = collections.defaultdict(list)
    with (proofs / "proved.txt").open() as lines:
        for i, line in enumerate(lines):
            index, kind, txid, wire = line.split()
            assert int(index) == i and kind in ("T", "I") and len(txid) == 64
            assert wire.startswith("07000080")
            if len(txs[kind]) < 2 * per_kind:
                txs[kind].append((txid, wire))
            if len(txs["T"]) == len(txs["I"]) == 2 * per_kind:
                break
    assert len(txs["T"]) == len(txs["I"]) == 2 * per_kind
    return hashes[-1], [item for pair in zip(txs["T"], txs["I"]) for item in pair]


def relay(source, target, transactions, known, label):
    for txid, wire in transactions:
        assert source.call("sendrawtransaction", wire) == txid
        known.add(txid)
    wait_for(source, "getrawmempool", known)
    print(label, "submitted", len(known), flush=True)
    try:
        wait_for(target, "getrawmempool", known)
    except TimeoutError:
        for api in (source, target):
            print(type(api).__name__, "peers", str(api.call("getpeerinfo"))[:640], flush=True)
        raise
    for txid, wire in transactions:
        assert target.call("getrawtransaction", txid, 0) == wire
    print("PASS", label, len(transactions), "signed transactions, raw bytes matched", flush=True)
