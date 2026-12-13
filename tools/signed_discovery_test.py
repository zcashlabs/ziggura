#!/usr/bin/env python3
"""Exercise private signed discovery, relay and sync through real UDP sessions."""

import argparse
from pathlib import Path
import tempfile
import time

from daemon_test import LIMIT, run, serve
from relay_test import v7_spend, wait_pool


def discovery(api, inbound, expected, known=1, imported=0):
    end = time.monotonic() + LIMIT
    while time.monotonic() < end:
        peers = api.call("getpeerinfo")
        for peer in peers:
            if peer["addr"] != f"127.0.0.1:{expected.udp}" or peer["inbound"] != inbound:
                continue
            d = peer.get("discovery")
            if (d and d["hello_verified"] and d["peers_received"] and d["services_received"]
                    and d["known_peers"] >= known and d["records_imported"] >= imported):
                assert d["remote_sequence"] > 0
                return d
        time.sleep(0.025)
    raise TimeoutError(f"signed discovery did not complete on {api.udp}: {peers}")


def only_pinned(api, hub):
    peers = api.call("getpeerinfo")
    assert len(peers) == 1, peers
    assert peers[0]["addr"] == f"127.0.0.1:{hub.udp}", peers


def follow(binary, path, hub, enabled=True):
    seed = f"{hub.node_id}@{hub.udp}"
    return serve(binary, path, network="modern", seeds=[seed], discover=enabled)


def exercise(binary, root):
    a, b, c, d = [root / name for name in ("source", "first", "second", "legacy")]
    for path in [a, b, c, d]:
        run(binary, "init", path, network="modern")

    with serve(binary, a, network="modern", discover=True) as hub:
        mined = hub.call("generate", 100)
        t = hub.call("getblock", mined[0], 1)["tx"][0]
        value = hub.call("getrawtransaction", t, 1)["vout"][0]["valueZat"]
        with follow(binary, b, hub) as first:
            first.wait_tip(mined[-1])
            local = discovery(hub, True, first)
            remote = discovery(first, False, hub)
            identity = first.node_id
            print("PASS signed node records and live services in both directions", flush=True)

            with follow(binary, c, hub) as second:
                second.wait_tip(mined[-1])
                discovery(hub, True, second, known=2)
                learned = discovery(second, False, hub, known=2, imported=1)
                assert learned["remote_sequence"] == remote["remote_sequence"]
                only_pinned(second, hub)
                print("PASS third-party record stored without an unsolicited dial", flush=True)

                raw = v7_spend(t, value - 100_000, 100_000)
                txid = second.call("sendrawtransaction", raw)
                wait_pool(hub, [txid])
                wait_pool(first, [txid])
                block = hub.call("generate", 1)[0]
                for peer in (first, second):
                    peer.wait_tip(block)
                    wait_pool(peer, [])
                    assert peer.call("getrawtransaction", txid) == raw
                    only_pinned(peer, hub)
                print("PASS NU8 relay across the hub and concurrent block sync", flush=True)

        with follow(binary, b, hub) as restarted:
            assert restarted.node_id == identity
            restarted.wait_tip(block)
            current = discovery(hub, True, restarted)
            assert current["remote_sequence"] > local["remote_sequence"]
            print("PASS stable identity and increasing sequence after restart", flush=True)

        with follow(binary, d, hub, enabled=False) as plain:
            plain.wait_tip(block)
            only_pinned(plain, hub)
            assert "discovery" not in plain.call("getpeerinfo")[0]
            print("PASS capability downgrade preserves sync without discovery", flush=True)

    states = [run(binary, "fingerprint", path, network="modern") for path in [a, b, c, d]]
    assert len(set(states)) == 1, states
    print("PASS four independent journals", states[0].strip(), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, default=Path("zig-out/bin/zakura-zig"))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="zig-discovery-") as directory:
        exercise(args.bin.resolve(), Path(directory))


if __name__ == "__main__":
    main()
