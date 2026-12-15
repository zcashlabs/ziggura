#!/usr/bin/env python3
"""End-to-end public Testnet mining test (daemon RPC + live Equihash miner + local mine)."""
import argparse
from pathlib import Path
import subprocess
import tempfile

from tools.support.node import run, serve

TESTNET_ADDR = "t2UNzUUx8mWBCRYPRezvA363EYXyEpHokyi"
MAINNET_ADDR = "t3Vz22vK5z2LcKEdg16Yv4FFneEL1zg9ojd"


def exercise(binary: Path, root: Path) -> None:
    chain_rpc = root / "testnet-rpc"
    chain_local = root / "testnet-local"
    run(binary, "init", chain_rpc, network="testnet")
    run(binary, "init", chain_local, network="testnet")

    # 1. Fail-closed: daemon without --miner-address rejects getblocktemplate cleanly.
    with serve(binary, chain_rpc, network="testnet") as node:
        info = node.call("getmininginfo")
        assert info["chain"] == "test" and info["blocks"] == 0, info
        err = node.post("getblocktemplate", [{}], expected=200)
        assert err["error"]["code"] == -20, err
        assert "MiningAddressRequired" in err["error"]["message"], err
    print("PASS Testnet getmininginfo + fail-closed getblocktemplate without payout", flush=True)

    # 2. Fail-closed: cross-network Mainnet address on Testnet rejected at startup.
    bad = subprocess.run(
        [binary, "daemon", "testnet", chain_rpc, "0", "0", "0", "0",
         "--miner-address", MAINNET_ADDR],
        capture_output=True, text=True, timeout=15,
    )
    assert bad.returncode != 0, "expected cross-network miner address to fail"
    print("PASS cross-network Mainnet address rejected on Testnet daemon", flush=True)

    # 3. Live daemon RPC -> `ziggura miner` Equihash(200,9) -> `submitblock` -> height 1.
    with serve(
        binary,
        chain_rpc,
        network="testnet",
        extra_args=("--miner-address", TESTNET_ADDR),
    ) as node:
        tmpl = node.call("getblocktemplate", {})
        assert tmpl["height"] == 1, tmpl
        assert tmpl["bits"] == "2007ffff", tmpl
        assert "coinbasetxn" in tmpl and tmpl["coinbasetxn"]["data"], tmpl

        miner = subprocess.run(
            [binary, "--workers", "4", "miner", str(node.port), str(node.path), "1", "32"],
            capture_output=True, text=True, timeout=60,
        )
        if miner.returncode != 0:
            raise RuntimeError(f"miner failed ({miner.returncode}): {miner.stderr}\n{miner.stdout}")
        assert "mined height 1 " in miner.stdout, miner.stdout

        state = node.call("getblockchaininfo")
        assert state["blocks"] == 1, state
        assert state["bestblockhash"] in miner.stdout, (state, miner.stdout)
        info = node.call("getmininginfo")
        assert info["chain"] == "test" and info["blocks"] == 1, info
    print("PASS live Testnet daemon + ziggura miner Equihash(200,9) -> height 1", flush=True)

    # 4. Local-log `ziggura mine testnet` -> Equihash(200,9) -> verified height 1.
    out = run(
        binary, "mine", chain_local,
        "--miner-address", TESTNET_ADDR, "1", "128",
        network="testnet",
    )
    assert "mined 1 " in out, out
    status = run(binary, "status", chain_local, network="testnet")
    assert "height 1 " in status, status
    print("PASS local-log ziggura mine testnet -> verified height 1", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, default=Path("zig-out/bin/ziggura"))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="zig-testnet-mine-") as work:
        exercise(args.bin.resolve(strict=True), Path(work))


if __name__ == "__main__":
    main()
