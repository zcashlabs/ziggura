![ziggura by Zcash Labs](./banner.png)

# ziggura [![GitHub Actions][gha-badge]][gha] [![X][x-badge]][x]

[gha]: https://github.com/zcashlabs/ziggura/actions/workflows/ci.yml
[gha-badge]: https://github.com/zcashlabs/ziggura/actions/workflows/ci.yml/badge.svg?branch=main&event=push
[x]: https://x.com/zcashlabs
[x-badge]: https://img.shields.io/twitter/follow/zcashlabs

A clean-room [Zcash](https://z.cash) full node written in Zig, built by [Zcash Labs](https://zcashlabs.com).

## Build

Requires Zig 0.15.2 (`tools/zig`). Safety checks stay enabled (`Debug` or `ReleaseSafe`).

```console
tools/zig build -Doptimize=ReleaseSafe
```

The build also installs `ziggura-lab`, which runs the deterministic simulators and property models. The node binary does not contain them.

Run style, unit, property, and audit checks:

```console
tools/zig build check -Doptimize=ReleaseSafe
```

## Usage

```console
# Create a journal and load a framed block archive
./zig-out/bin/ziggura init mainnet chain.log
./zig-out/bin/ziggura --fast-sync load mainnet chain.log blocks.bin 1 160

# Sync from a peer over legacy TCP or authenticated QUIC (p2p-v2/5)
./zig-out/bin/ziggura --fast-sync sync mainnet chain.log 127.0.0.1:8233
./zig-out/bin/ziggura --fast-sync quic mainnet chain.log 127.0.0.1:8234 <NODE_ID>

# Validate a Mainnet archive stream directly from genesis
./zig-out/bin/ziggura history <HEIGHT> <TIP_HASH> blocks.bin
```

Pass `--workers N` (`1..32`) to set verification concurrency. Pass `--fast-sync` to skip proofs, signatures, and scripts below pinned Mainnet checkpoints while verifying headers, Merkle roots, UTXOs, balances, and note commitment trees. Run `./zig-out/bin/ziggura --help` for all commands.

## Status

Experimental research node. Do not use for funds.
