"""Known Mainnet prefix and checks shared by historical replay tests."""
import subprocess

from tools.fixtures.pack_prefix import ANCHORS


HEIGHT = 1200
TIMEOUT = 240
STATE = "17d01ea123d6bf885a8bba881a318e47057d673c86551f149501ad303609da10"
INPUT_HASH = "0b17d624386922cbb58c8375e46229c70c4a89efbec37e07016243ec50dae210"


def run(binary, workers, cmd, path, *args):
    word = [binary, "--workers", str(workers), cmd, "mainnet", path, *map(str, args)]
    result = subprocess.run(word, capture_output=True, timeout=TIMEOUT, text=True)
    if result.returncode or result.stderr:
        raise RuntimeError(word, result.returncode, result.stderr[-2048:])
    return result.stdout


def check_state(output, stats):
    assert f"height {HEIGHT} hash {ANCHORS[HEIGHT]} " in output
    assert f"state {STATE}\n" in output
    assert f"Coins {stats['utxos']} PQ 0 total {stats['transparent']} zatoshis" in output
    assert f"Notes Sprout {2 * stats['joinsplits']} " in output
    assert f"Nullifiers 0 Sprout {2 * stats['joinsplits']} " in output
    assert f"Checked {HEIGHT + 1} blocks," in output
