"""Read length-prefixed archives and invoke the archive CLI."""
import struct
import subprocess


CHECKPOINT = "0000009761546757b8cfb247829029e4fced863b39d54208a7f4238f23508192"


def split(raw):
    offset = 0
    ends = [0]
    while offset < len(raw):
        length, = struct.unpack_from("<I", raw, offset)
        assert 0 < length <= 2_000_000
        offset += length + 4
        assert offset <= len(raw)
        ends.append(offset)
    assert offset == len(raw)
    return ends


def invoke(binary, profile, cmd, path, *args, error=None):
    child = subprocess.run([binary, cmd, profile, path, *map(str, args)],
                           capture_output=True, text=True, timeout=90)
    if error is not None:
        assert child.returncode == 1 and error in child.stderr, (cmd, error, child)
        return child.stderr
    if child.returncode:
        raise RuntimeError(cmd, child.returncode, child.stderr)
    return child.stdout
