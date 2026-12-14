"""Repository paths, independent of the process working directory."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / ".lab"
BINARY = ROOT / "zig-out/bin/zakura-zig"
