#!/usr/bin/env python3

from pathlib import Path
import hashlib
import struct

ROOT = Path(__file__).resolve().parents[1]
raw = (ROOT / "brom_MT6833_989 (4).bin").read_bytes()
assert len(raw) == 0x20000
assert hashlib.sha256(raw).hexdigest() == "855c4f0599f8a52c54549b4a16408448ddd32cfe79404f5cc7f2d86aa357d59c"
ident = b"\x7fELF\x01\x01\x01" + bytes(9)
header = struct.pack("<16sHHIIIIIHHHHHH", ident, 2, 40, 1, 0, 52, 0, 0x05000000, 52, 32, 2, 0, 0, 0)
rom = struct.pack("<IIIIIIII", 1, 0x1000, 0, 0, len(raw), len(raw), 5, 0x1000)
sram = struct.pack("<IIIIIIII", 1, 0, 0x100000, 0x100000, 0, 0x20000, 6, 0x1000)
out = ROOT / "analysis" / "mt6833_brom_arm.elf"
out.parent.mkdir(exist_ok=True)
out.write_bytes((header + rom + sram).ljust(0x1000, b"\0") + raw)
assert out.read_bytes()[0x1000:] == raw
print(out)
