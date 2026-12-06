#!/usr/bin/env python3

import argparse
import hashlib
import json
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXPECTED_SHA256 = "b0def24e3530037b583f4df59709ef5247b85d0060260ce5beb324e6e00e2b4e"


def u32(data, offset):
    return struct.unpack_from("<I", data, offset)[0]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("image", type=Path)
    args = parser.parse_args()
    source = args.image.resolve(strict=True)
    container = source.read_bytes()
    assert hashlib.sha256(container).hexdigest() == EXPECTED_SHA256, "Unexpected LK build"
    assert u32(container, 0) == 0x58881688
    assert u32(container, 0x30) == 0x58891689
    size, offset = u32(container, 4), u32(container, 0x34)
    payload = container[offset:offset + size]
    assert len(payload) == size
    assert u32(payload, 0) == 0xEA000007   # B reset, at payload+0x24
    assert u32(payload, 0x48) == 0xE59F1024  # LDR R1, [PC,#0x24]
    base = u32(payload, 0x74)
    relocated_entry = u32(payload, 0x7C)
    bss_start, bss_end = u32(payload, 0x12C), u32(payload, 0x130)
    assert (offset, size, base) == (0x200, 0x16E1BC, 0x48200000)
    assert relocated_entry == base + 0x80
    assert bss_start == base + len(payload) < bss_end

    ident = b"\x7fELF\x01\x01\x01" + bytes(9)
    ehdr = struct.pack("<16sHHIIIIIHHHHHH", ident, 2, 40, 1, base, 52, 0,
                       0x05000000, 52, 32, 1, 0, 0, 0)
    phdr = struct.pack("<IIIIIIII", 1, 0x1000, base, base, len(payload),
                       bss_end - base, 7, 0x1000)
    output = ROOT / "analysis" / "bfu_review"
    output.mkdir(parents=True, exist_ok=True)
    elf_path = output / "lk.original.elf"
    raw_path = output / "lk.payload.bin"
    elf_path.write_bytes((ehdr + phdr).ljust(0x1000, b"\0") + payload)
    raw_path.write_bytes(payload)
    assert elf_path.read_bytes()[0x1000:] == payload
    report = {
        "source": str(source), "source_sha256": EXPECTED_SHA256,
        "payload_sha256": hashlib.sha256(payload).hexdigest(),
        "container_header_size": hex(offset), "payload_size": hex(size),
        "header_load_address": hex(u32(container, 0x28)),
        "linked_base": hex(base), "entry": hex(base),
        "reset_handler": hex(base + 0x24), "relocated_entry": hex(relocated_entry),
        "bss_start": hex(bss_start), "bss_end": hex(bss_end),
        "original_file_offset_to_va": "0x48200000 + file_offset - 0x200",
        "elf": str(elf_path), "raw_payload": str(raw_path),
        "source_binary_modified": False
    }
    (output / "lk_load_map.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
