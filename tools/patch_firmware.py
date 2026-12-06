#!/usr/bin/env python3

import argparse
import ctypes
import ctypes.util
import hashlib
import json
import os
import re
import struct
import sys
from pathlib import Path

MOV_X0_ZERO = bytes.fromhex("000080d2")
LZ4_MAGIC = 0x184C2102
MAX_ARCHIVE = 128 * 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def sx(value, bits):
    return (value ^ (1 << (bits - 1))) - (1 << (bits - 1))


def u32(data, offset):
    return struct.unpack_from("<I", data, offset)[0]


def c_string(data, offset):
    require(0 <= offset < len(data), "String offset outside table")
    end = data.find(b"\0", offset)
    require(end >= offset, "Unterminated string")
    return data[offset:end].decode("utf-8", "strict")


class Elf64:
    def __init__(self, data):
        require(len(data) >= 64, "Truncated ELF header")
        h = struct.unpack_from("<16sHHIQQQIHHHHHH", data)
        require(h[0][:7] == b"\x7fELF\x02\x01\x01" and h[2] == 183,
                "Expected a little-endian AArch64 ELF")
        require(h[9] == 56 and h[11] == 64 and 0 < h[10] < 1024 and 0 < h[12] < 65535,
                "Unsupported ELF table layout")
        require(h[5] + h[9] * h[10] <= len(data) and h[6] + h[11] * h[12] <= len(data),
                "Truncated ELF tables")
        self.programs = [struct.unpack_from("<IIQQQQQQ", data, h[5] + i * h[9]) for i in range(h[10])]
        sections = [struct.unpack_from("<IIQQQQIIQQ", data, h[6] + i * h[11]) for i in range(h[12])]
        extent = max([64, h[5] + h[9] * h[10], h[6] + h[11] * h[12]]
                     + [p[2] + p[5] for p in self.programs]
                     + [s[4] + s[5] for s in sections if s[1] != 8])
        require(extent <= len(data), "ELF extends beyond input")
        self.data = bytes(data[:extent])
        require(h[13] < len(sections), "Invalid ELF section-name table")
        names_section = sections[h[13]]
        names = self.data[names_section[4]:names_section[4] + names_section[5]]
        self.sections = {c_string(names, s[0]): s for s in sections}
        self.symbols = {}
        for section in sections:
            if section[1] not in (2, 11):
                continue
            require(section[9] == 24 and section[5] % 24 == 0 and section[6] < len(sections),
                    "Invalid ELF symbol table")
            strings = sections[section[6]]
            table = self.data[strings[4]:strings[4] + strings[5]]
            for offset in range(section[4], section[4] + section[5], 24):
                name, info, other, index, value, size = struct.unpack_from("<IBBHQQ", self.data, offset)
                if not index or not name:
                    continue
                text = c_string(table, name)
                if text and (text not in self.symbols or size > self.symbols[text][1]):
                    self.symbols[text] = (value, size)

    def va_offset(self, va, length=4, executable=False):
        matches = [p[2] + va - p[3] for p in self.programs
                   if p[0] == 1 and (not executable or p[1] & 1)
                   and p[3] <= va and va + length <= p[3] + p[5]]
        require(len(set(matches)) == 1, f"Unmapped or ambiguous ELF address {va:#x}")
        return matches[0]

    def offset_va(self, offset, length=1):
        matches = [p[3] + offset - p[2] for p in self.programs
                   if p[0] == 1 and p[2] <= offset and offset + length <= p[2] + p[5]]
        require(len(set(matches)) == 1, f"Unmapped or ambiguous ELF offset {offset:#x}")
        return matches[0]

    def word(self, va):
        return u32(self.data, self.va_offset(va, 4, True))

    def text_range(self):
        section = self.sections.get(".text")
        require(section is not None and section[2] & 4 and section[3] % 4 == 0,
                "Missing AArch64 .text section")
        return section[3], section[3] + section[5]

    def string_addresses(self, text):
        needle = text.encode("ascii")
        result, offset = [], 0
        while True:
            offset = self.data.find(needle, offset)
            if offset < 0:
                return result
            try:
                result.append(self.offset_va(offset, len(needle)))
            except ValueError:
                pass
            offset += len(needle)

    def address_references(self, targets):
        """Find short AArch64 ADRP/ADD sequences forming a target address."""
        targets, state, result = set(targets), {}, []
        start, end = self.text_range()
        for va in range(start, end - 3, 4):
            word = self.word(va)
            rd = word & 31
            if word & 0x9F000000 == 0x90000000:
                immediate = ((word >> 5) & 0x7FFFF) << 2 | ((word >> 29) & 3)
                state[rd] = ((va & ~0xFFF) + (sx(immediate, 21) << 12), va)
            elif word & 0xFF800000 == 0x91000000:
                source = state.get((word >> 5) & 31)
                if source and va - source[1] <= 32:
                    value = source[0] + (((word >> 10) & 0xFFF) << (12 * ((word >> 22) & 1)))
                    state[rd] = (value, source[1])
                    if value in targets:
                        result.append((va, value))
        return result


def bl_target(word, va):
    return va + sx(word & 0x03FFFFFF, 26) * 4 if word & 0xFC000000 == 0x94000000 else None


def patch_userboot(data):
    elf = Elf64(data)
    anchors = elf.string_addresses("failed to init checksum context")
    require(len(anchors) == 1, f"Expected one checksum-context string; found {len(anchors)}")
    refs = elf.address_references(anchors)
    hash_refs = [va for va, _ in elf.address_references(elf.string_addresses("hash mismatch"))]
    start, _ = elf.text_range()
    candidates = {}
    for ref, _ in refs:
        for va in range(max(start, ref - 0x100), ref - 11, 4):
            word = elf.word(va)
            target = bl_target(word, va)
            if target is None and word != 0xD2800000:
                continue
            # MOV Wd,W0 followed by CBNZ W0 is the return-status gate.
            if elf.word(va + 4) & 0xFFFFFFE0 != 0x2A0003E0 or elf.word(va + 8) & 0xFF00001F != 0x35000000:
                continue
            subsequent = [p for p in range(va + 12, ref, 4) if bl_target(elf.word(p), p) is not None]
            if len(subsequent) != 1:
                continue
            if target is not None:
                # The actual callee must contain the hash-mismatch error path.
                try:
                    end = next(p for p in range(target, target + 0x200, 4) if elf.word(p) == 0xD65F03C0)
                except (StopIteration, ValueError):
                    continue
                if not any(target <= p < end for p in hash_refs):
                    continue
            candidates[va] = target
    require(len(candidates) == 1, f"Expected one verified checksum call; found {list(map(hex, candidates))}")
    va, target = next(iter(candidates.items()))
    offset = elf.va_offset(va, 4, True)
    result = bytearray(data)
    before = bytes(result[offset:offset + 4])
    result[offset:offset + 4] = MOV_X0_ZERO
    return bytes(result), {"status": "already_patched" if before == MOV_X0_ZERO else "patched",
                           "va": hex(va), "elf_file_offset": hex(offset),
                           "callee": hex(target) if target is not None else None,
                           "before": before.hex(), "after": MOV_X0_ZERO.hex()}


def patch_tee(data):
    found, errors, offset = [], [], 0
    while True:
        offset = data.find(b"\x7fELF\x02\x01\x01", offset)
        if offset < 0:
            break
        try:
            elf = Elf64(data[offset:])
            if elf.string_addresses("failed to init checksum context"):
                patched, detail = patch_userboot(elf.data)
                found.append((offset, elf.data, patched, detail))
        except (ValueError, struct.error, UnicodeError) as error:
            errors.append(f"{offset:#x}: {error}")
        offset += 7
    require(len(found) == 1, f"Expected one userboot ELF; found {len(found)}. {'; '.join(errors)}")
    offset, original, patched, detail = found[0]
    result = data[:offset] + patched + data[offset + len(original):]
    absolute = offset + int(detail["elf_file_offset"], 16)
    require(len(result) == len(data) and result[:absolute] == data[:absolute]
            and result[absolute + 4:] == data[absolute + 4:], "TEE changed outside its patch")
    detail.update(elf_container_offset=hex(offset), container_file_offset=hex(absolute),
                  original_elf_sha256=sha256(original), patched_elf_sha256=sha256(patched))
    return result, detail


def lz4_decompress(src, expected):
    require(0 <= expected <= MAX_ARCHIVE, "Invalid LZ4 output size")
    out, pos = bytearray(), 0

    def length(value):
        nonlocal pos
        if value == 15:
            while True:
                require(pos < len(src), "Truncated LZ4 length")
                extra = src[pos]
                pos += 1
                value += extra
                if extra != 255:
                    break
        return value

    while pos < len(src):
        token = src[pos]
        pos += 1
        count = length(token >> 4)
        require(pos + count <= len(src) and len(out) + count <= expected, "LZ4 literals exceed bounds")
        out.extend(src[pos:pos + count])
        pos += count
        if pos == len(src):
            break
        require(pos + 2 <= len(src), "Truncated LZ4 offset")
        distance = int.from_bytes(src[pos:pos + 2], "little")
        pos += 2
        count = length(token & 15) + 4
        require(0 < distance <= len(out) and len(out) + count <= expected, "Invalid LZ4 match")
        pattern = bytes(out[-distance:])
        out.extend((pattern * ((count + distance - 1) // distance))[:count])
    require(len(out) == expected, f"LZ4 output size differs: {len(out):#x} != {expected:#x}")
    return bytes(out)


def lz4_compress(data, level=12, library=None):
    require(len(data) <= MAX_ARCHIVE, "LZ4 input too large")
    if library is None:
        try:
            import lz4.block
        except ImportError:
            pass
        else:
            return lz4.block.compress(data, mode="high_compression", compression=level,
                                      store_size=False), "python-lz4"
    name = library or os.environ.get("LZ4_LIBRARY") or ctypes.util.find_library("lz4")
    require(name is not None, "Install python-lz4 (python3 -m pip install lz4), or provide --lz4-library")
    cookie = None
    if os.name == "nt" and Path(name).is_absolute():
        cookie = os.add_dll_directory(str(Path(name).parent))
    try:
        lib = ctypes.CDLL(str(name))
        lib.LZ4_compressBound.argtypes = [ctypes.c_int]
        lib.LZ4_compressBound.restype = ctypes.c_int
        lib.LZ4_compress_HC.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int,
                                       ctypes.c_int, ctypes.c_int]
        lib.LZ4_compress_HC.restype = ctypes.c_int
        capacity = lib.LZ4_compressBound(len(data))
        require(capacity > 0, "LZ4_compressBound failed")
        source, target = ctypes.create_string_buffer(data), ctypes.create_string_buffer(capacity)
        size = lib.LZ4_compress_HC(source, target, len(data), capacity, level)
        require(0 < size <= capacity, "LZ4_compress_HC failed")
        return target.raw[:size], "liblz4"
    finally:
        if cookie is not None:
            cookie.close()


def tzar_container(data):
    require(len(data) >= 0x20C and u32(data, 0) == 0x58881688
            and data[8:40].split(b"\0", 1)[0] == b"tzar", "Not a MediaTek TZAR image")
    size, magic, compressed = struct.unpack_from("<III", data, 0x200)
    require(magic == LZ4_MAGIC and 0 < size <= MAX_ARCHIVE, "Invalid TZAR LZ4 header")
    end = 0x20C + compressed
    require(end <= len(data), f"Truncated TZAR: compressed block ends at {end:#x}, "
                              f"input ends at {len(data):#x}; missing {end - len(data)} bytes")
    archive = lz4_decompress(data[0x20C:end], size)
    return archive, data[end:], compressed


def tzar_entries(data):
    require(len(data) >= 16, "Truncated startup.tzar")
    magic, version, declared, count = struct.unpack_from("<IIII", data)
    require(magic == 0x4154A57F and declared == len(data) and count <= 10000,
            "Invalid startup.tzar header")
    entries, pos = {}, 16
    for _ in range(count):
        require(pos + 8 <= len(data), "Truncated TZAR entry")
        namesize, size = struct.unpack_from("<II", data, pos)
        pos += 8
        require(namesize > 1 and pos + namesize + size <= len(data), "TZAR entry exceeds archive")
        raw_name = data[pos:pos + namesize]
        require(raw_name[-1] == 0 and b"\0" not in raw_name[:-1], "Invalid TZAR filename")
        name = raw_name[:-1].decode("utf-8", "strict")
        require(name not in entries, "Duplicate TZAR filename")
        pos += namesize
        entries[name] = (pos, size)
        pos += size
    require(pos == len(data), "Trailing startup.tzar data")
    return entries


def patch_root_task(data):
    elf = Elf64(data)
    require("deploy_ta_image" in elf.symbols and "ta_pkg_verify" in elf.symbols,
            "root_task has no required symbols")
    start, size = elf.symbols["deploy_ta_image"]
    target, _ = elf.symbols["ta_pkg_verify"]
    require(start % 4 == 0 and 4 <= size <= 0x100000, "Invalid deploy_ta_image symbol")
    elf.va_offset(target, 4, True)
    matches = [va for va in range(start, start + size - 3, 4) if bl_target(elf.word(va), va) == target]
    require(len(matches) == 1, f"Expected one deploy_ta_image -> ta_pkg_verify call; found {list(map(hex, matches))}")
    va = matches[0]
    offset = elf.va_offset(va, 4, True)
    result = bytearray(data)
    before = bytes(result[offset:offset + 4])
    result[offset:offset + 4] = MOV_X0_ZERO
    return bytes(result), {"caller": hex(start), "callee": hex(target), "va": hex(va),
                           "elf_file_offset": hex(offset), "before": before.hex(),
                           "after": MOV_X0_ZERO.hex(), "source_sha256": sha256(data),
                           "output_sha256": sha256(result)}


def patch_tzar(data, library=None):
    archive, footer, original_compressed_size = tzar_container(data)
    entries = tzar_entries(archive)
    require("/sbin/root_task" in entries, "TZAR has no /sbin/root_task")
    offset, size = entries["/sbin/root_task"]
    root = archive[offset:offset + size]
    patched_root, detail = patch_root_task(root)
    patched_archive = archive[:offset] + patched_root + archive[offset + size:]
    patch_offset = offset + int(detail["elf_file_offset"], 16)
    require(patched_archive[:patch_offset] == archive[:patch_offset]
            and patched_archive[patch_offset + 4:] == archive[patch_offset + 4:],
            "Archive changed outside the root_task instruction")
    compressed, backend = lz4_compress(patched_archive, library=library)
    require(lz4_decompress(compressed, len(archive)) == patched_archive, "LZ4 round-trip failed")
    require(len(compressed) <= original_compressed_size,
            f"Compressed TZAR grew by {len(compressed) - original_compressed_size} bytes; output not written")
    result = data[:0x200] + struct.pack("<III", len(archive), LZ4_MAGIC, len(compressed)) + compressed + footer
    verified, verified_footer, _ = tzar_container(result)
    require(verified == patched_archive and verified_footer == footer and len(result) <= len(data),
            "TZAR container verification failed")
    require(tzar_entries(verified) == entries, "TZAR entry layout changed")
    return result, {"root_task": detail, "root_task_archive_offset": hex(offset),
                    "archive_patch_offset": hex(patch_offset), "files": len(entries),
                    "archive_size": len(archive), "original_compressed_size": original_compressed_size,
                    "patched_compressed_size": len(compressed), "compressor": backend,
                    "archive_sha256": sha256(archive), "patched_archive_sha256": sha256(patched_archive),
                    "header_identical": True, "footer_identical": True, "archive_layout_identical": True,
                    "changed_files": ["/sbin/root_task"]}


def save_result(source, destination, kind, library=None):
    source, destination = Path(source).resolve(strict=True), Path(destination).resolve()
    require(source != destination, "Input and output must be different files")
    data = source.read_bytes()
    if kind == "lk":
        directory = str(Path(__file__).resolve().parent)
        if directory not in sys.path:
            sys.path.insert(0, directory)
        from patch_lk import patch_lk
        result, detail = patch_lk(data)
    elif kind == "tee":
        result, detail = patch_tee(data)
    elif kind == "tzar":
        result, detail = patch_tzar(data, library)
    else:
        raise ValueError(f"Unknown firmware kind: {kind}")
    if destination.exists():
        require(destination.read_bytes() == result, f"Output exists with different contents: {destination}")
    else:
        destination.parent.mkdir(parents=True, exist_ok=True)
        with destination.open("xb") as stream:
            stream.write(result)
    return {"kind": kind, "input": str(source), "output": str(destination),
            "builds": sorted({m.decode() for m in re.findall(rb"A226B[A-Z0-9]{5,16}", data)}),
            "source_size": len(data), "output_size": len(result),
            "source_sha256": sha256(data), "output_sha256": sha256(result),
            "patch": detail, "hardware_tested": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("kind", choices=("lk", "tee", "tzar"))
    parser.add_argument("input", type=Path)
    parser.add_argument("output", nargs="?", type=Path)
    parser.add_argument("--lz4-library", help="Path to a liblz4 shared library")
    parser.add_argument("--report", type=Path, help="Also save the verification report as JSON")
    args = parser.parse_args()
    output = args.output or Path(str(args.input) + ".patched")
    try:
        report = save_result(args.input, output, args.kind, args.lz4_library)
    except (ValueError, RuntimeError, OSError, struct.error, KeyError) as error:
        parser.exit(1, f"error: {error}\n")
    text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(text, encoding="utf-8")
    print(text, end="")


if __name__ == "__main__":
    main()
