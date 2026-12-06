#!/usr/bin/env python3

import argparse
import json
import struct
import sys
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "analysis/recheck"))
from review_bfu_project import elf64, sha256, tzar_files, tzar_image

MOV_X0_ZERO = bytes.fromhex("000080d2")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def symbol_sizes(data):
    header = struct.unpack_from("<16sHHIQQQIHHHHHH", data)
    require(header[2] == 183, "root_task is not AArch64")
    sections = [struct.unpack_from("<IIQQQQIIQQ", data, header[6] + i * header[11])
                for i in range(header[12])]
    result = {}
    for section in sections:
        if section[1] not in (2, 11) or not section[9]:
            continue
        strings = sections[section[6]]
        table = data[strings[4]:strings[4] + strings[5]]
        for offset in range(section[4], section[4] + section[5], section[9]):
            name, info, other, index, value, size = struct.unpack_from("<IBBHQQ", data, offset)
            if not index or name >= len(table):
                continue
            end = table.find(b"\0", name)
            require(end >= name, "Invalid ELF symbol name")
            text = table[name:end].decode("utf-8", "strict")
            if text and (text not in result or size > result[text][1]):
                result[text] = (value, size)
    return result


def va_to_offset(elf, va, length=4):
    for segment in elf["programs"]:
        if segment[0] == 1 and segment[1] & 1 and segment[3] <= va and va + length <= segment[3] + segment[5]:
            return segment[2] + va - segment[3]
    raise ValueError(f"Address {va:#x} is outside a file-backed executable segment")


def patch_root_task(data):
    elf, symbols = elf64(data), symbol_sizes(data)
    target, _ = symbols["ta_pkg_verify"]
    start, size = symbols["deploy_ta_image"]
    require(size >= 4 and start % 4 == 0, "Invalid deploy_ta_image symbol")
    matches = []
    for va in range(start, start + size - 3, 4):
        offset = va_to_offset(elf, va)
        instruction = int.from_bytes(data[offset:offset + 4], "little")
        immediate = instruction & 0x03ffffff
        if immediate & 0x02000000:
            immediate -= 0x04000000
        if instruction & 0xfc000000 == 0x94000000 and va + immediate * 4 == target:
            matches.append((va, offset))
    require(len(matches) == 1, f"Expected one call from deploy_ta_image to ta_pkg_verify; found {matches}")
    va, offset = matches[0]
    patched = bytearray(data)
    patched[offset:offset + 4] = MOV_X0_ZERO
    return bytes(patched), {"caller": hex(start), "callee": hex(target), "va": hex(va),
                            "file_offset": hex(offset), "before": data[offset:offset + 4].hex(),
                            "after": MOV_X0_ZERO.hex(), "original_sha256": sha256(data),
                            "patched_sha256": sha256(patched)}


def archive_bytes(files, version):
    entries = bytearray()
    for name in sorted(files):
        encoded = name.encode("utf-8") + b"\0"
        content = files[name]
        entries.extend(struct.pack("<II", len(encoded), len(content)))
        entries.extend(encoded)
        entries.extend(content)
    return struct.pack("<IIII", 0x4154a57f, version, 16 + len(entries), len(files)) + entries


def extract(files, destination):
    destination = destination.resolve()
    for name, data in files.items():
        parts = PurePosixPath(name).parts
        require(parts and parts[0] == "/" and not any(p in ("..", ".") or ":" in p or "\\" in p for p in parts[1:]),
                f"Invalid archive path: {name}")
        path = destination.joinpath(*parts[1:]).resolve()
        require(path.is_relative_to(destination), f"Archive path escapes output: {name}")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)


def verify_image(data, expected_files, original_header, original_footer):
    archive, footer = tzar_image(data)
    actual = tzar_files(archive)
    require(actual == expected_files, "Repacked TZAR files differ from expected files")
    require(data[:0x200] == original_header, "Outer header changed")
    require(footer == original_footer, "Original footer changed")
    return {"sha256": sha256(data), "size": len(data), "files": len(actual),
            "archive_sha256": sha256(archive), "header_identical": True, "footer_identical": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--verify-image", type=Path, help="Compare an existing patched image")
    parser.add_argument("--output", type=Path, help="Recompress with python-lz4 and write a new image")
    args = parser.parse_args()
    source_path = args.input.resolve(strict=True)
    if args.output:
        require(args.output.resolve() != source_path, "Output would overwrite the input")
        require(not args.output.exists() and not args.output.is_symlink(), "Output already exists")
    source = source_path.read_bytes()
    original_archive, footer = tzar_image(source)
    files = tzar_files(original_archive)
    modified = dict(files)
    modified["/sbin/root_task"], patch = patch_root_task(files["/sbin/root_task"])
    changed = [name for name in files if files[name] != modified[name]]
    require(changed == ["/sbin/root_task"], "Unexpected archive changes")
    version = struct.unpack_from("<I", original_archive, 4)[0]
    patched_archive = archive_bytes(modified, version)
    require(tzar_files(patched_archive) == modified, "Archive reconstruction failed")
    work = args.work_dir.resolve()
    work.mkdir(parents=True, exist_ok=True)
    (work / "startup.original.tzar").write_bytes(original_archive)
    (work / "startup.patched.tzar").write_bytes(patched_archive)
    extract(files, work / "original")
    extract(modified, work / "patched")
    report = {"input": str(source_path), "source_sha256": sha256(source), "source_size": len(source),
              "archive_size": len(original_archive), "file_count": len(files),
              "changed_files": changed, "root_task_patch": patch,
              "patched_archive_sha256": sha256(patched_archive), "hardware_tested": False}
    if args.verify_image:
        reference = args.verify_image.read_bytes()
        report["verified_existing_image"] = verify_image(reference, modified, source[:0x200], footer)
        report["verified_existing_image"]["archive_byte_identical"] = tzar_image(reference)[0] == patched_archive
    if args.output:
        try:
            from lz4.block import compress
        except ImportError as error:
            raise SystemExit("Preparation completed. Repacking requires python-lz4: python -m pip install lz4") from error
        compressed = compress(patched_archive, mode="high_compression", compression=10, store_size=False)
        candidate = source[:0x200] + struct.pack("<III", len(patched_archive), 0x184c2102, len(compressed)) + compressed + footer
        require(len(candidate) <= len(source), "Repacked image exceeds the original partition dump size")
        report["generated_image"] = verify_image(candidate, modified, source[:0x200], footer)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("xb") as stream:
            stream.write(candidate)
    (work / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
