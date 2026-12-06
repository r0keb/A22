#!/usr/bin/env python3

import argparse
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))
from _lk_search import ANCHORS, PATCH_ORDER, RawPatchfinder32, StepDirection, prepare

MOV_R0_ZERO = bytes.fromhex("4ff00000")
RETURN_ZERO = bytes.fromhex("00207047")
CALL_PATCHES = {"lk_oem_img_auth_patch", "lk_avb_slot_verify_patch",
                "lk_avb_safe_memcmp_patch", "lk_avb_slot_verify_2_patch",
                "lk_load_and_verify_vbmeta_patch"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def sx(value, bits):
    return (value ^ (1 << (bits - 1))) - (1 << (bits - 1))


def u16(data, at):
    return struct.unpack_from("<H", data, at)[0]


def u32(data, at):
    return struct.unpack_from("<I", data, at)[0]


def thumb_bl_target(data, at):
    if at < 0 or at + 4 > len(data) or at & 1:
        return None
    first, second = struct.unpack_from("<HH", data, at)
    if first & 0xF800 != 0xF000 or second & 0xD000 != 0xD000:
        return None
    sign = (first >> 10) & 1
    i1 = (~((second >> 13) ^ sign)) & 1
    i2 = (~((second >> 11) ^ sign)) & 1
    immediate = (sign << 24) | (i1 << 23) | (i2 << 22) | ((first & 0x3FF) << 12) | ((second & 0x7FF) << 1)
    return at + 4 + sx(immediate, 25)


def push_with_lr(data, at):
    if at < 0 or at + 4 > len(data) or at & 1:
        return False
    first, second = struct.unpack_from("<HH", data, at)
    return ((first & 0xFE00 == 0xB400 and bool(first & 0x100)) or
            (first == 0xE92D and bool(second & 0x4000) and not second & 0x8000))


class CheckedPatchfinder(RawPatchfinder32):
    def find(self, needle):
        at = self._data.find(needle)
        require(at >= 0 and self._data.find(needle, at + 1) < 0,
                f"Missing or ambiguous LK anchor: {needle!r}")
        return at

    def _instruction_at(self, offset):
        return u16(self._data, offset) if 0 <= offset <= len(self._data) - 2 else 0

    def _decode_branch(self, instr, current_pc=0):
        if instr & 0xF000 == 0xD000 and (instr >> 8) & 15 < 14:
            return True, current_pc + 4 + sx((instr & 0xFF) << 1, 9)
        target = thumb_bl_target(self._data, current_pc)
        return (True, target) if target is not None else (False, None)

    def _is_function_prologue(self, instr_addr, instr):
        return push_with_lr(self._data, instr_addr)

    def step(self, begin, callback, direction=StepDirection.FORWARD):
        require(callback is not None, "Missing instruction callback")
        begin = 0 if begin is None else begin
        require(0 <= begin < len(self._data), "Instruction search starts outside LK")
        offset = begin - begin % 2
        delta = 2 if direction == StepDirection.FORWARD else -2
        last = offset
        while 0 <= offset <= len(self._data) - 2:
            last = offset
            if not callback(offset, u16(self._data, offset)):
                break
            offset += delta
        return last

    def beginning_of_function(self, begin):
        at = super().beginning_of_function(begin)
        require(push_with_lr(self._data, at), "No validated Thumb function prologue")
        return at

    def end_of_function(self, begin):
        at = super().end_of_function(begin)
        require(push_with_lr(self._data, at + 2), "No validated next Thumb function")
        return at


def parse_image(data):
    require(len(data) >= 0x200 and u32(data, 0) == 0x58881688
            and data[8:40].split(b"\0", 1)[0] == b"lk", "Not a MediaTek LK image")
    header = u32(data, 0x34) if u32(data, 0x30) == 0x58891689 else 0x200
    size = u32(data, 4)
    require(0x50 <= header and 0x134 <= size and header + size <= len(data), "Invalid LK container bounds")
    payload = data[header:header + size]
    require(u32(payload, 0) == 0xEA000007 and u32(payload, 0x48) == 0xE59F1024,
            "Unknown LK relocation layout")
    base = u32(payload, 0x74)
    bss_start, bss_end = u32(payload, 0x12C), u32(payload, 0x130)
    require(bss_start == base + size and bss_start <= bss_end < base + 0x1000000,
            "Unexpected LK BSS bounds")
    builds = sorted({m.decode() for m in re.findall(rb"A226B[A-Z0-9]{5,16}", payload)})
    require(builds, "LK does not identify itself as an SM-A226B build")
    return payload, header, base, builds


def choose_secure_boot_call(data, candidates):
    matches = [at for at in candidates if thumb_bl_target(data, at) is not None
               and data[at + 4:at + 10] == bytes.fromhex("384631462a46")]
    require(len(matches) == 1, f"Expected one check_secure_boot call; found {matches}")
    return matches[0]


def check_write(name, original, at, before, after):
    if name == "lk_enable_uart_logs_patch":
        require(before == b"mtk_printk_ctrl.disable_uart=1" and after == b"mtk_printk_ctrl.disable_uart=0",
                "Unexpected UART argument")
        return
    require(at % 2 == 0, f"Unaligned Thumb patch: {name}")
    if name in CALL_PATCHES:
        target = thumb_bl_target(original, at)
        require(target is not None and 0 <= target < len(original) and after == MOV_R0_ZERO
                and len(before) == 4, f"Expected a complete Thumb BL: {name}")
    elif name in ("lk_do_decision_patch", "lk_warranty_bit_patch"):
        require(push_with_lr(original, at) and after == RETURN_ZERO,
                f"Unexpected function entry: {name}")
    elif name in ("lk_userdata_wipe_patch", "lk_get_efuse_blow_status_patch"):
        require(at >= 2, "Early return outside LK")
        push = u16(original, at - 2)
        value = 1 if name == "lk_userdata_wipe_patch" else 0
        require(push & 0xFE00 == 0xB400 and push & 0x100
                and after == bytes((value, 0x20)) + (push ^ 0x800).to_bytes(2, "little"),
                f"Incorrect return register list: {name}")
    elif name == "lk_device_corrupted_patch":
        first = u16(original, at)
        if len(before) == 2:
            target = at + 4 + sx((first & 0xFF) << 1, 9)
            require(first & 0xFF00 == 0xD000 and 0 <= target < len(original) and after == bytes.fromhex("00bf"),
                    "Expected a complete BEQ")
        else:
            target = thumb_bl_target(original, at)
            require(len(before) == 4 and target is not None and 0 <= target < len(original)
                    and after == bytes.fromhex("00bf00bf"), "Expected a complete dm-verity BL")
    elif name == "lk_is_sbc_patch":
        require(before == bytes.fromhex("c0f34000") and after == MOV_R0_ZERO, "Unexpected SBC bit extraction")
    elif name == "lk_check_secure_boot_patch":
        target = thumb_bl_target(original, at)
        require(target is not None and 0 <= target < len(original)
                and before[4:] == bytes.fromhex("384631462a46")
                and after == bytes.fromhex("0021016041654ff00001"), "Unexpected secure-boot call sequence")
    else:
        raise ValueError(f"Unknown LK patch: {name}")


def patch_lk(data):
    original, header, base, builds = parse_image(data)
    # Validate all strings before running any search or mutation.
    for anchor in ANCHORS.values():
        require(original.count(anchor) == 1, f"Missing or ambiguous LK anchor: {anchor!r}")
    payload, events, touched = bytearray(original), [], set()
    active = None

    def record(current, at, what):
        after = bytes(what)
        require(isinstance(at, int) and 0 <= at < at + len(after) <= len(original),
                f"Patch outside LK payload: {active}")
        span = range(at, at + len(after))
        require(not touched.intersection(span), f"Overlapping LK patches: {active}")
        before = bytes(current[at:at + len(after)])
        require(before == original[at:at + len(after)], "Patch changes previously modified bytes")
        check_write(active, original, at, before, after)
        touched.update(span)
        anchor = ANCHORS[active]
        events.append({"patch": active, "payload_offset": hex(at), "file_offset": hex(header + at),
                       "va": hex(base + at), "anchor": anchor.decode("ascii"),
                       "anchor_va": hex(base + original.index(anchor)),
                       "before": before.hex(), "after": after.hex(), "size": len(after)})

    finder, routines = prepare(payload, record, CheckedPatchfinder, choose_secure_boot_call)
    for active in PATCH_ORDER:
        count = len(events)
        routines[active](payload, finder)
        writes = len(events) - count
        require(writes >= 1 if active == "lk_load_and_verify_vbmeta_patch" else writes == 1,
                f"Unexpected write count for {active}: {writes}")
    result = data[:header] + payload + data[header + len(original):]
    require(len(result) == len(data), "LK container size changed")
    # Recreate the result independently from the recorded edits.
    replay = bytearray(data)
    for event in events:
        at = int(event["file_offset"], 16)
        replay[at:at + event["size"]] = bytes.fromhex(event["after"])
    require(result == replay, "Unrecorded LK changes")
    detail = {"status": "patched", "method": "validated_binary_search", "builds": builds,
              "base": hex(base), "header_size": hex(header), "payload_size": hex(len(original)),
              "patches": len(PATCH_ORDER), "writes": len(events), "events": events,
              "container_outside_payload_identical": True, "hardware_tested": False}
    manifest_path = Path(__file__).with_name("verified_manifest.json")
    if manifest_path.is_file():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        audited = next((r for r in manifest["images"] if r["source_sha256"] == sha256(data)), None)
        if audited is not None:
            require(sha256(result) == audited["candidate_sha256"], "Search result differs from the audited LK")
        detail["matches_verified_manifest"] = audited is not None
    return bytes(result), detail


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("output", nargs="?", type=Path)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    output = args.output or Path(str(args.input) + ".patched")
    require(args.input.resolve() != output.resolve(), "Input and output must be different files")
    source = args.input.read_bytes()
    candidate, detail = patch_lk(source)
    if output.exists():
        require(output.read_bytes() == candidate, f"Output exists with different contents: {output}")
    else:
        output.parent.mkdir(parents=True, exist_ok=True)
        with output.open("xb") as stream:
            stream.write(candidate)
    report = {"kind": "lk", "input": str(args.input.resolve()), "output": str(output.resolve()),
              "source_sha256": sha256(source), "output_sha256": sha256(candidate), "patch": detail}
    text = json.dumps(report, indent=2) + "\n"
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(text, encoding="utf-8")
    print(text, end="")


if __name__ == "__main__":
    main()
