#!/usr/bin/env python3

import argparse
import hashlib
import json
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
ROOT = TOOLS.parent
DEFAULT_MANIFEST = TOOLS / "verified_manifest.json"


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def apply(source_path, target_path, manifest):
    source_path, target_path = source_path.resolve(strict=True), target_path.resolve()
    require(source_path != target_path, "Input and output must be different files")
    source = source_path.read_bytes()
    digest = sha256(source)
    record = next((r for r in manifest["images"] if r["source_sha256"] == digest), None)
    require(record is not None, f"Input SHA-256 has not been audited: {digest}")
    require(record["corrected_static_checks"] == "passed", "Audit did not pass")
    data = bytearray(source)
    start = int(record["header_size"], 16)
    end = start + int(record["payload_size"], 16)
    require(len(record["events"]) == 13, "Unexpected number of patches")
    for event in record["events"]:
        offset = int(event["file_offset"], 16)
        before, after = bytes.fromhex(event["before"]), bytes.fromhex(event["after"])
        require(len(before) == len(after) == event["size"], "Size-changing patch")
        require(start <= offset < offset + len(after) <= end, "Patch outside LK payload")
        require(data[offset:offset + len(before)] == before, f"Original bytes differ: {event['patch']}")
        data[offset:offset + len(after)] = after
    require(len(data) == len(source), "Container size changed")
    require(data[:start] == source[:start] and data[end:] == source[end:], "Container metadata changed")
    require(sha256(data) == record["candidate_sha256"], "Output differs from the audited candidate")
    if target_path.exists():
        require(target_path.read_bytes() == data, f"Output exists with different contents: {target_path}")
    else:
        target_path.parent.mkdir(parents=True, exist_ok=True)
        with target_path.open("xb") as stream:
            stream.write(data)
    return {"input": str(source_path), "output": str(target_path), "builds": record["builds"],
            "source_sha256": digest, "output_sha256": sha256(data), "writes": len(record["events"])}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--input", type=Path, help="One original LK image")
    source.add_argument("--all", action="store_true", help="Apply to every audited image under LKs/ and moviles/")
    parser.add_argument("--output", type=Path, help="Output path for --input")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "analysis/lk_audit_fixed/applied")
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    args = parser.parse_args()
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    require(manifest["schema"] == 1, "Unsupported manifest schema")
    if args.input:
        if args.output is None:
            parser.error("--input requires --output")
        results = [apply(args.input, args.output, manifest)]
    else:
        require(args.output is None, "Use --output-dir with --all")
        results = []
        for record in manifest["images"]:
            for name in record["inputs"]:
                path = Path(name.replace("\\", "/"))
                if path.parts[0] not in ("LKs", "moviles"):
                    continue
                target = args.output_dir / Path(*path.parts[1:])
                target = target.with_name(target.stem + ".patched.bin")
                results.append(apply(ROOT / path, target, manifest))
    for result in results:
        print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
