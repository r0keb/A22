#!/usr/bin/env bash

set -Eeuo pipefail

usage() {
    cat <<'EOF'
Usage: bash tools/patch_tzar.sh INPUT.img [OUTPUT.img] [WORK_DIR]

Requires Python 3.10+ and python-lz4. Set PYTHON to select an interpreter.
The original input is preserved. An existing output is never overwritten.

Example:
  PYTHON=.venv-tzar/bin/python bash tools/patch_tzar.sh \
    chain/zip/backup/tzar.img \
    analysis/tzar_DWH4/reshaped-tzar.img \
    analysis/tzar_DWH4/bash-work
EOF
}

if [[ ${1:-} == -h || ${1:-} == --help ]]; then
    usage
    exit 0
fi
if (( $# < 1 || $# > 3 )); then
    usage >&2
    exit 2
fi

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
tzar_input=$1
tzar_output=${2:-"${tzar_input%.*}.patched.img"}
tzar_work=${3:-"${tzar_output}.work"}
python_bin=${PYTHON:-python3}

[[ -f "$tzar_input" ]] || { printf 'Input does not exist: %s\n' "$tzar_input" >&2; exit 1; }
[[ ! -e "$tzar_output" && ! -L "$tzar_output" ]] || {
    printf 'Output already exists: %s\n' "$tzar_output" >&2
    exit 1
}

if ! "$python_bin" -c 'import sys; assert sys.version_info >= (3, 10); import lz4.block' 2>/dev/null; then
    printf '%s\n' 'Python 3.10+ with python-lz4 is required.' >&2
    printf '%s\n' 'Create a virtual environment and install lz4, then set PYTHON to its interpreter.' >&2
    exit 1
fi

printf '[*] Input: %s\n[*] Output: %s\n[*] Work directory: %s\n' \
    "$tzar_input" "$tzar_output" "$tzar_work"
printf '%s\n' '[*] Decompressing, locating ta_pkg_verify, patching root_task, rebuilding and verifying...'

"$python_bin" "$script_dir/tzar_workflow.py" \
    --input "$tzar_input" \
    --work-dir "$tzar_work" \
    --output "$tzar_output"

printf '[+] Verified image: %s\n[+] Report: %s/report.json\n' "$tzar_output" "$tzar_work"
