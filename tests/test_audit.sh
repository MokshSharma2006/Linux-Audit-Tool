#!/usr/bin/env bash
# Exercises isolated functions with synthetic data. Does not execute any system scans.
set -eu
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
src="$root/Linux_Audit_Tool_V4.1.sh"
bash -n "$src"
bash "$src" --help | grep -F -- '--non-interactive' >/dev/null
if bash "$src" --format >/dev/null 2>&1; then
    echo 'Missing format incorrectly accepted' >&2; exit 1
fi
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
(
    cd "$tmp"
    # Source definitions only; do not enter the argument parser or main.
    source <(sed '/^# Argument parsing/,$d' "$src")
    SUDO=""
    cat > shadow-fixture <<'FIXTURE'
no-password::1:0:99999:7:::
locked:!!:1:0:99999:7:::
disabled:*:1:0:99999:7:::
set:synthetic-placeholder:1:0:99999:7:::
FIXTURE
    [[ "$(empty_password_count shadow-fixture)" == 1 ]]
    password_status shadow-fixture > statuses
    grep -Fx 'locked: locked or disabled' statuses
    grep -Fx 'disabled: locked or disabled' statuses
    grep -Fx 'no-password: empty' statuses
    grep -Fx 'set: set' statuses
    if grep -F 'synthetic-placeholder' statuses; then echo 'Raw password leaked' >&2; exit 1; fi
    FORMAT_EXPLICIT=1
    OUTPUT_FORMAT=txt
    choose_output_format </dev/null
    [[ $OUTPUT_FORMAT == txt ]]
    pdf_tools_available() { return 0; }
    OUTPUT_FORMAT=pdf
    choose_output_format </dev/null
    [[ $OUTPUT_FORMAT == pdf ]]
    prepare_output_paths
    [[ "$(stat -c %a "$TEMP_DIR")" == 700 ]]
    [[ "$(stat -c %a "$OUTPUT_DIR")" == 700 ]]
    initialize_output
    [[ "$(stat -c %a "$TEMP_FILE")" == 600 ]]
    check_append "fixture" "Synthetic failure" "false" "Fixture"
    grep -F 'Status: INCOMPLETE OR NO MATCHES' "$TEMP_FILE"
    generate_html_dashboard "$OUTPUT_FILE_HTML"
    [[ "$(stat -c %a "$OUTPUT_FILE_HTML")" == 600 ]]
    grep -F 'Incomplete assessment' "$OUTPUT_FILE_HTML"
    grep -F 'Unknown' "$OUTPUT_FILE_HTML" >/dev/null
    if command -v node >/dev/null 2>&1; then
        sed -n '/^<script>$/,/^<\/script>$/p' "$OUTPUT_FILE_HTML" | sed '1d;$d' > dashboard.js
        node --check dashboard.js
    fi
    QUIET=1
    [[ -z "$(run_stage printf 'hidden')" ]]
)
echo "PASS: synthetic audit safety and functionality checks"
