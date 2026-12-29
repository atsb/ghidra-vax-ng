#!/usr/bin/env bash
# Definitive VAX Decompiler - One-Command Headless Runner (Linux / BSD / macOS)
# Usage:
#   ./tools/vax_decompile.sh <path-to-vax-obj-or-binary> [output-dir]
set -euo pipefail

if [ $# -lt 1 ]; then
    echo "Usage: $0 <input.obj> [output_dir]" >&2
    exit 1
fi

INPUT="$1"
OUTDIR="${2:-vax_output}"
REPO="$(cd "$(dirname "$0")/.." && pwd)"

if [ -z "${GHIDRA_INSTALL_DIR:-}" ]; then
    echo "ERROR: Please set GHIDRA_INSTALL_DIR to your Ghidra installation directory." >&2
    exit 1
fi

TMPPROJ="$(mktemp -d)"
trap 'rm -rf "$TMPPROJ"' EXIT

"$GHIDRA_INSTALL_DIR/support/analyzeHeadless" "$TMPPROJ" vax_proj \
    -import "$INPUT" \
    -scriptPath "$REPO/ghidra_scripts" \
    -postScript ExportVaxComplete.java "$OUTDIR" \
    -deleteProject
