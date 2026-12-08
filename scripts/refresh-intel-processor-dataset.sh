#!/bin/sh
# Refresh Intel's official affected-processor CSV used by Rusken.
# This helper downloads data only; the scanner itself never performs network I/O.
set -eu

URL='https://raw.githubusercontent.com/intel/Intel-affected-processor-list/main/Intel_affected_processor_list.csv'
DEST=${1:-/usr/share/rusken/Intel_affected_processor_list.csv}
DIR=$(dirname "$DEST")
BASE=$(basename "$DEST")

mkdir -p "$DIR"
TMP=$(mktemp "$DIR/.${BASE}.tmp.XXXXXX")
cleanup() {
    rm -f "$TMP"
}
trap cleanup EXIT HUP INT TERM

if command -v curl >/dev/null 2>&1; then
    curl --fail --location --silent --show-error "$URL" --output "$TMP"
elif command -v wget >/dev/null 2>&1; then
    wget --quiet "$URL" --output-document="$TMP"
else
    echo 'error: install curl or wget to refresh the Intel dataset' >&2
    exit 1
fi

if [ ! -s "$TMP" ] || ! grep -q '^CPUID Family_Model,Stepping,CPUID Hybrid Identification,' "$TMP"; then
    echo 'error: downloaded file is empty or its header does not match Intel official CSV' >&2
    exit 1
fi

chmod 0644 "$TMP"
mv -f "$TMP" "$DEST"
trap - EXIT HUP INT TERM
printf 'Updated Intel processor dataset: %s\n' "$DEST"
