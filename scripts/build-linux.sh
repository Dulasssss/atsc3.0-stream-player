#!/usr/bin/env bash
set -euo pipefail

project=$(cd "$(dirname "$0")/.." && pwd)
revision=879c7bad71739e81630e14db7fff627817919d19
checksum=1cfd732c710b6783ffd85af092b77aaaabf39441ce9d64e7410a6dc7cc5cf4f7
upstream="${LIBATSC3_SOURCE:-$project/third_party/libatsc3-pinned/src}"
build="${ATSC3_BUILD_DIR:-$project/build}"
jobs="${JOBS:-4}"

if [[ ! -f "$upstream/makefile" && -n ${LIBATSC3_SOURCE:-} ]]; then
    printf 'LIBATSC3_SOURCE must point to the pinned source src directory\n' >&2
    exit 1
fi
if [[ ! -f "$upstream/makefile" ]]; then
    vendor="$project/third_party"
    archive="$vendor/archives/libatsc3-$revision.tar.gz"
    mkdir -p "$vendor/archives"
    if [[ ! -s "$archive" ]]; then
        curl -fL --retry 2 --connect-timeout 20 --max-time 1200 \
            "https://codeload.github.com/kansonkong/libatsc3/tar.gz/$revision" -o "$archive.part"
        printf '%s  %s\n' "$checksum" "$archive.part" | sha256sum -c -
        mv "$archive.part" "$archive"
    fi
    printf '%s  %s\n' "$checksum" "$archive" | sha256sum -c -
    stage=$(mktemp -d "$vendor/.libatsc3.XXXXXX")
    trap 'rm -rf -- "$stage"' EXIT
    tar -xzf "$archive" --strip-components=1 -C "$stage"
    mv "$stage" "$vendor/libatsc3-pinned"
    trap - EXIT
fi

make -C "$upstream" -j "$jobs" libatsc3.o
cmake -S "$project" -B "$build" -G Ninja \
    -DLIBATSC3_SOURCE="$upstream" -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build "$build" -j "$jobs"
