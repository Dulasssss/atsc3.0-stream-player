#!/usr/bin/env bash
set -euo pipefail

if (($# < 2 || $# > 3)); then
    printf 'Usage: %s PATH_TO_ATSC3_CLI SAMPLE_DIRECTORY [EVIDENCE_DIRECTORY]\n' "$0" >&2
    exit 2
fi
cli=$(realpath "$1")
samples=$(realpath "$2")
out=${3:-$(mktemp -d)}
mkdir -p "$out"
out=$(realpath "$out")
route="$samples/T_ROUTE.pcap"
mmt="$samples/20180405_tr_mmt_60s.pcap"
printf 'Evidence directory %s\n' "$out"

expect_error() {
    local log=$1 expected=$2
    shift 2
    if "$cli" "$@" > "$out/$log.stdout" 2> "$out/$log.stderr"; then
        printf 'Expected a failure in %s\n' "$log" >&2
        return 1
    fi
    grep -Fq "$expected" "$out/$log.stderr"
}

check_capture() {
    local protocol=$1 path=$2 service=$3 bsid=$4
    "$cli" list "$path" --json > "$out/$protocol-list.json" 2> "$out/$protocol-list.log"
    "$cli" list "$path" --full-scan > "$out/$protocol-full.json" 2> "$out/$protocol-full.log"
    python3 - "$out" "$protocol" "$service" "$bsid" <<'PY'
import json
import sys
from pathlib import Path

out, protocol, service, bsid = sys.argv[1:]
for mode, complete in (("list", False), ("full", True)):
    result = json.loads((Path(out) / f"{protocol}-{mode}.json").read_text())
    assert result["scanComplete"] is complete
    assert any(s["serviceId"] == int(service) and s["bsid"] == int(bsid)
               and s["slsProtocol"] == protocol.upper() for s in result["services"])
PY
    "$cli" extract "$path" --service "$service" --bsid "$bsid" \
        --out "$out/$protocol.mp4" --max-seconds 20 2> "$out/$protocol-extract.log"
    ffprobe -v error -show_streams -show_format -of json "$out/$protocol.mp4" > "$out/$protocol-ffprobe.json"

    "$cli" play "$path" --service "$service" --bsid "$bsid" --fast --max-seconds 20 \
        2> "$out/$protocol-stream.log" |
        ffmpeg -nostdin -hide_banner -nostats -xerror -f mov -i pipe:0 -map 0:v:0 -an \
            -progress "$out/$protocol-progress.txt" -f null - > "$out/$protocol-ffmpeg.log" 2>&1
    grep -E 'first_media .*eof=0' "$out/$protocol-stream.log"
    python3 - "$out/$protocol-progress.txt" <<'PY'
from pathlib import Path
import re
import sys

log = Path(sys.argv[1]).read_text()
frames = [int(frame) for frame in re.findall(r"^frame=(\d+)$", log, re.M)]
times = [int(time) for time in re.findall(r"^out_time_us=(\d+)$", log, re.M)]
assert frames and max(frames) > 0 and times and max(times) >= 10_000_000, log
print(f"Decoded {max(frames)} frames spanning {max(times) / 1e6:.2f} seconds")
PY
}

check_capture route "$route" 7 1234
check_capture mmt "$mmt" 4 30
printf 'Not a capture\n' > "$out/invalid.pcap"
expect_error invalid 'cannot open PCAP' list "$out/invalid.pcap"
expect_error missing-service 'was not found' play "$route" --service 65535 --stdout --fast

for attempt in 1 2 3; do
    log="$out/stop-$attempt.log"
    "$cli" play "$mmt" --service 4 --stdout > /dev/null 2> "$log" &
    pid=$!
    deadline=$((SECONDS + 15))
    until grep -q first_media "$log"; do
        if ! kill -0 "$pid" 2>/dev/null || ((SECONDS >= deadline)); then
            kill -TERM "$pid" 2>/dev/null || true
            wait "$pid" || true
            cat "$log" >&2
            exit 1
        fi
        sleep .2
    done
    kill -TERM "$pid"
    status=0
    wait "$pid" || status=$?
    test "$status" -eq 130
    if kill -0 "$pid" 2>/dev/null; then exit 1; fi
    printf 'Stop/restart %s passed\n' "$attempt"
done

x01="$samples/multiplex_atsc3.pcap"
if [[ -f "$x01" ]]; then
    "$cli" list "$x01" --full-scan > "$out/x01-list.json" 2> "$out/x01-list.log"
    python3 - "$out/x01-list.json" <<'PY'
from pathlib import Path
import json
import sys

result = json.loads(Path(sys.argv[1]).read_text())
assert result["scanComplete"]
assert {(service["bsid"], service["serviceId"], service["slsProtocol"])
        for service in result["services"]} == {(50, n, "ROUTE") for n in (2, 4, 5, 6)}
PY

    for service in 2 4 5 6; do
        prefix="$out/x01-$service"
        "$cli" extract "$x01" --service "$service" --bsid 50 --out "$prefix.mp4" --max-seconds 16 \
            2> "$prefix-cli.log"
        ffprobe -v error -show_streams -of json "$prefix.mp4" > "$prefix-ffprobe.json"
        ffmpeg -nostdin -hide_banner -nostats -xerror -i "$prefix.mp4" -map 0:v:0 -map '0:a?' \
            -progress "$prefix-progress.txt" -f null - > "$prefix-ffmpeg.log" 2>&1
        python3 - "$prefix" "$service" <<'PY'
from pathlib import Path
import json
import re
import sys

prefix, service = sys.argv[1:]
text = Path(prefix + "-progress.txt").read_text()
times = [int(time) for time in re.findall(r"^out_time_us=(\d+)$", text, re.M)]
assert times and max(times) >= 10_000_000
streams = json.loads(Path(prefix + "-ffprobe.json").read_text())["streams"]
if service in {"2", "6"}:
    assert any(stream["codec_name"] == "aac" and stream["channels"] == 2 for stream in streams)
PY
        if [[ "$service" == 2 || "$service" == 6 ]]; then
            pcm=$(ffmpeg -nostdin -v error -xerror -i "$prefix.mp4" -map 0:a:0 -t 10 -f s16le - | wc -c)
            test "$pcm" -ge 1920000
            printf 'X01 service %s: %s PCM bytes\n' "$service" "$pcm"
        else
            printf 'X01 service %s: video decode passed\n' "$service"
        fi
    done
else
    printf 'X01 capture unavailable, multiplex checks not run\n'
fi
