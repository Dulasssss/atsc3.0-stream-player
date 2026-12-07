#!/usr/bin/env python3
"""Verify offline CLI playback of one MMT video service in an STLTP capture."""

import argparse
from fractions import Fraction
import hashlib
import json
import math
from pathlib import Path
import re
import subprocess


def file_digest(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for data in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(data)
    return digest.hexdigest()


def select_service(services, service_id, bsid):
    matches = [
        service for service in services
        if service["slsProtocol"] == "MMT"
        and service["serviceCategory"] not in {2, 4, 5, 6}
        and (service_id is None or service["serviceId"] == service_id)
        and (bsid is None or service["bsid"] == bsid)
    ]
    if not matches:
        raise RuntimeError("no matching MMT video service in the STLTP service list")
    if len(matches) != 1:
        choices = ", ".join(f'{s["bsid"]}/{s["serviceId"]}' for s in matches)
        raise RuntimeError(f"use --service and --bsid to select one of {choices}")
    return matches[0]


def decoded_frames(path, rounding_ticks=0):
    time_base = None
    frames = 0
    expected_pts = None
    continuous = 0
    longest = 0
    with path.open() as checksums:
        for line in checksums:
            if line.startswith("#tb 0: "):
                time_base = Fraction(line.split(":", 1)[1].strip())
            elif not line.startswith("#") and line.strip():
                fields = line.split(",")
                pts, duration = int(fields[2]), int(fields[3])
                if duration <= 0:
                    raise RuntimeError(f"nonpositive decoded frame duration in {path.name}")
                # Compare with the accumulated sample clock so rounding cannot hide growing gaps.
                if expected_pts is None or abs(pts - expected_pts) > rounding_ticks:
                    expected_pts = pts
                    continuous = 0
                expected_pts += duration
                continuous += duration
                longest = max(longest, continuous)
                frames += 1
    if time_base is None or not frames:
        raise RuntimeError(f"FFmpeg produced no decoded frames in {path.name}")
    return frames, float(longest * time_base)


def verify(args):
    evidence = args.evidence.resolve()
    evidence.mkdir(parents=True, exist_ok=False)
    inputs = [args.capture.resolve(), "--input-format", "stltp"]
    if args.destination:
        inputs.extend(("--stltp-destination", args.destination))
    cli = args.cli.resolve()
    list_path = evidence / "services.json"
    scan = ["--scan-seconds", str(args.scan_seconds)] if args.scan_seconds is not None else ["--full-scan"]
    with list_path.open("wb") as result, (evidence / "list.log").open("wb") as log:
        subprocess.run([cli, "list", *inputs, *scan], stdout=result, stderr=log, check=True)
    discovery = json.loads(list_path.read_text())
    service = select_service(discovery["services"], args.service, args.bsid)
    stream = ["--service", str(service["serviceId"]), "--max-seconds", str(args.scan_play_seconds)]
    if service["bsid"] is not None:
        stream.extend(("--bsid", str(service["bsid"])))
    if args.mmt_ca:
        stream.extend(("--mmt-ca", args.mmt_ca.resolve()))

    movie = evidence / "service.mp4"
    with (evidence / "extract.log").open("wb") as log:
        subprocess.run([cli, "extract", *inputs, *stream, "--out", movie], stderr=log, check=True)
    probe = subprocess.check_output(["ffprobe", "-v", "error", "-show_streams", "-show_format",
                                     "-of", "json", movie])
    (evidence / "ffprobe.json").write_bytes(probe)
    media = json.loads(probe)
    audio = [s.get("codec_tag_string", s.get("codec_name"))
             for s in media["streams"] if s["codec_type"] == "audio"]
    if args.require_audio and not audio:
        raise RuntimeError("selected MMT service yielded no audio track")

    checksums = evidence / "video.framecrc"
    audio_checksums = evidence / "audio.framecrc"
    decode = ["ffmpeg", "-nostdin", "-v", "error", "-xerror", "-f", "mov", "-i", "pipe:0",
              "-map", "0:v:0", "-an", "-vsync", "0", "-f", "framecrc", checksums]
    if args.require_audio:
        decode.extend(["-map", "0:a:0", "-vn", "-c:a", "pcm_s16le", "-f", "framecrc", audio_checksums])
    play_log = evidence / "play.log"
    with play_log.open("wb") as cli_log, (evidence / "ffmpeg.log").open("wb") as decoder_log:
        with subprocess.Popen([cli, "play", *inputs, *stream, "--stdout", "--fast"],
                              stdout=subprocess.PIPE, stderr=cli_log) as player:
            try:
                subprocess.run(decode, stdin=player.stdout, stderr=decoder_log, check=True)
            finally:
                player.stdout.close()
        if player.returncode:
            raise RuntimeError(f"CLI streaming exited with status {player.returncode}")

    frames, continuous_seconds = decoded_frames(checksums)
    startup = re.search(r"^first_media .*\beof=0\b.*$", play_log.read_text(), re.MULTILINE)
    if not startup or continuous_seconds < args.minimum_seconds:
        raise RuntimeError(f"early playback or continuous decode requirement failed ({continuous_seconds:.3f} s decoded)")
    result = {
        "capture": str(args.capture.resolve()),
        "sha256": file_digest(args.capture),
        "stltpDestination": args.destination,
        "serviceScanComplete": discovery["scanComplete"],
        "serviceScanSeconds": discovery["scanSeconds"],
        "service": service,
        "video": [{"codec": s["codec_name"], "width": s["width"], "height": s["height"]}
                  for s in media["streams"] if s["codec_type"] == "video"],
        "audio": audio,
        "decodedVideoFrames": frames,
        "longestContinuousVideoSeconds": continuous_seconds,
        "startup": startup.group(),
    }
    if args.require_audio:
        # The MP4 track clock can round AAC PTS by one tick when FFmpeg rescales to PCM samples.
        audio_frames, continuous_audio_seconds = decoded_frames(audio_checksums, rounding_ticks=1)
        if continuous_audio_seconds < args.minimum_seconds:
            raise RuntimeError(f"continuous audio decode requirement failed ({continuous_audio_seconds:.3f} s decoded)")
        result["decodedAudioFrames"] = audio_frames
        result["longestContinuousAudioSeconds"] = continuous_audio_seconds
    payload = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
    (evidence / "result.json").write_text(payload)
    print(payload, end="")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("capture", type=Path)
    parser.add_argument("evidence", type=Path, help="New directory for the report and test output")
    parser.add_argument("--destination", metavar="IP:PORT")
    parser.add_argument("--service", type=int)
    parser.add_argument("--bsid", type=int)
    parser.add_argument("--mmt-ca", type=Path)
    parser.add_argument("--require-audio", action="store_true", help="Also require continuous decoding of the first audio track")
    parser.add_argument("--scan-seconds", type=float, help="Limit service discovery to this capture-time window")
    parser.add_argument("--scan-play-seconds", type=float, default=30)
    parser.add_argument("--minimum-seconds", type=float, default=10)
    options = parser.parse_args()
    if not math.isfinite(options.minimum_seconds) or not math.isfinite(options.scan_play_seconds) or not (
        0 < options.minimum_seconds <= options.scan_play_seconds <= 86400
    ):
        parser.error("duration limits must satisfy 0 < minimum <= scan/play <= 86400")
    if options.scan_seconds is not None and not 0 < options.scan_seconds <= 86400:
        parser.error("--scan-seconds must be greater than zero and at most 86400")
    try:
        verify(options)
    except (OSError, RuntimeError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{error}\nEvidence directory {options.evidence.resolve()}\n")
