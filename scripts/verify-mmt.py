#!/usr/bin/env python3
"""Exercise ATSC 3.0 MMT with FFmpeg media repacketized as MMTP."""

import argparse
from dataclasses import dataclass
from fractions import Fraction
import gzip
from ipaddress import IPv4Address
import json
from pathlib import Path
import struct
import subprocess
import tempfile


SOURCE = IPv4Address("172.16.0.1")
BOOTSTRAP = IPv4Address("239.255.12.1"), 51001
AUDIO = IPv4Address("239.255.12.2"), 51002
SERVICE = 409


def boxes(data):
    pos = 0
    while pos < len(data):
        size, kind = struct.unpack_from(">I4s", data, pos)
        assert 8 <= size <= len(data) - pos
        yield kind, data[pos + 8:pos + size], data[pos:pos + size]
        pos += size


def child(data, kind):
    return next(body for name, body, _ in boxes(data) if name == kind)


def box(kind, body):
    return struct.pack(">I4s", 8 + len(body), kind) + body


@dataclass
class Fragment:
    header: bytes
    ticks: int
    samples: list
    first_presentation: int = 0


def read_fragments(path, handler=None):
    top = list(boxes(path.read_bytes()))
    init = b"".join(raw for kind, _, raw in top if kind in (b"ftyp", b"moov"))
    moov = child(init, b"moov")
    trak = next(body for name, body, _ in boxes(moov) if name == b"trak" and
                (handler is None or child(child(body, b"mdia"), b"hdlr")[8:12] == handler))
    tkhd = child(trak, b"tkhd")
    track_id = struct.unpack_from(">I", tkhd, 20 if tkhd[0] else 12)[0]
    mdhd = child(child(trak, b"mdia"), b"mdhd")
    scale = struct.unpack_from(">I", mdhd, 20 if mdhd[0] else 12)[0]
    fragments = []
    for index, (kind, moof, raw) in enumerate(top[:-1]):
        if kind != b"moof":
            continue
        name, data, mdat = top[index + 1]
        assert name == b"mdat"
        traf = child(moof, b"traf")
        tfhd = child(traf, b"tfhd")
        if struct.unpack_from(">I", tfhd, 4)[0] != track_id:
            continue
        tfdt = child(traf, b"tfdt")
        trun = child(traf, b"trun")
        ticks = struct.unpack_from(">Q" if tfdt[0] else ">I", tfdt, 4)[0]
        tf_flags = int.from_bytes(tfhd[1:4], "big")
        defaults = 8 + (4 if tf_flags & 2 else 0)
        default_duration = struct.unpack_from(">I", tfhd, defaults)[0] if tf_flags & 8 else 0
        defaults += 4 if tf_flags & 8 else 0
        default_size = struct.unpack_from(">I", tfhd, defaults)[0] if tf_flags & 16 else 0
        flags = int.from_bytes(trun[1:4], "big")
        count = struct.unpack_from(">I", trun, 4)[0]
        pos = 8 + (4 if flags & 1 else 0) + (4 if flags & 4 else 0)
        offset = 0
        samples = []
        relative_decode = 0
        presentations = []
        for _ in range(count):
            duration = struct.unpack_from(">I", trun, pos)[0] if flags & 0x100 else default_duration
            pos += 4 if flags & 0x100 else 0
            size = struct.unpack_from(">I", trun, pos)[0] if flags & 0x200 else default_size
            pos += 4 if flags & 0x200 else 0
            pos += 4 if flags & 0x400 else 0
            composition = struct.unpack_from(">i" if trun[0] else ">I", trun, pos)[0] if flags & 0x800 else 0
            pos += 4 if flags & 0x800 else 0
            assert size and offset + size <= len(data)
            presentations.append(relative_decode + composition)
            relative_decode += duration
            samples.append(data[offset:offset + size])
            offset += size
        fragments.append(Fragment(raw + mdat[:8], ticks, samples, min(presentations)))
    assert init and fragments
    return init, scale, fragments


def generate_media(directory):
    video = directory / "video.mp4"
    audio = directory / "source-audio.mp4"
    mov = ["-movflags", "+empty_moov+default_base_moof"]
    ffmpeg = ["ffmpeg", "-nostdin", "-v", "error"]
    subprocess.run(ffmpeg + ["-f", "lavfi", "-i", "testsrc2=size=160x90:rate=25", "-t", "5",
                            "-c:v", "libx264", "-threads", "2", "-g", "25", "-sc_threshold", "0",
                            "-bf", "2", "-movflags", "+empty_moov+default_base_moof+frag_keyframe+negative_cts_offsets",
                            video], check=True)
    subprocess.run(ffmpeg + ["-f", "lavfi", "-i", "sine=frequency=800:sample_rate=48000", "-t", "5",
                            "-c:a", "aac", "-ac", "2", *mov, "-frag_duration", "1000000", audio], check=True)
    return read_fragments(video), read_fragments(audio)


def caption_media(audio_init):
    # A single-track stpp init with the same 48 kHz media clock as the AAC fixture.
    sample_entry = box(b"stpp", b"\0" * 6 + b"\0\1http://www.w3.org/ns/ttml\0\0\0")
    stsd = box(b"stsd", bytes(4) + struct.pack(">I", 1) + sample_entry)
    old_moov = child(audio_init, b"moov")
    old_trak = child(old_moov, b"trak")
    old_mdia = child(old_trak, b"mdia")
    old_minf = child(old_mdia, b"minf")
    old_stbl = child(old_minf, b"stbl")
    old_hdlr = child(old_mdia, b"hdlr")
    stbl = box(b"stbl", stsd + b"".join(raw for kind, _, raw in boxes(old_stbl) if kind != b"stsd"))
    minf = box(b"minf", box(b"sthd", bytes(4)) + box(b"dinf", child(old_minf, b"dinf")) + stbl)
    mdia = box(b"mdia", box(b"mdhd", child(old_mdia, b"mdhd")) +
               box(b"hdlr", old_hdlr[:8] + b"subt" + old_hdlr[12:]) + minf)
    trak = box(b"trak", box(b"tkhd", child(old_trak, b"tkhd")) + mdia)
    init = box(b"ftyp", child(audio_init, b"ftyp")) + box(b"moov", box(b"mvhd", child(old_moov, b"mvhd")) +
                 trak + box(b"mvex", child(old_moov, b"mvex")))
    data = (b'<tt xmlns="http://www.w3.org/ns/ttml"><body><div><p begin="0s" end="1s">'
            b'MMT caption</p></div></body></tt>')
    tfhd = box(b"tfhd", struct.pack(">II", 0x20000, 1))
    tfdt = box(b"tfdt", struct.pack(">II", 0, 0))
    mfhd = box(b"mfhd", struct.pack(">II", 0, 1))
    trun = struct.pack(">IIIII", 0x301, 1, 0, 48000, len(data))
    # trun data_offset starts at the moof and includes the 8-byte mdat header.
    offset = 24 + len(mfhd) + len(tfhd) + len(tfdt) + 8 + len(trun)
    trun = trun[:8] + struct.pack(">I", offset) + trun[12:]
    moof = box(b"moof", mfhd + box(b"traf", tfhd + tfdt + box(b"trun", trun)))
    return init, 48000, [Fragment(moof + box(b"mdat", data)[:8], 0, [data])]


def ipv4_checksum(header):
    total = sum(struct.unpack(">10H", header))
    while total > 0xffff:
        total = (total & 0xffff) + (total >> 16)
    return total ^ 0xffff


class Capture:
    def __init__(self, path):
        self.output = path.open("wb")
        self.output.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        self.packet_sequences = {}
        self.clock = 0

    def close(self):
        self.output.close()

    def write(self, destination, payload):
        ip, port = destination
        udp = struct.pack(">HHHH", 10000, port, len(payload) + 8, 0)
        header = struct.pack(">BBHHHBBH4s4s", 0x45, 0, len(udp) + len(payload) + 20, 0, 0,
                             64, 17, 0, SOURCE.packed, ip.packed)
        header = header[:10] + struct.pack(">H", ipv4_checksum(header)) + header[12:]
        frame = bytes.fromhex("01005e7f0c010200000000010800") + header + udp + payload
        self.output.write(struct.pack("<IIII", 1700000000 + self.clock // 1000000,
                                      self.clock % 1000000, len(frame), len(frame)))
        self.output.write(frame)
        self.clock += 400

    def mmtp(self, destination, packet_id, payload_type, payload):
        key = (destination, packet_id)
        sequence = self.packet_sequences.get(key, 0)
        self.packet_sequences[key] = sequence + 1
        # Include a packet counter, QoS fields and an extension on the audio signaling location.
        extension = b"" if destination == BOOTSTRAP else b"\x01\x00\x00\x01\x00"
        flags = 0x60 | (4 if extension else 0)
        header = struct.pack(">BBHIIIH", flags, payload_type, packet_id, 0, sequence, sequence, 0)
        self.write(destination, header + extension + payload)

    def mpu(self, destination, packet_id, mpu, kind, indicator, counter, data, aggregate=False):
        flags = (kind << 4) | 8 | (indicator << 1) | aggregate
        self.mmtp(destination, packet_id, 0, struct.pack(">HBBI", len(data) + 6, flags, counter, mpu) + data)


def mpt(rows):
    body = b"\xfd\x04test\0\0" + bytes([len(rows)]) + b"".join(rows)
    table = b"\x20\x01" + struct.pack(">H", len(body)) + body
    return b"\0\x20\x01" + struct.pack(">H", len(table)) + table


def signed_mpt(content, credentials, tampered=False):
    certificate, key = credentials
    sig = subprocess.run(["openssl", "cms", "-sign", "-binary", "-outform", "DER", "-nosmimecap",
                          "-md", "sha256", "-keyid", "-signer", certificate, "-inkey", key],
                         input=content, stdout=subprocess.PIPE, check=True).stdout
    if tampered:
        content = content[:20] + bytes([content[20] ^ 1]) + content[21:]
    payload = content + struct.pack(">H", len(sig)) + sig
    return b"\x81\x01\x01" + struct.pack(">I", len(payload)) + payload


def asset(kind, packet_id, destination, tuple_list):
    identifier = kind + b"-test"
    locations = b"\x01\0" + struct.pack(">H", packet_id)
    if destination != BOOTSTRAP:
        ip, port = destination
        locations = b"\x02\x01" + SOURCE.packed + ip.packed + struct.pack(">HH", port + 1, packet_id)
        locations += b"\x01" + SOURCE.packed + ip.packed + struct.pack(">HH", port, packet_id)
    entries = b"".join(struct.pack(">IQ", seq, int(round(pts * (1 << 32)))) for seq, pts in tuple_list)
    descriptors = b"\xfe\xfe\x01\0" + struct.pack(">HB", 1, len(entries)) + entries
    return (struct.pack(">BII", 0, 1, len(identifier)) + identifier + kind + b"\xfe" + locations +
            struct.pack(">H", len(descriptors)) + descriptors)


def mfu_header(sample_index, size):
    hint = struct.pack(">IBIIBBII", 1, 1, 1, sample_index, 0, 0, 8, size)
    return hint + box(b"muli", bytes(3))


def send_fragment(capture, media, seq, fragment, lost):
    kind, packet_id, destination, _, _ = media
    movie = fragment.header
    if kind == b"mp4a" and seq == 100:
        moof = child(movie[:-8], b"moof")
        payload = b"".join(box(name, b"".join(raw for kind, _, raw in boxes(body) if kind != b"tfdt"))
                           if name == b"traf" else raw for name, body, raw in boxes(moof))
        movie = box(b"moof", payload) + movie[-8:]
    capture.mpu(destination, packet_id, seq, 1, 0, 0, movie)
    if kind in (b"mp4a", b"ac-4"):
        for pos in range(0, len(fragment.samples), 2):
            units = []
            for index, data in enumerate(fragment.samples[pos:pos + 2], start=pos + 1):
                mfu = struct.pack(">IIIBB", 1, index, 0, 0, 0) + mfu_header(index, len(data)) + data
                units.append(struct.pack(">H", len(mfu)) + mfu)
            capture.mpu(destination, packet_id, seq, 2, 0, 0, b"".join(units), aggregate=True)
        return

    for sample_index, data in enumerate(fragment.samples, start=1):
        parts = [data[pos:pos + 900] for pos in range(0, len(data), 900)]
        if kind == b"avc1" and seq == 101 and sample_index == 1:
            assert len(parts) > 1
            parts.append(b"")  # All media bytes precede the header-only Last fragment.
        order = list(range(len(parts)))
        if len(parts) > 3:
            order[1:3] = (2, 1)
        for part in order:
            if lost and kind == b"avc1" and seq == 101 and sample_index == 1 and part == 1:
                continue
            last = len(parts) - 1
            indicator = 0 if not last else 1 if not part else 3 if part == last else 2
            header = struct.pack(">IIIBB", 1, sample_index, min(part * 900, len(data)), 0, 0)
            if not part:
                header += mfu_header(sample_index, len(data))
            capture.mpu(destination, packet_id, seq, 2, indicator, last - part, header + parts[part])


def fixture(path, video, audio, captions, *, lost=False, audio_only=False, credentials=None, tampered=False,
            audio_codec=b"mp4a"):
    capture = Capture(path)
    try:
        category = 2 if audio_only else 1
        xml = ('<?xml version="1.0" encoding="UTF-8"?>\n'
               '<SLT xmlns="tag:atsc.org,2016:XMLSchemas/ATSC3/Delivery/SLT/1.0/" bsid="55">'
               f'<Service serviceId="{SERVICE}" shortServiceName="MMT test" serviceCategory="{category}">'
               '<BroadcastSvcSignaling slsProtocol="2" slsDestinationIpAddress="239.255.12.1"'
               ' slsDestinationUdpPort="51001" slsSourceIpAddress="172.16.0.1"/></Service></SLT>')
        capture.write((IPv4Address("224.0.23.60"), 4937), b"\x01\0\0\x01" + gzip.compress(xml.encode()))
        # Packet IDs are scoped to the MMTP flow. The simultaneous video uses 20 on BOOTSTRAP.
        tracks = [(audio_codec, 20, AUDIO, audio, Fraction(1, 4))]
        if not audio_only:
            tracks.extend([(b"avc1", 20, BOOTSTRAP, video, Fraction(0)),
                           (b"stpp", 22, BOOTSTRAP, captions, Fraction(1, 2))])
        events = []
        rows = []
        for track in tracks:
            kind, packet_id, destination, (init, scale, fragments), delay = track
            timeline = []
            for index, fragment in enumerate(fragments, 100):
                time = delay + Fraction(fragment.ticks, scale)
                timeline.append((index, time + 3900000000))
                events.append((time, track, index, fragment))
            rows.append(asset(kind, packet_id, destination, timeline))
        table = mpt(rows)
        if credentials:
            table = signed_mpt(table, credentials, tampered)
        if lost:
            # A 32-bit aggregated signaling message with an unrelated short message ahead of the MPT.
            payloads = (b"\xff\xff\x00\x00\x00", table)
            capture.mmtp(BOOTSTRAP, 0, 2, b"\x03\0" +
                         b"".join(struct.pack(">I", len(payload)) + payload for payload in payloads))
        else:
            parts = [table[:17], table[17:91]] + [table[pos:pos + 900] for pos in range(91, len(table), 900)]
            for index, part in enumerate(parts):
                last = len(parts) - 1
                indicator = 1 if index == 0 else 3 if index == last else 2
                capture.mmtp(BOOTSTRAP, 0, 2, bytes([indicator << 6, last - index]) + part)
        for kind, packet_id, destination, (init, _, _), _ in tracks:
            for index, offset in enumerate(range(0, len(init), 900)):
                last = (len(init) - 1) // 900
                indicator = 0 if not last else 1 if not index else 3 if index == last else 2
                capture.mpu(destination, packet_id, 100, 0, indicator, last - index, init[offset:offset + 900])
        for _, track, sequence, fragment in sorted(events, key=lambda event: event[0]):
            send_fragment(capture, track, sequence, fragment, lost)
    finally:
        capture.close()


def probe(path):
    return json.loads(subprocess.check_output(["ffprobe", "-v", "error", "-show_streams", "-show_packets",
                                               "-of", "json", path]))


def verify_compressed_audio(cli, directory, reference, codec, video, captions):
    init, scale, fragments = read_fragments(reference, b"soun")
    input_path = directory / f"{codec}.pcap"
    output_path = directory / f"{codec}.mp4"
    fragments = fragments[:3]
    fixture(input_path, video, (init, scale, fragments), captions, audio_only=True, audio_codec=codec.encode("ascii"))
    subprocess.run([cli, "extract", input_path, "--service", str(SERVICE), "--out", output_path], check=True)
    info = probe(output_path)
    assert len(info["streams"]) == 1 and info["streams"][0]["codec_tag_string"] == codec, info["streams"]
    data = output_path.read_bytes()
    obtained = [data[int(p["pos"]):int(p["pos"]) + int(p["size"])] for p in info["packets"]]
    expected = [sample for fragment in fragments for sample in fragment.samples]
    assert obtained == expected
    played = subprocess.run([cli, "play", input_path, "--service", str(SERVICE), "--stdout", "--fast"],
                            check=True, capture_output=True)
    assert played.stdout == data
    print(f"MMT {codec} playback and extraction preserved {len(expected)} audio access units byte for byte", flush=True)


def verify(cli, directory, ac4_reference, mpegh_reference):
    video, audio = generate_media(directory)
    captions = caption_media(audio[0])
    for name, lost, audio_only in (("av", False, False), ("loss", True, False), ("audio", False, True)):
        capture = directory / (name + ".pcap")
        output = directory / (name + ".mp4")
        fixture(capture, video, audio, captions, lost=lost, audio_only=audio_only)
        result = subprocess.run([cli, "extract", capture, "--service", str(SERVICE), "--out", output],
                                capture_output=True)
        if result.returncode:
            raise RuntimeError(result.stderr.decode())
        info = probe(output)
        tracks = {track["codec_type"]: track for track in info["streams"]}
        assert tracks["audio"]["codec_name"] == "aac" and tracks["audio"]["channels"] == 2, tracks
        if not audio_only:
            assert tracks["video"]["codec_name"] == "h264", tracks
            _, _, output_video = read_fragments(output, b"vide")
            expected_video = [sample for index, fragment in enumerate(video[2]) if not (lost and index == 1)
                              for sample in fragment.samples]
            obtained_video = [sample for fragment in output_video for sample in fragment.samples]
            assert obtained_video == expected_video, f"{name}: unexpected video access units"
            caption = next(track for track in info["streams"] if track["codec_tag_string"] == "stpp")
            first = {track["index"]: min(float(packet["pts_time"]) for packet in info["packets"]
                     if packet["stream_index"] == track["index"])
                     for track in (tracks["video"], tracks["audio"], caption)}
            assert abs(first[tracks["audio"]["index"]] - first[tracks["video"]["index"]] - .25) < .045, first
            assert abs(first[caption["index"]] - first[tracks["video"]["index"]] - .5) < .045, first
            caption_packet = next(packet for packet in info["packets"] if packet["stream_index"] == caption["index"])
            pos, size = int(caption_packet["pos"]), int(caption_packet["size"])
            assert b"MMT caption" in output.read_bytes()[pos:pos + size]
            starts = {}
            for handler in (b"vide", b"soun", b"subt"):
                _, scale, fragments = read_fragments(output, handler)
                starts[handler] = min(Fraction(f.ticks + f.first_presentation, scale) for f in fragments)
            assert abs(starts[b"soun"] - starts[b"vide"] - Fraction(1, 4)) < Fraction(1, 1000), starts
            assert abs(starts[b"subt"] - starts[b"vide"] - Fraction(1, 2)) < Fraction(1, 1000), starts
        else:
            assert "video" not in tracks
        if lost:
            packets = info["packets"]
            times = sorted(float(p["dts_time"]) for p in packets if p["stream_index"] == tracks["video"]["index"])
            assert max(b - a for a, b in zip(times, times[1:])) > 0.9, times
        maps = ["-map", "0:a:0"] if audio_only else ["-map", "0:v:0", "-map", "0:a:0"]
        subprocess.run(["ffmpeg", "-nostdin", "-v", "error", "-xerror", "-i", output, *maps,
                        "-f", "null", "-"], check=True)
        played = subprocess.run([cli, "play", capture, "--service", str(SERVICE), "--stdout", "--fast"],
                                check=True, capture_output=True)
        assert played.stdout == output.read_bytes()
        print(f"MMT fixture {name}: stream and extract matched, audio/video decoded", flush=True)

    certificate = directory / "test-ca.pem"
    key = directory / "test-key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-nodes", "-days", "1",
                    "-subj", "/CN=MMT fixture signing CA", "-addext", "extendedKeyUsage=emailProtection",
                    "-keyout", key, "-out", certificate], check=True, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL)
    for tampered in (False, True):
        path = directory / ("tampered.pcap" if tampered else "signed.pcap")
        fixture(path, video, audio, captions, audio_only=True, credentials=(certificate, key), tampered=tampered)
        parameters = [cli, "play", path, "--service", str(SERVICE), "--fast", "--stdout", "--mmt-ca", certificate]
        result = subprocess.run(parameters, capture_output=True)
        if tampered:
            assert result.returncode and not result.stdout and b"rejected an unverified signed MPT" in result.stderr
        else:
            assert result.returncode == 0 and b"verified signed MPT" in result.stderr, result.stderr
            assert result.stdout == (directory / "audio.mp4").read_bytes()
            without_trust = subprocess.run(parameters[:-2], capture_output=True)
            assert without_trust.returncode and b"rejected an unverified signed MPT" in without_trust.stderr
    print("MMT CMS accepted the trusted MPT and rejected altered or untrusted signals", flush=True)

    if ac4_reference:
        verify_compressed_audio(cli, directory, ac4_reference, "ac-4", video, captions)
    if mpegh_reference:
        verify_compressed_audio(cli, directory, mpegh_reference, "mhm1", video, captions)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("--ac4-reference", type=Path, help="Fragmented MP4 with a clear AC-4 audio track")
    parser.add_argument("--mpegh-reference", type=Path, help="Fragmented MP4 with a clear MPEG-H mhm1 audio track")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temporary:
        verify(args.cli.resolve(), Path(temporary), args.ac4_reference, args.mpegh_reference)
