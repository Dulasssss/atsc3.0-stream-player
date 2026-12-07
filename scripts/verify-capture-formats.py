#!/usr/bin/env python3
"""Check capture encapsulation using the project's ROUTE and MMT test streams."""

import argparse
from contextlib import ExitStack
from ipaddress import IPv4Address
from itertools import islice
import json
from pathlib import Path
import shutil
from socket import inet_aton
import struct
import subprocess
import tempfile


def records(path):
    with path.open("rb") as capture:
        # The checked media samples use classic little-endian, microsecond Ethernet PCAP.
        header = capture.read(24)
        if header[:4] != b"\xd4\xc3\xb2\xa1" or struct.unpack_from("<I", header, 20)[0] != 1:
            raise ValueError(f"expected little-endian Ethernet PCAP: {path}")
        first = None
        while record := capture.read(16):
            second, usec, captured, original = struct.unpack("<IIII", record)
            timestamp = second + usec / 1_000_000
            if first is None:
                first = timestamp
            if timestamp - first > 20:
                return
            frame = capture.read(captured)
            if len(frame) == original and frame[12:14] == b"\x08\x00":
                ip_length = int.from_bytes(frame[16:18], "big")
                yield second, usec, frame[:14], frame[14:14 + ip_length]


def alp(payload, flags=0, extra=b""):
    return struct.pack(">H", flags | (len(payload) & 0x07ff)) + extra + payload


def write_alp(captures, second, usec, frame):
    write_record(captures[289], second, usec, frame)
    captures["raw-alp"].write(frame)


def encapsulate_group(group, captures):
    for second, usec, ethernet, ip in group:
        for link, frame in (
            (1, ethernet + ip),
            (101, ip),
            ("vlan", ethernet[:12] + bytes.fromhex("88a80001810000020800") + ip),
        ):
            write_record(captures[link], second, usec, frame)

    if len(group) != 8:
        for second, usec, _, ip in group:
            write_alp(captures, second, usec, alp(ip))
        return
    # A/330 single, segmented, extended and concatenated packets. The two concatenation
    # cases exercise both odd and even numbers of 12-bit component length fields.
    parts = [entry[3] for entry in group]
    left = len(parts[1]) // 2
    right = len(parts[2]) // 2
    plp_one = alp(b"", 0x0800, bytes.fromhex("05 f1 00 04"))
    plp_two = alp(b"", 0x0800, bytes.fromhex("05 f1 00 08"))
    pair = parts[3] + parts[4]
    pair_lengths = (len(parts[3]) << 4).to_bytes(2, "big")
    pair_header = bytes([(len(pair) >> 11) << 4]) + pair_lengths
    triple = b"".join(parts[5:8])
    triple_lengths = ((len(parts[5]) << 12) | len(parts[6])).to_bytes(3, "big")
    triple_header = bytes([((len(triple) >> 11) << 4) | 2]) + triple_lengths
    for index, frame in (
        (0, alp(parts[0], 0x0800, bytes.fromhex("07 09 f0 00 01"))),
        (1, plp_one),
        (1, alp(parts[1][:left], 0x1000, b"\x02\x09")),
        (2, plp_two),
        (2, alp(parts[2][:right], 0x1000, b"\x02\x09")),
        (2, plp_one),
        (2, alp(parts[1][left:], 0x1000, b"\x0e\x09")),
        (2, plp_two),
        (2, alp(parts[2][right:], 0x1000, b"\x0e\x09")),
        (4, alp(pair, 0x1800, pair_header)),
        (7, alp(triple, 0x1800, triple_header)),
    ):
        write_alp(captures, *group[index][:2], frame)


def write_record(capture, second, usec, frame):
    capture.write(struct.pack("<IIII", second, usec, len(frame), len(frame)))
    capture.write(frame)


STLTP_TEST_DESTINATION = "239.255.254.1"


def tunnel_ip(destination, payload):
    udp = struct.pack(">HHHH", 30000, 30000, 8 + len(payload), 0)
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp) + len(payload), 0, 0, 32, 17, 0,
                     inet_aton("192.0.2.1"), inet_aton(destination))
    total = sum(struct.unpack(">10H", ip))
    total = (total & 0xffff) + (total >> 16)
    checksum = (~((total & 0xffff) + (total >> 16))) & 0xffff
    return ip[:10] + struct.pack(">H", checksum) + ip[12:] + udp + payload


def create_stltp_mmt_fixture(source, destination):
    # Controlled receive-path fixture. Preserve the source IPv4 packets and their timestamps.
    # Each PLP 0 baseband packet contains one A/330 IPv4 ALP packet, starting at pointer zero.
    ethernet = bytes.fromhex("01005e7ffe010200000000010800")
    sequence = 0
    with destination.open("xb") as output:
        output.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for second, usec, _, packet in records(source):
            if not 20 <= len(packet) <= 0x07ff:
                raise ValueError(f"source IPv4 packet cannot fit in a single ALP packet: {len(packet)} bytes")
            baseband = b"\x00" + alp(packet)
            timestamp = ((second & 0x3fffff) << 10) | (usec // 1000)
            # Two inner RTP packets for a large baseband packet. One tunneled IP packet per outer RTP packet.
            for offset in range(0, len(baseband), 1300):
                inner_rtp = struct.pack(">BBHII", 0x80, 0xce if offset == 0 else 0x4e,
                                        sequence, timestamp, len(baseband) if offset == 0 else 0)
                inner_ip = tunnel_ip("239.0.51.48", inner_rtp + baseband[offset:offset + 1300])
                outer_rtp = struct.pack(">BBHII", 0x80, 0xe1, sequence, 0x0043ff00, 0)
                outer_ip = tunnel_ip(STLTP_TEST_DESTINATION, outer_rtp + inner_ip)
                write_record(output, second, usec, ethernet + outer_ip)
                sequence = (sequence + 1) & 0xffff


def create_samples(source, paths):
    with ExitStack() as stack:
        captures = {link: stack.enter_context(path.open("wb")) for link, path in paths.items()}
        for link, capture in captures.items():
            if link != "raw-alp":
                capture.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 262144, 1 if link == "vlan" else link))
        raw = captures["raw-alp"]
        # Non-IP payloads in a raw stream must be skipped using their actual framing.
        raw.write(alp(b"signaling", 0x8000, bytes.fromhex("01 00 00 01 0f")))
        raw.write(alp(b"compressed", 0x4000))
        raw.write(alp(b"extended", 0xc800, bytes.fromhex("05 ab cd f0 00 ff")))
        raw.write(b"\xe0" + bytes(16 * 187))
        raw.write(b"\xe5\x80" + bytes(2 * 184 + 3))
        source_records = records(source)
        while group := list(islice(source_records, 8)):
            encapsulate_group(group, captures)


def verify(cli, directory, source, service_id, protocol):
    paths = {link: directory / f"{link}.pcap" for link in (1, 101, "vlan", 289)}
    paths["raw-alp"] = directory / "input.alp"
    create_samples(source, paths)
    outputs = {}
    expected_services = None
    for link, path in paths.items():
        options = ["--input-format", "alp"] if link == "raw-alp" else []
        result = json.loads(subprocess.check_output([cli, "list", path, "--full-scan", *options]))
        assert result["scanComplete"], result
        assert any(service["serviceId"] == service_id and service["slsProtocol"] == protocol
                   for service in result["services"]), result
        if link == 1:
            expected_services = result["services"]
        if link == "raw-alp":
            assert result["scanSeconds"] is None and result["services"] == expected_services, result
        output = directory / f"{link}.mp4"
        subprocess.run([cli, "extract", path, "--service", str(service_id), "--out", output, *options], check=True)
        outputs[link] = output.read_bytes()
    for link, output in outputs.items():
        assert output == outputs[1], f"{link} changed the extracted video"
    played = subprocess.run([cli, "play", paths["raw-alp"], "--input-format", "alp",
                             "--service", str(service_id), "--stdout"], check=True, capture_output=True)
    assert played.stdout == outputs["raw-alp"]
    assert b"first_media capture_seconds=n/a" in played.stderr and b"eof=0" in played.stderr
    subprocess.run(["ffmpeg", "-nostdin", "-v", "error", "-xerror", "-i", directory / "raw-alp.mp4",
                    "-map", "0:v:0", "-f", "null", "-"], check=True)
    print(f"Ethernet, raw IP, QinQ, ALP PCAP and raw ALP produced identical decodable {protocol} output", flush=True)

    if protocol == "ROUTE":
        verify_invalid_raw(cli, paths["raw-alp"], directory)
    elif protocol == "MMT":
        wrapped = directory / "stltp-mmt-rewrapped.pcap"
        create_stltp_mmt_fixture(source, wrapped)
        evidence = directory / "stltp-mmt-result"
        subprocess.run(["python3", Path(__file__).with_name("verify-stltp-mmt.py"), cli, wrapped, evidence,
                        "--destination", f"{STLTP_TEST_DESTINATION}:30000", "--service", str(service_id)], check=True)
        if (evidence / "service.mp4").read_bytes() != outputs[1]:
            raise RuntimeError("STLTP re-encapsulation changed the extracted MMT media")
        print("STLTP re-encapsulation preserved the extracted MMT media", flush=True)


def verify_invalid_raw(cli, source, directory):
    options = ["--input-format", "alp"]
    result = subprocess.run([cli, "list", source, *options, "--scan-seconds", "1"], capture_output=True)
    assert result.returncode != 0 and b"no capture timestamps" in result.stderr

    reserved = directory / "reserved.alp"
    reserved.write_bytes(b"\x20")
    result = subprocess.run([cli, "list", reserved, *options], capture_output=True)
    assert result.returncode != 0 and b"reserved packet type 1" in result.stderr

    truncated = directory / "truncated.alp"
    shutil.copyfile(source, truncated)
    with truncated.open("ab") as output:
        output.write(b"\x00\x20\x00")
    destination = directory / "truncated.mp4"
    result = subprocess.run([cli, "extract", truncated, *options, "--service", "7", "--out", destination],
                            capture_output=True)
    assert result.returncode != 0 and b"truncated raw ALP packet" in result.stderr
    assert not destination.exists()


def verify_stltp_destination(cli, directory, source):
    combined = directory / "two-tunnels.pcap"
    first_second, first_usec, _, _ = next(records(source))
    marker = next(record for record in records(source)
                  if len(record[3]) > 40 and record[3][0] == 0x45 and record[3][28:30] == b"\x80\xe1")
    _, _, ethernet, ip = marker
    address = IPv4Address(ip[16:20])
    port = struct.unpack_from(">H", ip, 22)[0]
    spare_port = 65000 if port != 65000 else 65001
    other_tunnel = bytearray(ip)
    struct.pack_into(">H", other_tunnel, 22, spare_port)
    struct.pack_into(">H", other_tunnel, 26, 0)  # UDP checksum is optional on IPv4.
    with combined.open("wb") as capture:
        capture.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        write_record(capture, first_second, first_usec, ethernet + other_tunnel)
        for second, usec, ethernet, ip in records(source):
            write_record(capture, second, usec, ethernet + ip)

    default = ["--input-format", "stltp"]
    chosen = ["--stltp-destination", f"{address}:{port}"]
    auto_result = json.loads(subprocess.check_output([cli, "list", combined, *default, "--full-scan"]))
    chosen_result = json.loads(subprocess.check_output([cli, "list", combined, *chosen, "--full-scan"]))
    assert chosen_result["packets"]["udp"] > auto_result["packets"]["udp"]
    assert any(service["serviceId"] == 5001 for service in chosen_result["services"]), chosen_result

    output = []
    for path, options, name in ((source, default, "original"), (combined, chosen, "selected")):
        mp4 = directory / f"{name}.mp4"
        subprocess.run([cli, "extract", path, *options, "--service", "5001", "--max-seconds", "16",
                        "--out", mp4], check=True)
        output.append(mp4.read_bytes())
    assert output[0] == output[1]
    print(f"Selected STLTP tunnel {address}:{port} and preserved the extracted media", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("samples", type=Path)
    args = parser.parse_args()
    for protocol, sample, service in (
        ("ROUTE", "T_ROUTE.pcap", 7),
        ("MMT", "20180405_tr_mmt_60s.pcap", 4),
    ):
        with tempfile.TemporaryDirectory() as temporary:
            verify(args.cli.resolve(), Path(temporary), args.samples.resolve() / sample, service, protocol)
    stltp = args.samples.resolve() / "20200729.1058.stltp.100000.pcap"
    if stltp.is_file():
        with tempfile.TemporaryDirectory() as temporary:
            verify_stltp_destination(args.cli.resolve(), Path(temporary), stltp)
