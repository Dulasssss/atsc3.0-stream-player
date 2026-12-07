# ATSC 3.0 命令行使用说明

`atsc3-cli` 从离线广播抓包列出台站并重组节目媒体。节目表和媒体流使用标准输出，进度和错误使用标准错误。

## 安装与构建

以下命令适用于 Ubuntu 22.04 x86_64。

```bash
git clone https://github.com/Dulasssss/atsc3.0-stream-player.git
cd atsc3.0-stream-player
sudo apt-get install build-essential cmake ninja-build pkg-config curl ca-certificates \
  libpcap-dev libpcre2-dev libxml2-dev libssl-dev zlib1g-dev
bash scripts/build-linux.sh
build/atsc3-cli --help
```

可选安装到个人目录。

```bash
cmake --install build --prefix "$HOME/.local"
```

FFmpeg、FFprobe、Python 3 和 OpenSSL 命令供后面的解码检查和回归使用。

```bash
sudo apt-get install ffmpeg python3 openssl
```

## 下载并校验样本

```bash
curl -fL --retry 2 \
  https://download.tsi.telecom-paristech.fr/gpac/tests/atsc_pcap/T_ROUTE.pcap \
  -o samples/T_ROUTE.pcap
curl -fL --retry 2 \
  https://download.tsi.telecom-paristech.fr/gpac/tests/atsc_pcap/mmt/20180405_tr_mmt_60s.pcap \
  -o samples/20180405_tr_mmt_60s.pcap
(cd samples && sha256sum -c SHA256SUMS)
```

样本的来源、格式和节目编号见[样本清单](../samples/manifest.json)。真实 STLTP 捕获及校验值见[抓包验收](capture-formats.md)。

## 列台、播放与提取

```bash
build/atsc3-cli list samples/T_ROUTE.pcap
build/atsc3-cli list samples/20180405_tr_mmt_60s.pcap --full-scan

build/atsc3-cli play samples/20180405_tr_mmt_60s.pcap --bsid 30 --service 4 \
  --fast --max-seconds 20 > /tmp/mmt-stream.mp4

build/atsc3-cli extract samples/T_ROUTE.pcap --bsid 1234 --service 7 \
  --out /tmp/route-service-7.mp4
```

- `list` 输出 JSON。使用 `services[].serviceId` 和 `bsid` 选节目。带抓包时间戳的输入默认列台前 10 秒，可用 `--scan-seconds N` 扩展范围或用 `--full-scan` 扫到文件结尾。
- `play` 将 fMP4 写入管道或重定向文件。默认按抓包时间读取，`--fast` 取消读取节奏限制。`--stdout` 是兼容旧命令的可选参数。
- `extract` 支持指定 `.mp4` 文件名或输出目录。目录模式生成 `service-ID.mp4`，遇到已存在的目标会报错。
- `--max-seconds N` 限制从抓包开头读取的时间，适合快速验证和处理已知尾部截断的抓包。用 Ctrl+C 停止运行。

也可以将实时输出直接交给解码命令。

```bash
set -o pipefail
build/atsc3-cli play samples/T_ROUTE.pcap --bsid 1234 --service 7 --fast --max-seconds 20 |
  ffmpeg -nostdin -v error -xerror -f mov -i pipe:0 -map 0:v:0 -map '0:a?' -f null -
```

纯音频节目可在 FFmpeg 命令中用 `-map 0:a:0` 选择音轨。

## ALP 与 STLTP

默认按链路类型识别 Ethernet、VLAN、裸 IPv4 和 `LINKTYPE_ATSC_ALP` 的 PCAP/PCAPNG。连续裸 ALP 用 `--input-format alp`，列台从头读取，`scanSeconds` 为 `null`。`--scan-seconds` 和 `--max-seconds` 需要抓包时间戳。

```bash
build/atsc3-cli list /path/to/capture.alp --input-format alp

build/atsc3-cli list samples/2019-04-30-dc-stltp.pcap \
  --stltp-destination 239.0.6.1:30000 --scan-seconds 60
build/atsc3-cli extract samples/2019-04-30-dc-stltp.pcap \
  --stltp-destination 239.0.6.1:30000 --bsid 0 --service 16 \
  --max-seconds 60 --out /tmp/jtv.mp4
```

用 `--input-format stltp` 读取 STLTP 抓包，或直接使用 `--stltp-destination IP:PORT` 指定隧道。示例里的 JTV 原件末尾一条记录不完整，使用限时列台和提取可直接读取已验证的前段。对应下载入口和 SHA-256 见[抓包验收](capture-formats.md#复现)。

## 验收与排查

```bash
bash scripts/verify-player.sh build/atsc3-cli samples
python3 scripts/verify-mmt.py build/atsc3-cli
python3 scripts/verify-capture-formats.py build/atsc3-cli samples
python3 scripts/verify-stltp-mmt.py build/atsc3-cli samples/2019-04-30-dc-stltp.pcap \
  /tmp/jtv-evidence --destination 239.0.6.1:30000 --bsid 0 --service 16 \
  --scan-seconds 60 --scan-play-seconds 60 --minimum-seconds 55 --require-audio
```

- 列台为空时，先确认输入类型及 STLTP 目的地址，再延长扫描时间。Service ID 重复时加 `--bsid`。
- 文件能提取但音轨无法解码时，用 `ffprobe -show_streams 文件.mp4` 检查编码类型。AC-4 和 MPEG-H 的解码需要相应解码器，TTML 可随媒体保留。
- MMT 私有信任链样本可以用 `--mmt-ca 文件.pem` 要求 MPT 验签。签名、时间轴及音轨覆盖见 [MMT 说明](mmt.md)。
- 支持范围覆盖离线清晰媒体。DRM、STLTP 的 FEC 修复、IPv6 和 ALP 压缩 IP 还未覆盖。
