# ATSC 3.0 File Player

`atsc3-cli` 是 ATSC 3.0 广播抓包的命令行工具。它读取 SLT 节目表，按 Service ID 选择 ROUTE 或 MMT 节目，并输出 fMP4 流或提取 MP4 文件。

## 快速开始

在 Ubuntu 22.04 x86_64 构建。

```bash
sudo apt-get install build-essential cmake ninja-build pkg-config curl ca-certificates \
  libpcap-dev libpcre2-dev libxml2-dev libssl-dev zlib1g-dev
bash scripts/build-linux.sh
build/atsc3-cli --help
```

构建脚本下载并校验固定版本的 libatsc3 源码。已有源码时可以用 `LIBATSC3_SOURCE` 指定其 `src` 目录。

```bash
build/atsc3-cli list samples/T_ROUTE.pcap
build/atsc3-cli play samples/T_ROUTE.pcap --bsid 1234 --service 7 --fast --max-seconds 20 > /tmp/route-stream.mp4
build/atsc3-cli extract samples/T_ROUTE.pcap --bsid 1234 --service 7 --out /tmp/service-7.mp4
```

支持 Ethernet、VLAN、裸 IPv4、ALP PCAP/PCAPNG、连续裸 ALP 和 STLTP 抓包。完整命令、样本下载、音视频验收和故障排查见[命令行使用说明](docs/usage.md)。实现与测试见[输入格式](docs/capture-formats.md)和 [MMT](docs/mmt.md)。
