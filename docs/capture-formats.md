# 命令行抓包格式验收

在 Linux 54 的 Ubuntu 22.04 隔离环境构建和测试。各输入路径统一输出 IPv4 UDP 数据报，之后共用 A/331 的 SLT 发现、ROUTE 和 MMT 播放流程。STLTP 使用固定版 libatsc3 解开隧道和基带包，ALP 路径按 A/330 解析 IPv4 的独立包、分段和拼接。标准定义见 [ATSC A/324、A/330 与 A/331](https://www.atsc.org/atsc-documents/type/3-0-standards/)。

| 输入 | 实测 |
| --- | --- |
| 以太网 IPv4 UDP | 原有 ROUTE、MMT、多节目、AAC、反复停止和重启回归通过 |
| 裸 IPv4 PCAP、双层 VLAN、ALP PCAP | 将真实 ROUTE 和 MMT 流换用这三种封装。各自输出与以太网版本逐字节一致，FFmpeg 严格解码成功。ALP 用例覆盖分段、拼接、可选头和相同 SID 的两个 PLP |
| 接收机 ALP PCAP | Wireshark 的 `ch11-25-slt.pcap` 实际发现 5 个 ROUTE 服务和 1 个 MMT 服务。转为 PCAPNG 后扫描结果一致 |
| 裸 ALP 文件 | 将相同的 ROUTE、MMT 流放入连续的 A/330 包，`play --stdout` 与 `extract` 均输出字节一致的可解码视频。从真实接收机样本中取出 67 条完整 ALP 记录后仍发现相同的 6 个服务 |
| STLTP PCAP | 样本扫描 99,999 条记录，从 BSID 2729 发现 4 个服务。3 路视频分别严格解码 3,000、2,880、2,880 帧。`play --stdout` 在抓包时间约 1.99 秒开始输出媒体，管道严格解码了 960 帧 |
| 同一抓包内的 STLTP 隧道选择 | 在样本前加入另一目的端口的隧道记录后，指定 `239.239.239.98:30000` 仍发现原节目信令。Service 5001 提取结果与原样本逐字节一致 |

STLTP 实测样本的三个节目均保留了 `ac-4` 音轨。Service 5001 的 `play --stdout` 另外使用 LibreMPEG 的 AC-4 解码库验证，得到约 14.72 秒的非静音六声道 PCM。第四个服务 5004 是电子节目指南，`list` 会报告其服务类别，播放或提取时会给出数据服务诊断。[本轮使用的 AC-4 解码库](https://github.com/librempeg/librempeg/tree/dc1dee527b02cadc3e05cf6898e2b89a2ebcad34)

## STLTP 承载 MMT

华盛顿 2019-04-30 的广播网关抓包可从公开镜像取得。原作者的 STLTP 仓库归档在 `2020-04-30-mmt/2019-04-30-dc-stltp.pcap` 记录了同一 Git LFS 指针。该抓包的外层隧道为 `239.0.6.1:30000`，SLT 发现 `JTV` 88.8（BSID 0、Service 16，MMT）。[原作者的仓库归档](https://archive.softwareheritage.org/browse/revision/0f041c6b571e25ad43dc26725bf171432e5eb3c9/) [公开抓包镜像](https://github.com/paulyc/atsc-3.0-mmt-pcaps/blob/21acdea6eea3d37df85906c7b4f43314041fa0de/2019-07-31-stltp/STLTP.239.0.6.1.30000-2019-04-30-dc.pcap)

原件共 249,323,520 字节，SHA-256 与发布的 Git LFS 指针一致。最后一条 PCAP 记录声明 1,414 字节，文件只保存了 856 字节，直接全量扫描原件会在尾部报错。单独扫描全部 174,536 条完整记录，覆盖 594.88 秒，仍发现同一个 MMT 节目。

修复前，视频 MPU 34429 的第 31 个样本有 38,366 字节连续媒体数据，随后是一个零媒体负载的 Last 分片。该分片位于原件的第 16,595,861 字节（从零计数）。播放器曾忽略这个结束标记并丢掉整个 MPU，导致输出时间 39.039 秒处缺约 1 秒视频。修复后，样本仍须通过分片序号、连续偏移和声明长度检查。

在 Linux 54 用未修改的原件重跑前 60 秒，首个媒体片段仍在抓包时间 2.57 秒输出。FFmpeg 严格解码 3,600 帧 1280×720 的 HEVC，连续 60.06 秒，比修复前恢复 60 帧。48 kHz 双声道 AAC-LC 解码 2,769 帧，连续 59.07 秒，峰值 −3.7 dBFS。两轨均通过 55 秒连续解码门槛。

### 重封装回归

将 GPAC 的 `20180405_tr_mmt_60s.pcap` 前 20 秒中的原始 IPv4 数据报重封装到 PLP 0 的 STLTP 测试流。Linux 54 上通过 STLTP 解封装发现 BSID 30、Service 4（18.1），提取的 MP4 与直接输入 IP 抓包逐字节一致。`play --stdout` 在抓包时间 5.72 秒输出首段媒体，FFmpeg 连续解码 900 帧 1920×1080 的 HEVC，共 18 秒。该节目仅包含视频。[原始 GPAC 抓包](https://download.tsi.telecom-paristech.fr/gpac/tests/atsc_pcap/mmt/20180405_tr_mmt_60s.pcap)

另对 ATSC 2025 年 6 月互操作抓包检查了开头 8 MiB 和四个后续截段。成功读出 SLT 的截段均报告 `D-RSAT`（BSID 3784、Service 5001，ROUTE）。验收脚本拒绝该抓包开头的 ROUTE 样本。[ATSC A/200 互操作样本](https://www.atsc-schemas.org/atsc3.0/a200/)

## 复现

```sh
python3 scripts/verify-capture-formats.py build/atsc3-cli /path/to/samples
build/atsc3-cli list /path/to/ch11-25-slt.pcap --full-scan
build/atsc3-cli list /path/to/ch11-25-slt.alp --input-format alp
build/atsc3-cli list /path/to/20200729.1058.stltp.100000.pcap --input-format stltp --full-scan
build/atsc3-cli extract /path/to/20200729.1058.stltp.100000.pcap --input-format stltp \
  --bsid 2729 --service 5001 --out /tmp/stltp-5001.mp4
build/atsc3-cli list /path/to/20200729.1058.stltp.100000.pcap --stltp-destination 239.239.239.98:30000
ffmpeg -v error -xerror -i /tmp/stltp-5001.mp4 -map 0:v:0 -f null -
python3 scripts/verify-stltp-mmt.py build/atsc3-cli /path/to/2019-04-30-dc-stltp.pcap \
  /tmp/gateway-mmt-evidence --destination 239.0.6.1:30000 --bsid 0 --service 16 \
  --scan-seconds 60 --scan-play-seconds 60 --minimum-seconds 55 --require-audio
```

`verify-stltp-mmt.py` 需要 Python 3、FFmpeg 和 FFprobe。可指定 `--destination IP:PORT`、`--bsid` 和 `--service` 选台。列台默认扫描全文件，`--scan-seconds` 可限定抓包时间窗口。默认从抓包开头播放最多 30 秒，要求在 EOF 前开始输出并严格连续解码至少 10 秒视频。`--require-audio` 对第一条音轨应用相同的解码时长门槛。音频连续性允许相对于累计采样时钟有一个采样周期的舍入误差。证据目录记录输入 SHA-256、列台范围、服务、轨道格式、解码帧数、连续解码时间及日志。

| 样本 | SHA-256 |
| --- | --- |
| [libatsc3 STLTP 测试抓包](https://media.githubusercontent.com/media/kansonkong/libatsc3/879c7bad71739e81630e14db7fff627817919d19/src/phy_tests/testdata/stltp/20200729.1058.stltp.100000.pcap) | `1d7e0062e13a9b32c12f723d3f673d7a1e231eef3cd5928a667def9cf5812465` |
| [华盛顿广播网关 STLTP/MMT 原抓包](https://media.githubusercontent.com/media/paulyc/atsc-3.0-mmt-pcaps/21acdea6eea3d37df85906c7b4f43314041fa0de/2019-07-31-stltp/STLTP.239.0.6.1.30000-2019-04-30-dc.pcap) | `557b25006f7cb3d54e13d97f554e931b504aecb7dbac93b626fa2c48bc598aab` |
| [Wireshark ch11-25-slt.pcap](https://wiki.wireshark.org/uploads/35812d74f0d49a361a36491d69697052/ch11-25-slt.pcap) | `b0d1a3a3793630c8954284bc4cef76f561f3b197300e4804a1255c8674187732` |

PCAPNG 需要 libpcap 能以单一链路类型读取。ALP 当前只交付未压缩的 IPv4 UDP。裸流读取器可按 A/330 包长跳过压缩 IP、链路信令、类型扩展和 MPEG-2 TS 包。带额外设备封装的文件仍需先提取 ALP 字节。裸流缺少抓包时间戳，直接向播放器交付媒体时间轴。

真实裸 ALP 用例由 `ch11-25-slt.pcap` 去除文件和记录头得到。原抓包第 7 条记录的 ALP 负载缺两字节，转换时剔除了该记录。截断的裸流会报错，提取过程产生的临时输出会清理。

STLTP 适配器使用无扩展的外层 RTP 头，每次解开一条 IPv4 隧道。指定 `--stltp-destination IP:PORT` 可绕过文件中先出现的其他隧道。STLTP 的签名扩展和 FEC 修复仍待覆盖。
