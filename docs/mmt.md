# MMT 命令行播放

程序以 SLT 发现 MMT 服务，从 MPT 读取媒体资产和 IPv4 UDP 位置。多个 MMTP 流可共同组成同一节目，包 ID 按流区分。MMTP v1 的聚合和分片信令均可交付 MPT，媒体路径处理 MPU 初始化信息、分片元数据和定时 MFU。媒体填充和样本长度按 MMTHSample 与 MP4 样本表检查。规范见 [ATSC A/331](https://www.atsc.org/atsc-documents/3312017-signaling-delivery-synchronization-error-protection/)。

播放器分别重组视频、音频和字幕。每种媒体选取一个资产，启动时优先采用信令标记的默认资产。MPU 时间戳描述符与 MP4 的 composition offset 决定共同的时间轴。缺失媒体数据时跳过不完整 MPU，保留有时间戳的后续 MPU 的间隔。单轨可按样本时长续接，合并其他轨需要取得可对齐的初始媒体。

## 复现

```sh
build/atsc3-cli list /path/to/mmt.pcap --full-scan
build/atsc3-cli play /path/to/mmt.pcap --service 4 --fast > /tmp/mmt-pipe.mp4
build/atsc3-cli extract /path/to/mmt.pcap --service 4 --out /tmp/mmt-service-4.mp4
python3 scripts/verify-mmt.py build/atsc3-cli
python3 scripts/verify-mmt.py build/atsc3-cli --ac4-reference /path/to/clear-ac4-fragmented.mp4
python3 scripts/verify-mmt.py build/atsc3-cli --mpegh-reference /path/to/clear-mhm1-fragmented.mp4
```

回归脚本需要 Python 3、带 libx264 和 AAC 编码器的 FFmpeg、FFprobe 和 OpenSSL 命令。可选的 AC-4 输入可以用已验证的 STLTP 样本提取。[抓包来源和提取命令](capture-formats.md)

`--mmt-ca FILE` 为离线样本指定 PEM 信任链，并要求签名 MPT。默认路径可用 LLS 证书表调用固定版 libatsc3 的 CMS 验签逻辑。已验证签名的 MPT 不会被后续未签名 MPT 替换。签名覆盖内层消息。证书体系和验证时效参考 [ATSC A/360](https://www.atsc.org/atsc-documents/3602018-atsc-3-0-security-service-protection/)。

## 验收

| 用例 | Linux 54 实测 |
| --- | --- |
| 真实 MMT 抓包 `20180405_tr_mmt_60s.pcap` | 32 个完整 MPU，3,200 帧 HEVC，64 秒全长严格解码 |
| 生成的 H.264、AAC、TTML 测试流 | 跨流重复包 ID、聚合的音频 MFU、乱序的媒体分片和分片 MPT 均通过。H.264 与双声道 AAC 严格解码。TTML 样本和时间戳保留在 MP4。文件提取与管道播放的字节相同 |
| 时间轴和丢包 | 用人工设置的 250 ms 音频和 500 ms 字幕偏移核对输出。带零负载 Last 分片的完整视频样本逐字节保留。去掉一个有媒体负载的分片后仍跳过受损 MPU，后续视频可解码，且 DTS 保留缺段间隔 |
| 纯音频 MMT | 单独输出双声道 AAC，无视频资产也能播放 |
| 签名 MPT | 本地测试信任链通过验签，篡改的签名内容和缺少信任链的样本被拒绝 |
| AC-4 | 将真实 STLTP/ROUTE 样本中的清晰 AC-4 音频重封装为 MMT，管道播放和提取均逐字节保留 180 个音频访问单元。外部 LibreMPEG 解码库输出 141 帧、约 4.70 秒非静音六声道 PCM |
| MPEG-H `mhm1` | 将 Fraunhofer CICP 2 测试音轨重封装为纯音频 MMT。管道播放和提取均逐字节保留 29 个音频访问单元，Fraunhofer 解码器输出 0.6 秒、48 kHz 双声道 PCM。[测试码流](https://github.com/Fraunhofer-IIS/mpegh-test-content/tree/405e2ef0366e837ca8ebf5a20b4b9863861d9a96/transport_layer_test_content/CICP_02) |

Wireshark 的真实 ALP 抓包含两组 CDT 和签名 LLS。使用固定版 A/360 CA，OpenSSL 按抓包时间验证两组签名均通过。播放器在当前时间正确拒绝这两组过期证书。真实 MMT 的签名 MPT、证书更新及信任链组合仍待验收。[Wireshark 真实 CDT 和签名 LLS 样本](https://wiki.wireshark.org/SampleCaptures#lls-low-level-signalling-protocol)

GPAC 能从 MMT 提取结果中将文字 TTML 转成 WebVTT，FFmpeg 渲染结果有 25 帧出现字幕像素。这组夹具的 TTML 文档时间与 MP4 样本时间相差约 0.5 秒，外部转换使用了文档时间。广播字幕的时间同步仍待验收。[ATSC A/343 字幕时序](https://www.atsc.org/wp-content/uploads/2025/08/A343-2025-07-Captions-and-Subtitles.pdf)

当前验收覆盖离线清晰媒体。FEC 修复、加密或 DRM、IPv6、宽带混合交付、跨资产分层解码、MA3 应用和应急信令的业务处理仍待覆盖。
