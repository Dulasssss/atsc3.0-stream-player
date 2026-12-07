# ATSC 3.0 POC 验收

构建和测试在 Linux 54 的 Ubuntu 22.04 x86_64 Bubblewrap 环境完成。固定上游 libatsc3 revision 为 `879c7bad71739e81630e14db7fff627817919d19`。两个主要样本的来源、实测 Service、链路类型和 SHA-256 在 [样本清单](../samples/manifest.json)。

## 参考到独立实现

原版参考工具可编译和发现节目，但其媒体管道对首测样本未交付数据。ROUTE 使用独立 GPAC 提取验证过的 Service 7 分片，MMT 使用 libatsc3 的 MFU、init 和分片头回调重组 Service 4 视频。这两条参考路径各通过了 12 秒严格解码。独立应用从抓包直接读取和重组媒体，运行时使用 libatsc3 与 libpcap，无需 GPAC 或回放网卡。

## 独立应用结果

| 用例 | 状态 | 实测 |
| --- | --- | --- |
| T01 构建 | PASS | 全新目录从已校验的固定源码归档重新构建 libatsc3 与命令行工具 |
| T02 ROUTE 发现 | PASS | BSID 1234，Service 7，17.4 ateme |
| T03 MMT 发现 | PASS | BSID 30，Service 4，18.1 hevc |
| T04 ROUTE 播放 | PASS | 1920×1080 HEVC，完整输入严格解码 4,080 帧、136 秒 |
| T05 MMT 播放 | PASS | 1920×1080 HEVC Main 10，完整输入严格解码 3,200 帧、64 秒 |
| T06 媒体合法性 | PASS | 两路 fMP4 均由 ffprobe 识别，FFmpeg 使用 `-xerror` 解码成功 |
| T07 多节目 | PASS | X01 的 Services 2、4、5、6 和独立解析的 SLT 一致，四个频道各连续解码 22 秒 |
| T08 错误输入与不存在 Service | PASS | 返回非零状态并给出诊断 |
| T09 停止与重开 | PASS | 三次 CLI 中断后均可重新打开 |
| T10 音频输出 | ROUTE PASS | X01 的 Services 2 和 6 均解码了 10 秒 48 kHz 双声道 AAC PCM。MMT 音轨未验收 |

ROUTE 在抓包时间 3.27 秒的字节偏移 1,791,372 处交付第一个媒体片段。MMT 在 5.72 秒的偏移 5,163,870 处交付第一个媒体片段。快读至 EOF 的 CLI 峰值 RSS 分别约 13 MiB 和 15.5 MiB。ROUTE 完整输入丢弃对象 0，MMT 跳过开头和结尾共 2 个不完整 MPU。另从相同 ROUTE 数据转换出 Ethernet PCAPNG，严格解码了 18 秒视频。

X01 的 ROUTE 媒体对象携带逐段从零开始的 sidx 索引，同时 moof 中的 tfdt 保留连续解码时刻。输出跳过分段索引，并按音画共用的时间原点平移 tfdt，保留两条轨道的相对时差。

CLI 验证脚本为 `scripts/verify-player.sh`。后续验证见[输入格式](capture-formats.md)和 [MMT](mmt.md)。
