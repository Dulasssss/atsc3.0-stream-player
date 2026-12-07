# 上游接口

固定版本见 `logs/poc01a/source-revisions.txt`。应用链接 Ubuntu 上从该版本构建的 `libatsc3.o`。

| 功能 | 入口 | 所有权与运行方式 |
|---|---|---|
| 离线抓包 | libpcap 的 `pcap_open_offline` 和 `pcap_next_ex` | 报文视图只在下一次读取前有效。应用检查 Ethernet、IPv4 和 UDP 边界 |
| SLT 和会话 | `atsc3_lls.c` 的 `lls_table_create_or_update_from_lls_slt_monitor` 与 `atsc3_lls_table_find_slt_if_signedMultiTable` | monitor 管理活跃信令对象。应用复制节目字段，释放包缓冲 |
| ROUTE LCT | `atsc3_alc_rx.c` 的 `alc_rx_analyze_packet_a331_compliant` 和 `alc_packet_free` | 上游解析 LCT。应用根据 S-TSID 中的 `ContentInfo` 或文件模板映射到 MPD，按字节覆盖范围发布完整对象，再合流音画分片 |
| MMT | 本项目 `src/mmt_transport.cpp`、`src/mmt.cpp` | 按 MPT 的流地址和 packet_id 查找媒体组件，用有界缓存重组聚合与分片数据单元。签名 MPT 可用 LLS 证书表和上游 CMS 验证接口 |
| MMT 参考工具 | `listener_tests/atsc3_mmt_context_mfu_depacketizer_test_from_demuxed_pcap.cpp` | 上游参考工具可恢复完整 MFU。应用生成 fMP4，并使用 MPU 时间戳描述符与样本的 composition offset 对齐各轨 |
| 媒体输出 | CLI 的 `play` 和 `extract` | fMP4 写入标准输出或由临时文件原子发布到目标路径 |

旧 ROUTE 样本以动态码点 128 和旧的 S-TSID 字段拼写传输视频。兼容分支仅在 S-TSID 声明匹配的视频源流后，用 LCT 源流负载标识中的字节偏移恢复媒体。GPAC 用于独立验证参考分片，播放器运行时无需 GPAC。
