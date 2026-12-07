# ATSC 3.0 File Player — 开发计划与 POC 01

> 版本：0.1 · 2026-12-03 · 面向个人业余开发及 AI Coding Agent
>
> 项目定位：通过命令行打开 ATSC 3.0 抓包，发现 Service，选择节目，持续输出 MMT 或 ROUTE 媒体。
>
> 本文保留早期 POC 的计划和技术背景。当前的构建、命令与验收见[使用说明](docs/usage.md)。

## 1. 目标与技术决策

命令行接收抓包路径，输出节目表，并按 Service ID 输出媒体。媒体可以在读取完全部抓包前交付。

第一开发平台选择 Ubuntu 22.04 x86_64。用 FFmpeg 和 FFprobe 验证解码、轨道和时间戳。

| 层 | 初期选型 | 理由 |
|---|---|---|
| 输入 | libpcap，Ethernet IPv4 UDP multicast PCAP | 先统一输入，避免物理层复杂性 |
| 信令与传输 | libatsc3 | 复用 LLS/SLT、MMTP、ROUTE/LCT 及媒体恢复 |
| 原版验证 | libatsc3 参考工具与 Bento4 | 验证双协议媒体重组能力 |
| 命令行工具 | C/C++17、CMake | 便于回归测试 |
| 播放输出 | 通过标准输出交付 fMP4 | 由管道接收端消费媒体 |
| 缓存 | 每个播放会话独立的临时目录 + 有界内存队列 | 容易观察、验证及排查媒体问题 |

**POC 01 的定义：** 对两份真实、非 DRM 的 PCAP（MMT 与 ROUTE 各一份），首先跑通上游参考工具，再证明独立 CLI 可以读取文件、发现 Service、选择 Service、持续输出可解码媒体。最后以真实日志和解码结果验收。第一阶段不要求完整音频兼容、Seek、STLTP/raw ALP、DRM、字幕、广播应用或混合传输 Service。

## 2. 测试流：优先下载这些文件

### 2.1 首选：GPAC / Télécom Paris 测试库

目录已查阅，包含如下实际列出的文件。文件大小为网站显示的近似值，协议根据目录或文件名初步判断，仍须在下载后通过实际信令确认。它们来自 2018 年，可能存在早期版本信令、缺包或非当前规范行为。

| ID | 文件 | 大小 | 用途 | 直接下载 |
|---|---|---:|---|---|
| R01 | `T_ROUTE.pcap` | 95 MB | 第一份 ROUTE 测试流 | [下载](https://download.tsi.telecom-paristech.fr/gpac/tests/atsc_pcap/T_ROUTE.pcap) |
| M01 | `20180405_tr_mmt_60s.pcap` | 57 MB | 第一份 MMT 测试流 | [下载](https://download.tsi.telecom-paristech.fr/gpac/tests/atsc_pcap/mmt/20180405_tr_mmt_60s.pcap) |
| X01 | `multiplex_atsc3.pcap` | 241 MB | 多 Service 验证候选（需确认实际节目数量及协议） | [下载](https://download.tsi.telecom-paristech.fr/gpac/tests/atsc_pcap/multiplex_atsc3.pcap) |
| R02 | `2018-03-28_st_adi_600s.pcap` | 81 MB | 补充回归候选，实际协议和内容待识别 | [下载](https://download.tsi.telecom-paristech.fr/gpac/tests/atsc_pcap/2018-03-28_st_adi_600s.pcap) |

来源：[主目录](https://download.tsi.telecom-paristech.fr/gpac/tests/atsc_pcap/) · [MMT 子目录](https://download.tsi.telecom-paristech.fr/gpac/tests/atsc_pcap/mmt/)。建议首先仅下载 R01、M01，总计约 152 MB（另需预留解封装空间）。

### 2.2 备用来源

| 来源 | 用途 / 注意事项 |
|---|---|
| [Airwavz Captures](https://redzonereceiver.tv/captures) | 汇总第三方下载入口，包括 2025 年 ATSC InterOp RSAT 流；后者不是已确认的双协议 A/V 样本，不作为首测 |
| [原作者 MMT/ROUTE PCAP 仓库](https://github.com/jjustman/atsc-3.0-mmt-pcaps) | README 推荐来源，但本次无法访问；早期部分 capture 有 MFU loss，不能依赖该地址作为唯一来源 |
| [原作者 STLTP PCAP 仓库](https://github.com/jjustman/atsc3_stltp_pcaps) | 后续 STLTP 测试候选；本次未验证具体文件能否完整下载和播放 |
| [Wireshark SampleCaptures](https://wiki.wireshark.org/SampleCaptures) | 可找 ALC/LCT/ROUTE/MMTP 小样本用于协议单测；不能默认具备完整节目 |

遵守各测试流来源的使用条款；不要把大型 PCAP 或未经授权的媒体内容提交到 Git。建议以 URL、SHA-256 和本地检测结果记录测试数据。

### 2.3 下载与环境初始化

以下命令在 Ubuntu bash 运行。建议使用普通用户；仅安装系统包和隔离网络配置需要 sudo。

```bash
sudo apt update
sudo apt install -y git curl ca-certificates build-essential cmake ninja-build \
  pkg-config libpcap-dev libssl-dev zlib1g-dev \
  ffmpeg tcpreplay tcpdump tshark iproute2 file ripgrep jq

export WORK="$HOME/atsc3-player"
mkdir -p "$WORK"/{samples,third_party,artifacts,logs,scripts}
cd "$WORK/samples"
BASE=https://download.tsi.telecom-paristech.fr/gpac/tests/atsc_pcap
curl -fL --retry 3 -C - -o T_ROUTE.pcap "$BASE/T_ROUTE.pcap"
curl -fL --retry 3 -C - -o 20180405_tr_mmt_60s.pcap "$BASE/mmt/20180405_tr_mmt_60s.pcap"
# 可选：多节目候选
# curl -fL --retry 3 -C - -o multiplex_atsc3.pcap "$BASE/multiplex_atsc3.pcap"
sha256sum ./*.pcap | tee SHA256SUMS
file ./*.pcap
capinfos ./*.pcap | tee "$WORK/logs/capinfos.txt"
```

首次生成的 SHA256SUMS 是本地基线，不是发布者提供的真实性校验值。若下载出现错误页、HTML 或 Git LFS pointer，禁止当作 PCAP 使用。`curl -C -` 依赖服务器支持 Range；若续传失败，删除不完整文件再下载。

### 2.4 不运行 libatsc3 也能做的预检

```bash
cd "$WORK"
for f in samples/*.pcap; do
  echo "=== $f ==="
  tshark -n -r "$f" -q -z conv,udp
  tshark -n -r "$f" -Y 'ip.dst == 224.0.23.60 && udp.dstport == 4937' \
    -T fields -e frame.number -e frame.time_relative -e ip.src -e udp.length | head -20
  tshark -n -r "$f" -Y 'frame.cap_len < frame.len' \
    -T fields -e frame.number | head -10
done | tee logs/pcap-preflight.txt
```

LLS 常用目标组播 `224.0.23.60:4937`。如果没找到，不要直接判定为坏流：可能是 STLTP、raw IP 链路类型、纯媒体流、缺失 LLS、早期测试格式等。检查 `capinfos` 的封装类型、抓包起止时间、截断、IP/UDP 统计。必要时用 tshark 查看实际负载，普通 Wireshark 不一定能完整解析 ATSC 3.0 私有协议；项目的 Wireshark dissector 可作为补充。首轮只接受能明确获得 SLT 且具有可解码视频的样本；否则替换样本并保留失败记录。

每个样本建立 `samples/manifest.json` 条目：URL、SHA256、文件大小、链路类型、捕获时长、是否找到 LLS、实际 Service ID 列表、协议、DRM 状态、音视频 codec、是否确认首帧。未验证字段用 null，不能凭文件名填写实际 Service ID 或音频编码。

## 3. 获取及编译 libatsc3

### 3.1 源码选择与版本固定

首选 [kansonkong/libatsc3](https://github.com/kansonkong/libatsc3)，备选 [jensk-dk/libatsc3_2](https://github.com/jensk-dk/libatsc3_2)。两者 README 可访问，原作者仓库当前访问情况不确定。先固定 fork 的实际 commit，不混用两份源码。

```bash
cd "$WORK/third_party"
git clone https://github.com/kansonkong/libatsc3.git
cd libatsc3
git rev-parse HEAD | tee "$WORK/logs/libatsc3-revision.txt"
git submodule status | tee "$WORK/logs/submodule-status.txt"
cat .gitmodules
# 先审查各 URL，只初始化实际构建需要的公开子模块：
# GIT_TERMINAL_PROMPT=0 git submodule update --init -- <已确认公开的路径>
```

禁止盲目递归克隆所有私有 PHY 模块、输入 GitHub 密码或为 POC 修改真实 Tuner 驱动。若公共依赖无法获取，记录缺失项；只在确认对应目标不使用它们时剥离依赖。记录所有第三方 commit、编译器版本与 patch。

### 3.2 上游构建脚本的已知风险

实际入口为 `src/build_linux.sh`，README 也提及 `src` 下 `make all`。已查阅 fork 的脚本，它会安装依赖、在系统 `/usr/include` 创建 `xlocale.h` 链接、构建自带的旧 libmicrohttpd、Bento4、OpenSSL、SRT，再进行完整 make。**不要直接在有 ROCm 等重要环境的主服务器上原样执行该脚本。** 它还会移动或删除部分源码树内的构建目录，并且未固定 Bento4 revision。

优先在干净 Ubuntu 22.04 VM 或容器内运行原版参考构建。原版脚本仅作为依赖和构建顺序参考，保留日志，不通过升级或替换宿主系统 OpenSSL 修复编译。

```bash
cd "$WORK/third_party/libatsc3"
sed -n '1,220p' src/build_linux.sh
sed -n '1,160p' linux-build-deps
find src -iname '*makefile*' -o -iname '*cmakelists*'
rg -n 'libatsc3[.]o|libap4|microhttpd' src --glob '*[Mm]akefile*'
```

在隔离环境、审查脚本及准备公开依赖后，可从 `src` 运行 `bash build_linux.sh`，但它不是已在 22.04 验证的命令。更推荐 Agent 从 Makefile 找到具体 demo target，逐项构建必需依赖。Bento4 的官方仓库为 [axiomatic-systems/Bento4](https://github.com/axiomatic-systems/Bento4)，依照 Makefile 预期的头文件、静态库位置构建；选择兼容 commit 后固定，不默认 HEAD 一定兼容。

若 `xlocale.h` 不存在，优先修改受影响源码或在工程局部 `compat/` 提供兼容头并设置 `-I`，不要改系统头文件。若 SRT / OpenSSL / USB vendor PHY 只是其他目标依赖，先尝试仅编译播放 demo；禁止删除实际使用的协议功能以换取编译通过。每个补丁必须说明原因。

### 3.3 构建验收 Gate B

- [ ] 保存 fork URL、commit、子模块版本、GCC/CMake/FFmpeg 版本。
- [ ] 构建固定版本的 `libatsc3.o` 与独立 CLI，用 `file` 和 `ldd` 检查二进制。
- [ ] 记录构建命令及全部错误，确保新环境可复现。

**时间盒：6–12 小时。** 若仍未成功，先试备选 fork 或较旧的隔离工具链。无法编译不是 POC 通过。

## 4. POC 01A：验证参考媒体输出

参考阶段分别用公开测试流确认 ROUTE 与 MMT 的节目发现、媒体重组和严格解码。记录实际 Service ID、首段输出时间、解码结果及样本摘要。现有结果见[参考验收](docs/poc01a-report.md)。

## 5. POC 01B：最小独立 CLI

### 5.1 架构

```mermaid
flowchart TD
    F[PCAP file] --> R[Offline PcapReader]
    R --> U[Ethernet IPv4 UDP adapter]
    U --> L[libatsc3 LLS / SLT]
    L --> S[Service Registry]
    S --> C[CLI list / play]
    U --> M[MMTP reassembly]
    U --> D[ROUTE object recovery]
    C --> M
    C --> D
    M --> MF[fMP4 remux or local HLS]
    D --> DF[Local MPD and M4S]
    MF --> P[CLI media consumer]
    DF --> P
```

不使用虚拟网卡作为正式 CLI 输入。采用 libpcap offline API 或现有 virtual PHY 回放器，以实际源码签名为准。第一版仅支持已确认的 Ethernet / IPv4 / UDP；VLAN、raw IP、IPv6、IP fragmentation、ALP、STLTP 如果未实现必须明确报错或计数，不能静默误解析。

项目接口（以下均为**待实现**，并非 libatsc3 自带命令）：

```bash
./build/atsc3-cli list samples/T_ROUTE.pcap --json
./build/atsc3-cli list samples/20180405_tr_mmt_60s.pcap --json
./build/atsc3-cli play samples/T_ROUTE.pcap --service <实际ID> > /tmp/probe.mp4
./build/atsc3-cli play samples/20180405_tr_mmt_60s.pcap --service <实际ID> > /tmp/probe.mp4
./build/atsc3-cli extract samples/T_ROUTE.pcap --service <实际ID> --out artifacts/route
```

CLI `list` 输出真实 Service ID、BSID（可得时）、major/minor、shortServiceName、SLS 协议、目标 IP/port、可选 source IP；缺失字段为 null，日志走 stderr，stdout 只输出 JSON。SLT 的 slsProtocol 用于发现 SLS，媒体组成必须再依 SLS/MPT/S-TSID 判定，不能简单认定整个 Service 永远只有一种协议。

示例数据结构（值是虚构示例，不是测试流预期答案）：

```json
{
  "services": [{"bsid": 100, "serviceId": 4097, "major": 7, "minor": 1,
    "name": "Test", "slsProtocol": "ROUTE", "destinationIp": "239.1.1.1",
    "destinationPort": 5000, "sourceIp": null}],
  "scanComplete": false
}
```

`list` 默认快速扫描捕获时间前 10 秒（不足则读到 EOF），可提供 `--scan-seconds` 和 `--full-scan`。如无 SLT 扩大窗口；始终注明扫描范围与是否读到 EOF。Service 按 BSID + serviceId 去重，保留更新。对于所选 Service，`play` 从文件头重新初始化解析会话，避免丢掉信令及 init segment。

### 5.2 源码定位任务（先找代码，不编造 API）

```bash
cd "$WORK/third_party/libatsc3"
rg -l 'pcap_open_offline|atsc3_pcap_replay' src
rg -l 'slt_table_present|lls_slt_monitor|atsc3_lls_slt' src
rg -l 'mfu_context|mpu_sequence_number|MMTHSample' src
rg -l 'route_object|sls_alc|s_tsid|content_location' src
rg -l 'isobmff|libap4|hls_fmp4' src
```

输出 `docs/upstream-map.md`，列出真实文件、函数、参数、内存 ownership、回调注册方式、线程模型和已有测试。不要把本文的架构名当作 libatsc3 的真实 API。优先复用上游成熟重组路径，最小化 patch，隔离上游与本项目代码。

### 5.3 ROUTE 路径（优先实现）

1. SLT bootstrap → USBD/S-TSID/MPD → 建立 session/TSI/TOI 映射。
2. 复用 libatsc3 LCT 对象恢复；只发布完整且验证过的对象，不能把部分写入文件暴露给播放器。
3. 缓存 init 与 m4s，遵循 content-location 和 MPD 的 segment timeline；不要把 TOI 简单当文件名或 PTS。
4. 第一版可复用上游 remux/pipe 输出；若使用 DASH，提供仅监听 `127.0.0.1` 的本地 HTTP 服务，正确处理 MPD 的历史 wall-clock（动态 MPD 需重建相对回放时间或生成可用本地 manifest），保留原始媒体时间轴。
5. 将媒体管道送入 FFmpeg 严格解码，检查首帧是否在读到 EOF 前产生。

### 5.4 MMT 路径

1. SLT bootstrap → MMT signaling/MPT → asset 和 packet_id 映射。
2. 复用现有 MPU/MFU 重组，对乱序、缺片、不同 Track 的时间信息进行处理。
3. 保留各 Track init、moof/mdat、MPU sequence、decode/presentation time；使用原 demo 的 Bento4 remux 或 HLS fMP4 输出作为起点。
4. 输出符合 ISO BMFF 的连续流或本地 HLS。若音视频来自独立 init/fragment，不允许直接把两套 MP4 box 交错拼接；需要合法多 Track remux 或分别提供轨道 manifest。
5. 首轮优先视频，保留音频信息；不自行实现 AC-4/MPEG-H 解码器。

### 5.5 媒体输出和验证

优先用可观测的媒体输出：临时目录中保留 init 和首批 fragment，或保存上游已 remux 的完整短样本。生产者与消费者独立运行，使用有界队列；当缓存超限时阻塞文件读取，而不是无限制解析整文件。默认按 PCAP capture 相对时间回放，允许短时间预缓冲（目标 2–5 秒）；媒体 PTS/DTS 不直接使用抓包时间。

如果实际得到的是单 Track、同一 init 对应且时间轴连续的 fMP4，可以用 `cat` 做短样本诊断：

```bash
# 以下文件名为本项目约定，必须先确认真实输出与顺序。
cat init.mp4 seg0001.m4s seg0002.m4s > probe.mp4
ffprobe -v error -show_streams -show_format -of json probe.mp4
ffmpeg -v error -i probe.mp4 -map 0:v:0 -an -f null -
```

生产路径使用一条持续的媒体管道，按所选节目交付初始化片段和后续 fMP4。临时提取文件不覆盖源文件。

### 5.6 最小代码结构

```text
atsc3-player/
  CMakeLists.txt
  README.md
  docs/                    # upstream-map、测试报告、决策记录
  third_party/libatsc3/    # 固定 commit，补丁另存
  patches/
  src/
    cli/
    input/PcapReader.*
    atsc3/LibAtsc3Adapter.*
    atsc3/ServiceRegistry.*
    playback/PlaybackSession.*
    playback/RouteOutput.*
    playback/MmtOutput.*
  tests/
  scripts/
  samples/                 # PCAP 不提交，仅 manifest 和校验值
  artifacts/               # 解封装媒体不提交
  logs/                    # 原始日志不提交，报告可提交
```

线程建议：一个读取/协议 worker 串行调用 libatsc3，输出队列交给独立播放器或 HTTP worker；尚未确认 libatsc3 线程安全前，不并行操作同一 context。每次选择节目创建独立 session，stop 时通知 worker、关闭 queue/pipe、结束播放器子进程、join、释放 native context。处理 EOF、Ctrl+C、解析失败及无选中 Service；禁止复用已释放回调内存。切台和 seek 后续做，但第一版至少支持退出后重新选择另一 Service。

## 6. 测试与验收（Definition of Done）

| 编号 | 测试 | 通过条件 | 证据 |
|---|---|---|---|
| T01 | 构建 | 干净环境可重复编译 | build log + commits |
| T02 | ROUTE discovery | 实际 SLT 与 CLI JSON 一致 | SLT dump + JSON |
| T03 | MMT discovery | 同上，真实 Service ID | SLT dump + JSON |
| T04 | ROUTE playback | 自动选台后，至少 10 秒连续视频，源文件尚未处理到 EOF 时产生首帧 | 解码日志和抓包读取偏移 |
| T05 | MMT playback | 同上 | 解码日志和抓包读取偏移 |
| T06 | 媒体合法性 | 两协议各有可供 ffprobe 识别的短样本，FFmpeg 成功解码视频 | JSON + decode log |
| T07 | 多节目 | X01 若实际含多节目，CLI 列表与 SLT 一致；否则换样本 | list.json + 选台日志 |
| T08 | 错误文件/不存在 Service | 清晰错误、非零退出，无 crash | stderr + exit code |
| T09 | 停止与重启 | 连续 3 次打开/停止/重新打开，无卡死和残留播放器 | 日志、进程检查 |
| T10 | 音频 | 能识别音频类型；可用 codec 则出声，不可用则明确报告 | ffprobe + 音频状态 |

T01–T09 为 POC 01 核心验收，T10 中音频真实输出为加分项。若样本无法提供完整 10 秒视频，必须换样本或标记未通过，不降低门槛以宣称通过。首帧延迟、峰值 RSS、丢包/残缺对象数须实测记录；首帧目标 5–15 秒（依捕获起点、SLT 和关键帧周期变化），不是硬性保证。建议后续用 ASan/UBSan 测试损坏 PCAP，解析器必须做长度边界检查。

每个用例报告：`PASS / FAIL / BLOCKED / NOT RUN`，实际命令、commit、样本 SHA-256、观测、耗时、日志路径。禁止生成虚构成功日志或测试结果。所有未测试项保留 NOT RUN。

## 7. 里程碑及业余开发估算

| 里程碑 | 工作内容 | 有效开发时间（估算） |
|---|---|---:|
| M0 | 下载、检查两个样本、环境准备 | 1–3 h |
| M1 / Gate B | 编译、固定依赖、原版工具 | 4–12 h |
| M2 / POC 01A | veth 回放、双协议原版播放 | 3–8 h |
| M3 / POC 01B | offline reader、Service Registry、CLI list | 4–8 h |
| M4 | ROUTE、MMT 输出适配、外部播放器 | 8–18 h |
| M5 | 测试、清理、可重复运行文档 | 3–6 h |
| **POC 01 合计** | **双协议可通过命令行播放** | **23–55 h** |
| POC 04 | 音频、格式扩展、Seek 索引、兼容性 | 30–80 h 或更多 |

第一个周末优先完成 M0–M2；完整 POC 01 按每天 2–3 小时约 2–4 周（包含非每日开发及调试弹性，实际按阻塞情况调整）。如参考 demo 能直接构建且样本适配，进度会明显加快。此前的快速估计只适合理想条件；本计划将可复现 CLI 和双协议真实验收计入工作量。任何阶段遇到公开依赖缺失、旧标准差异或 DRM 样本，工期可能超过上界。

### 后续开发

基于抓包文件偏移、信令、初始化片段、随机访问点和时间戳研究 Seek Index。扩充 AC-4、MPEG-H 和多节目测试覆盖。当前命令以[使用说明](docs/usage.md)为准。

## 8. 参考资料与核实记录

以下链接查阅日期为 2026-12-03；公开网页可读不等于大型文件已下载成功。

1. [libatsc3 首选 fork README](https://github.com/kansonkong/libatsc3) — 双协议 demo、构建入口、旧版实现限制。
2. [libatsc3 备选 fork](https://github.com/jensk-dk/libatsc3_2) — 可读备用源码及说明。
3. [首选 fork build_linux.sh](https://github.com/kansonkong/libatsc3/blob/master/src/build_linux.sh) — 已阅读脚本，确认旧依赖、系统链接、完整构建等风险。
4. [GPAC PCAP 目录](https://download.tsi.telecom-paristech.fr/gpac/tests/atsc_pcap/) 与 [MMT 子目录](https://download.tsi.telecom-paristech.fr/gpac/tests/atsc_pcap/mmt/) — 已确认文件名、近似大小和日期；未下载实测。
5. [Airwavz 测试流索引](https://redzonereceiver.tv/captures) — 补充数据源；原始 MMT/ROUTE GitHub 仓库本次无法访问。
6. [ATSC A/331 标准主页](https://www.atsc.org/atsc-documents/3312017-signaling-delivery-synchronization-error-protection/) 与 [ATSC 3.0 标准列表](https://www.atsc.org/atsc-documents/type/3-0-standards/) — 信令、交付与同步的规范入口；需兼顾老 capture 对应版本。
7. [Bento4](https://github.com/axiomatic-systems/Bento4)、[FFmpeg](https://ffmpeg.org/)、[GPAC](https://github.com/gpac/gpac)。
8. [libatsc3 Wireshark dissector](https://github.com/jjustman/wireshark-atsc3.git) — 上游 README 所列参考，本次未验证构建。

发布前审计 libatsc3、Bento4、FFmpeg和所有依赖的实际 LICENSE、构建选项与链接关系，不能假定独立进程就自动解决授权问题。此计划只针对个人本地 POC，不构成商业发行授权或专利判断。
