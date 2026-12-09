# 给专业技术人员

这份文档不对使用方式做完整教学（那是 [高级用法](advanced.md) 的事），而是回答：
**它内部是怎么组织的、每个能力实现到什么程度、哪些地方是刻意不做的、有哪些已知缺陷。**
所有结论以仓库当前代码为准；与代码冲突的地方，代码赢。

> 版本：`netcap 1.0`（`src/main.cpp` 中的 `kVersion`）。平台：Windows 为主要目标，Linux 有抓包与代理后端。

---

## 1. 定位与设计约束

netcap 的起点是一个**不依赖 libpcap** 的抓包与协议解析工具，现在的主职是**改变流量**（拦截代理 + 广告过滤），
抓包是它的地基：没有解析就没有 Host / SNI / URL 这些判据。

几条贯穿全局的约束，读代码时会反复遇到：

| 约束 | 体现 |
| --- | --- |
| **零第三方依赖** | 不链接 libpcap、OpenSSL、zlib、brotli。抓包、TLS 1.2/1.3、HTTP/2、HPACK、QUIC、brotli 解码、正则引擎都是自己实现。Windows 上只链 `ws2_32 iphlpapi fwpuclnt bcrypt wininet`，`bcrypt` 仅用于 `BCryptGenRandom` 与 RSA 签名 |
| **单文件可执行** | MinGW 构建静态链接运行库（`-static -static-libgcc -static-libstdc++`），`netcap.exe` 可以直接拷走，也可以被 Flutter 界面当子进程拉起 |
| **一切可解释** | 每个拦截决定都产出 `InterceptEvent`（动作、规则原文、理由），「这页为什么坏了」永远答得出来 |
| **不猜** | 规则引擎不认识的行计入 skipped 并报告，绝不静默当成拦截规则；源站证书验不过就拒绝；上游探不通就拒绝接管 |

## 2. 分层

```
┌──────────────────────────────────────────────────────────────────┐
│ 前端        src/main.cpp（CLI）      ui/（Flutter，吃 --jsonl）   │
├──────────────────────────────────────────────────────────────────┤
│ 策略/接管   sysproxy  system 代理接管（HKCU + 快照）              │
│             tun + pktflow + tunrelay + tunpipe  Wintun TUN        │
│             hosts   dnssink   wfp（内核过滤）                     │
│             block（切连接/杀进程）                                │
├──────────────────────────────────────────────────────────────────┤
│ 拦截        blocker（本地 HTTP 代理，线程/连接）                  │
│             rules（规则引擎）  rewrite（响应改写）                │
│             cosmetic/picker（元素隐藏、点选器）                   │
├──────────────────────────────────────────────────────────────────┤
│ 分析        flow（TCP 重组） http  http2  httpframe               │
│             tls  tls12  tls13  quic  h3  quickeys  analyze        │
├──────────────────────────────────────────────────────────────────┤
│ 解析        dissect  app  filter                                  │
├──────────────────────────────────────────────────────────────────┤
│ 采集        capture（后端抽象） capture_win / capture_posix       │
│             pcap（文件读写）   proc（进程归属）  split（分文件）  │
├──────────────────────────────────────────────────────────────────┤
│ 原语        common（端序/格式化/校验和） crypto p256 p521 rsa     │
│             x25519 x509  regex  brotli*                           │
└──────────────────────────────────────────────────────────────────┘
```

### 模块职责

| 头文件 | 职责 | 关键限制 |
| --- | --- | --- |
| `capture.hpp` | 采集后端抽象、设备枚举、pcap 文件后端 | Windows 只有 IPv4 / `SIO_RCVALL`；macOS 无实现 |
| `dissect.hpp` | L2–L4 解析、IPv4/IPv6 分片重组 | 802.11 头只定义了常量 |
| `app.hpp` | 应用层特征提取（HTTP、TLS SNI、DNS、QUIC） | 流跨段时可能只解出部分 |
| `filter.hpp` | 用户态过滤表达式（`and/or/not`、`host`、`port`、`tls`、`http`、`proc`…） | 在内核收到包之后才过滤，省不了带宽 |
| `flow.hpp` | TCP 重组（乱序、重传、重叠、缺口、序号回绕） | 不跨隧道递归解析 |
| `http.hpp` `http2.hpp` `httpframe.hpp` | HTTP/1.1 解析、HTTP/2 帧层 + 完整 HPACK | 不解释流优先级/依赖 |
| `tls.hpp` `tls12.hpp` `tls13.hpp` | 记录层、握手、密钥派生与解密 | 无会话恢复、无 0-RTT、无客户端证书、无 KeyUpdate |
| `crypto.hpp` + 曲线/证书 | SHA-1/256/384/512、MD5、HMAC、HKDF、TLS PRF、AES-(GCM/CBC/CTR)、ChaCha20-Poly1305、P-256/P-521/X25519、X.509、RSA(PKCS#1 v1.5) | 无 Ed25519；AES 为标量实现（无 AES-NI）；RSA 签名走 CNG |
| `rules.hpp` | Adblock/uBlock 子集 + hosts 语法、`$badfilter`、字面量索引、响应谓词（`$body=`/`$resp-header=`） | `/正则/` URL 模式、`$denyallow` 不支持；谓词与改写不能同行 |
| `cosmetic.hpp` | `##` / `#@#` / `#?#` / `#$#`，程序化选择器编译成页面内小程序 | `#%#` scriptlet 明确跳过 |
| `rewrite.hpp` | 响应头/体改写、分块解帧、gzip/deflate/br | HTTP/2 响应不改；206/304/101/流式跳过 |
| `blocker.hpp` | 本地拦截代理：CONNECT、MITM、点选器、事件流 | 只讲 HTTP/1.1；并发为线程/连接 |
| `sysproxy.hpp` `sysenv.hpp` | HKCU 代理接管与还原、环境变量下发（QUIC 密钥日志） | 只影响尊重系统代理的程序 |
| `tun.hpp` `pktflow.hpp` `tunrelay.hpp` `tunpipe.hpp` | Wintun 网卡 + 用户态 TCP/IP 栈 | 无 SACK/窗口缩放/PMTUD/乱序重组；UDP 不链上游 |
| `wfp.hpp` | WFP ALE 过滤（会话级） | 需管理员；只匹配 IP/端口/程序，匹配不了域名 |
| `proc.hpp` `proxy.hpp` | 端点表 → 进程；本地代理 → 真实客户端关联 | 读 pcap 时无法归属；proxy 配对在缺信息时是**猜测** |
| `split.hpp` `pcap.hpp` | 按 proc/app/origin 分文件、pcap 读写 | 最多 64 个文件同时打开（LRU）；无 pcapng |
| `selftest.hpp` | 内建自测与合成样例生成 | 条数动态统计，不是固定常数 |

## 3. 运行时模型

- **采集**：单线程读循环。Windows 是 `AF_INET/SOCK_RAW` + `WSAIoctl(SIO_RCVALL)`，`linktype=DLT_RAW`，
  只有 IPv4、没有链路层头、没有内核丢包计数；时间戳取收包时刻。Linux 是 `AF_PACKET` + `TPACKET_V2` 环形缓冲，
  `DLT_EN10MB`，单帧块配置，无 `PACKET_FANOUT`。
- **拦截代理**：线程/连接，`max_clients=64`，`io_timeout_ms=15000`，`connect_timeout_ms=8000`，
  `max_head_bytes=65536`；事件日志内存上限 4096 条。规则集在代理启动后**只读**，因此热路径上无锁。
  自测用 `serve_once()`，一次只处理一个连接，避免时序游戏。
- **TUN**：**完全单线程**，没有工作线程；用户态 TCP/IP 栈自己维护连接表。
- **阻塞点**：DNS 黑洞是 `SOCK_DGRAM` 单线程；WFP 只在安装过滤器时与内核交互。

## 4. 规则引擎

数据结构（`include/netcap/rules.hpp`）：

- `RuleSet` 内部分三类索引：
  - **host 索引**：域名锚定的规则按主机名精确命中（`||ads.example.com^`）；
  - **通用规则线性表** + **4 字节字面量索引**：每条规则取模式里最长的字面量，用它的前 4 字节做 key，
    匹配时只对「URL 里出现过的 4 字节窗口」对应的候选规则跑通配匹配。这是让 13.8 万行列表可用的关键；
  - **`generic_unkeyed_`**：纯通配或字面量过短的规则，每次都测。
- 判定语义：最具体的匹配胜出，`$important` 的拦截规则压过 `@@` 例外；例外命中时决策里带 `allowed_by_exception`。
- `$badfilter` 在列表加载完后统一结算：它自己不拦任何东西，只把「模式与选项完全一致（除本项外）」的规则标记为 disabled。
- **响应谓词**（`$body=` / `$resp-header=`，netcap 扩展）：决策点不在请求前，而在响应到达之后。
  `Rule::action()` 对这类规则一律返回 `None`，`decide()` 直接跳过（否则 `@@` 会在请求阶段无条件放行）；
  真正判定由 `decide_response(request, ResponseFacts)` 完成，`ResponseFacts.body` 是已解帧、已解压的文本体。
  代理只有在 `response_predicate_may_apply(request)` 为真时才缓冲整条响应——没有谓词的列表行为完全不变。
  多个谓词是 AND，优先级仍是 `$important` > `@@` > block；谓词与 `$replace`/`$redirect` 等混写会在加载时被拒。
  详见 [规则层特征检测](rule-layer-detection.md)。
- 自测里有**索引 vs 全扫描的差分**（开/关 `set_literal_index()`，命中结果必须逐字一致），这是索引漏规则的最后一道护栏。

响应型选项（`$csp/$header/$removeheader/$removecookie/$replace/$css/$script/$removeparam/$redirect`）
由 `collect_response_rewrite()` 汇总成一个 `ResponseRewrite`，与「拦/放」是两条独立路径。

### 正文改写管线（`rewrite.cpp`）

1. 头：`$header`/`$csp` 设置或替换，`$removeheader` 删，`$removecookie` 按名删 `Set-Cookie`（`*` = 全删）；
2. 体：仅当有规则要改且媒体类型是文本；状态 206/304/101/204/<200 直接跳过；
3. 分块解帧 → `Content-Encoding` 为 gzip/deflate/**br** 时解压并摘掉该头；
4. `$replace` 走自研正则引擎；`$css`/`$script` 注入到最后一个 `</head>` 之前（没有则 `</body>`，再没有就追加）；
5. 修框架与验证器：`Content-Length`、`ETag`/`Last-Modified`/`MD5`/`Digest`、`Accept-Ranges`；
6. 结果区分「改了内容」与「只是碰过」，日志里不夸大成改写。

brotli 在需要重编码的场景（QUIC 路径）会复用源站给的字节预算，按 q5→q9→q11 逐级试并做解码回验，
而不是把几 MB 的内容退化成 identity 塞回去。

正则引擎是 Pike VM 风格：支持字符类、锚点、`\b`、量词与懒惰形式、`{n,m}`、`\xHH`、分组、`(?i)`、
`replace_all` 的 `$1`/`$$`；**不支持环视和反向引用**（会明确拒绝）。自测里有一条 `(a+)+$` 对 40 个 `a`
的 ReDoS 守卫测试，要求线性完成。

## 5. TLS 与证书

- 自己实现 TLS 1.3（客户端与服务端两个方向）与 TLS 1.2，用于 `--mitm` 解密；
  套件限制在 AEAD 与现代 CBC 组合，无 DHE/PSK/RC4/3DES；TLS 1.3 不做会话恢复、0-RTT、客户端证书、KeyUpdate。
  跑在 QUIC 上的 TLS 1.3（UDP）不解密——QUIC 走另一条路径（`quickeys` + `h3`）。
- 证书：`--ca-init` 生成自签 CA（P-256 + 自研 X.509 生成，RSA 签名走 Windows CNG）；
  MITM 时按 SNI 签发叶证书；**origin 证书默认校验**，验不过拒绝（`--mitm-insecure` 才放行）。
- 客户端拒绝：某「程序 + 域名」如果因为自己的信任库或证书固定而不认我们的证书，
  这一对会被记住并改走普通隧道，事件里标 `mitm=off`；`--mitm-strict` 则不回退。
- netcap **从不**写系统信任库；安装与删除都是用户自己的操作（界面里调 `certutil`）。

## 6. QUIC 与 HTTP/3

- `quic`：QUIC v1/v2 的 **Initial** 包解密（RFC 9001 向量在自测里）、CRYPTO 流重组、SNI/ALPN 提取；
  有 keylog 时可解 1-RTT 短头（`quickeys`）。
- `h3`：HTTP/3 帧层 + **QPACK 静态表**；动态表被明确拒绝（给出错误而不是猜）。
- `quic_rewrite`：拦截 QUIC 里的 HTTP/3 响应时**只能让数据变小**，并补齐到与原数据报等长——
  放大就得改客户端对包长的预期，那不在能力范围内。
- 代理会删掉响应里的 `Alt-Svc`，防止浏览器绕开代理改走 QUIC。

## 7. TUN 的用户态栈

`--tun` 打开一张自己拥有的 Wintun 网卡（DLL 运行时加载，不链接），`--tun-takeover` 把它变成默认路由：

- `pktflow`：IPv4/IPv6 + TCP/UDP 的用户态协议栈，收发走真实 socket。
- `tunrelay`：明文 HTTP 按完整 URL 判，TLS 按 ClientHello 的 SNI 判。
- **接管是「加一条更低 metric 的默认路由」，不是删原路由**（`tun.hpp`），所以还原是幂等的；
  但代价是**隧道必须有能用的上游**，否则直连出去的包会绕回自己 → 断网。因此接管前强制探活。
- `tunpipe` 明确不做：乱序重组、窗口缩放、SACK、PMTUD；自己发的段不带 TCP 选项；UDP 永远不链上游
  （接管后只能丢弃或固定到某条路径）。整个栈单线程。

## 8. 系统集成与安全模型

**系统代理接管（`sysproxy`）**——这套逻辑的价值全在失败路径上：

1. 先写快照文件（默认 `netcap_sysproxy.state`），写失败就**一个字节都不改**；
2. 快照已存在时**不覆盖**，避免把真正的原始值盖掉；
3. 写 `HKCU\...\Internet Settings` 的 `ProxyEnable`/`ProxyServer`/`ProxyOverride`，并删 `AutoConfigURL`（PAC 优先级更高，不删轮不到 netcap），然后 `InternetSetOption` 通知；
4. 接管前判「上一跳」：系统代理本来关着 → 按直连处理，不去捡本机空跑的 Clash；
   本来开着 → 继承并探活，探不通**拒绝接管**（退出码 4），除非 `--system-proxy-force`；
5. 退出/`--system-proxy restore` 按快照还原。

**WFP**：`FwpmEngineOpen0` 动态会话 + ALE 层过滤器，随进程消失，需管理员；
拒绝安装「匹配一切」的过滤器；只能匹配 IP/端口/协议/程序路径，**匹配不了域名**。

**hosts**：只替换一段带标记的内容，保留用户条目，原子替换，留 `.bak`。写系统 hosts 需管理员。

**DNS 黑洞**：只讲 UDP（`SOCK_DGRAM`），默认 5353；占用 53 需管理员。

## 9. 进程归属

- Windows：`GetExtendedTcpTable` / `GetExtendedUdpTable` 的 `OWNER_PID` 类（v4 + v6，按固定行长行走），
  PID → 镜像路径用 `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` + `QueryFullProcessImageNameW`，
  再加一层 `CreateToolhelp32Snapshot` 的**名字**回退（不打开句柄）。
- 不需要提权，但**只有实时抓包才有可归属的 socket**；读 pcap 文件时看到的名字来自当前机器的连接表，与抓包时无关。
- 受保护/已退出的进程是正常结果：显示 `pid N`，不编一个名字出来。
- 本地代理（Clash 等）：操作系统的端点表只报告代理自己的出站 socket，`proxy.cpp` 把两半端点拼起来，
  依据「线上看到的 Host」配对，缺信息时按首次出现顺序配——这是**明确的猜测**，事件里带 `proxy_confidence` 与 `proxy_basis`。
  TUN 模式下不存在这个问题：隧道里的包保留原始五元组，归属直接落在真实客户端。

## 10. 输出契约

- **pcap**：经典 24+16 字节格式；读支持小端/大端 × 微秒/纳秒四种组合，写固定小端微秒（`--nanosecond` 用纳秒 magic）；
  超过 64 MiB 的损坏记录直接拒；pcapng 不读写，检测到会提示 `editcap -F pcap`。
- **`--split-by proc|app|origin`**：每个 key 一个 pcap，惰性打开，最多同时 64 个（LRU 关闭后以追加模式重开，不丢包），
  `index.json` 记录文件清单与计数。
- **`--jsonl`**：事件对象有 `hello`、`packet`、`stream`、`http`、`intercept`、`intercept_summary`、`block`、`dns`、`dns_summary`、`summary`，
  以及 `device(s)`、`process(es)`、`sample`。`packet` 带 `ts_us/src/dst/proto/flags/app/hostname/http_*/tls_sni/dns_qname/proc_*/proxy_*` 与 Wireshark 风格的 `tree`。
- **`--log-file`**：每次判定一行 JSON Lines，逐行 flush（崩了也在），到 8 MiB 轮转到 `.1`，首行是 `session` 记录。
- **拦截动作**：`pass` / `block` / `modify` / `redirect` / `tunnel` / `error` / **`cancelled`**——
  最后一个是「客户端自己挂了」（重定向链、关标签页、丢预取），**不是**代理失败，这是被真实日志逼出来的区分。

## 11. 构建、自测与验证

```powershell
.\build.ps1                 # 配置(自动) → 编译 → 自测 → 复制到界面旁边
.\build\netcap.exe --selftest
```

- 自测条数**动态统计**，不写死：`Ctx::checks` 由 `ok/eq_*` 递增，结尾打印 `N/N checks passed (all good)`。
  `build.ps1` 只要求 all good，并把条数记在 `build\.selftest-count`，**掉下来会警告**（说明断言被删了）。
  开发机上约 100 秒；脚本把自测放进后台作业，用 `Wait-Job -Timeout` 区分「卡死」与「就是慢」。
- 覆盖范围按模块分组：端序原语、过滤表达式、解析与分片、pcap 往返、采集层、SHA/HMAC/HKDF/AES-GCM/ChaCha20（NIST 与 RFC 向量）、
  P-256/P-521/X25519/X.509、TCP 重组、HTTP/1.1、HTTP/2+HPACK、TLS 1.2/1.3、brotli、QUIC/H3、规则引擎、cosmetic、代理（真起回环）、
  hosts/dns/wfp/sysproxy/sysenv、pktflow/tun、进程归属、picker、split、analyze、block。
  WFP 的「拒绝提权」被算作通过；系统代理的真正接管与环境变量写入**故意不进自测**。
- `tools/` 是独立对拍/基准集，不参与运行：`mitm_check.py`、`proxy_fuzz.py`、`tls12_probe.cpp`、`verify_prf.py`、
  `quic_probe.cpp`、`h3_probe.cpp`、`brotli_probe.cpp`、`bench_crypto.cpp`、`bench_rules.cpp`、`perf_*.ps1`、
  `ui_*_accept.ps1` 等。

## 12. 已知边界与缺陷

### 12.1 能力边界（设计如此）

| 边界 | 说明 |
| --- | --- |
| Windows 抓包只有 IPv4 | `SIO_RCVALL` 限制；无链路层头、无内核丢包计数、时间戳精度取决于系统时间 |
| 代理只讲 HTTP/1.1 | MITM 的 ALPN 只给 `http/1.1`，浏览器降级；HTTP/2 响应改写不可能 |
| 响应改写覆盖面 | 206/304/101/204/<200、流式响应、zstd、HTTP/2 一律跳过并如实报告 |
| 不跨隧道解析 | `CONNECT`/SOCKS 里的内层流量不递归解析 |
| 解密只验 AEAD/MAC | 不还原 `Content-Encoding`（解密路径），不校验证书链 |
| QUIC 只能变小 | 改写不能让数据报变长；QPACK 动态表拒绝 |
| TUN 栈很薄 | 无乱序重组/窗口缩放/SACK/PMTUD；UDP 不链上游；单线程 |
| 阻断的粒度 | `--block` 只能切 IPv4 TCP（`SetTcpEntry`），按路径阻断要靠 WFP；IPv6 连接切不了 |
| 无 pcapng | 只识别并提示转换 |

### 12.2 已核对并修正的文档出入

文档与代码不同步是这次重写要解决的问题。以下几条已经在本仓库里按**代码的实际行为**修正：

| 位置 | 原来写的 | 代码实际 | 处理 |
| --- | --- | --- | --- |
| `--block` 帮助（`src/main.cpp`） | `--block-mode` 默认 `dry-run` | `Options::block_mode` 初值是 `"cut"`，不给 `--block-mode` 就**真的断连** | 帮助文本改为 `cut (default)` |
| `--rules-help`（`src/rules.cpp`） | 响应体「不支持 brotli」 | `rewrite.cpp` 会解码 br，QUIC 路径还会重编码 | 从不支持列表里去掉 brotli |
| 界面网卡名（`ui/lib/src/takeover_page.dart`） | 传 `--tun-adapter` | CLI 只认 `--tun-name`，未知参数直接报错退出（退出码 2） | 界面改传 `--tun-name` |
| 自测条数（旧 README） | 出现 2220 / 2488 / 2559 三个数 | 动态统计 | 文档不再写死数字 |

### 12.3 仍然存在的已知问题

- `--block` 的默认动作是 `cut`，对「只想看看」的人是危险的默认值；用之前请显式写 `--block-mode dry-run`。
- 界面的「过滤日志」对话框拿到的是快照列表，打开期间新事件不会刷新（重开才会）；`LogWindow` 是 500 ms 刷新的。
- 界面停止实时抓包是 `kill()` 子进程，因此拿不到最后的 `summary`；界面自己统计。
- 界面窗口打开即进入代理模式，抓包被收进「抓包工具」对话框——不是多标签页结构。
- 界面**不自我提权**（manifest 未声明 `requestedExecutionLevel`），实时抓包仍需要管理员终端。

## 13. 改动约定

- 任何行为变化都要有自测断言；条数只许涨——`build.ps1` 会盯着 `.selftest-count`。
- 涉及路由、系统代理、WFP 的改动，先想清楚**失败路径**（先快照、探活、幂等还原），这是本项目最容易出事的地方。
- 新增过滤语法时必须落在「认识 → 生效」或「不认识 → 计入 skipped 并报告」二者之一，不允许静默变成拦截规则。
- `build.ps1` 必须保持 **UTF-8 with BOM**（PowerShell 5.1 会按 ANSI 读，中文注释会让脚本直接解析失败）。

---

返回 [主说明](../README.md) · 使用向的完整命令见 [高级用法](advanced.md) · 历史修复记录见 [开发记录](devlog.md)
