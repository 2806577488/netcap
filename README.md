# netcap

**本地拦截代理 + 广告过滤器。** 把浏览器的请求先送进 netcap，用 EasyList / AdGuard 规则表挡掉广告与追踪、
隐藏页面里的广告位、按规则改写响应；顺手还能抓包、解密 TLS，把「这条为什么被拦」看到字节级。

不依赖 libpcap / Npcap，不依赖 OpenSSL，抓包、协议解析、TLS、HTTP/2、QUIC 都是仓库自己的代码。
编译出来是一个 `netcap.exe`（界面另有一个 `netcap_ui.exe`）。

![拦截代理主界面：左边是每条请求的处理结果，右边是命中规则、统计与命令行](ui_shot_intercept.png)

## 我该看哪一份说明

这个仓库有三分说明，按你的身份选一份，不必全读：

| 你是 | 看这份 | 里面有什么 |
| --- | --- | --- |
| 只想安静地上网，不想编译 | **[docs/beginner.md](docs/beginner.md)** | 下载哪个文件、双击哪个、怎么开、怎么关、出问题怎么还原 |
| 技术爱好者 / 高级用户 | **[docs/advanced.md](docs/advanced.md)** | 命令行全套、自己写规则、链上游、HTTPS 解密、TUN、日志排错 |
| 专业技术人员 | **[docs/professional.md](docs/professional.md)** | 架构与模块、协议与算法实现、安全模型、能力边界与已知缺陷 |
| 想知道接下来做什么 | **[ROADMAP.md](ROADMAP.md)** | 已完成的能力、下一步的优先级与验收标准、还没拍板的事 |
| 想追某段代码的来龙去脉 | [docs/devlog.md](docs/devlog.md) | 开发过程与实测记录（长文，原 README 归档） |

## 30 秒上手

### A. 普通用户：下载就能用（不用编译）

1. 打开 [Releases](https://github.com/2806577488/netcap/releases)，下载 `netcap-win64.zip`；
2. 解压到任意目录（**别放** `C:\Program Files`，那里写不了配置）；
3. 双击 `netcap_ui.exe`；
4. 点右上角 **让系统代理走 netcap**，然后正常上网；
5. 不想用了，点 **停止并还原**。

zip 里已经带了内置过滤列表（`rules\adblock.txt`）、`netcap.exe` 和 TUN 用的 `wintun.dll`，不需要再配别的东西。

### B. 自己编译（Windows）

需要 CMake ≥ 3.16、Ninja、支持 C++20 的编译器（MinGW-w64 或 MSVC）。

```powershell
.\build.ps1                              # 编译 → 跑自测 → 把 netcap.exe 送到界面旁边
cd ui; flutter build windows --release   # 构建界面（需要 Flutter SDK）
.\ui\build\windows\x64\runner\Release\netcap_ui.exe
```

`build.ps1` 的三件事都是必须的：自测不过就不算编好；第三步必须做，因为界面只认和它放在一起的那份 `netcap.exe`。

### C. 只要命令行

```powershell
.\build\netcap.exe --rules rules\adblock.txt --serve 127.0.0.1:8080
```

然后把浏览器或系统的 HTTP 代理指向 `127.0.0.1:8080`。HTTP 按完整 URL 过滤；HTTPS 默认只看得到域名，
要看完整 URL 得开 `--mitm`（先 `--ca-init` 生成 CA 并自己信任它——netcap 从不碰你的证书库）。

自检随时可跑，不需要网卡、不需要管理员：

```powershell
.\build\netcap.exe --selftest     # 结尾一行 "N/N checks passed (all good)"
```

## 它能做什么

拦截分几层，从「只改本机解析」到「真的接管流量」，能力和代价各不相同：

| 手段 | 作用点 | 需要管理员 | 能匹配什么 | 能改内容 |
| --- | --- | --- | --- | --- |
| `--hosts` | 本机 hosts 文件 | 写系统 hosts 时要 | 域名 | 否（改成 `0.0.0.0`） |
| `--dns` | 本地 DNS 黑洞 | 占用 53 端口时要 | 域名 | 否 |
| `--serve` | 本地 HTTP 代理 | 否 | HTTP 完整 URL，HTTPS 只见域名 | **能**（改写请求/响应） |
| `--system-proxy on` | 本用户系统代理（HKCU） | 否 | 所有走系统代理的程序 | **能**（接进 `--serve` 管线） |
| `--tun --tun-takeover` | Wintun 虚拟网卡接管默认路由 | **是**（首次建网卡） | 全机流量，按 URL / SNI | **能** |
| `--wfp` | WFP 内核过滤器 | **是** | IP / 端口 / 协议 / 程序 | 否（丢整条连接） |

除此之外还有：`--mitm`（HTTPS 中间人解密）、元素隐藏（`##`）、点选元素生成规则、
`$replace` / `$css` / `$script` / `$csp` / `$removeheader` / `$removecookie` 响应改写、
**按响应内容判定**（`$body=` / `$resp-header=`，见 [规则层特征检测](docs/rule-layer-detection.md)）、
`--follow` / `--jsonl` / `--log-file` 事件流，以及一个 Flutter 界面。

## 先说清楚它不能做什么

- **证书不能钉死的站点，解不了。** 程序自己的信任库或证书固定（pinning）会让 MITM 失败；netcap 记住这对「程序+域名」后改走普通隧道，`--mitm-strict` 则让它直接失败。它没打算骗过 pinning。
- **代理本身只讲 HTTP/1.1。** 走 `--serve` 的浏览器会被降到 HTTP/1.1（ALPN 只提供 `http/1.1`），所以 HTTP/2 响应改写无从谈起；为了不让浏览器绕开代理走 QUIC，它会删掉 `Alt-Svc`。
- **TUN 接管必须有上游。** `--tun-takeover` 拿默认路由时若没有可用上游，这台机器会直接断网——所以它先探活，探不通就拒绝接管，`--tun-seconds` 到点自动还原。
- **Windows 抓包只有 IPv4。** 实时抓包是 `SIO_RCVALL` 原始套接字（DLT_RAW），没有链路层头、没有内核丢包计数；Linux 走 `AF_PACKET`，macOS/BSD 没有实现。pcapng 不读写（只提示你用 `editcap` 转）。
- **改不了的东西会明说。** 206 / 304 / 101 / 流式响应、zstd、HTTP/2 响应一律跳过；QUIC 的改写只能让包**变小**（同长度补齐），不能变大。

完整的边界清单在 [docs/professional.md](docs/professional.md#12-已知边界与缺陷)。

## 构建

```powershell
# Windows（MinGW-w64 + Ninja）
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release `
      -DCMAKE_CXX_COMPILER="C:/ProgramData/mingw64/mingw64/bin/g++.exe" `
      -DCMAKE_MAKE_PROGRAM="D:/ninja/ninja.exe"
cmake --build build
```

```bash
# Linux
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release && cmake --build build
```

Windows 的 MinGW 构建静态链接运行库，产出的 `netcap.exe` 是单文件，不依赖 libstdc++-6.dll 之类。
`build.ps1` 在这之上多做了「自测」和「把 exe 送到界面旁边」两步，日常开发用它更方便。

## 仓库结构

```
src/ include/   C++20 后端：抓包、协议解析、TLS/QUIC、规则引擎、拦截代理、TUN、WFP
ui/             Flutter Windows 界面（只依赖 Flutter SDK）
rules/          内置过滤列表：adblock.txt 由 EasyList + EasyPrivacy 合并，另附上游原文件
tools/          对拍脚本、基准、验收脚本（不是运行时依赖）
third_party/    wintun.dll（运行时按需加载，许可见三方声明）
docs/           三份分人群说明 + 开发记录归档
```

## 平台

Windows 10/11 是主要目标平台（抓包、系统代理接管、TUN、WFP 都是 Windows 实现）。
Linux 能编译出抓包与代理后端（`AF_PACKET` + `--serve`），系统接管相关的选项不可用。

## 许可

自研代码是 MIT（[LICENSE](LICENSE)）。有几样东西不是本项目原创、不适用 MIT：过滤列表（EasyList / EasyPrivacy / AdGuard / EasyList China 等）和 `third_party/wintun/wintun.dll`。
再分发前请看 [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)。
