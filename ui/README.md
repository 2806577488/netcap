# netcap_ui

netcap 的 Flutter Windows 界面。它本身不做任何过滤，是一个**驱动 `netcap.exe` 的壳**：
拼命令行、读 `--jsonl` 事件、把配置写进 `%APPDATA%\netcap-ui`。

## 它能做什么

- **过滤列表**：内置列表开关、从内置列表里禁用单条、编辑「我的规则」、点选页面元素生成规则；
- **拦截面板**（主窗口）：每条请求的动作 / 命中规则 / 请求响应字节 / 客户端程序，右侧是细节与统计；
- **HTTPS 解密**：开关、本地 CA 的安装与移除（调 `certutil`）、按程序允许/排除、
  从正在运行的程序里挑（`--list-processes`）；
- **流量接管**：系统代理接管或 TUN 全局接管，一个主开关，其余收在「高级」里；
- **日志**：过滤日志（可筛选）、原始 `netcap:` 输出、导出、记到文件；
- **抓包工具**：pcap 文件或实时网卡，报文表 + 详情/字节/原始/统计面板（从主窗口的「抓包工具」进入）。

## 构建

需要 Flutter SDK（`pubspec.yaml` 要求 Dart `^3.12.2`），没有第三方运行时依赖。

```powershell
flutter build windows --release
```

产物 `ui\build\windows\x64\runner\Release\netcap_ui.exe`，**同目录必须有 `netcap.exe`**
（还有构建时复制过去的 `rules\adblock.txt`、`wintun.dll`）。

推荐从仓库根目录一步到位：

```powershell
.\build.ps1     # 编译后端 → 自测 → 把 netcap.exe 复制到 Release 目录
```

这一步不能省：界面找 exe 的顺序是 `NETCAP_EXE` → **自己旁边那份** → 上级目录的 `build\netcap.exe` → `PATH`，
第二条永远赢过 `build\netcap.exe`。不复制就会出现「命令行行为是新的、界面还是旧的」。
界面正开着时文件被占用，用 `.\build.ps1 -WaitSeconds 120`，或者先在界面上点「停止」。

## 测试

```powershell
flutter test
```

18 个测试文件，覆盖 JSONL 解析、设置模型、规则列表、各页面 widget 与端到端流程。
`test/netcap_integration_test.dart` 会**真的启动 `netcap.exe`**，所以跑之前要先构建后端。

## 约定

- 与后端的契约只有两样：**命令行参数**和 **stdout 上的 `--jsonl` 事件**（见 `lib/src/models.dart`）。
  界面的每个开关都必须能翻译成一条 CLI 参数——详情面板里的「命令行」一栏是唯一真相。
- 用户数据全体在 `%APPDATA%\netcap-ui\`：`my-rules.txt`、`rule-lists.json`、`picker.on`、
  `mitm-settings.json`、`filter-log.jsonl`。
- 点选元素靠 flag 文件（`picker.on`）开关，代理不用重启；规则追加到 `my-rules.txt`。
- 界面不自我提权（manifest 没有 `requestedExecutionLevel`），实时抓包仍需管理员终端。

使用说明见 [../docs/advanced.md](../docs/advanced.md)，实现细节见 [../docs/professional.md](../docs/professional.md)。
