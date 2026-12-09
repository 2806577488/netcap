# 给技术爱好者 / 高级用户

这份说明面向愿意敲命令、自己挑规则、要搞清楚「流量到底走了哪条路」的人。
普通用户请回 [开始使用](beginner.md)；想看实现细节请看 [技术说明](professional.md)。

---

## 1. 构建

需要 CMake ≥ 3.16、Ninja、支持 C++20 的编译器。Windows 上实测可用 **MinGW-w64**（或 MSVC）；Linux 用系统 g++。

```powershell
# 一条命令：编译 → 自测 → 把 netcap.exe 复制到界面旁边
.\build.ps1

# 等价的手工命令
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release `
      -DCMAKE_CXX_COMPILER="C:/ProgramData/mingw64/mingw64/bin/g++.exe" `
      -DCMAKE_MAKE_PROGRAM="D:/ninja/ninja.exe"
cmake --build build
```

`build.ps1` 的其他开关：`-Reconfigure`（重跑 cmake 配置）、`-SkipSelftest`、`-SkipUiCopy`、
`-WaitSeconds 120`（界面正开着、exe 被占用时等它）、`-ExpectedChecks N`（把自测条数钉死）。

自测大约要跑一分多钟（不是卡死），通过时结尾是 `N/N checks passed (all good)`：

```powershell
.\build\netcap.exe --selftest
```

> `build.ps1` 里的中文注释要求文件保存为 **UTF-8 with BOM**，否则 Windows PowerShell 5.1 会按 GBK 读，脚本直接解析失败。

界面单独构建：

```powershell
cd ui
flutter build windows --release
.\build\windows\x64\runner\Release\netcap_ui.exe
```

## 2. 四种接管方式，怎么选

同样是「让流量经过我」，四种做法的代价完全不同：

| 方式 | 一条命令 | 权限 | 影响范围 | 适合 |
| --- | --- | --- | --- | --- |
| 手动代理 | `--serve 127.0.0.1:8080` | 无 | 只有你手动指过去的程序 | 先试水、只拦浏览器 |
| 系统代理接管 | 加 `--system-proxy on` | 无（只写 HKCU） | 所有尊重系统代理的程序 | 日常使用，推荐 |
| TUN 全局接管 | `--tun --tun-takeover` | **首次需管理员** | 整台机器，含不认代理的程序 | 收拾顽固程序、手机热点共享 |
| 内核阻断 | `--wfp <spec>` | **需管理员** | 按 IP/端口/程序丢连接 | 精准掐断，不能改内容 |

**建议顺序**：先 `--serve` 手动试 → 没问题再 `--system-proxy on` → 只有当某个程序死活不认代理时才上 `--tun`。

## 3. 命令地图

### 接管

```powershell
# 只开代理，浏览器手动指过来
netcap --rules rules\adblock.txt --serve 127.0.0.1:8080

# 零配置：接管本用户系统代理，Ctrl+C 自动还原
netcap --rules rules\adblock.txt --serve 127.0.0.1:8080 --system-proxy on

# 接管前先看会发生什么（不改注册表，退出码 0）
netcap --serve 127.0.0.1:8080 --system-proxy check

# 被强杀之后手动还原
netcap --system-proxy restore

# 查当前状态（加 --json 给脚本用）
netcap --system-proxy status
```

安全规则（都是踩坑换来的）：

- 接管前先在后台探一下「上一跳」还在不在；系统代理本来是直连就照样直连，探不通就**拒绝接管**（退出码 4），
  不把你原本的直连偷偷改成绕道。
- 快照文件先写、写失败就不动注册表；快照已存在时不覆盖。
- 想强行接管（明知没有上游）才用 `--system-proxy-force`。**它会让整台机器只能上 netcap 能连到的东西。**

### 规则

```powershell
--rules <file>          主列表
--rules-extra <file>    叠加列表，可重复
--rules-check           只解析并报告：读懂了什么、跳过了什么
--check-rule "<line>"   验证一行规则，退出码 0/1
--rules-help            打印程序真正认识的语法
--picker                注入点选器：点页面上一个元素，以后都隐藏
--picker-rules <file>   点选结果写进哪个文件
--picker-flag <file>    这个文件存在时点选才生效（界面靠它开关，不用重启代理）
--no-procedural         不执行 `#?#` / `:has()` / `:upward()` 这类需要页面内引擎的规则
--show-blocks           连放行的决定也打印
```

### 日志与输出

```powershell
--jsonl                 每行一个 JSON（界面就吃这个）
--log-file <path>       每次判定追加一行 JSON Lines，8 MiB 轮转到 <path>.1
--follow                每完成一对请求/响应就输出
```

### 抓包（可选，netcap 起家的本事）

```powershell
-d                              列出网卡
-i WLAN -f "tcp" -c 50          实时抓 50 个包（需要管理员）
-r sample.pcap -v -c 4          离线解码
-f "tls and hostname example.com" -X    过滤 + 整帧十六进制
--streams --http --keylog sample.keys   重组 + 解密 + 解析 HTTP
-w out.pcap --split-by proc     按进程分文件
--block "host ads.example.com" --block-mode dry-run    只记录、不真的动手
```

过滤表达式支持 `and` / `or` / `not`、`host` / `port` / `tcp` / `udp` / `tls` / `http` / `proc` / `pid` 等，
`netcap --filter-help` 打印完整语法和例子。

> ⚠️ **`--block` 的默认动作是 `cut`（真的断开连接），不是演练。**
> 只想观察一定要显式写 `--block-mode dry-run`；`kill` 还会结束进程，且需要管理员。
> 默认最多动手 32 次（`--block-max`），系统进程和 netcap 自己一律拒绝。

## 4. 规则：内置列表 + 你自己的

- **内置列表**是仓库里的 `rules\adblock.txt`（EasyList + EasyPrivacy 合并，约 13.8 万行）。
  界面构建时会被复制到 exe 旁边的 `rules\`，运行时优先找它。
- **你的规则**由界面维护在 `%APPDATA%\netcap-ui\my-rules.txt`，启动时以 `--rules-extra` 传进去。
  自己用命令行时也可以直接引用它：

```powershell
netcap --rules rules\adblock.txt --rules-extra "%APPDATA%\netcap-ui\my-rules.txt" --serve 127.0.0.1:8080
```

- **验证一行规则**再塞进列表，比事后猜为什么没生效快得多：

```powershell
netcap --check-rule "||ads.example.com^$script,third-party"   # 退出码 0：合法
netcap --check-rule "||ads.example.com/$regex/"               # 退出码 1：不支持，并说明原因
```

- **点选元素**：界面里点「点选元素」，在页面上点一下广告块，规则会自动追加成 `域名##选择器`。
  它靠一个 flag 文件开关（`%APPDATA%\netcap-ui\picker.on`），所以代理不用重启。
- **从内置列表里挑着关**：界面「过滤列表」页可以对某一内置规则点「禁用」，它会往你的规则里写一条反向的例外（`@@规则` 或 `域名#@#选择器`），不改上游文件。

## 5. 规则语法（以 `--rules-help` 为准）

```text
||example.com^            整个域名及子域
||example.com/ads/*       域名锚定 + 通配
|http://example.com/x     完全从 URL 开头锚定
/ads/track.js|            URL 结尾锚定
-advertisement-           URL 里任意位置的字面量
^                         分隔符（非字母数字、非 _-.%）
@@||example.com^          例外：永不拦截
$third-party,$script,$image,$stylesheet,$xmlhttprequest,$font,$media,$subdocument,$document,$websocket,$ping,$object
$~script                  取反：除脚本以外都匹配
$domain=a.com|~b.com      只在 a.com、从不在 b.com
$important                压过例外规则
$badfilter                关掉和它长得完全一样的那条规则（uBlock 修列表就靠它）
$removeparam=utm_*        改写查询串，而不是拦截
$redirect=noop.js         本地返回一个替身，而不是去网络
$csp=script-src 'none'    设置/替换 CSP 响应头
$header=x-thing: yes      设置任意响应头
$removeheader=refresh     删响应头
$removecookie=tracker     删某个 Set-Cookie（`*` = 全删）
$replace=/ads/ad/gi       用正则改响应体
$css=body{display:none}   在 </head> 前塞一段 <style>
$script=console.log(1)    在 </head> 前塞一段 <script>
$body=/pattern/i          按响应体判定（netcap 扩展，见下）
$resp-header=/pattern/i   按响应头判定（netcap 扩展）
0.0.0.0 ads.example.com   hosts 写法也认（一行一个域名也行）
! 注释                    [Adblock Plus 2.0] 头部会跳过
```

元素隐藏：`##.ad-slot`、`#@#.ad-slot`（例外）、`#?#div:has(.ad)`、`#$#.x{display:none}`、
`##.x { remove: true; }`（真删节点，不是隐藏）。带 `:has()` / `:upward()` / `:contains()` 这类需要
看 DOM 的选择器会编译成小程序，由注入页面里的小引擎执行。

**三个坑：**

1. `$replace` / `$css` / `$script` / `$csp` / `$header` 吃**自由文本，会吞掉整行剩下的部分**，
   所以每条规则只放一个，且放在选项的最后。
2. 只带响应型选项的规则**不会拦截**——它让请求过去、改回来的东西（和 AdGuard 的语义一致）。
   想既拦又改，写成两条。
3. 谓词规则（`$body=` / `$resp-header=`）**不能和上面那些选项同一行**，加载时会直接报错说明，
   不会只执行一半。它们也是"吞整行"的，除非你写成 `/正则/` 形式。

### 按响应内容拦（`$body=` / `$resp-header=`）

广告服务器换域名、换路径很容易，换**载荷**很难。所以可以按回来的东西判定：

```text
||cdn.example^$body=/window\.__AD_SLOT_ID/
||tracker.example^$resp-header=/^x-ad: 1/mi
```

- 写法：`/body=/pattern/flags`（`i` 忽略大小写、`g` 无意义、`\/` 转义斜杠；其它标志会被拒绝），或者直接写模式；
- 同一行多个谓词是 **AND**；`@@` 加谓词表示"这个响应别拦"；`$important` 仍然压过例外；
- 命中时文档返回本地 403 页、子资源返回 204，事件里写的是 **`matched on the response, not on the URL`**；
- **请求已经发出去了**，被拦的是回到页面的答案——这一点和 URL 拦截不一样，别指望它省流量；
- 只评估文本响应、必须完整收到、体上限 4 MiB；支持 gzip/deflate/br，zstd 不猜；
- 走 `--serve` 的 HTTPS 必须先开 `--mitm`，否则连响应头都看不到。

设计取舍与后续路线见 [规则层特征检测](rule-layer-detection.md)。

不支持的语法（会被计入"跳过"并如实报告，不会猜着当拦截规则用）：
`$denyallow`、`$urltransform`、`$permissions`、`/正则/` 形式的 URL 模式、`#%#` scriptlet 注入、
`##+js(...)`、正则里的环视和反向引用。

## 6. HTTPS 解密（MITM）

```powershell
# 1. 生成一次性本地 CA（私钥留在这台机器，别提交进仓库）
netcap --ca-init
netcap --ca-show                       # 指纹、subject、文件路径

# 2. 让它进当前用户的信任库（netcap 自己不会装）
certutil -addstore -user Root netcap-ca.crt

# 3. 只对浏览器解密，其他程序走普通隧道
netcap --rules rules\adblock.txt --serve 127.0.0.1:8080 --system-proxy on `
       --mitm --mitm-only "msedge.exe,chrome.exe"

# 4. 反过来：全都解密，只放过网银
netcap --rules rules\adblock.txt --serve 127.0.0.1:8080 --mitm --mitm-skip "bank.exe,pinapp"
```

要点：

- `--mitm-skip` / `--mitm-only` 按**镜像名或路径**匹配，大小写不敏感，逗号或竖线分隔。
- 源站证书默认**要校验**，验不过就拒绝（这是对的）。只有明确知道自己在干什么才加 `--mitm-insecure`。
- 客户端不认你的 CA（自己的信任库、证书固定）：这对「程序 + 域名」会被记住并自动改走普通隧道，
  程序继续能用，事件表里能看到 `mitm=off`。加 `--mitm-strict` 就不回退，让这类连接直接失败。
- 代理对外只提供 `http/1.1` 的 ALPN，浏览器会降级到 HTTP/1.1——这是设计选择，不是 bug。
- 卸载：`certutil -delstore -user Root "netcap local CA"`。

## 7. 上游链

如果你的网络本来就要经过 Clash / v2ray 之类才能出网：

```powershell
netcap --rules rules\adblock.txt --serve 127.0.0.1:8080 --upstream 127.0.0.1:7890 --system-proxy on
```

- `--upstream` 会把所有上游连接（CONNECT 和普通请求）都交给它转发。
- 接管系统代理时，netcap 会先探这个上游活不活；不活就**拒绝接管**（否则等于把这台机器从网络上摘下来）。
- 不想被拒绝就 `--system-proxy-force`，或者先 `--system-proxy check` 看一眼会链到哪儿。

## 8. TUN 全局接管

```powershell
# 先只读检查：wintun.dll 在哪、版本对不对、当前默认路由是什么
netcap --tun-check

# 接管 60 秒，自动还原（默认 netcap 网卡，10.7.0.1/24）
netcap --rules rules\adblock.txt --tun --tun-takeover --upstream 127.0.0.1:7890 --tun-seconds 60

# 出事了：按快照把默认路由放回去
netcap --tun-restore netcap_tun.state
```

- **`--tun-takeover` 必须配一个能用的上游**：隧道一旦拿到默认路由，直连出去的包会绕回自己，
  没有上游就是断网。所以它会先探活，探不通就拒绝。
- 网卡名 `--tun-name`（默认 `netcap`）、地址 `--tun-address`、MTU `--tun-mtu`。
- `wintun.dll` 是运行时加载的，不链接进去；64 位 DLL，放在 exe 旁边或 PATH 里，也可以 `--tun-dll <path>` 指定。
- Wintun 网卡只在会话期间存在，别指望在「网络连接」里一直看到它。

## 9. hosts 与 DNS 黑洞

```powershell
netcap --rules rules\adblock.txt --hosts                 # 只打印计划，不写文件
netcap --rules rules\adblock.txt --hosts --hosts-apply   # 真的写（系统 hosts 需要管理员）
netcap --rules rules\adblock.txt --dns 127.0.0.1:5353    # 本地 DNS 黑洞
```

- hosts 只替换一块带标记的内容，你原来的条目不会被动；写之前留 `.bak`，原子替换。
- DNS 黑洞默认 5353（Windows 自己的 mDNS 占着 53），只讲 UDP；要接管真实 DNS 得占 53 并把系统 DNS 指过来。
- 这两层都只能按**域名**拦，且是全机生效——适合收拾顽固客户端，不适合精细过滤。

## 10. 界面和命令行的关系（这一条能省你一小时）

- 界面**不是**通过 `build\netcap.exe` 工作的。它找 exe 的顺序是：
  `NETCAP_EXE` 环境变量 → **自己旁边那份** → 上级目录里的 `netcap.exe` / `build\netcap.exe` → 当前目录 → `PATH`。
  第二条永远赢，所以 `build.ps1` 每次都把新编译的 exe 复制到 `ui\build\windows\x64\runner\Release\`。
  **不复制，就会出现「命令行是好的、界面还是旧行为」这种鬼故事。**
- 复制时如果界面正开着，exe 被占用会失败：先点「停止」，或者 `.\build.ps1 -WaitSeconds 120`。
  复制完还要在界面里按一次「停止 → 开始」（或重启 `netcap_ui.exe`）才会用上新 exe。
- 界面的配置都在 `%APPDATA%\netcap-ui\`：

| 文件 | 内容 |
| --- | --- |
| `my-rules.txt` | 你自己的规则（点选的结果也写这里） |
| `rule-lists.json` | 启用/禁用了哪些列表 |
| `picker.on` | 点选开关的 flag 文件 |
| `mitm-settings.json` | HTTPS 解密与按程序名单 |
| `filter-log.jsonl` | 界面「记到文件」的日志 |

- 界面启动的命令行在详情面板里**原样可见**（「命令行」一栏）。想复现界面的行为，照着抄就行。

## 11. 排错清单

| 症状 | 先查什么 |
| --- | --- |
| 打不开任何网页 | 点「停止并还原」；或 `netcap --system-proxy restore`。九成是代理没还原 |
| 一条记录都没有 | 代理端口被别的程序占了；或者目标程序不认系统代理（自己设了代理） |
| 页面白屏 / 部分资源加载失败 | 看事件里有没有 `error` 和具体原因；先关掉 `--mitm` 对比 |
| 带 `--mitm` 后某些站点证书错误 | 加进 `--mitm-skip`；金融类一律不解密 |
| 上游探活失败、拒绝接管（退出码 4） | 确认 Clash 之类在跑，`--upstream` 端口对不对 |
| TUN 之后立刻断网 | 说明没有可用上游。按快照还原，或加 `--tun-seconds` 重试 |
| 界面行为与命令行不一致 | 确认界面旁边那份 `netcap.exe` 是新的（见上一节） |
| 自测不过 | 看 `build\selftest.log`；条数比上次少说明有断言被删了 |

## 12. 再往下

- 想看每个模块负责什么、协议栈做到哪：**[技术说明](professional.md)**
- 想追某次修复的前因后果：**[开发记录](devlog.md)**
- 只想安静上网：**[开始使用](beginner.md)**
