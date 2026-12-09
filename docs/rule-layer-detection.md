# 规则层特征检测：让一条规则覆盖更多

> 状态：`$body=` / `$resp-header=` 已实现并有自测；scriptlet、`$generichide`、特征库生成器是路线图。
> 相关代码：`include/netcap/rules.hpp`、`src/rules.cpp`、`src/blocker.cpp`。

---

## 1. 为什么 URL 规则有覆盖上限

广告代码真正**会变**的只有四样：随机子域、随机路径、CDN 轮换、混淆后的文件名。
而 `||host^`、路径通配这些东西只能吃第一层——换一个 CDN 域名，整条规则就废了。

反过来，真正**不常变**的锚点有四个：

| 锚点 | 过去 | 现在 |
| --- | --- | --- |
| 发起页（谁请求的） | `$domain=` / `$third-party` | 不变，已够用 |
| **响应内容** | 只能**改**（`$replace`），不能**判** | **`$body=` / `$resp-header=`**（本次） |
| 运行时 DOM | `##`、`#?#`、`:has()`、`:upward()` | 缺 scriptlet（`##+js`） |
| 请求序列（无手势跳转） | `$popup` 被当空选项丢掉 | 待做 |

一句话：以前引擎只能按「请求长什么样」过滤，现在可以按「回来的东西长什么样」过滤。
这是「规则条数少、覆盖面大」最直接的一根杠杆，因为**混淆后面的载荷比 URL 稳定得多**。

## 2. 语法

两个选项，都是 netcap 扩展（Adblock Plus / uBlock 没有等价物）：

```text
||ads.example.com^$body=/var _0x[0-9a-f]{8}/
||beacon.example^$resp-header=/^x-ad:/i
||rotating.example^$body=adZoneId
```

- **写法两种**：
  - `/pattern/flags`：与 `$replace` 同形，`i` 表示大小写不敏感，`g` 接受但无意义（这里是查找不是替换），`\/` 转义斜杠。
    其它标志（`m`、`s` 之类）在加载时**直接报错**——不会被悄悄编进模式里，然后永远匹配不上。
    模式里本身带斜杠没问题（`/tracker/opt-out/` 会用最后一个闭合斜杠，不会被截成 `tracker`）；
  - 直接写（不以 `/` 开头）：整段都是模式，用 `(?i)` 开大小写不敏感。
- **多个选项**：同一行写多个谓词时**全部命中才算**（AND）。
- **例外**：`@@` 加谓词表示「这个响应不要拦」。
- **优先级**：与 URL 规则一致——`$important` > `@@` 例外 > 普通拦截。
- **不能混写**：谓词不能和 `$replace` / `$css` / `$script` / `$csp` / `$header` / `$redirect` / `$removeparam` 同一行。
  这类规则会在加载时被**报错拒绝**并给出原因，而不是默默只执行一半。想既判定又改写，写两条。

```text
! 好：一条规则覆盖上千个随机文件名
||cdn.example^$body=/window\.__AD_SLOT_ID/

! 好：按响应头判定
||tracker.example^$resp-header=/^x-netcap-ad: 1/mi

! 被拒绝：加载时会说明原因
||x.example^$body=/ads/,replace=/ads/ad/
```

## 3. 语义（写进文档也要写进日志）

判定发生在**响应已经到达代理之后**：请求已经发给源站了，被拦下的是**回给页面的答案**。
所以事件里的措辞是 `matched on the response, not on the URL`，而不是「阻止了追踪」。
要真的不让请求发出去，只能用 URL 规则或 scriptlet——这是机制上的区别，不是措辞问题。

文档类响应被拦时返回本地 stub（403，与 URL 拦截同一个页面），子资源返回 204。
`X-Blocked-By: netcap` 头仍然在，方便在 DevTools 里认出来。

## 4. 实现落点

| 位置 | 作用 |
| --- | --- |
| `Rule::body_patterns` / `Rule::resp_header_patterns` | 加载时**编译好**的正则（`Regex` 是 Pike VM，线性时间、有步数预算） |
| `Rule::action()` | 带谓词的规则一律返回 `None`：URL 阶段绝不拦 |
| `RuleSet::decide()` | 跳过谓词规则（否则 `@@` 会在请求阶段无条件放行） |
| `RuleSet::response_predicate_may_apply()` | 这个请求是否需要缓冲响应；只在有匹配的谓词规则时为真 |
| `RuleSet::decide_response()` | 真正的判定：URL 命中 **且** 谓词命中，然后按 `$important` > `@@` > block 选一条 |
| `blocker.cpp` 两条响应路径 | 明文与 MITM 各一处：需要时缓冲整条响应，判定命中就回本地 stub |

**代价是可控的**：只有「有谓词规则命中这个 URL」时才缓冲；没有谓词的列表行为完全不变，
仍然是边收边转、不落地。这一点对 13.8 万行的内置列表很重要。

## 5. 边界（都是刻意的）

| 边界 | 为什么 |
| --- | --- |
| 只对**文本**响应评估 `$body=` | 图片/视频里没有可读的判据；`$resp-header=` 不受此限 |
| 响应必须**完整**（frame 完整） | 截断的体没法诚实判定，猜就会拦错 |
| 体上限 **4 MiB**（解码后） | 正则线性但内存有限；超限即「不可判定」，不是「不匹配」 |
| 支持 `gzip` / `deflate` / `br` | 三个解码器仓库里都有，直接复用 |
| `zstd` 及其他编码：**不可判定** | 没有解码器就不猜 |
| 206 / 304 / 101 / 流式响应不评估 | 没有完整可读的体 |
| 走 `--serve` 的 HTTPS 需要 `--mitm` | 不解密时代理只看得到 CONNECT 的域名，连响应头都没有 |
| 不参与 HTTP/2 响应 | 代理只讲 HTTP/1.1（既有边界） |

## 6. 怎么衡量「覆盖面变好了」

现在只能靠 `--log-file` 里每条事件带的规则原文来统计命中。建议下一步加
`--rules-stats`：跑一组页面，输出**每条规则的命中次数 / 命中域名数 / 命中覆盖率**。
没有这个数，「覆盖变好」只是感觉；有了它才能比较「加一条谓词」和「加二十条 URL 规则」哪个划算。

## 7. 路线图（按性价比）

1. **P0-a（本次）**：`$body=` / `$resp-header=` 谓词 + 自测。
2. **P0-b**：scriptlet `##+js(...)`，**固定白名单**的带参函数（set-constant / aopr / json-prune /
   prevent-fetch / abort-current-inline-script），挂在已有的「编译成 JSON 小程序 → 页面内小引擎」通道上。
   不做任意 JS 执行：那会把「引擎哑、规则是数据」换成「在用户页面里跑规则文件里的代码」。
3. **P1**：`$generichide` / `$specifichide` 真正生效（`cosmetic_css(..., include_generic)` 的参数已经在），
   `$popup`（信号：`Sec-Fetch-User: ?0` + `Sec-Fetch-Mode: navigate`），
   `$denyallow` / `$urltransform`（为了别丢上游列表里的规则）。
4. **P2**：`tools/gen_signatures.py`——把签名源编译成普通的规则行（带 `! source:` 出处注释），
   由 `--rules-extra` 加载。特征库是**可审阅的文本**，不是 C++ 里的表：能 diff、能 `$badfilter`、能随上游更新。

## 8. 一条不该越过的线

谓词必须保持**数据**：正则由列表作者写、由引擎解释、有步数预算和大小上限。
一旦允许规则文件里塞可执行代码，这个项目的两条卖点（零第三方依赖、每个决定都可解释）就同时失效了。
