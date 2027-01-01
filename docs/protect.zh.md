# 在服务器启动之前检查软件包

> 🌐 [English](protect.md) · [Русский](protect.ru.md) · [Español](protect.es.md) · [Français](protect.fr.md) · **中文**

*自 0.45.0 起。*

`"command": "npx", "args": ["-y", "some-mcp"]` 的意思是：运行这个名字下最后发布的内容。如果软件包在一小时前被人接管，它的代码会在出现任何可读的工具描述之前就运行，这时再检查描述已经太晚。这样的版本保留了包名、发布者，往往连工具列表也不变。它唯一没有的是时间：在名字含 `mcp`、看起来被接管的 46 个 npm 包中，OpenSSF 在恶意版本发布后三天内收录了 35 个（[数据](https://github.com/alexar76/warden/tree/main/docs/evidence/before-start-2026-12-26)）。

因此在服务器启动之前，WARDEN 会先查看这一行会得到哪个版本：

| WARDEN 发现的情况 | `scan`、`wrap` | 代码 |
|---|---|---|
| 发布不到三天 | 不启动；`wrap` 改为启动发布时间足够久的最新版本 | `RELEASE_TOO_NEW`、`RELEASE_HELD_BACK` |
| 在今天的恶意包列表中 | 不启动；如果这一行没有写明版本，`wrap` 会启动发布时间足够久且不在列表中的最新版本 | `KNOWN_MALICIOUS_PACKAGE`、`RELEASE_HELD_BACK` |
| 本机的启动器缓存中有该列表里的版本 | 不启动：它曾被下载到这里，而且很可能运行过 | `MALICIOUS_COPY_CACHED` |
| 指定的版本已被下架 | 不启动 | `RELEASE_REMOVED` |
| PyPI 已隔离该项目，或 npm 已用空的占位包替换它 | 不启动 | `RELEASE_QUARANTINED` |
| WARDEN 无法判断会启动哪段代码：不认识的选项、包含多个启动器的 shell 命令、没有写明提交的 git 仓库 | 给出提示并说明原因 | `RELEASE_NOT_CHECKED` |
| 这个名字还没有人注册 | 给出提示：谁注册了它，谁就决定你运行什么 | `PACKAGE_NOT_FOUND` |
| 注册表没有应答 | 给出提示；`wrap` 启动上一次启动的版本 | `RELEASE_AGE_UNKNOWN`、`RELEASE_REMEMBERED` |

覆盖 `npx`、`npm exec`、`bunx`、`pnpm dlx`、`yarn dlx`、`uvx`、`uv tool run` 和 `pipx run`，一行中有多个包时也一样。它也会看穿 `env …`、`cmd /c …` 和 `sh -c "…"`，并采用该条目中的 `npm_config_…` 和 `UV_…` 设置。从路径或 Docker 启动的服务器没有可查的版本。

一行启动命令从文本到服务器运行的过程：

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 340}}}%%
flowchart TD
  L["启动命令<br/>npx -y some-mcp"] --> Q["WARDEN 查看它会得到哪个版本<br/>npm 或 PyPI · 今天的恶意包列表<br/>以及本机的启动器缓存"]
  Q -- "发布超过 3 天，<br/>不在任何列表中" --> S["服务器启动"]
  Q -- "发布不到 3 天，<br/>或在恶意包列表中" --> O["wrap 查找发布时间足够久<br/>且不在列表中的最新版本"]
  Q -- "已下架、被隔离，<br/>或缓存中有恶意副本" --> X["不启动"]
  O -- "找到" --> S
  O -- "没有，或<br/>写明了版本" --> X
  S --> T["此时才读取工具定义：<br/>规则、固定记录、lock 文件"]
```

`scan` 不会另找版本：对它来说，太新就是不启动。它会指出应改用哪个版本。

## 一条命令：`protect`

```bash
npx -y @aimarket/warden@0.46.1 protect
```

它读取 Claude Code、Claude Desktop、Cursor、VS Code 和 Windsurf 的配置，并显示将要写入的内容。在你加上 `--apply` 之前什么都不会改动。下面是它在 2026 年 12 月 26 日为参考服务器写入的内容，当时 2.5.1 版本才发布 19 小时：

```text
  changed  everything
           - @modelcontextprotocol/server-everything@latest
           + --before=2026-12-23T19:02:58Z
           + @modelcontextprotocol/server-everything@2.5.0
           @modelcontextprotocol/server-everything 2.5.1 is 19 hours old, under the limit of 3 days until 2026-12-28; 2.5.0 is 8 days old.
           Its dependencies stay as they were on 2026-12-23.
```

- **精确版本**：在你同意之前，更新的版本不会运行。
- **日期**固定了它下面的包。只写精确版本做不到这一点：在每台新机器上、每次清空缓存之后，依赖都会重新解析。`npx --before` 和 `uvx --exclude-newer` 会在整棵依赖树中忽略之后发布的一切。在空缓存下安装两次，写入的命令行得到了相同的包和相同的哈希。其他启动器没有针对单次运行的此类选项，因此只写入版本。如果 npm 已经自行等待（`.npmrc` 中的 `min-release-age`），也不写日期：npm 11.11 至 11.15 不接受两者同时出现。
- **只改动启动行。** 文件中的注释、顺序和格式保持不变。`protect --undo` 会还原最近一次 `--apply` 改动的行，除非你之后又编辑过它们；再次调用则还原更早一次的改动。`CONFIG…`、`--project` 和 `--client` 可把还原限定在这些文件。只读文件或非 UTF-8 文件保持原样，并会在报告中列出。

完成后请重启客户端。之后可用 `protect --update` 把版本和日期推进到发布时间足够久的最新版本。

`protect --wrap --apply` 则在每个服务器前面写入 `warden-mcp wrap`。这样每次启动都会重复检查，自动采用发布时间足够久的最新版本，并同时固定工具定义。第一种方式在客户端和服务器之间没有任何中间层；这一种会自己保持更新。你给出的选项会写进这一行；含有旧版 WARDEN 的行会改为当前版本。

| 选项 | 作用 |
|---|---|
| `--project`、`--client NAME`、`CONFIG…` | 只处理这些文件 |
| `--min-release-age 7`、`12h` | 等待多久：天或小时 |
| `--min-release-age-exclude NAME` | 无论发布多久都采用这个包的最新版本；`@scope/*` 表示整个作用域 |
| `--no-dependency-cutoff` | 不写日期 |
| `--json` | 以 JSON 输出计划 |

退出码 `0`：已完成，或无事可做。`1`：有服务器不应启动，或有一行需要人来决定，注册表没有应答时也是如此。`2`：文件无法读取或写入，或其他错误。

`scan` 和 `wrap` 接受同样的 `--min-release-age` 选项；在那里 `0` 表示不等待。Claude Code 插件请设置 `WARDEN_MIN_RELEASE_AGE` 和 `WARDEN_MIN_RELEASE_AGE_EXCLUDE`。使用 `scan --no-launch` 时（GitHub Action 也是如此），没有精确版本的行只得到提示而不会被拦截：那里不启动任何东西，否则每次发布之后所有任务都会失败三天。

## 无需安装

[warden.modelmarket.dev/pin](https://warden.modelmarket.dev/pin/) 在浏览器中做同样的事：粘贴配置或一行启动命令，再把带精确版本的结果复制回去。README 中给出的配置片段也可以。Codex 用 TOML 保存服务器，本页无法读取：请粘贴启动命令。配置留在页面里。包名会发送到 npm 和 PyPI，你的启动器本来也会向它们查询。

## 今天的恶意包列表

WARDEN 自带一份列表，而它和发布版本一样旧。HISTOR 每小时根据 [OpenSSF malicious-packages](https://github.com/ossf/malicious-packages) 和 [Datadog 的恶意包数据集](https://github.com/DataDog/malicious-software-packages-dataset)重建这份列表，并以[一个签名文件](https://histor.modelmarket.dev/datasets/malware/)发布。WARDEN 最多每六小时下载一次（约 2.4 MB），并在状态目录中保留一份副本。

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 340}}}%%
flowchart TD
  A["OpenSSF malicious-packages<br/>匹配即拦截"] --> H["HISTOR 每小时<br/>重新生成并签名"]
  B["Datadog 数据集<br/>匹配只提示"] --> H
  H --> F["一个文件，所有人得到相同的字节"]
  F -- "最多每 6 小时一次" --> V["WARDEN 检查签名、<br/>大小、SHA-256 和日期"]
  V -- "全部正确" --> U["使用这份列表"]
  V -- "有问题或没有应答" --> P["使用上一份有效副本，<br/>没有副本时使用包内的列表"]
```

- 所有人下载的字节都相同，所以服务器不会知道你运行哪些包。
- 会检查签名（Ed25519，HISTOR 日志的密钥）、大小和 SHA-256。未签名、被改动、比手头的更旧，或缺失大部分已知包的文件都不会被使用。
- 没有它时使用包内的列表，报告会写明：`malware list 2026-12-26 (not today's)`。签名列表超过三天没有更新时也是如此。
- Datadog 的记录自 2026 年 12 月 31 日起收入列表。12 月 30 日之前，第二个来源是 OpenSourceMalware.com，其条款要求取得许可才能再分发它的记录。如果今天的列表缺少包内列表所含的某个来源的记录，报告会写出它的名字：`(nothing from Datadog)`。

`--no-malware-update` 只使用包内的列表。

## 哪些内容会离开你的机器

每个 npm 和 PyPI 包的名字会发送到它所在的注册表，另有一次获取列表的请求发送到 HISTOR。如果 `.npmrc`、`uv.toml` 或该条目的环境变量指定了其他注册表，WARDEN 不会就这个包询问公共注册表。`WARDEN_OFFLINE=1` 会关闭这两类请求；此时 `protect` 没有可用的信息，会停止运行。

## 局限

- 等待只能防住别人在这段时间内发现的东西。上述 46 个包中有 9 个花了两周或更久。
- 修复也要等待。如果某个版本修补了影响你的漏洞，请在 `--min-release-age-exclude` 中写上这个包。
- 日期只是固定依赖，并不评判它们：当天已经是恶意的包仍会保留。
- 启动器早先缓存的安装内容会按名称和版本与列表比对，其文件和依赖不会被检查。
- 发布时间足够久、也不在任何列表中的包仍可能有问题。工具描述规则、lock 文件和[数据流防护](flow-guard.zh.md)在这项检查之后起作用，而不是取代它。
