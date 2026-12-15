# 接入指南

## DSH 与其他 MCP 客户端

使用本地标准输入输出（stdio）连接。将 [示例配置](../examples/mcp.json) 中的绝对路径换成本机路径，再把 `apk_ads` 一项合入客户端已有的服务器列表。客户端若使用图形界面或其他配置格式，可按下表逐项填写。

| 选项 | 值 |
| --- | --- |
| 服务别名 | `apk_ads` |
| 程序 | 本机 Node.js 可执行文件 |
| 第一个参数 | 本仓库 `bin/reverselab.mjs` 的绝对路径 |
| 第二个参数 | `mcp` |
| 超时建议 | 120 秒以上 |
| 环境 | 与命令行分析相同的四项配置 |

DSH 应用版沿用 `apk_ads` 命名空间时，客户端可将工具显示为 `mcp__apk_ads__analyze_apk_ads`。只登记一个同名服务。配置存放在客户端侧，重启后先检查工具列表，避免覆盖已有的宿主设置。请勿将客户端的完整配置提交到仓库。

可以向客户端提出下面的请求。

> 请只调用一次 analyze_apk_ads，分析 demo.apk。分别列出清单组件和 DEX 类的匹配情况。如果结果不完整，请指出未成功的步骤。

协议层工具调用示例

```json
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"analyze_apk_ads","arguments":{"apk":"demo.apk"}}}
```

请求只接受文件名。服务拒绝目录、绝对路径、额外参数和链接文件。客户端拿到的文本是 JSON，含文件名、字节数、SHA-256、AAPT2 与 JADX 分项结果。客户端如接入远程模型，工具结果可能进入模型上下文，请先确认文件名、包名和组件名可以分享。

### 结果解读

- 从 0.2.1 起，`aapt2.componentCount` 统计所有声明的组件，`componentCounts` 分列 activity、activity-alias、service、receiver 和 provider。`adComponentCount` 和 `adMetadataCount` 分列前缀命中的组件和元数据。对应的 `adComponents` 和 `adMetadata` 各保留前 24 项，超限时 `truncated` 为 `true`。旧报告中的 `componentCount` 混合统计这两种命中，无法据此判断全部组件数。
- `jadx.dexFiles` 是根目录 DEX 数。`indexedClasses` 是参与匹配的类数。每类 SDK 保留命中数及一个示例类名。
- `ruleVersion` 标记规则版本。`findings` 按 SDK 汇总返回的 DEX、组件和元数据线索。DEX 与清单均命中时，静态置信度为 `MEDIUM`，其余为 `LOW`。清单截断会限制可见来源。`behavior` 始终为 `NOT_ASSESSED`。
- `COMPLETE` 表示两个解析步骤都已完成。静态线索无法独立证明运行时弹窗来源，空匹配也不能排除动态加载。
- `PARTIAL` 表示有可用证据，同时存在工具缺失、解析错误或列表截断。`FAILED` 表示没有可用结果。CLI 对应的退出码依次为 0、2、1。

### 可选的 APK 验签

将 `REVERSELAB_SIGNING_PLUGIN` 指向本机受信任的通用签名插件工作目录，需包含 `src/backends.mjs`、工具配置及本地工具。仅在 APK 分析进程配置这个变量。适配器调用 `inspect('apk', ...)`，返回完整性、签名证书 SHA-256 和对齐检查结果，不接触私钥。配置后建议把超时时间设为 150 秒。

有验签配置时，`doctor` 调用插件的 `health({format: 'apk'})` 并检查验签接口是否存在。工具不可用时 `checks.signing` 为 `UNAVAILABLE`，`configured` 为 `false`。缺省不启用验签。实际验签的 `signature.integrity` 为 `VALID` 时，签名完整性检查通过。证书信任仍为 `NOT_ASSESSED`。未签名或无法通过验签时显示 `INVALID`。配置了验签插件但工具不可用时，`signature.status` 为 `FAILED`，其余分析成功时总体为 `PARTIAL`。

### 独立 REA 入口

按 [独立运行说明](../README.md#独立运行-rea) 配置运行时。为 DSH 新增一个名为 `reverselab` 的 stdio 服务。第一个参数仍为本仓库 CLI 的绝对路径，第二个参数为 `mcp-rea`，超时建议 240 秒。只传入 `REVERSELAB_ENGINE`、`REVERSELAB_MANIFEST_SHA256` 和 `REVERSELAB_WORKSPACE`。可额外设置已有目录 `REVERSELAB_RECEIPTS` 保存每次调用的 JSON 回执。

| 工具 | 请求 | 返回 |
| --- | --- | --- |
| `analyze_javascript_application` | `{"app":"demo"}` | 运行编号、解析统计、证据编号、文件摘要和相对索引 |
| `verify_run` | `{"runId":"上一步的运行编号"}` | 一致性、证据数量和包摘要 |

工具不能指定引擎路径、输出目录或任意 REA 操作。Worker 内部只调用静态分析与原始证据导出。若工具响应超出交付上限，但引擎成功导出了可核对的原始记录，则标为 `COMPLETED_DELIVERY_LIMIT`。运行历史中的 `INCOMPLETE` 表示缺少提交记录或文件，`INVALID` 表示复核未通过。不会根据存档 PID 控制进程。

每个 `mcp-rea` 进程只允许一个分析任务。等待期间仍可响应 `ping` 和匹配请求 ID 的 `notifications/cancelled`。取消后保留本机回执，不再向客户端发送该请求的响应。需要并发分析时使用独立进程。每次独立分析都重新核对完整引擎，当前请求只核对一次。

`run-state.json` 记录阶段、开始时间、结束时间、失败代码和清理结果。失败、取消和超时在历史中分别显示 `FAILED`、`CANCELLED`、`TIMED_OUT`。`cleanup` 的 `not_started` 表示尚未尝试启动，`confirmed` 表示确认进程已退出，`unconfirmed` 表示无法确认。突然断电或宿主被强制结束时，缺少提交标记的运行保留为 `INCOMPLETE`。不得据此重放操作。

`history [limit] [offset] [--verify]` 的页大小为 1 到 500，偏移量从 0 开始。旧记录没有开始时间时按起始文件修改时间排序。默认 CLI 摘要标记 `NOT_CHECKED`，只读取小型记录和当前页索引。`--verify` 会校验当前页已提交的记录。JS 接口 `history(workspace, { limit, offset, verify })` 为兼容原调用者默认启用复核。

新索引把 `app`、`sourceDigest`、`startedAt` 和 `endedAt` 与运行状态及导出报告关联。`sourceDigest` 取自宿主读取的源目录清单，`targetSha256` 取自 REA 证据。默认 `shared` 模式下，大型 `tools/list` 响应以 SHA-256 命名并压缩保存在 `results/.rea-catalog`。`readTranscript(runId, workspace)` 返回原始字节。新索引复核会检查共享对象及完整协议的摘要。设置 `REVERSELAB_PROTOCOL_MODE=full` 可独立留存。0.2.0 记录只核对当时已有的绑定和证据包。

### 可选的 AgentOS Android 入口

先用 `node bin/reverselab.mjs doctor-android` 只读检查本机登记和设备绑定。`STALE_RUNNING` 表示记录声称正在运行，但对应进程不存在。`RUNNING_UNVERIFIED` 表示仍缺少身份或就绪证据。`BINDING_ONLY` 仅确认登记匹配。诊断不连接 ADB，不更改登记。受管模式返回 `BLOCKED_ENV`、`MANAGED_CONTROL_REQUIRED` 和退出码 2，必须由宿主提供明确授权的受管启动和截图接口。不得为绕过此限制切换到普通模式。

仅适用于管理员明确允许普通 ADB 的设备。服务别名建议为 `agentos_android`，第二个参数为 `mcp-android`，超时建议 250 秒。使用本机 AgentOS 插件的注册表和工具接口。每次调用都检查设备 ID、Android 后端、模拟器类型、AVD 名称、存储目录和注册路径。为避免跨设备操作，两个工具仅接受空对象 `{}`。

| 配置 | 用途 |
| --- | --- |
| `REVERSELAB_AGENTOS_PLUGIN`、`AGENTOS_HOME` | 已安装的 AgentOS 插件目录和已有注册表目录 |
| `REVERSELAB_ANDROID_ID`、`REVERSELAB_AVD_PATH` | 唯一获授权的设备 ID 与现有 `device.avd` 绝对路径 |
| `REVERSELAB_ANDROID_ACCESS` | 仅普通设备可设为 `standard`。缺省或受管模式会返回 `MANAGED_CONTROL_REQUIRED` |
| `ANDROID_SDK_ROOT`、`ANDROID_HOME`、`JAVA_HOME` | 同一套 SDK 和受信任 JDK 的安装目录 |
| `REVERSELAB_RECEIPTS` | 必填，预先创建的本机回执目录 |
| `REVERSELAB_RETURN_IMAGE` | 默认仅返回文件名和摘要。设置为 `1` 会把实际 PNG 发送给 MCP 客户端，请先核对图片分享范围 |

1. 调用 `start`。已有本机 ADB 服务时复用它，未监听时使用指定 SDK 的默认本机服务。等待 AgentOS 核实设备身份和开机状态。只有本次返回 `READY` 且 `adbReady` 为真才进入下一步。
2. 调用 `screenshot`。AgentOS 交付的 PNG 上限为 300 KiB。服务检查格式、尺寸、块校验和及文件长度，保存到本地并返回 SHA-256。

专用隔离设备由对应的 AgentOS 受管服务管理。当前普通设备适配器无法代替专用服务。在受管环境下请保留隔离和原始 AVD。启动进程、历史就绪标记、模拟回执都不足以确认设备验收通过。

### DSH 桌面配置示例

已有 YAML 补丁的客户端可以参照以下结构增加独立 REA 服务。替换程序、仓库、工作区、运行时路径和外部锁摘要。不要覆盖其他服务。其他客户端使用同一组参数与环境变量。

```yaml
- insert:
    - id: mcp-reverselab-static
      name: '@deepseek-ai/dsh-mcp-client'
      config:
        serverName: reverselab
        transport: stdio
        command: 'C:/tools/node/node.exe'
        args:
          - 'C:/lab/ReverseLab/bin/reverselab.mjs'
          - 'mcp-rea'
        toolCallTimeoutMs: 240000
        env:
          REVERSELAB_ENGINE: 'C:/lab/rea-6.8.0/engine'
          REVERSELAB_MANIFEST_SHA256: '<trusted-manifest-sha256>'
          REVERSELAB_WORKSPACE: 'C:/lab/workspace'
```

## CetaMesh 静态分析插件

[Manifest v1 模板](../extensions/cetamesh-reverselab/extension.json) 沿用 `org.cetamesh.reverselab`。此入口需要已支持 `analysis.static` 的 CetaMesh 宿主，以及由宿主独立校验的 REA 6.8.0 资源。宿主模板和 APK 工具使用独立的权限与调用路径。

1. 在宿主中选择已登记的 Workspace，核对其真实 ID 和根目录。在该目录下准备 `apps` 和 `results` 两个普通目录。
2. 在仓库根目录运行下方命令。把 `ws-example` 和示例路径换成刚核对过的值。输出目录应位于工作区外，父目录必须存在。
3. 对生成目录执行宿主提供的插件审阅，确认 Workspace、路径、权限和版本，完成安装后再启用。准备命令只写出两个 JSON 文件，不会替宿主审批或授权。
4. 为任务明确授权插件工具与 `analysis.static`。将解包后的 JavaScript 应用放在输入路径，选择一个全新的输出目录。

```sh
node bin/reverselab.mjs prepare ws-example ../workspace ../local/reverselab-package
```

工具 `extension.org.cetamesh.reverselab.analyze_javascript_application` 的输入示例

```json
{"path":"apps/example","outputPath":"results/run-001"}
```

宿主必须验证 Workspace 身份、输入范围、输出范围和审批状态。静态分析适配器要求宿主注入 `createReaWorker`、`probeProcessIdentity`、`readJsonFile`、`writeJsonAtomic` 与每次调用的同步 `validateOutput`，范围失效时必须抛错。资源清单的 SHA-256 来自可信外部锁。校验身份、调用静态分析、导出证据并确认工作进程退出后才写入 `index.json`。测试使用替身验证顺序。

`compat.json` 保留原兼容协议的空模板。它未绑定目录或摘要，准备命令不会将它加入静态安装包。完整 REA 操作目录、宿主权限代理、界面和引擎需要独立部署。

## 离线证据接口

从 [src/index.js](../src/index.js) 导入需要的函数。它们处理调用者已经持有的记录。请由宿主校验记录来源，按同一任务和同一次执行传入真实数据。

| 函数 | 输入与用途 |
| --- | --- |
| `normalizeWatchEvent` / `watchEventId` | 将进程、网络、系统、启动项和 Android 事件归一化，再计算事件标识 |
| `attributePopup` | 从给定的记录读取函数中查找同一任务的窗口与进程证据，缺少依据时返回未确认原因 |
| `validateNetworkObservation` | 核对 AgentOS Windows v2 固定回环观测回执、预期绑定及原始记录 |
| `correlateNetworkEvents` | 用已记录的流、进程生命周期、时钟及覆盖信息做离线关联 |
| `buildThreatProfile` / `validateThreatProfile` | 整理样本元数据、证据引用、时间线与已知缺口，检查结构 |
| `compareAlternatives` | 对照已有的文件哈希与 Android 通知管理功能说明 |

命令行 `offline <操作> <输入.json>` 处理本地 JSON 文件，最大 8 MiB。事件归一化与去重使用 `events`，弹窗归因使用 `popup`，功能对照使用 `alternatives`，网络回执验证使用 `network`，关联使用 `correlate`。输入字段见 [操作分派](../src/standalone/offline.js)。`profile` 可额外指定一个新的输出目录，生成 JSON、HTML、CSV、时间线和清单。

`network` 的 `correlation` 字段可直接作为 `correlate` 的输入。每条已核验的数据包记录保留原方向、纳秒时间、运行和租约标识。初始输入缺少 NAT、来源、时钟、丢包和进程生存期依据时，结果为 `UNKNOWN_PROCESS`。关联上限为 1024 条流和 4096 条事件。观察报告的 `selfDigest` 使用去掉该字段后的 JSON 序列化值计算，复核报告和导出目录时都会检查。请保留字段顺序并另存清单摘要。

```sh
node bin/reverselab.mjs offline profile examples/profile.json new-report
node bin/reverselab.mjs verify-export new-report
```

校验清单时可以追加独立保管的清单 SHA-256。缺少独立摘要时，只能确认文件内部一致性。保留来源、未知项及采集缺口，避免把合成事件当作真实设备证据。设备适配器不提供安装、任意命令、在线抓包或自动修复。
