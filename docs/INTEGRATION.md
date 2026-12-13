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

- `aapt2.adComponents` 列出匹配到的清单项，保留前 24 项。`componentCount` 记录总数，超限时 `truncated` 为 `true`。
- `jadx.dexFiles` 是根目录 DEX 数。`indexedClasses` 是参与匹配的类数。每类 SDK 保留命中数及一个示例类名。
- `COMPLETE` 表示两个解析步骤都已完成。静态线索无法独立证明运行时弹窗来源，空匹配也不能排除动态加载。
- `PARTIAL` 表示有可用证据，同时存在工具缺失、解析错误或列表截断。`FAILED` 表示没有可用结果。CLI 对应的退出码依次为 0、2、1。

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

仓库未提供设备控制、安装 APK、在线抓包或自动修复入口。单独导入事件或通过结构校验不能认证记录的来源。
