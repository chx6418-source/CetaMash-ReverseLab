# ReverseLab

**项目代号 · 棱镜（Prism）**　[接入指南](docs/INTEGRATION.md) · [来源与许可](NOTICE.md) · [安全使用](SECURITY.md)

基于 REA 二次开发，面向 AI Agent 的逆向工程与软件分析工具集，支持静态分析、行为观测、广告溯源及证据采集。

ReverseLab 可以独立运行。命令行和 MCP 服务直接使用本地工作区、文件校验和独立的 REA 进程。保留的 CetaMesh 插件模板仅用于兼容旧宿主。APK 分析、REA 和 AgentOS 可分别配置。

| 想完成的工作 | 入口 | 运行条件 |
| --- | --- | --- |
| 静态分析 JavaScript 应用、核对运行历史 | [独立分析](src/standalone/analysis.js) · [引擎恢复](scripts/restore-rea.ps1) | 本地 REA 6.8.0 和独立工作区 |
| 查看 APK 里有哪些广告 SDK 线索 | [命令行与 MCP](src/apk) | Node.js、AAPT2、JDK 和 JADX JAR |
| 只读核对 APK 签名完整性 | [验签适配器](src/apk/signature.js) | 可选的通用签名插件和已校验工具 |
| 将工具接到 DSH 桌面版或其他 Agent | [stdio 服务](src/mcp.js) · [接入指南](docs/INTEGRATION.md) | 按用途分别登记服务 |
| 启动一台指定的普通 Android 模拟器并截图 | [AgentOS 适配器](src/standalone/android.js) | 已注册且允许普通 ADB 的 AVD。专用受管设备需单独支持 |
| 离线整理事件、导出和校验报告 | [证据导出](src/reverselab/threat-profile/export.js) | 本地分析结果或已有记录 |
| 准备 CetaMesh 静态插件包 | [Manifest v1](extensions/cetamesh-reverselab/extension.json) | 准备用 Node.js，执行需兼容宿主和 REA 6.8.0 |

## 从源码开始

需要 Node.js 22.13 或更高版本。JavaScript 部分只使用 Node.js 内置模块，克隆后可直接运行。

```sh
git clone https://github.com/chx6418-source/CetaMash-ReverseLab.git
cd CetaMash-ReverseLab
node bin/reverselab.mjs --help
node examples/observations.mjs
node --test
```

示例在内存中整理一条合成的 Android 权限事件，无需设备。自动测试覆盖插件范围、资源完整性、工作进程退出顺序、证据缺口、MCP 通信与 APK 输入检查。

## 独立运行 REA

下面的 Windows 示例使用 PowerShell 7.5+ 和可信的 Node.js 24.22.1 以上 24.x 版本。从仓库根目录执行。恢复脚本会访问 npm 官方仓库，逐项核对 [依赖锁](scripts/rea-runtime.lock.json) 中的 SHA-512，不运行 npm 安装钩子。请使用新的引擎目录，保留恢复完成后的外部锁文件。

```powershell
$runtime = 'C:\lab\rea-6.8.0'
./scripts/restore-rea.ps1 -Destination $runtime -NodePath (node -p "process.execPath")
$env:REVERSELAB_ENGINE = Join-Path $runtime 'engine'
$env:REVERSELAB_MANIFEST_SHA256 = (Get-Content -Raw "$runtime/engine.lock.json" | ConvertFrom-Json).manifestSha256
$env:REVERSELAB_WORKSPACE = 'C:\lab\workspace'
New-Item -ItemType Directory -Path 'C:\lab\workspace\apps\demo','C:\lab\workspace\results'
Set-Content -LiteralPath 'C:\lab\workspace\apps\demo\index.js' -Value 'export const answer = 42'
node bin/reverselab.mjs doctor-rea
$run = node bin/reverselab.mjs analyze demo | ConvertFrom-Json
node bin/reverselab.mjs verify $run.runId
node bin/reverselab.mjs history
$export = node bin/reverselab.mjs export $run.runId 'C:\lab\report-001' | ConvertFrom-Json
node bin/reverselab.mjs verify-export 'C:\lab\report-001' $export.manifestSha256
```

首次安装时请把清单摘要另存到可信配置。后续运行使用该固定值。工作区与引擎目录必须分开。应用放在 `apps/<名称>`，仅接收自包含的前端源码、JSON、HTML 和 CSS，排除链接、隐藏项和 `node_modules`。单文件上限 4 MiB，目录累计 16 MiB，最多 1024 个条目。导出目录必须不存在。

每次运行在 `results/<runId>` 保留独立的初始记录、状态、原始协议、分析结果及证据包。进程退出并确认成功后写入 `index.json`。报告目录的 `report.html` 可离线打开。原始证据可能含文件路径与源码，请只在本机保存。需要验证两个工作进程时，运行 `node scripts/smoke-rea.mjs C:\lab\new-smoke-workspace`。

## 只读分析一个 APK

准备 Android SDK Build Tools 中的 AAPT2、JDK 17 或以上版本，以及 [jadx-headless-mcp 0.7.1 的完整 JAR](https://github.com/1013503897/jadx-headless-mcp/releases/tag/v0.7.1)。这里使用该 JAR 内的 JADX 类库，不需要启动另一台 MCP 服务。

将自有的 `demo.apk` 放入专用样本目录。下面是 PowerShell 配置示例，请替换为实际路径。

```powershell
$env:REVERSELAB_SAMPLES = 'C:\lab\samples'
$env:REVERSELAB_AAPT2 = 'C:\Android\Sdk\build-tools\35.0.0\aapt2.exe'
$env:REVERSELAB_JADX_JAR = 'C:\tools\jadx-headless-mcp-0.7.1-all.jar'
$env:JAVA_HOME = 'C:\tools\jdk-17'
Get-FileHash -Algorithm SHA256 -LiteralPath $env:REVERSELAB_JADX_JAR
node bin/reverselab.mjs doctor
node bin/reverselab.mjs apk demo.apk
```

本项目使用的 JAR SHA-256 为 `6e5eacf500b64292bfb73c49797c1958f6ee44646e43e868039ae7feb573ff75`。如需指定其他 Java 启动器，可设置 `REVERSELAB_JAVA` 的绝对路径。它优先于 `JAVA_HOME`。

`doctor` 只检查配置与文件是否可用。实际分析会读取清单和 DEX 类名，检查九组广告 SDK 包名前缀，并核对输入文件前后的 SHA-256。单个文件上限为 256 MiB。工具不会安装或启动 APK。

**如何理解结果**　例如，`INTERNET` 只表明应用声明了网络权限。某广告 SDK 包名前缀出现在 DEX 中，表明包中存在匹配的类。要确认具体弹窗由谁触发，还需要同次运行的观察记录。请同时阅读 `status` 和分项结果，尤其留意 `PARTIAL`。

## 连接到 Agent

将 MCP 客户端的程序设置为 Node.js，参数依次设置为 `bin/reverselab.mjs` 的绝对路径和 `mcp`。把上面四项环境变量传给服务。工具列表仅包含 `analyze_apk_ads`。

```json
{"apk":"demo.apk"}
```

使用 `mcp-rea` 可单独提供应用静态分析和证据复核。使用 `mcp-android` 可单独配置普通 AgentOS 模拟器。各入口的参数、授权范围、证据格式及受管设备限制见 [接入指南](docs/INTEGRATION.md)。

## 验证范围

[GitHub Actions](https://github.com/chx6418-source/CetaMash-ReverseLab/actions/workflows/ci.yml) 在 Windows 和 Linux 上运行 Node.js 测试，在 Windows 恢复固定版本 REA 并分析两个独立示例，在 Linux 临时构造两个无害 APK，用真实 AAPT2 与 JADX 检查命令行、MCP 和输入完整性。测试不会上传 APK。DSH 应用内调用、签名插件与设备验收需要各自的真实环境。

## 许可

本仓库沿用 [AGPL-3.0](LICENSE)。从 CetaMesh 和 AgentOS 提取的部分保留 [GPL-3.0-only](LICENSES/GPL-3.0-only.txt)。文件范围、修改说明和外部组件见 [NOTICE.md](NOTICE.md)。
