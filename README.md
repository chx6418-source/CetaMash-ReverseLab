# ReverseLab

**项目代号 · 棱镜（Prism）**　[接入指南](docs/INTEGRATION.md) · [来源与许可](NOTICE.md) · [安全使用](SECURITY.md)

基于 REA 二次开发，面向 AI Agent 的逆向工程与软件分析工具集，支持静态分析、行为观测、广告溯源及证据采集。

在这个独立仓库里，可以直接运行 **只读 APK 广告分析**，也可以把已有的事件和回执交给离线分析模块。CetaMesh 的 JavaScript 静态分析入口沿用原插件协议，运行时由宿主提供 REA 引擎。

| 想完成的工作 | 入口 | 运行条件 |
| --- | --- | --- |
| 查看 APK 里有哪些广告 SDK 线索 | [命令行与 MCP](src/apk) | Node.js、AAPT2、JDK 和 JADX JAR |
| 将工具接到 DSH 桌面版或其他 Agent | [stdio 服务](src/mcp.js) · [配置示例](examples/mcp.json) | 本地 MCP 客户端与上述工具 |
| 准备 CetaMesh 静态插件包 | [Manifest v1](extensions/cetamesh-reverselab/extension.json) | 准备用 Node.js，执行需兼容宿主和 REA 6.8.0 |
| 整理事件、核对 AgentOS 回执与弹窗证据 | [离线接口](src/index.js) | Node.js 与已取得的记录 |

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

详见 [DSH、CetaMesh 与离线接口](docs/INTEGRATION.md)。插件不自动获取设备、网络观测、签名或文件修复权限。

## 验证范围

[GitHub Actions](https://github.com/chx6418-source/CetaMash-ReverseLab/actions/workflows/ci.yml) 在 Windows 和 Linux 上运行 Node.js 测试，并在 Linux 临时构造两个无害 APK，用真实 AAPT2 与 JADX 检查命令行、MCP 和输入完整性。测试不会上传 APK。宿主安装、完整 REA 引擎、DSH 应用内调用及设备联调需要各自环境。

## 许可

本仓库沿用 [AGPL-3.0](LICENSE)。从 CetaMesh 和 AgentOS 提取的部分保留 [GPL-3.0-only](LICENSES/GPL-3.0-only.txt)。文件范围、修改说明和外部组件见 [NOTICE.md](NOTICE.md)。
