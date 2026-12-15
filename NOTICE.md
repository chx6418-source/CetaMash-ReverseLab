# 来源与许可

本仓库延续初始提交选用的 [GNU AGPL v3](LICENSE)。新增的独立 CLI、MCP 服务、APK 适配器、自动测试和示例适用 AGPL-3.0-only。以下保留上游许可的部分单独列出。

## CetaMesh 与 AgentOS

[原 CetaMesh 工程](https://github.com/chx6418-source/CetaMesh) 的 ReverseLab 模块和插件模板按原有 [GNU GPL v3](LICENSES/GPL-3.0-only.txt) 保留，标识为 GPL-3.0-only。

| 路径 | 来源及调整 |
| --- | --- |
| `extensions/cetamesh-reverselab/` | 原 Manifest v1 静态入口和兼容协议模板 |
| `src/reverselab/` | 原 ReverseLab 模块中的契约、引擎校验、静态分析、广告归因、事件、功能对照和证据整理 |
| `src/reverselab/observations/` | 原离线关联、时间解析以及 AgentOS Windows v2 回执校验和配套 schema，保留 AgentOS 移植说明 |

2026-12-13 独立整理时，静态包准备逻辑收窄到固定工作区目录。宿主的存储、进程与权限服务改为显式传入。引擎清单改用内置 JSON 解析。证据引用检查覆盖两种路径分隔符，缺省来源保留为未知。上游宿主、历史 Git 对象和运行记录未随本仓库分发。

2026-12-15 更新了静态分析生命周期、证据来源绑定、报告摘要复核和导出展示。原许可标识保持不变。

## 外部组件

- [REA](https://github.com/morluto/rea) 6.8.0，morluto，MIT。恢复脚本从 npm 下载锁定的发行包和必需依赖。引擎文件和所选 Node.js 运行时保留在本机工作目录之外，仓库包含适配器、恢复脚本和版本摘要清单。
- 独立报告导出沿用原 ReverseLab 的证据清单、HTML 与 CSV 处理思路，改为固定文件集合和外部摘要校验。原兼容模块保留 GPL-3.0-only 标识。AgentOS 设备服务和通用签名插件使用本机可选安装，不在本仓库中分发。
- [Android SDK Build Tools](https://developer.android.com/tools/aapt2) 提供 AAPT2。Android 测试还用到 D8 和平台 SDK。
- [jadx-headless-mcp 0.7.1](https://github.com/1013503897/jadx-headless-mcp/releases/tag/v0.7.1) 提供 [JADX](https://github.com/skylot/jadx) Java API，APK 适配器通过独立的 JDK 进程读取类清单。
- Node.js、JDK、平台 SDK、JAR、引擎和其他第三方二进制均由使用者独立准备，请保留各自随附的许可与声明。测试中出现的类名仅用于匹配验证。
