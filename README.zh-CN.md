# IFDA — IoT 固件深度分析（IoT Firmware Deep Analysis）

> [English](README.md) | 简体中文

面向 IoT 固件二进制的自动化逆向工程与漏洞发现工具。本仓库实现了
[`firmware-analysis-requirements.md`](firmware-analysis-requirements.md) 中描述的**分析核心**。

> **仅限防御性/授权用途。** 只分析你拥有所有权或已获得授权评估的固件。详见需求文档 §1.3。

## 界面预览

Web UI 随 Go 服务层（`service/`）一起提供，全程中英双语——下面每个界面都有中英两个版本。

| 仪表盘 | 发现列表 |
|---|---|
| [![仪表盘——按严重度与漏洞类别的分布](docs/screenshots/dashboard-zh.png)](docs/screenshots/dashboard-zh.png) | [![发现列表，可按严重度、类别与置信度筛选](docs/screenshots/findings-en.png)](docs/screenshots/findings-en.png) |
| 单次扫描的总量统计、严重度直方图，以及按漏洞类别的分布。 | 可按严重度、类别、分诊状态、置信度或自由文本筛选；筛选结果可导出为 CSV/JSON。 |

| 二进制 | 登录 |
|---|---|
| [![二进制列表，含架构、libc 与缓解措施](docs/screenshots/binaries-en.png)](docs/screenshots/binaries-en.png) | [![登录界面](docs/screenshots/login-zh.png)](docs/screenshots/login-zh.png) |
| 每个 ELF 的架构、libc 以及缓解措施状态（NX / Canary / RELRO / PIE / FORTIFY），并附函数数、告警数、CVE 数与字符串数。 | 带图形验证码的会话认证；登录前即可切换主题与语言。 |

英文界面见
[`dashboard-en.png`](docs/screenshots/dashboard-en.png) 与
[`login-en.png`](docs/screenshots/login-en.png)。

| 依赖关系图 | 依赖关系图（大型固件） |
|---|---|
| [![二进制、共享库与配置文件的力导向依赖关系图](docs/screenshots/depgraph-overview-en.png)](docs/screenshots/depgraph-overview-en.png) | [![大型固件镜像下,图被截断到连接度最高的 1500 个节点](docs/screenshots/depgraph-large-en.png)](docs/screenshots/depgraph-large-en.png) |
| 以固件根目录为中心,把二进制、共享库和配置文件画成一张力导向关系图。 | 大型固件会把图截断到连接度最好的那些节点,保证布局依旧流畅。 |

| 图搜索与聚焦 | 图详情面板 |
|---|---|
| [![搜索一个二进制并聚焦它的一跳邻域](docs/screenshots/depgraph-focus-en.png)](docs/screenshots/depgraph-focus-en.png) | [![详情面板列出一个节点的依赖、被依赖关系与配置引用](docs/screenshots/depgraph-detail-en.png)](docs/screenshots/depgraph-detail-en.png) |
| 搜索会聚焦一个节点以及一跳之内的所有邻居;图的其余部分淡出。 | 详情面板按依赖 / 被依赖 / 读取 / 被读取 / 包含 / 位于分组列出每个一跳邻居,并带真实路径。 |

**函数调用关系图。** 这是按单个二进制查看的,不是整个固件——入口在
**清单 → 二进制**,**函数数** 列:只要某个二进制识别出了函数,这一列的
数字就是个链接,点击即可打开它的函数调用关系图。大型二进制同样会按连接度
封顶,道理和上面的依赖关系图一样;搜索框可以按名字找到任意函数(哪怕是被
裁掉、没画出来的),并聚焦显示它和它调用的一切。

| 调用关系图总览 | 搜索函数 |
|---|---|
| [![一个真实大型二进制(数千个函数)的调用关系图,按连接度封顶显示](docs/screenshots/callgraph-overview-en.png)](docs/screenshots/callgraph-overview-en.png) | [![在调用关系图里搜索 "main"](docs/screenshots/callgraph-search-en.png)](docs/screenshots/callgraph-search-en.png) |
| 一个真实大型二进制的调用关系图——数千个函数,和依赖关系图一样用力导向布局。 | 搜索框按名字匹配,列出每个命中项,包括封顶/渲染范围之外的函数。 |

| 聚焦某个函数的详情 |
|---|
| [![聚焦 main() 后,它调用的函数都列在详情面板里](docs/screenshots/callgraph-focus-en.png)](docs/screenshots/callgraph-focus-en.png) |
| 聚焦 `main` 会高亮它调用的一切,并在详情面板里逐条列出——这里是一个 Qt 应用的入口:构造 app 对象、加载,退出前再析构。 |

| 组件清单,附每个组件关联的 CVE |
|---|
| Components 视图以类似 SBOM 的形式列出每个检测到的第三方库和版本,附匹配到的全部 CVE,可点击跳转到 CVE 数据库标签页。**这些是 cve-bin-tool 按版本号匹配出来的结果,列出的 CVE 不代表确认对这次构建真实存在影响,采取行动前请逐条人工审核确认。** |
| [![组件清单,第 1 部分——每个检测到的第三方库/版本,附关联的全部 CVE](docs/screenshots/components-cves-1-en.png)](docs/screenshots/components-cves-1-en.png) |
| [![组件清单,第 2 部分](docs/screenshots/components-cves-2-en.png)](docs/screenshots/components-cves-2-en.png) |
| [![组件清单,第 3 部分](docs/screenshots/components-cves-3-en.png)](docs/screenshots/components-cves-3-en.png) |

## 第一迭代范围

按照既定计划，第一迭代交付**二进制逆向工程（FR-RE）**和**漏洞发现（FR-VUL）**。默认摄取与解包
（FR-ING / FR-EXT）已经把文件产出到磁盘上——直接指向单个 ELF 文件或已解包的固件目录树即可。

各引擎封装了现有工具：**capstone**（多架构反汇编，无论宿主机架构如何都能处理 MIPS/ARM）、
**pyelftools** + **binutils**（ELF 解析、缓解措施检测）。更重的污点分析引擎（angr）作为未来
可选项，可在同一接口后面替换接入。

## 架构

```
        ┌───────────────────────────── Python 分析核心（本仓库） ──────┐
 解包    │ loader/      re/            vuln/           inventory/ scripts/ fs/  │
 产物 ──┼► load_elf ─► disassemble ─► dangerous_funcs ► secrets  shell    加固│─► JSON /
 (FR-   │ (架构、      缓解措施       污点分析(源→汇)   + 规则/ (命令    检查  │  Markdown
  EXT)  │  导入表、    调用图         CVE 关联          签名     注入)         │  + SBOM
        │  字符串)     交叉引用       跨二进制 +        + 熵值检测              │  (CycloneDX)
        │                             优先级/分诊                             │
        └─────────────────────────────────────────────────────────────────────┘
                         ▲
                         │ 每个任务执行一次 `ifda.cli analyze --progress`
            Go 服务/编排层（service/）  ← 队列、worker、
            REST API（FR-INT-1）、去重缓存、带实时进度的 Web UI
```

Python 核心是一个库 + CLI。项目选择的**混合架构**把批量/大规模语料的编排、REST API
（FR-INT-1）、排队（FR-ING-4）和 Web UI 放到独立的 **Go 服务层**（`service/`，已实现），
由它通过 CLI 一次驱动一个分析任务。JSON 模型（`ifda/model.py`）是两者之间的契约；核心
以 `@@IFDA@@<json>` 格式流式输出进度事件，供服务层展示实时任务进度。构建和运行方法见
[`service/README.md`](service/README.md)。

## 技术栈

**分析核心（Python 3.10+）**
- [`capstone`](https://www.capstone-engine.org/) —— 多架构反汇编（x86/x86_64、ARM、ARM Thumb-2、AArch64、MIPS 大端/小端）
- [`pyelftools`](https://github.com/eliben/pyelftools) —— ELF 解析与缓解措施检测（NX/canary/RELRO/PIE/FORTIFY），不依赖外部 `binutils` 进程
- [`cve-bin-tool`](https://github.com/intel/cve-bin-tool) —— FR-VUL-1 广域 CVE 关联的必需依赖（NVD/OSV/RedHat/GitLab Advisory/Curl，350+ 组件）
- [`yara-python`](https://github.com/VirusTotal/yara-python)（可选）—— 外部化 YARA 签名规则桥接
- [`angr`](https://angr.io/)（可选，未来计划）—— 更重的污点/符号执行引擎，计划在现有污点分析接口后面替换接入

**服务层（Go 1.22+）**
- 只用标准库，零第三方 Go 依赖——增强版 `net/http` 的 `ServeMux`（方法 + 路径参数路由）、
  手写实现的 PBKDF2（`crypto/hmac` + `crypto/sha256`）用于密码哈希、`image`/`image/png`
  用于登录验证码
- 用 Server-Sent Events（无需轮询、不依赖 WebSocket）推送实时任务进度

**Web UI**
- [Alpine.js](https://alpinejs.dev/) 3.14.1（本地内嵌，无需构建步骤，可离线使用）
- 纯 CSS，基于 CSS 自定义属性做主题化（内置 7 套主题，自适应深浅色）

**可选增强能力**
- [Ghidra](https://ghidra-sre.org/)（headless 模式）—— 为发现结果提供反编译伪代码增强

**固件识别与解包（FR-ING/FR-EXT）**
- [**moria**](https://github.com/nmatt0/moria) —— C++20，MIT 协议。以 git 子模块的形式随仓库
  附带在 [`moria/`](moria) 并锁定到具体 commit。它识别原始镜像内部的结构（文件系统、内核、
  bootloader、归档），给出字节偏移和置信度，并递归解包，全程不需要 root。`-j` 输出 JSON，
  [`ifda/ingest`](ifda/ingest) 解析它，转成"解包"任务返回的区域列表。
  用 [`scripts/build-moria.sh`](scripts/build-moria.sh) 构建；产物是自包含的单个二进制
  （签名集在构建期嵌入）。查找顺序是 `$IFDA_MORIA` → 仓库内构建产物 → `PATH` 上的 `moria`，
  这样一份检出跑的就是它锁定的那个 commit，而不是宿主机上碰巧装着的版本。

## 参考与致谢

- [**EMBA**](https://github.com/e-m-b-a/emba) —— 一个开源 IoT 固件分析工具，它在 CVE 关联
  和敏感信息挖掘上的思路影响了本项目的多处设计决策。IFDA 效仿 EMBA 的做法，把广域 CVE
  关联委托给 `cve-bin-tool` 而不是自己维护一份人工整理的 CVE 列表；它的 `config/` 签名文件
  （`deep_key_search.cfg`、`password_regex.cfg`、各类 `*_files.cfg` 敏感路径列表）也为本项目
  的敏感字符串关键词字典建设、以及修复一处 PEM 私钥检测遗漏提供了参考。感谢 EMBA 团队的
  这些前期工作。
- [**cve-bin-tool**](https://github.com/intel/cve-bin-tool)（OpenSSF 旗下项目）—— FR-VUL-1
  广域 CVE 覆盖背后的实际引擎，也是 EMBA 自己用来做 CVE 关联的同一个工具。
- [**moria**](https://github.com/nmatt0/moria) —— FR-ING/FR-EXT 背后的解包引擎，以子模块形式
  附带（见上）。感谢作者做出了一个无外部依赖的单文件二进制——正是这一点让本项目的离线解包
  路径成为可能。
- [**unblob**](https://github.com/onekey-sec/unblob)（OneKey，MIT 协议）—— 作为解包引擎评估过，
  **未**集成。它的格式覆盖比 moria 广（78+ 对约 25 种），而且自带 Python API，与本项目的代码
  形态天然契合；但它的 Python 包本身不解包任何东西，实际工作全部外包给一批外部解包器，其中
  两个（SquashFS 用的 `sasquatch`、以及打过补丁的 `e2fsprogs`）是 OneKey 自己维护的分支，以
  独立 `.deb` 分发，并非发行版软件包。这会把"装一个分析器"变成"装一个分析器外加一个第三方
  软件源"，与本项目其余可选工具一贯的离线、单二进制姿态不符。遇到冷门格式或嵌套层级很深的
  镜像时它仍是更好的选择；`$IFDA_MORIA` 不是一个通用的解包器开关，真要接入 unblob，需要在
  [`ifda/ingest`](ifda/ingest) 的区域列表契约后面再实现一个后端——这个口子是特意留着的。

## 平台支持

ifda 可运行于 **Linux 和 macOS**（Apple Silicon 与 Intel 均可）。分析是在你的机器上
进行的，而不是在固件的目标 CPU 上：**capstone** 无论宿主机是什么架构都能反汇编
MIPS/ARM 等，所以仅为分析一个异构架构的固件，并不需要交叉编译器或模拟器。Go 服务层
在两个平台都能原生构建——它使用纯 Go 的 SQLite 驱动（`modernc.org/sqlite`，无 cgo），
因此 `go build` 不需要 C 工具链，产出的是自包含的二进制。扫描任务控制（暂停/恢复/取消）
使用 POSIX 进程组，在 Linux 和 macOS（Darwin）上行为一致。

不支持 Windows；在 Windows 上请使用 WSL2。

## 安装

> 完整的分步环境搭建（Go 升级、交叉编译器、Ghidra + JDK 的坑、验证方法）见
> [`ENVIRONMENT.md`](ENVIRONMENT.md)。
> **macOS 用户请看下方[专门的 macOS 指南](#在-macos-上运行)。**

```bash
# Python 分析核心
apt-get install -y python3-capstone python3-pyelftools   # 或: pip install -e .
pip install cve-bin-tool   # 必需: FR-VUL-1 广域 CVE 覆盖（NVD/OSV/RedHat/GitLab/Curl）
pip install yara-python    # 可选: 存在 data/yara/*.yar 时启用 YARA 阶段

# Go 服务层（可选——仅在需要 REST API + Web UI 时安装）
cd service && go build -o ifda-service .                # Go 1.22+

# 固件解包（可选——仅在需要"解包"任务类型时构建）。
# moria 以子模块形式附带，新克隆建议带 --recurse-submodules：
git submodule update --init moria
scripts/build-moria.sh    # 需要 cmake 和 C++20 编译器
```

### 在 macOS 上运行

上面的命令假设是 Debian/Ubuntu。在 macOS 上唯一的区别是包管理器和 Ghidra/JDK 的安装；
其余完全一致。

```bash
# 1. 用 Homebrew 装工具链（https://brew.sh）
brew install python@3.12 go            # 服务层需要 Go 1.22+

# 2. Python 分析核心——capstone/pyelftools 都提供 arm64 + x86_64 的 wheel，
#    所以 pip 在 Apple Silicon 和 Intel 上用法一致。建议用 venv，避免污染
#    系统/brew 自带的 Python。
python3 -m venv .venv && source .venv/bin/activate
pip install -e .            # 会一并装上 capstone + pyelftools
pip install cve-bin-tool    # 必需: 广域 CVE 覆盖
pip install yara-python     # 可选: YARA 阶段

# 3. Go 服务层（可选——REST API + Web UI）。纯 Go 的 SQLite 意味着不需要
#    Xcode/CGO；在 arm64 和 Intel 上都能原生构建运行。
cd service && go build -o ifda-service . && cd ..

# 4. Ghidra 伪代码增强（可选；对应 --decompile 参数 / 服务端增强）。
#    需要 JDK 17+，且 Ghidra 在 PATH 上或位于 GHIDRA_HOME。
brew install --cask ghidra          # 会一并装一个 JDK；或: brew install openjdk@17
export GHIDRA_HOME="$(brew --prefix)/opt/ghidra/libexec"   # 按你的实际安装路径调整
```

之后的运行方式与 Linux 完全相同——下方 **用法** 一节的 CLI 和服务命令都是跨平台的：

```bash
# CLI
python3 -m ifda.cli analyze /path/to/extracted_rootfs --json report.json

# 服务（REST API + Web UI，地址 http://localhost:8080）
cd service && ./ifda-service -addr :8080
```

macOS 特有的注意事项：

- **Gatekeeper**：用 Homebrew 安装的 Ghidra 已被信任；只有手动下载的 Ghidra.app 可能
  需要右键 → 打开，或执行 `xattr -dr com.apple.quarantine /path/to/ghidra`。
- **解包工具**（binwalk、unsquashfs 等）属于摄取环节，不在本仓库范围内，但当你需要先把
  镜像解包、再把解包后的目录树交给 ifda 时，用 `brew install binwalk squashfs` 即可干净安装。
- **文件权限/加固检查**读取的是标准 Unix 权限位，macOS 同样提供——`weak_permissions`
  类发现（全局可读的 `/etc/shadow`、SSH 主机私钥等）行为完全一致。

`cve-bin-tool` 会维护自己的本地 CVE 数据库（NVD + OSV + RedHat + GitLab Advisory + Curl，
约 1GB+）；某台机器上首次扫描时会下载/更新该数据库，所以第一次运行会较慢且需要联网。
没有它的话 `analyze()` 仍能运行，只是 CVE 关联会退化为使用内置的小型精选数据库
`data/vuln_db.json`，报告里会带上一条关于该依赖缺失的明显警告（NFR-USE-1——
某个组件缺失时功能降级，而不是让整个任务崩溃）。

#### 更新 CVE 数据库

上面说的首次扫描自动下载，走的是 cve-bin-tool 自己对 NVD 的一次冷启动同步，可能要几个
小时。想更快或者要定期更新，用 `scripts/` 下的两个辅助脚本：

```bash
# 一次性全量回填，几分钟级而不是几小时级：从 GitHub 镜像
# (fkie-cad/nvd-json-data-feeds) 拉一份预先打好的 NVD 快照，
# 而不是走 NVD 自己那个慢且限速不稳定的在线 API。
python3 scripts/bootstrap_nvd_cache.py

# 日常增量刷新（NVD/OSV/RedHat/GitLab Advisory/Curl）——可以随时重复跑，
# 也适合扔进 cron 定时任务：
python3 scripts/sync_vuln_db.py                 # 立即同步一次
python3 scripts/sync_vuln_db.py --mode daily    # 24 小时内已同步过就跳过
```

如果这两个脚本运行所在的 Python 解释器 import 不到 `cve_bin_tool`（比如它只装在某个
venv 里），把 `IFDA_CVE_BIN_TOOL_PYTHON` 指向一个能 import 到它的解释器，脚本会自动
重新执行到那个解释器下。

## 用法

运行 ifda 有两种方式：**CLI**（单次运行，便于脚本化）和**服务**（队列 + REST API +
带实时进度的 Web UI）。

### A. CLI ——一次性分析

```bash
# 分析一个二进制文件或已解包的目录树；默认把 JSON 输出到 stdout。
python3 -m ifda.cli analyze /path/to/extracted_rootfs --json report.json --md report.md

# 同时生成 CycloneDX 格式的 SBOM。
python3 -m ifda.cli analyze ./rootfs --json report.json --sbom sbom.json

# 在 stderr 上输出机器可读的进度事件（供服务层使用）。
python3 -m ifda.cli analyze ./rootfs --json report.json --progress

# 用 Ghidra 反编译的伪代码丰富发现结果（可选启用；需要 Ghidra，
# 设置 GHIDRA_HOME 或安装到 /opt/ghidra）。较慢；缺失时优雅降级为空操作。
python3 -m ifda.cli analyze ./rootfs --md report.md --decompile

# 对某个发现做分诊；跨重新扫描持久保存（FR-VUL-8）。
python3 -m ifda.cli triage triage.json <finding_id> false_positive
python3 -m ifda.cli analyze ./rootfs --triage triage.json   # 已静音的发现会被剔除
```

`analyze` 接受单个 ELF 文件或一个目录（已解包的固件目录树）。它会遍历目录树一次，
并运行每一个阶段：逐二进制的逆向工程/漏洞检测、跨二进制污点分析、敏感信息 +
签名规则 + 熵值检测、shell 和 PHP/Python/Lua 脚本注入检测、文件系统加固检查。

### B. 服务——队列、REST API 和 Web UI

```bash
cd service
go build -o ifda-service .                 # Go 1.22+，仅首次需要
./ifda-service -addr :8080 -core ..        # -core = 仓库目录（省略时自动探测）
# 打开 http://localhost:8080
```

参数：`-addr`、`-core`、`-workers`（默认 2）、`-queue`、`-data`（分诊状态 + 上传目录；
默认 `$TMPDIR/ifda-service`）、`-auth`（默认 `true`）、`-user`/`-pass`（仅在账号首次创建时
播种密码——不会覆盖已经通过 Web UI 修改过的密码；加 `-reset-pass` 可强制覆盖）。
完整说明见 [`service/README.md`](service/README.md)。

**Web UI**（Alpine.js，内嵌——无需构建步骤，可离线使用）：提交一个服务器路径
*或*上传一个文件，然后查看实时 SSE 进度并浏览：

- **仪表盘** —— 发现数/严重/高危/二进制数/CVE 卡片、严重度与漏洞类别分布条形图、
  组件数/配置文件数/证书数统计（可点击跳转）、BusyBox 情况概览卡片区、网络服务/
  开放端口数卡片。
- **发现列表** —— 按严重度开关、漏洞类别、分诊状态、置信度阈值筛选，支持全文搜索；
  按严重度/置信度排序；展开查看证据、污点路径、Ghidra 伪代码；**内联分诊**
  （确认/误报/接受风险/重置）。
- **二进制列表** —— 每个二进制的架构、libc、缓解措施标签（NX/Canary/RELRO/PIE/
  FORTIFY，按颜色区分）、函数数量、CVE（服务端真分页）。
- **文件列表** —— 完整非 ELF 文件清单，按类型筛选（binary/script/**config**/
  symlink/other）；点击某行在其下方展开语法高亮的源码预览。
- **BusyBox** —— 已编译指令 vs. 参考列表得出的"被阉割"指令、任意层级 bin/sbin
  目录下的额外可执行文件、`/etc/init.d` 脚本源码,以及每个
  `.../udev/rules.d/*.rules` 规则文件源码(RUN+= 热插拔钩子、MODE= 设备节点权限覆盖)。
- **服务识别** —— 纯静态分析识别出的网络服务（服务名/类别/版本号/端口/端口来源/
  二进制路径），支持按类别筛选+关键字搜索。
- **CVE 漏洞库** —— 独立于任何扫描，浏览工具实际能匹配到的 CVE 覆盖范围
  （cve-bin-tool 的广域覆盖 + 内置精选回退库）；全站 CVE 编号均可点击跳转 NVD。
- **敏感字符串字典** —— 独立管理页面，增删/重置用于匹配敏感字符串的关键词字典，
  不需要先跑一次扫描。
- **对比扫描** —— 对比两次扫描的发现差异（新增/消失/共有）。
- **导出** —— 下载 JSON / Markdown / SBOM。
- **用户中心** —— 修改密码、退出登录。

REST 接口（完整表格见 [`service/README.md`](service/README.md)）：

```bash
# 提交一个任务（返回 {"id": ...}）；去重缓存对未变化的目标直接返回缓存结果
curl -XPOST localhost:8080/api/jobs -H 'Content-Type: application/json' \
     -d '{"target":"/path/to/extracted_rootfs"}'

curl -N  localhost:8080/api/jobs/<id>/events             # 实时进度（SSE，无需轮询）
curl     localhost:8080/api/jobs/<id>/report             # 发现结果 JSON（叠加了分诊状态）
curl     "localhost:8080/api/jobs/<id>/report?format=md" # 或 format=sbom；加 &download=1 下载

# 对某个发现做分诊——按指纹持久化，跨重启和重新扫描依然有效（FR-VUL-8）
curl -XPOST localhost:8080/api/jobs/<id>/triage -H 'Content-Type: application/json' \
     -d '{"finding_id":"<finding_id>","state":"false_positive"}'

# 把文件上传到服务器端，再把返回的路径当作 target 提交
curl -F "file=@firmware.bin" localhost:8080/api/upload   # -> {"target": "...", "name": ...}
```

分诊状态：`new | confirmed | false_positive | accepted_risk`。重复提交一个未变化的
目标会直接返回缓存结果。

### C. AI 辅助分析扫描报告（可选）

一份真实固件的静态扫描,发现动辄上万条,其中大多是没有证实输入路径的
`strcpy`/`system` 调用点。人工一条条看,时间基本都耗在这上面。服务可以把扫完的报告
交给大模型,让它**带着工具**去过这些发现:对看着像真的调用点拉出证据和伪代码,读
init 脚本和 BusyBox applet 看开机到底跑了什么,查哪些服务网络可达,最后写清楚哪些值得
深挖、哪些是噪声。实际用下来,它能把误报的分诊工作量砍掉一大截,比自己滚动发现列表更快
定位到那几个真正可利用的问题。

在 Web UI 的 **AI 设置** 里配置:添加一个服务商(自定义 Host URL、API Key、模型),
选 OpenAI 兼容或 Anthropic 协议,然后在扫描结果的 **AI 分析** 标签页里跑。密钥落盘加密,
结果实时流式输出并存入数据库。

它支持任何 OpenAI 兼容或 Anthropic 协议的接口。如果直连官方 API 不方便(国内很常见),
或者只是想更便宜地用,走中转网关就行——我自己是通过
[AI 黄牛](https://sub2.aihuangniu.com/register?aff=W5J4XDFDEZZU) 接 **Claude**(Opus /
Sonnet)在用,这些 AI 功能也是在这个网关上测的。Claude 系模型尤其擅长把分析扎在真实
调用点上,而不是泛泛而谈。任何能说 OpenAI 或 Anthropic 线格式的网关都可以——这个链接
只是我一直在用的那个。

### D. 通过 MCP 把扫描数据开放给外部客户端（可选）

已完成的扫描任务同样可以被任何 MCP 客户端读取(Claude Code、Claude Desktop,
或其他实现了 Streamable HTTP MCP 的客户端),走统一的 `POST /api/mcp` 端点——
全部只读,且只能访问已经跑完的任务:列出任务、搜索发现、读取启动脚本/BusyBox
审计结果、遍历依赖关系图。这是对上面 AI 辅助分析的补充,不是替代:AI 分析是
在 IFDA 内部配置好的模型上跑一次性的 Agent 对话,MCP 则是让你已经在用的*外部*
客户端(没有自己的 shell/API 访问能力的那种)按需读取同一份数据,作为它自己
对话的一部分。

Token 在同一个 **AI 设置** 页面生成,供应商列表下面的 **MCP 连接** 面板会
给出服务器地址和已经填好 token、可以直接粘贴使用的客户端配置。完整工具列表、
用法示例和问题排查见 [`mcp-usage-guide.zh-CN.md`](mcp-usage-guide.zh-CN.md)。

### 输出

| 格式 | 方式 | 内容 |
|---|---|---|
| JSON | `--json` / `GET …/report` | 完整结构化报告（集成契约） |
| Markdown | `--md` | 执行摘要 + 每条发现的详情 |
| CycloneDX SBOM | `--sbom` | 组件清单 + 检测到的 CVE（可直接导入 Dependency-Track） |

## 已实现内容

| 需求项 | 状态 | 位置 |
|---|---|---|
| FR-RE-1 反汇编（多架构） | ✅ | `re/disasm.py`（capstone） |
| FR-RE-3 CFG / 调用图 / 函数边界 | ✅（符号表 + 线性扫描兜底） | `re/disasm.py` |
| 导入调用解析 | ✅ x86/x86_64 + ARM/AArch64（PLT）+ MIPS（GOT/`jalr $t9`） | `re/disasm.py` |
| ARM/Thumb-2 + 交互跳板（veneer） | ✅（映射符号模式切换、跳板跟踪） | `re/disasm.py` |
| FR-INV-4 嵌入式敏感信息/凭据 | ✅（密钥、哈希、硬编码凭据/令牌、熵值兜底） | `inventory/secrets.py` |
| FR-INT-3 外部化签名规则（YARA 风格） | ✅（可更新的 JSON 规则库；可选 yara-python 桥接） | `rules/engine.py`, `data/secret_rules.json` |
| FR-INV-3 脚本分析（shell/CGI 命令注入） | ✅（分级污点分析） | `scripts/shell.py` |
| FR-INV-3 脚本分析（PHP/Python/Lua 注入） | ✅（命令/代码/文件包含/反序列化） | `scripts/langs.py` |
| 文件系统加固（setuid、全局可写、弱权限、init 脚本） | ✅ | `fs/hardening.py` |
| FR-RE-5 缓解措施（NX/canary/RELRO/PIE/fortify） | ✅ | `re/mitigations.py` |
| FR-RE-6 交叉引用（调用点、字符串） | ✅（调用/导入交叉引用） | `re/disasm.py` |
| FR-RE-7 可脚本化 API | ✅（库 + CLI） | `pipeline.py`, `cli.py` |
| FR-RE-2 反编译伪代码 | ✅（可选启用 Ghidra headless；丰富发现结果） | `re/decompile.py` |
| FR-VUL-1 已知 CVE 关联 | ✅ 内置精选离线库 + 必需的 `cve-bin-tool`（NVD/OSV/RedHat/GitLab/Curl，350+ 组件） | `vuln/cve.py`, `vuln/cve_bin_tool.py`, `data/vuln_db.json` |
| FR-VUL-2 危险函数检测 | ✅ | `vuln/dangerous_funcs.py` |
| FR-VUL-3 污点分析/可达性 | ✅（调用图启发式） | `vuln/taint.py` |
| FR-VUL-4 漏洞类别覆盖 | ◑ 溢出/命令注入/代码注入/文件包含/反序列化/格式化字符串/弱加密 | `vuln/catalog.py`, `scripts/langs.py` |
| FR-VUL-5 跨二进制分析 | ✅（全局调用图，CGI→库） | `vuln/crossbinary.py` |
| FR-VUL-7 优先级排序 + 证据 | ✅ | `vuln/findings.py`, `model.py` |
| FR-VUL-8 分诊状态持久化 | ✅ | `vuln/findings.py` |
| FR-VUL-6 模拟/动态验证 | ⬜ 计划中（可选，沙箱化） | — |
| FR-REP-1 JSON + Markdown 输出 | ✅ | `report/` |
| FR-REP-2 SBOM（CycloneDX 1.5） | ✅（SPDX 待办） | `report/sbom.py` |
| FR-INT-1 REST API + 队列 + Web UI（仪表盘、筛选、分诊、SSE） | ✅（Go 服务层，Alpine.js） | `service/` |
| FR-ING-4 批量提交 + 去重缓存 | ✅（worker + 路径-mtime 缓存） | `service/job.go` |
| 配置文件分类 + 内容安全加固审计 | ✅（类型分类；内容规则覆盖 telnet/匿名FTP/debug/SNMP默认团体名/TLS校验关闭/WPS/UPnP） | `inventory/firmware_meta.py`, `vuln/config_audit.py` |
| BusyBox 指令审计 | ✅（已编译 vs. 参考列表对比、额外 bin/sbin 可执行文件、init.d 脚本导出、udev rules.d 规则导出） | `inventory/busybox_audit.py` |
| 证书检测 | ✅（用 `cryptography` 逐张判断 RSA/非 RSA，支持证书链/bundle） | `inventory/secrets.py` |
| 网络服务识别 | ✅（纯静态分析；版本号取自内嵌 banner，端口按 UCI/inetd/init.d 参数/默认值推断） | `inventory/service_id.py` |
| 剥离二进制函数边界恢复 | ✅（直接调用发现 + prologue 识别，ARM/Thumb 自动判定） | `re/disasm.py` |

图例：✅ 已完成 · ◑ 部分完成 · ⬜ 未开始

## 准确性定位

不做反编译的静态分析本质上是启发式的（需求文档 §5）。每条发现都带有**置信度**分数；
精确的调用点检测（0.8）排在导入存在性检测（0.4）和调用图污点可达性检测（0.5）之前。
污点分析类发现明确只是候选路径，供分析人员验证，而非已证实的可利用漏洞。

## 测试

```bash
python3 -m pytest tests/ -q
```

装了交叉编译器 + Ghidra 时：25 passed, 2 skipped（跳过的是两个 opt-in 的实机测试——
见 `ENVIRONMENT.md`）。测试会构建真实的跨架构样本（x86_64、MIPS 大端/小端、ARM、
ARM Thumb-2、AArch64），覆盖：预置的命令注入验收用例（源→汇路径到 `system()`）、
各架构的导入调用解析和跨二进制 RCE、缓解措施检测、CVE 关联（内置精选离线库，
包括不误报已修补版本；以及 `cve-bin-tool` 的结果解析）、嵌入式敏感信息（外部化
签名规则 + 熵值兜底，含脱敏）、shell/CGI 命令注入、PHP/Python/Lua 注入（命令/代码/
文件包含/反序列化）、文件系统加固、CycloneDX SBOM、优先级排序、分诊状态持久化。

## 更新日志

完整技术细节（根因分析、修复前后对比数据、测试数量）见
[`PROGRESS.md`](PROGRESS.md) 的"变更记录"章节。以下是功能层面的摘要：

- **v4.3** —— 网页界面的信息架构、列表密度与文字对比度:页头收回一行,钉住当前报告对应的镜像
  而不是标语;顶层标签十一个收到五个(1600px 下 Services 被裁断、AI 分析在屏幕外);仪表盘改用
  一条严重度分布条,五档全部计数;发现按组件分组、大组默认折叠,48 条连号 CVE 从占满一屏变成
  一行;二进制表行高锁死 46px、加固改成固定六格,**MD5 仍完整显示**;`--muted` 在七套主题下
  逐一提到 4.5:1 以上。只改 `web/index.html`,前端是 embed 进二进制的,需重新编译。
- **v4.2** —— 集成 [moria](https://github.com/nmatt0/moria) 做固件识别与解包(FR-ING/FR-EXT):
  新增"解包"任务类型,对原始固件镜像跑 moria(外部可选工具,和 Ghidra/cve-bin-tool 一样优雅
  降级),得到候选文件系统区域列表。挑哪个区域实际拿去深度分析交给人工决定——真实的多分区
  固件经常有不止一个文件系统区域,自动瞎猜可能分析到没在用的备用 bank。
- **v4.1** —— 仪表盘新增根文件系统目录占比图(CUDA/CPU 渲染,扇形内标名称+扇形外引线
  标注百分比/大小),对比扫描新增函数级 diff(按助记符指纹+函数名匹配,不是 BinDiff 那种
  结构匹配),修复扫描进度百分比(此前会倒退,且 Ghidra 反编译阶段被压缩进固定 3 个百分点),
  新增实时"按架构分布"图,以及跳过去重缓存的"重新扫描"按钮。
- **v4.0** —— AI 分析可靠性修复 + 跨平台文档。被中断的服务商流(没有
  `[DONE]`/`finish_reason` 或 `message_stop`/`stop_reason`)现在会如实标为"被中断"
  并保留部分输出,而不再被当作停在半句的"已完成"分析保存。修复了打开一个扫描的 AI 页却
  显示另一个扫描缓存分析的问题(切换任务时前端视图状态未清理)。文档新增 Linux + macOS
  支持说明(Apple Silicon 与 Intel)及 macOS 安装指南。
- **v3.9** —— AI 分析运行期的动态反馈:常驻状态条(呼吸脉冲点、分阶段文案、秒表、
  发丝扫光)、流式文本末尾的打字光标、自动跟随尾部但让位于手动滚动、以及
  `prefers-reduced-motion` 支持。修复了进度指示器在首个 token 到达时就消失的问题——
  此前长时间停顿与"分析已完成"在视觉上完全无法区分。
- **v3.8** —— AI 分析扫描结果 + 工具调用 agent。每服务商独立配置(自定义 Host URL、
  Key、模型、OpenAI 兼容或 Anthropic 协议、max_tokens),API Key 加密落盘并支持轮换。
  NDJSON 流式输出,分析中周期性持久化部分内容。模型可**按需主动取数**——finding 详情
  (含证据链和伪代码)、init.d 启动脚本、BusyBox 审计、网络服务——而不是只能接受固定
  样本;网关不支持 tool calling 时自动降级。finding 选择会把近似重复的簇折叠,并按漏洞
  类别轮询分配,避免一次 CVE 洪水挤掉其它所有类别。
- **v3.7** —— 内核版本 CVE 关联,用自研的内核探测结果(cve-bin-tool 自带 checker 在
  Ubuntu 系编译器字符串上会失配)。修复 8MB 扫描上限——真实 35MB 内核镜像的 banner 在
  17.1MB 处,此前被静默截断。Dirty Pipe 按三个分支各自的 backport 修复点精确表达,
  已修复的分支不再误报。
- **v3.6** —— FR-VUL-4 扩类:路径遍历(复用现有污点引擎,新增 fopen/open/unlink/remove
  作为 sink)与认证逻辑弱点(鉴权类函数内使用非常量时间比较凭据)。整数溢出喂分配函数
  刻意搁置——缺少参数级分析时噪音过大。
- **v3.5** —— 新增纯静态网络服务识别（WEB/SSH/FTP/Telnet/gSOAP/DNS/SNMP/UPnP/
  WiFi 管理类守护进程）；版本号一律从二进制内嵌的版本 banner 字符串提取，绝不
  猜测；端口按 UCI 配置 → inetd.conf → init.d 启动参数 → 已知默认端口的优先级
  推断。新增"服务识别"标签页 + 仪表盘服务数/端口数卡片。修复了同名配置/init.d
  脚本文件与真实 ELF 二进制被重复计为多个服务的问题。
- **v3.4** —— 新增真实证书检测（用 `cryptography` 库逐张判断 RSA/非 RSA，支持
  证书链/bundle，而非从 PEM 头猜测）。仪表盘新增组件数/配置文件数/证书数统计
  以及 BusyBox 情况概览卡片区。
- **v3.3** —— 修复 v3.2 引入的回归：配置文件曾静默丢失点击预览能力。Binaries/
  Scripts 标签页从 `?all=1` 一次性全量加载改为真正的服务端分页。
- **v3.2** —— 新增 `config` 文件类型分类（扩展名/文件名/UCI 路径/内容嗅探），
  Files 标签页新增服务端 Kind 筛选。新增 `config_audit.py` 内容安全加固规则
  （检测 telnet、匿名 FTP、debug 模式、SNMP 默认团体名、TLS 校验关闭、WPS、
  UPnP 等遗留开启项）。全站 CVE 编号改为可点击跳转 NVD。为文件/BusyBox 预览
  加入零依赖语法高亮。修复对比扫描在报告拉取失败时静默呈现"0 新增/全部消失"
  这类误导性结果的问题。
- **v3.0** —— 剥离（stripped）ELF 的函数边界恢复（直接调用发现 + prologue
  识别，ARM/Thumb 自动判定）。CVE 同步可靠性修复（上游 `cve-bin-tool` bug
  补丁、NVD GitHub 镜像引导脚本）。findings/binaries/scripts/components 从
  单个 JSON 大 blob 迁移到 SQLite 并改为服务端分页，修复了大型扫描下的 UI
  卡死问题及一个隐藏的导出截断 bug。新增 BusyBox 指令审计标签页（已编译 vs.
  参考列表对比）。修复了因绝对路径指纹匹配导致的严重对比扫描准确性 bug。
  修复了分析器升级后去重缓存仍静默复用旧版本报告的问题。
- **v2.0** —— 新增中文文档（`README.zh-CN.md`）、技术栈章节，以及参考与致谢
  章节（感谢 EMBA 与 cve-bin-tool）。
- **v1.0** —— 首个版本：多架构反汇编与导入调用解析（x86/x86_64、ARM、
  ARM Thumb-2、AArch64、MIPS 大端/小端），漏洞发现（危险函数、污点/可达性
  分析、跨二进制污点分析、CVE 关联、CycloneDX SBOM、优先级排序 + 分诊状态
  持久化），嵌入式敏感信息与脚本注入检测，文件系统加固检查，可选 Ghidra
  反编译增强，以及 Go 服务层 + Alpine.js Web UI。

## 许可协议

Apache License 2.0，全文见 [`LICENSE`](LICENSE)。

选 Apache-2.0 而不是 MIT，有两个对"双用途分析工具"来说重要的理由：它明确授予专利许可；
并且要求任何再分发修改版的人必须声明修改，这样一个改了检测逻辑的分支能够和本项目区分开。

第三方组件各自保留原有协议：

| 组件 | 协议 | 使用方式 |
|---|---|---|
| [moria](https://github.com/nmatt0/moria) | MIT | 以 git 子模块形式位于 [`moria/`](moria)，适用它自己的 `LICENSE`。以子进程方式调用。 |
| [cve-bin-tool](https://github.com/intel/cve-bin-tool) | GPL-3.0 | 只以子进程方式调用，从不 import（`ifda/vuln/cve_bin_tool.py` 里是 `shutil.which` + `subprocess.run`）。以独立进程运行一个 GPL 程序，并不会让本项目成为它的衍生作品——这正是本项目可以自由选择协议的前提。 |
| [Ghidra](https://ghidra-sre.org/) | Apache-2.0 | 可选；以 headless 模式子进程调用。 |
| [Alpine.js](https://alpinejs.dev/) | MIT | 内嵌于 `service/web/vendor/alpine.min.js`，原样分发。 |
| capstone、pyelftools、modernc.org/sqlite | BSD | 作为库 import；均为宽松协议，与 Apache-2.0 兼容。 |

如果你要再分发构建产物，请随附 `LICENSE`，并保留内嵌的 Alpine.js 与子模块的协议文件。

## 后续迭代计划

- 在现有的 `detect_taint_paths` / `detect_cross_binary_taint` 接口后面，用 angr
  替换启发式污点分析。
- FR-VUL-6：可选的沙箱化模拟执行，用于确认可达性。
- FR-REP-2：除 CycloneDX 外增加 SPDX 输出格式。
- 服务层加固：持久化任务存储、上传/解包前端（FR-ING/FR-EXT）。队列 + REST API +
  Web UI 已经实现（`service/`）。

x86/x86_64、ARM、ARM Thumb-2、AArch64 和 MIPS 大端/小端的调用解析均已就绪。
