<p align="center">
  <img src="assets/logo.png" alt="Prompt-Recon 标志" width="200">
</p>

<h1 align="center">Prompt-Recon</h1>

<p align="center">
  <strong>面向开发者与 AI 辅助开发工作流的离线凭据泄漏扫描工具</strong><br>
  检查工作树、暂存 blob 和本地可达的 Git 历史，不会发送候选内容。
</p>

<p align="center">
  <a href="https://github.com/Ha1baraA11/Prompt-Recon/actions/workflows/ci.yml"><img src="https://github.com/Ha1baraA11/Prompt-Recon/actions/workflows/ci.yml/badge.svg" alt="CI 状态"></a>
  <a href="https://github.com/Ha1baraA11/Prompt-Recon/commits/main"><img src="https://img.shields.io/github/last-commit/Ha1baraA11/Prompt-Recon" alt="最近提交"></a>
  <img src="https://img.shields.io/badge/python-3.10--3.15-3776AB?logo=python&logoColor=white" alt="Python 3.10 至 3.15">
  <a href="./LICENSE"><img src="https://img.shields.io/github/license/Ha1baraA11/Prompt-Recon?color=green" alt="MIT 许可证"></a><br>
  <img src="https://img.shields.io/badge/mode-100%25%20offline-2EA043" alt="100% 离线运行">
  <img src="https://img.shields.io/badge/SARIF-2.1.0-0969DA" alt="SARIF 2.1.0">
  <a href="https://docs.astral.sh/ruff/"><img src="https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json" alt="Ruff"></a>
  <a href="https://mypy-lang.org/"><img src="https://img.shields.io/badge/mypy-checked-2A6DB2" alt="mypy 类型检查"></a>
</p>

<p align="center">
  <a href="./README.md">English</a> · <a href="./README.zh-TW.md">繁體中文</a> · <a href="./README_ja.md">日本語</a> · <a href="./README_ko.md">한국어</a> · <a href="./README_es.md">Español</a> · <a href="./README_pt-BR.md">Português</a> · <a href="./README_ru.md">Русский</a> · <a href="./README_fr.md">Français</a> · <a href="./README_de.md">Deutsch</a>
</p>

---

Prompt-Recon 是面向源代码与 AI 辅助开发工作流的离线优先凭据扫描器。它可以扫描本地文件、暂存 Git blob 和本地可达的 Git 历史。候选内容只留在本机；控制台和机器可读报告会对命中值脱敏，baseline 只保存指纹。

## 功能

- 扫描工作树、单个文件、暂存内容和本地可达的 Git 历史，无需 checkout 旧版本。
- 使用统一的项目上下文，使工作树、子目录、单文件、暂存区和历史扫描具有一致的项目相对路径与稳定指纹。
- 根据项目上下文解析默认配置和 baseline，并统一限定暂存区与历史扫描的目标范围；禁止清理其他项目的 baseline。
- 内置 34 条离线规则。运行 `promptrecon rules list` 查看规则 ID 和描述。
- 支持分层读取根目录及嵌套 `.gitignore`、`.promptignore`，以及 TOML 配置、声明式自定义规则、行内 allow 标记和仅含指纹的 baseline。
- 输出控制台、JSON、JSONL、CSV、Markdown 和 SARIF 2.1.0 报告，并对命中值脱敏。
- 对符合条件的单行 Python 字符串赋值提供基于 AST 校验、默认预览的安全修复。

## 要求

- Python 3.10–3.15
- 暂存区和历史扫描需要 Git

## 安装

```bash
python -m pip install git+https://github.com/Ha1baraA11/Prompt-Recon.git
```

## 快速开始

```bash
# 创建初始配置、检查本地环境并查看规则
promptrecon init
promptrecon doctor
promptrecon rules list

# 扫描仓库或单个文件
promptrecon scan .
promptrecon scan path/to/file.py

# 扫描暂存内容，或指定 ref 可达的历史
promptrecon scan --staged
promptrecon scan --history --ref main

# 过滤报告并设置触发失败的严重级别
promptrecon scan . --min-severity high
promptrecon scan . --fail-on high

# 将报告写入文件，或将机器可读报告输出到标准输出
promptrecon scan . --format json --output -
promptrecon scan . --format jsonl --output results.jsonl
promptrecon scan . --format csv --output results.csv
promptrecon scan . --format markdown --output results.md
promptrecon scan . --format sarif --output results.sarif

# 选择简洁或诊断输出；查看已安装版本
promptrecon scan . --quiet
promptrecon scan . --verbose
promptrecon --version
```

`--format` 支持 `console`、`json`、`jsonl`、`csv`、`markdown` 和 `sarif`。机器可读格式需要 `--output`；使用 `--output -` 可将报告写到标准输出。`--min-severity` 会在报告和退出状态判断前过滤命中。`--fail-on` 会在出现该级别或更高级别的命中时返回退出码 1；未指定时，任何报告中的命中都会返回 1。

## 报告输出

文件报告以原子方式写入。Prompt-Recon 拒绝覆盖扫描输入、配置或 baseline 文件、`.git/` 内的路径、符号链接（包括失效链接）、目录、特殊文件和多硬链接文件；也会保护扫描项目中已有的其他文件，避免被 `--output` 覆盖。只有结构符合所请求格式的已有报告才能更新；零命中 JSONL 报告也支持重复扫描和幂等更新。控制台路径按原文显示，SARIF 工件 URI 会进行百分号编码，JSON/JSONL 保留原始路径。

### 退出码

| 代码 | 含义 |
| --- | --- |
| `0` | 扫描完成，且没有达到所选 `--fail-on` 阈值的阻断命中。 |
| `1` | 一个或多个已报告命中达到 `--fail-on` 阈值；未指定阈值时，任何已报告命中都会返回 1。 |
| `2` | 扫描无法完成，包括目标不存在、文件或目录不可读、配置或 baseline 无效，以及 Git 或运行时错误。 |

## Baseline

Baseline 可以跟踪已经审查的命中，而无需保存命中值。每个条目都是一个指纹。创建、更新和清理操作会先写入临时文件，再以原子替换方式更新 baseline。

```bash
promptrecon baseline create .
promptrecon baseline update .
promptrecon baseline audit .
promptrecon baseline prune .
promptrecon baseline diff .
```

- `create` 为当前命中写入指纹。如果文件已存在，必须指定 `--force` 才能覆盖。
- `update` 保留仍然有效的指纹、加入新命中并移除过期条目。baseline 不存在时会创建它。
- `audit` 报告有效、过期和新增命中的数量；存在新命中时返回 1。
- `prune` 移除过期条目，同时让新发现的命中继续保持未纳入 baseline。
- `diff` 报告有效、过期和新增指纹的差异，不会修改 baseline。

Baseline v2 会记录扫描范围，并兼容读取没有范围元数据的 v1 文件。可选的 `unverified_entries` 列表会在配置变更或部分扫描后持续保护无法安全验证的指纹。部分范围 `update` 新增的每条命中都会保持未验证状态，直到完整范围扫描实际观察到它；后续部分更新也会保留已有未验证条目。`prune` 需要完整工作树扫描；子目录、暂存区、历史、单文件等部分范围扫描，或存在未验证条目时都会被拒绝。部分范围的 `update` 会保留范围外条目；`audit` 与 `diff` 共享一致的 active、stale、unverified、out_of_scope 和 new 分类逻辑。

首次部分 `update` 会让尚未初始化或 v1 baseline 暂不记录范围，因此后续完整工作树 `update` 可以写入 `worktree/.` 范围及配置指纹。迁移旧 baseline 时，先前标记为未验证的条目会继续受到保护，直到完整扫描实际观察到它们。

默认文件是 `.promptrecon.baseline.json`；可用 `--baseline path/to/baseline.json` 指定其他路径。显式指定的配置或 baseline 文件必须存在且有效；路径缺失会作为输入错误报告，不会静默回退到默认值。Baseline v2 还会记录有效配置和 ignore 文件的指纹。如果该指纹缺失或不匹配，或者存在无法验证的超大文件，`prune` 会被阻止。Baseline 命令也可以通过 `--staged` 或 `--history --ref main` 扫描暂存内容或 Git 历史。根目录及嵌套 `.gitignore`、`.promptignore` 会按目录分层并限定到当前扫描目标生效：工作树扫描使用当前文件，暂存扫描使用 Git 索引快照，历史扫描使用当前工作树快照。暂存扫描未指定 `--config` 时，会从 Git 索引读取 `.promptrecon.toml`、`.gitignore` 和 `.promptignore`，未暂存的文件改动不会影响暂存扫描结果。Ignore 文件会规范化 UTF-8 BOM；扫描文本也会统一处理 UTF-8 BOM 和 LF、CRLF、CR 换行，使匹配、允许列表、行号和指纹保持一致。

## 配置

运行 `promptrecon init` 创建 `.promptrecon.toml`。初始配置和 [`.promptrecon.toml.example`](./.promptrecon.toml.example) 展示默认设置。也可以从以下完整配置开始：

```toml
[scan]
# 使用 Git-ignore 风格语法排除路径和匹配项。
exclude = ["vendor/", "generated/**"]
# 要停用的内置或自定义规则 ID。
disable_rules = []
# 单个文件的最大扫描字节数。默认值为 2097152（2 MiB）。
max_file_size = 2097152

# 可以添加一条或多条仅含数据的自定义规则。
[[rule]]
id = "internal_token"
description = "Internal service token"
pattern = "\\bint_[A-Za-z0-9]{24,}\\b"
severity = "high"
confidence = 0.9
# 可选：包含待脱敏和生成指纹的值的捕获组编号。
# secret_group = 1
```

`exclude` 和 `disable_rules` 均为字符串列表；`max_file_size` 必须是正整数。每个 `[[rule]]` 都必须提供 `id`、`description` 和有效正则表达式 `pattern`；`severity` 可选 `low`、`medium`、`high` 或 `critical`，`confidence` 为可选项。自定义规则是声明式 TOML，不会执行 Python 代码。扫描会遵循根目录及嵌套 `.gitignore` 和 `.promptignore`。`doctor` 会检查扫描预检输入，包括 `scan.exclude` 和根目录或嵌套 ignore 文件；显式指定但缺失的 `--baseline`，或无效/非普通文件形式的 ignore 输入，会返回退出码 2。

## 内置规则

34 条离线内置规则涵盖 AI 服务商、Git 托管平台、云与基础设施、数据库、消息与部署服务，以及配置和源代码格式。检测对象包括服务凭据、私钥、JWT、含凭据的数据库 URL、Webhook、通用凭据赋值和高熵候选值。运行 `promptrecon rules list` 可查看完整的当前规则列表，也可以添加 `--format json` 获取机器可读的规则信息。

## 处理误报

- 在命中行添加 `# promptrecon: allow`，或在前一行添加 `# promptrecon: allow-next-line`，以接受有意保留的字面量；指令必须位于 token 边界，较长的相似词不会触发它。
- 使用 Git-ignore 风格语法将路径或匹配项加入 `.promptignore`，从扫描中排除。
- 当某条规则不适合当前仓库时，可将它的 ID 加入 `[scan].disable_rules`。
- 使用 `promptrecon baseline create` 或 `update` 记录已审查的命中；baseline 只包含指纹，不含凭据文本。

## 安全修复 Python 代码

`promptrecon patch` 默认只预览建议变更，不会写入文件。它只处理值为字符串字面量的单行 Python 赋值。预览会保留完整的 Python 表达式、隐藏类型注解中的字符串字面量并移除真正的行尾注释；应用补丁时会保留原注解、注释、UTF-8 BOM、换行符和权限，并拒绝符号链接和硬链接目标。请先检查差异，再决定是否添加 `--apply`：

```bash
promptrecon patch settings.py --line 12 --env-var SERVICE_TOKEN
promptrecon patch settings.py --line 12 --env-var SERVICE_TOKEN --apply
```

写入前，`--apply` 会通过 `ast.parse` 和 `compile` 校验结果，并检查导入的作用域与顺序；遇到不安全的 `global os` 重新绑定时会拒绝修复。作用域检查会检查函数、类和 lambda 定义在外层执行的表达式（包括默认值、装饰器、注解、基类和类关键字参数），但不会把嵌套主体归入外层作用域。预览会隐藏行尾注释，实际写入会保留注释。程序会比较文件与预览时记录的 SHA-256；如果文件已变更则中止。需要时，修复器会在 shebang、编码声明、模块文档字符串和 `__future__` 导入之后安全插入模块级 `import os`。它以原子方式写入，同时保留文件权限和原有换行符。替换内容不会复制原始值。

## Git Hooks

`promptrecon hook install` 和 `uninstall` 会遵循 Git 配置的 `core.hooksPath`，也支持链接工作树中的 hooks 路径。托管 hook 会通过 SHA-256 摘要验证；已修改或不安全的 hook 会被保留，强制安装会先创建不覆盖旧文件的备份，再原子替换。符号链接、特殊文件和多硬链接文件会被拒绝。共享 hook 会在运行时根据当前工作树解析扫描上下文。历史扫描会跟踪重命名和合并提交（包括冲突解决），不会把删除提交归因为引入提交。

Baseline 写入会拒绝符号链接和硬链接，但只读操作仍可检查符号链接路径。报告输出会保护项目保留路径（包括项目内各级目录的 `.gitignore` 与 `.promptignore`），`scan.max_file_size` 上限为 1 GiB。详细诊断会说明配置来自 Git 索引、配置文件还是内置默认值。

## GitHub Actions 与 SARIF

以下工作流会在 push 和 pull request 时扫描、生成 SARIF 报告，并上传到 GitHub code scanning。扫描发现问题时返回 1，上传步骤仍会运行并提交报告。

```yaml
name: Prompt-Recon

on:
  push:
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.13"
      - run: python -m pip install promptrecon
      - name: Scan and create SARIF report
        run: promptrecon scan . --format sarif --output promptrecon.sarif
      - name: Upload SARIF to GitHub code scanning
        if: always() && hashFiles('promptrecon.sarif') != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: promptrecon.sarif
```

## 范围与限制

Prompt-Recon 仅在本地离线运行：不会将候选值发送给服务，也不会通过网络验证凭据是否有效。检测依赖本地模式和启发式规则，因此可能漏掉特殊或经过转换的凭据，也可能需要人工复核部分命中。自动 AST 修复仅支持单行 Python 字符串字面量赋值，不会重写多行表达式或其他语言。

## 项目结构

| 路径 | 用途 |
| --- | --- |
| `promptrecon/core.py` | 工作树扫描、忽略规则和文件保护 |
| `promptrecon/git.py` | 暂存 blob 与可达历史扫描 |
| `promptrecon/reporters.py` | 控制台、JSON、JSONL、CSV、Markdown 和 SARIF 输出 |
| `promptrecon/remediation.py` | 预览优先的 AST Python 修复 |
| `promptrecon/baseline.py` | 仅含指纹的 baseline 生命周期 |
| `promptrecon/config.py` | TOML 设置与自定义规则 |
| `promptrecon/rules/` | TOML 内置规则目录和规则加载器 |
| `promptrecon/cli.py` | 命令行接口 |
| `tests/` | 单元和集成测试 |

## 贡献与安全

开发环境和贡献指南见 [CONTRIBUTING.md](./CONTRIBUTING.md)；支持版本和私密漏洞报告方式见 [SECURITY.md](./SECURITY.md)。

## 许可证

MIT。详见 [LICENSE](./LICENSE) 和 [CHANGELOG](./CHANGELOG.md)。
