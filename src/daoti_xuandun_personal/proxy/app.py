# SPDX-License-Identifier: DaoTi-Research-1.0
# Copyright (c) 2026 独立研究者，知白
# 本文件受道体研究许可证 v1.0 约束，禁止逆向工程和再分发
# 详见 LICENSE 文件

"""个人版本地代理入口（FastAPI）。

三层检测管道在 `/v1/chat/completions` 上完整串联：
    请求 → 【第一层】脱敏 → 转发中转站 → 【第二层】响应验证
          → 【第三层】恢复脱敏 → 返回用户

管理 API（供桌面端 UI 调用）：
    GET  /api/state          当前防护状态（首页状态栏）
    GET  /api/stats          今日统计（首页 KPI）
    GET  /api/logs           日志列表
    GET  /api/relays         中转站信誉列表
    GET/PUT /api/config      配置读写
    POST /api/pause          暂停防护
    GET  /health             健康检查
"""

from __future__ import annotations

import asyncio
import codecs
import copy
import datetime as _dt
import hashlib
import hmac
import json
import logging
import os
import re
import sys
import threading
import time
import uuid
from contextlib import asynccontextmanager
from typing import (
    Any, AsyncGenerator, Dict, Iterable, List, Optional, Tuple,
)

import httpx
from fastapi import Body, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response, StreamingResponse

from .. import paths
from .. import __version__ as _PKG_VERSION
from ..config import (
    PersonalConfig,
    effective_session_header,
    is_masked_key,
    mask_relay_key,
    normalize_relay_base,
    parse_relay_port,
    parse_session_header_name,
)
from ..reputation.tracker import ReputationTracker
from ..storage.db import PersonalStorage, kpi_contribution
from ..types import (
    Action, LogEntry, LogType, RedactionRecord, VerificationFinding, mask_secret,
)
from .baseline import build_baseline
from .listeners import RelayPortListeners
from .restorer import ContentRestorer
from .sanitizer import CATEGORY_LABELS, RequestSanitizer
from .verifier import (
    NOTIFY_ONLY_SIGNALS, OBSERVATION_ONLY_SIGNALS, STRUCTURED_SIGNALS,
    ResponseVerifier, _OBSERVE_ONLY_TOOL_SIGNALS,
)

logger = logging.getLogger("xuandun-personal.app")

# 流式响应中期验证阈值（字节）
STREAM_VERIFY_THRESHOLD = 8192

# ── 中转站探针的时间预算（★ P1-10）─────────────────────────────
# 同一条链上有三个超时，语义与层级不同，必须严格递增：
#   引擎单轮 (connect + read) × 最多 2 轮 = PROBE_TOTAL_BUDGET_S
#     < 桌面端 REQ_PROBE（lib.rs）
#     < 前端 TIMEOUT.PROBE（api.ts，仅浏览器模式）
# 任何一层小于上一层，都会出现「客户端已超时、服务端还在发请求」。
PROBE_CONNECT_TIMEOUT_S = 6.0
PROBE_READ_TIMEOUT_S = 12.0
PROBE_MAX_ROUNDS = 2
PROBE_TOTAL_BUDGET_S = int(
    PROBE_MAX_ROUNDS * (PROBE_CONNECT_TIMEOUT_S + PROBE_READ_TIMEOUT_S)
)  # = 36s

# 统计类信号（见 verifier.PatternTracker._STATISTICAL）。
# 这里用于「给用户报哪一条」时跳过它们 ——
# 「本次长度偏离 124σ」对用户毫无意义，说了只会让他更困惑。
_STATISTICAL_SIGNALS = frozenset({"length_anomaly", "structure_anomaly"})

# 全局单例（lifespan 初始化）
_config: Optional[PersonalConfig] = None
_storage: Optional[PersonalStorage] = None
_sanitizer: Optional[RequestSanitizer] = None
_verifier: Optional[ResponseVerifier] = None
_restorer: Optional[ContentRestorer] = None
_reputation: Optional[ReputationTracker] = None
_http_client: Optional[httpx.AsyncClient] = None
_paused_until: float = 0.0     # 暂停截止时间戳

# ★★ 2026-11-20（连接失败自愈）：共享客户端的代次与重建锁。
#
#   实测现象：引擎连续运行数小时后，共享的 httpx 客户端进入
#   「所有 TCP 连接都失败」的状态 —— 同一进程里临时新建的客户端
#   却能正常连通（/api/relay/test 返回 401），重启引擎也立刻恢复。
#   日志里只留下 47 条 `无法连接中转站：All connection attempts failed`，
#   用户侧表现为 AI 一直卡住，必须手动重启勘合。
#
#   代次（generation）用于并发去重：多个请求同时失败时，
#   第一个重建，其余直接复用新客户端，不会连环重建。
_http_client_gen: int = 0
_http_client_lock: Optional[asyncio.Lock] = None
#: 上次重建的时刻（monotonic）。None = 从未重建。
#: 用哨兵而不是 0.0：首次失败必须无条件重建，不能依赖「系统运行超过 30 秒」。
_http_client_rebuilt_at: Optional[float] = None

#: 重建冷却（秒）。持续断网时，冷却期内只快速失败，不再重建 + 重试，
#: 避免每个请求都多等一次 connect 超时。
_CLIENT_REBUILD_COOLDOWN_S = 30.0

# ★ run() 解析出的**实际**监听端口（含 --port / 环境变量覆盖）。
#   lifespan 里的 _config 是独立 load() 的对象，带的是配置文件里的端口，
#   与实际监听值可能不同 —— 日志必须用这个，否则会报出错的端口。
_actual_port: Optional[int] = None

# ★ 专属入口端口的监听器（2026-10-22）。只在 run() 里创建。
#   测试/浏览器预览模式下为 None —— 端口接口据此明确提示
#   「需要重启勘合」，而不是假装保存成功却没人监听。
_relay_listeners: Optional[RelayPortListeners] = None

# 授权结论的短 TTL 缓存：(许可证文件 mtime, 判定时刻, 是否启用防护)。
# 存在理由见 _protection_enabled 的 docstring —— 那里每个 AI 请求都会调用。
#
# ★ 缓存键里带 mtime 而不只是时间：Rust 侧 activate 成功后
#   直接写 license.json，引擎收不到任何通知。若缓存只看时间，
#   用户刚激活完仍会被降级最多 5 秒。mtime 一变即刻失效。
_PROTECTION_TTL = 5.0
_protection_cache: Dict[str, Any] = {}

# ══════════════════════════════════════════════════════════════
# 高危拦截的人工裁决（★ 2026-11-28）
# ══════════════════════════════════════════════════════════════
#
# 用户的诉求：高危拦截不能「啪的就掉了」—— 明知是误报时，
# 至少给一次「通过 / 拦截」的选择。
#
# 设计：
#   · 只对 action=block 且 severity=high 询问；observe/alert 不打扰；
#   · 原请求挂起最多 PENDING_DECISION_TIMEOUT_S 秒等桌面端裁决，
#     点「允许」后原请求直接拿到结果继续；超时 / 拒绝按原逻辑阻断；
#   · 弹窗提供「仅本次」与「始终允许」；后者写入 decision_allowance，
#     同指纹以后不再询问（仍照常记日志、计入统计）；
#   · 无人值守保护：桌面端超过 PENDING_POLL_GRACE_S 没有轮询
#     /api/pending 时 0 等待直接拦截 —— CLI 场景不会白等 45 秒。
PENDING_DECISION_TIMEOUT_S = 45.0
PENDING_POLL_GRACE_S = 10.0

#: 待裁决项（内存队列，进程重启即清空 —— 挂起的请求也随之结束）
_pending_lock = threading.Lock()
_pending_items: Dict[str, Dict[str, Any]] = {}
#: 桌面端最后一次轮询 /api/pending 的时刻（无人值守判定依据）
_pending_last_poll: float = 0.0


#: 规则名兜底展示（signal 为空时用于摘要/弹窗；指纹仍用稳定内部标识）。
_CATEGORY_RULE_LABELS = {
    "hidden_instruction": "隐藏指令/不可见字符",
    "unicode_steganography": "Unicode 隐写",
    "constraint_violation": "约束违背",
    "sensitive_leak": "敏感信息泄露",
    "system_prompt_inject": "系统提示词注入",
    "model_downgrade": "模型降级",
    "new_external_endpoint": "陌生外部地址",
    "new_dependency": "新安装依赖",
    "placeholder_injection": "占位符伪造",
    "credential_from_response": "响应中的凭证",
    "content_policy": "内容合规",
}


def _decision_rule_fingerprint(identity: str, category: str = "") -> str:
    """规则级永久允许键（带前缀，区别于旧版精确指纹）。

    ★ 命名空间含 category：避免将来某个 signal 字面量恰好等于另一类的
      category 名而共用允许记录。
    """
    text = str(identity or "").strip()
    if not text:
        return ""
    cat = str(category or "").strip()
    payload = f"{cat}|{text}" if cat else text
    digest = hashlib.sha256(f"rule|{payload}".encode("utf-8")).hexdigest()[:16]
    return f"rule:{digest}"


def _decision_rule_entries_checked(
    findings: List[Any],
) -> Tuple[List[Tuple[str, str]], bool]:
    """返回 ([(规则指纹, 可读规则名)], 是否覆盖本批全部可裁决高危发现)。

    covered=False 表示本批有拿不到规则标识（signal/category 均空）的可裁决
    高危发现 —— 此时不能只凭其它规则的允许记录就自动放行整批。
    """
    entries: Dict[str, str] = {}
    covered = True
    for f in findings or []:
        if getattr(f, "severity", "") != "high":
            continue
        category = str(getattr(f, "category", "") or "").strip()
        signal = str(getattr(f, "signal", "") or "").strip()
        if signal in _OBSERVE_ONLY_TOOL_SIGNALS:
            continue
        identity = signal or category
        if not identity:
            covered = False
            continue
        fp = _decision_rule_fingerprint(identity, category)
        if not fp:
            covered = False
            continue
        label = signal or _CATEGORY_RULE_LABELS.get(category, category)
        entries[fp] = label
    ordered = sorted(entries.items(), key=lambda kv: (kv[1], kv[0]))
    return ordered, covered


def _decision_rule_entries(findings: List[Any]) -> List[Tuple[str, str]]:
    """返回 [(规则指纹, 可读规则名)]，供持久化与弹窗展示。"""
    return _decision_rule_entries_checked(findings)[0]


def _decision_rule_identities(findings: List[Any]) -> set:
    """可裁决高危规则的可读名称集合（供展示，不含 evidence）。"""
    return {label for _, label in _decision_rule_entries(findings)}


def _decision_rule_fingerprints(findings: List[Any]) -> List[str]:
    """规则级永久允许键列表（空列表表示没有可裁决的高危规则）。"""
    return [fp for fp, _ in _decision_rule_entries(findings)]


def _decision_rule_keys(findings: List[Any]) -> set:
    """高危发现的「规则键」集合：signal（缺省退化为 category）+ evidence。

    ★ 与指纹同源，但保留逐条形态：用于回答「这些高危是不是**每一条**
      都已经被用户放行过」。指纹是整批哈希，无法做子集判断 ——
      用它来覆盖最终记账，会让「早期放行 A、后来新出现 B」被一起
      记成通过（独立审查发现的 P0）。
    """
    return {
        f"{getattr(f, 'signal', '') or getattr(f, 'category', '')}:"
        f"{str(getattr(f, 'evidence', '') or '')}"
        for f in findings or []
        if getattr(f, "severity", "") == "high"
        # ★ 2026-12-19：与 _unapproved_high_findings / decide_response_action
        #   同一口径 —— 只观察的 eval/exec 既然不会弹窗问用户，就不能要求
        #   它们出现在 approved_rules 里；否则「破坏性命令 + eval」混合时
        #   用户放行后仍会被记成 BLOCK。
        and getattr(f, "signal", "") not in _OBSERVE_ONLY_TOOL_SIGNALS
    }


def _decision_fingerprint(findings: List[Any]) -> str:
    """把高危发现折算成稳定指纹（只取 high，避免被低危噪声带偏）。

    ★ 同一组判据必须得到同一个指纹：只由 signal（缺省退化为
      category）与 evidence 决定，不含 detail 里的计数、时间等易变内容。
    ★ evidence 为空时退化为 category —— 不能让「证据缺失」把
      所有高危压成同一个指纹，否则「始终允许」会无限放宽。
    """
    parts = sorted(_decision_rule_keys(findings))
    if not parts:
        return ""
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:16]


def _high_findings_all_approved(
    findings: List[Any], approved_rules: set
) -> bool:
    """所有高危发现的规则键是否都已被用户放行过。

    ★ 用于流式最终记账：只要还有**一条**从未裁决过的高危发现
      （例如放行 A 之后、最终段才出现的凭证泄露 B），就不能把
      整次响应改记成「通过」—— 那会让 B 静默通过、账本说谎。
    """
    keys = _decision_rule_keys(findings)
    return bool(keys) and keys <= approved_rules


def _unapproved_high_findings(
    findings: List[Any], approved_rules: set
) -> List[Any]:
    """返回尚未被用户放行过的高危发现（逐条规则键判断）。

    ★ 流式最终段里，凭证泄露 / 还原异常这类高危发现不来自验证器的
      action，但同样会把本次响应记成「已拦截」。若只看验证器的
      action 决定要不要问，它们就绕过了用户的选择 —— 与「高危拦截
      都给一次选择」相悖。
    """
    return [
        f for f in findings or []
        if getattr(f, "severity", "") == "high"
        # ★ 2026-12-19：与 decide_response_action 规则四保持一致 ——
        #   「动态代码执行 eval/exec」「Python 内联执行」被策略定为只观察，
        #   不能因为 severity 是 high 就在流式路径重新弹窗/阻断。
        #   生产日志 12-18 的三条 block 正是这条口径分叉造成的业务误拦。
        and getattr(f, "signal", "") not in _OBSERVE_ONLY_TOOL_SIGNALS
        and (_decision_rule_keys([f]) - approved_rules)
    ]


def _approval_note(decision: str) -> str:
    """把裁决原因翻译成日志里的一句话。"""
    return {
        "allow_once": "仅本次",
        "allow_always": "始终允许此类",
        "allowed_permanent": "此前已设为始终允许此类",
        "allowed_this_stream": "本次响应已允许",
    }.get(decision, decision)


def _approval_finding(decision: str) -> VerificationFinding:
    """放行时留痕：日志里必须能看出「这条高危是用户自己放过的」。"""
    return VerificationFinding(
        category="user_approved",
        severity="low",
        detail=f"用户已允许本次高危响应（{_approval_note(decision)}）",
        signal="user_approved",
    )


def _pending_poll_recent() -> bool:
    """桌面端最近是否在轮询（决定要不要等待）。"""
    with _pending_lock:
        return (time.time() - _pending_last_poll) <= PENDING_POLL_GRACE_S


def _pending_snapshot() -> List[Dict[str, Any]]:
    """给桌面端的待裁决列表（只含尚未裁决的项）。"""
    now = time.time()
    with _pending_lock:
        return [
            {
                "id": item["id"],
                "domain": item["domain"],
                "summary": item["summary"],
                "reason": item["reason"],
                "findings": item["findings"],
                # ★ 2026-12-19：把「点始终允许会永久放行哪些规则」如实给弹窗，
                #   避免用户只看到前 3 条发现、却授权了整批所有规则。
                "allow_always_rules": item.get("allow_always_rules") or [],
                "created_at": item["created_at"],
                "expires_at": item["expires_at"],
                "remaining_s": max(0.0, item["expires_at"] - now),
            }
            for item in _pending_items.values()
            if item.get("decision") is None
        ]


def _pending_decide(item_id: str, decision: str) -> bool:
    """记录用户裁决。项不存在（已超时/已裁决）时返回 False。"""
    with _pending_lock:
        item = _pending_items.get(item_id)
        if item is None or item.get("decision") is not None:
            return False
        item["decision"] = decision
        return True


def _pending_discard(item_id: str) -> None:
    with _pending_lock:
        _pending_items.pop(item_id, None)


async def _await_user_decision(
    domain: str,
    findings: List[Any],
    timeout: Optional[float] = None,
    approved: Optional[set] = None,
) -> Tuple[bool, str]:
    """等用户在桌面端裁决一次高危拦截。返回 (是否放行, 裁决原因)。

    ★ 必须在事件循环里 await。等待期间用 asyncio.sleep 轮询，
      不能用 threading.Event.wait —— 那会把整个事件循环卡死，
      桌面端连 /api/pending 都轮询不到，必然等到超时。
    ★ approved：本次响应内已放行过的**规则键**集合（见
      _decision_rule_keys）。同一组判据在中期验证与最终验证会各命中
      一次，不能让用户点两遍。
    """
    fingerprint = _decision_fingerprint(findings)
    rule_keys = _decision_rule_keys(findings)
    rule_entries, rules_covered = _decision_rule_entries_checked(findings)
    rule_fps = [fp for fp, _ in rule_entries]
    allow_always_rules = [label for _, label in rule_entries]
    if not rules_covered:
        allow_always_rules.append("其他未分类规则")

    if approved is not None and rule_keys and rule_keys <= approved:
        logger.info("同一响应内已放行过该判据，直接放行（%s）", domain)
        return True, "allowed_this_stream"

    if _storage is not None and (fingerprint or rule_fps):
        try:
            # ★ 2026-12-19：旧版精确指纹仍认（兼容历史记录）；
            #   新版按规则粒度允许：这一批里每条可裁决高危规则的
            #   规则指纹都已在允许表中（且无未归类 high）才放行 ——
            #   新规则仍会询问。
            exact_allowed = bool(fingerprint) and _storage.is_decision_allowed(
                fingerprint
            )
            rules_allowed = (
                bool(rule_fps)
                and rules_covered
                and all(_storage.is_decision_allowed(fp) for fp in rule_fps)
            )
            if exact_allowed or rules_allowed:
                logger.info("命中「始终允许」，放行高危响应（%s）", domain)
                if approved is not None:
                    approved |= rule_keys
                return True, "allowed_permanent"
        except Exception as e:  # noqa: BLE001 — 查表失败不能阻断请求
            logger.warning("查询永久允许失败: %s", e)

    # ★ 无人值守保护：桌面端没在轮询，弹窗根本不会出现，不能白等 45 秒。
    if not _pending_poll_recent():
        logger.warning(
            "无人值守（桌面端未轮询 /api/pending），高危拦截直接按拦截处理（%s）",
            domain,
        )
        return False, "unattended"

    wait_s = PENDING_DECISION_TIMEOUT_S if timeout is None else float(timeout)
    hit = _pick_explainable_finding(findings)
    summary = str(getattr(hit, "detail", "") or "响应含高危内容")
    item_id = uuid.uuid4().hex
    now = time.time()
    with _pending_lock:
        _pending_items[item_id] = {
            "id": item_id,
            "domain": domain,
            "summary": summary[:200],
            "reason": summary,
            "findings": [
                f.to_dict() for f in findings if hasattr(f, "to_dict")
            ],
            "fingerprint": fingerprint,
            "allow_always_rules": allow_always_rules,
            "created_at": now,
            "expires_at": now + max(0.0, wait_s),
            "decision": None,
        }
    logger.info(
        "高危拦截等待用户裁决（%s，判据 %s，%.0fs 内有效）",
        domain, fingerprint or "-", wait_s,
    )

    def _finish(decision: Optional[str]) -> Optional[Tuple[bool, str]]:
        """把一次裁决落到结果上；未裁决返回 None。"""
        if decision == "deny":
            logger.info("用户裁决：拦截（%s）", domain)
            return False, "user_denied"
        if decision in ("allow_once", "allow_always"):
            logger.info("用户裁决：%s（%s）", decision, domain)
            if approved is not None:
                # ★ 必须用 update：`approved |= ...` 会在闭包里重新绑定，
                #   把 approved 变成局部变量（UnboundLocalError）。
                approved.update(rule_keys)
            if decision == "allow_always" and _storage is not None:
                try:
                    # ★ 2026-12-19：规则粒度 —— 按规则标识写入允许表，
                    #   同一规则换一段证据片段（代码/命令原文）不再重复询问。
                    if rule_entries:
                        for fp, label in rule_entries:
                            _storage.add_decision_allowance(
                                fp, f"始终允许此类：{label}"
                            )
                    # 有未归类高危或完全没有规则标识时，额外写旧精确指纹兜底；
                    # 否则未识别的发现会在下次仍被正确询问。
                    if (not rules_covered or not rule_entries) and fingerprint:
                        _storage.add_decision_allowance(fingerprint, summary)
                except Exception as e:  # noqa: BLE001
                    logger.warning("写入永久允许失败: %s", e)
            return True, decision
        return None

    try:
        deadline = time.monotonic() + max(0.0, wait_s)
        while time.monotonic() < deadline:
            await asyncio.sleep(0.2)
            with _pending_lock:
                item = _pending_items.get(item_id)
                decision = item.get("decision") if item else None
            done = _finish(decision)
            if done is not None:
                return done
        # ★ 裁决与超时可能同时发生：退出前再看一眼，
        #   避免用户刚点「允许」却被判超时（fail-closed 但体验不对）。
        with _pending_lock:
            item = _pending_items.get(item_id)
            decision = item.get("decision") if item else None
        done = _finish(decision)
        if done is not None:
            return done
        logger.warning("高危拦截等待超时，按拦截处理（%s）", domain)
        return False, "timeout"
    finally:
        _pending_discard(item_id)


def _days_to_start_ts(days: Optional[int]) -> Optional[float]:
    """把界面的「今天 / 近 7 天」换算成起始时间戳，按**本地自然日**切分。

    ★ 2026-10-20：原实现是 ``now - days * 86400``（滚动 24 小时窗口），
      而界面把它标成「今天」、首页 KPI 又按自然日累计 ——
      两者必然对不上：上午打开勘合，「今日检查 26 次」点进去，
      列表里还会带出昨天下午的记录。用户核对后只能认为数字是假的。
      按自然日切分后，「今天」真的从今天 00:00 起算，
      与 daily_stats / 首页 KPI 同一口径。
    """
    if not days or days <= 0:
        return None
    start_date = _dt.date.today() - _dt.timedelta(days=int(days) - 1)
    return _dt.datetime.combine(start_date, _dt.time.min).timestamp()


def _purge_logs_by_retention() -> int:
    """按用户设定的保留天数清理旧日志；返回删除条数。

    ★ 只在 ``log_retention_days > 0`` 时执行。默认 0 = 永久保留，
      绝不替用户做删除决定。
    ★ 复用 ``clear_logs(before_ts)``：它会在同一事务里删掉关联的
      脱敏明细、重算当日统计并清理 WAL，不会出现「日志删了、
      证据还在」或「统计没跟着降」。
    """
    if _storage is None or _config is None:
        return 0
    try:
        days = int(getattr(_config.storage, "log_retention_days", 0) or 0)
    except (TypeError, ValueError):
        return 0
    if days <= 0:
        return 0
    cutoff = time.time() - days * 86400
    try:
        n = _storage.clear_logs(cutoff)
        if n:
            logger.info("按保留策略（%d 天）清理日志 %d 条", days, n)
        return n
    except Exception as e:  # noqa: BLE001 — 清理失败不该阻断启动/保存
        logger.warning("按保留策略清理日志失败: %s", e)
        return 0


def _license_file_path() -> str:
    """激活信息落盘路径。

    ★ 必须与 Rust 侧 ``license.rs::license_file`` 完全一致。
      两边读的不是同一个文件时，会出现「界面说已激活、
      引擎说未激活」——用户激活成功了却仍在只读模式，
      且两边都觉得自己是对的，极难排查。
    ★ 目录走 paths.data_dir()：开发/测试隔离时两侧一起挪走。
    """
    return str(paths.data_file("license.json"))


# 引擎身份标记的固定盐（★ 与 desktop/src-tauri/src/lib.rs 的同名常量必须一字不差）
_ENGINE_INSTANCE_SALT = b"xuandun-engine/v1"


def _engine_instance_id() -> str:
    """引擎身份标记：由管理令牌派生，用于向桌面端证明「我就是勘合」。

    ★★ P0-1（2026-10-28）：为什么「健康」不等于「可信」
    ────────────────────────────────────────────────────────────
    桌面端原来只判 `/health` 是不是 2xx。于是本机任意进程只要抢在桌面端
    之前占住 127.0.0.1:18765 并回一个 200，就会被当成自家引擎 ——
    随后用户的中转站 API Key 被 POST 过去、管理令牌也一并下发，
    全量凭据被接管，而界面没有任何提示。

    这里给出一个**只有知道管理令牌者才能算出的标记**：
      · 桌面端算同一个值并比对，不一致即拒绝下发任何凭据
      · 标记本身不泄露令牌（SHA-256 单向），也不可用于重放

    ★ 未配置管理令牌（纯本地手动调试）时返回空串 ——
      桌面端按「不可信」处理，宁可报错也不把 Key 交给陌生进程。
    """
    token = os.environ.get("XUANDUN_ADMIN_TOKEN", "").strip()
    if not token:
        return ""
    digest = hashlib.sha256(
        _ENGINE_INSTANCE_SALT + token.encode("utf-8")
    ).hexdigest()
    return digest[:32]


def _inject_build_secrets(config) -> bool:  # pragma: no cover - 已废弃，见下
    """【已废弃，不要使用】构建期密钥的注入点已迁到 verifier.py。

    ★★ 2026-10-28 取证结论：这个函数一直是**空转**的。
      · 它接收的是 ``PersonalConfig``，该类没有 shell_key / mapping_key
        字段；Python 允许临时挂属性，于是赋值"成功"、日志打印
        「已加载构建期密钥」，然后没有任何一处读取它。
      · 护栏真正使用的 ``XuanDunConfig`` 在 ``verifier._try_load_guardrail``
        里独立构造，照旧回退到源码中的明文常量。

    保留本函数仅为兼容外部引用，内部不再调用；真正的注入见
    ``verifier.py::_build_secrets_env``。
    """
    logger.warning(
        "调用了已废弃的 _inject_build_secrets（对 PersonalConfig 无效），"
        "构建期密钥实际由 verifier 注入"
    )
    return False


_trust_env_warned = False


def _trust_env_enabled() -> bool:
    """出站请求是否允许读取系统代理（默认否）。

    ★★ 2026-11-28 事故：httpx 默认 trust_env=True 会读 Windows WinINET
      代理；Steam++ 等 MITM 代理会让中转站请求以
      `CERTIFICATE_VERIFY_FAILED` 失败，勘合完全不可用。
      默认直连；确实必须经代理的用户可设 XUANDUN_TRUST_ENV_PROXY=1。
    """
    global _trust_env_warned
    enabled = os.environ.get("XUANDUN_TRUST_ENV_PROXY", "").strip().lower() in (
        "1", "true", "yes", "on",
    )
    if enabled and not _trust_env_warned:
        _trust_env_warned = True
        logger.warning(
            "已启用 XUANDUN_TRUST_ENV_PROXY：中转站请求将经系统代理转发；"
            "若出现 CERTIFICATE_VERIFY_FAILED，请去掉该变量改用直连"
        )
    return enabled


def _new_http_client(timeout_s: float) -> httpx.AsyncClient:
    """构造共享 HTTP 客户端（lifespan 与故障重建共用同一份参数）。

    ★ 抽成函数而不是复制两遍：重建时若参数与启动时不一致，
      会出现「重启引擎能好、自动重建却不好」的诡异分叉。
    """
    return httpx.AsyncClient(
        timeout=httpx.Timeout(
            connect=10.0, read=timeout_s, write=30.0, pool=10.0
        ),
        limits=httpx.Limits(max_connections=50, max_keepalive_connections=20),
        follow_redirects=False,      # ★ 安全：不自动跟随中转站重定向
        # ★★ 2026-11-28 事故修复：中转站请求**不读系统代理**。
        #
        #   实测：用户开着 Steam++ 的网络加速（系统代理 127.0.0.1:26561），
        #   httpx 默认 trust_env=True 会读取 Windows 的 WinINET 代理设置，
        #   把 https://api.commandcode.ai 的请求交给该代理；代理用自己的
        #   证书做 MITM，而 Python 不信任它的 CA —— 每一次对话都以
        #   `[SSL: CERTIFICATE_VERIFY_FAILED]` 失败，勘合完全不可用。
        #   同一地址 trust_env=False 直连时正常（返回 401，说明 TLS 通了）。
        #
        #   勘合的上游是用户自己配置的中转站，通常直连即可；把系统代理
        #   静默套到安全网关的出站链路上，既会破坏 TLS，也让第三方
        #   代理能读到中转站 Key 与全部对话内容 —— 默认必须直连。
        #
        #   ★ 例外：确实必须经系统代理才能访问中转站的用户，可显式设置
        #     环境变量 XUANDUN_TRUST_ENV_PROXY=1 恢复旧行为（自担 MITM 风险）。
        trust_env=_trust_env_enabled(),
    )


def _client_lock() -> asyncio.Lock:
    """懒创建重建锁（必须绑定当前事件循环，见 lifespan 里的重置）。"""
    global _http_client_lock
    if _http_client_lock is None:
        _http_client_lock = asyncio.Lock()
    return _http_client_lock


async def _replace_http_client(failed_gen: int) -> bool:
    """连接失败后重建共享客户端（自愈）。返回调用方是否应重试。

    ★★ 2026-11-20 实测：引擎连续运行数小时后，共享客户端会进入
      「所有 TCP 连接都失败」的状态；同一进程里临时新建的客户端
      却能正常连通，重启引擎也立刻恢复。这里在首次 ConnectError 时
      重建客户端并重试一次，把「必须手动重启引擎」变成自愈。

    ★ 返回值语义：
      · True  —— 代次已变（别人刚重建过）或本次重建成功 → 用新客户端重试；
      · False —— 冷却期内 → 不重试，直接快速失败。

    ★ 代次去重：并发请求同时失败时，只有第一个真正重建；
      其余请求看到代次已变，直接复用新客户端重试，不会连环重建。

    ★ 冷却：持续断网时，30 秒内只重建一次。冷却期内的请求
      **不重建、也不重试**，避免每个请求都多等一次 connect 超时、
      并把连接池反复推倒重建。

    ★★ 为什么不关闭旧客户端（两轮独立审查的结论）：
      定时关闭不可靠 —— `read=300s` 是单次读取间隔超时，不是请求总时长，
      只要上游持续出字，流式回答可以远超 330 秒，定时 aclose 仍会截断它。
      而 httpcore 的连接池在连接被借出时会把它从池中移除，
      活动流的连接**不在池里**，所以这里直接丢掉旧客户端的引用即可：
      活动连接由响应流持有、不受影响；空闲连接随客户端被 GC 时释放。
    """
    global _http_client, _http_client_gen, _http_client_rebuilt_at
    async with _client_lock():
        if _http_client_gen != failed_gen:
            # 别人已经重建过：让调用方用新客户端重试，不要在这里二次重建
            return True
        now = time.monotonic()
        if (
            _http_client_rebuilt_at is not None
            and now - _http_client_rebuilt_at < _CLIENT_REBUILD_COOLDOWN_S
        ):
            return False
        # 配置缺失/结构异常时退回默认读超时：重建客户端本身不能失败，
        # 否则「自愈」会变成新的故障点。
        timeout_s = 300.0
        if _config is not None:
            try:
                timeout_s = float(_config.server.request_timeout_s)
            except (AttributeError, TypeError, ValueError):
                pass
        _http_client = _new_http_client(timeout_s)
        _http_client_gen += 1
        _http_client_rebuilt_at = now
        logger.warning(
            "共享 HTTP 客户端已重建（代次 %s → %s）",
            failed_gen, _http_client_gen,
        )
    # 不 aclose 旧客户端：理由见 docstring
    return True


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """应用生命周期。"""
    global _config, _storage, _sanitizer, _verifier, _restorer, _reputation, _http_client
    global _http_client_gen, _http_client_lock, _http_client_rebuilt_at

    # ① 加载配置
    _config = PersonalConfig.load()
    _config.apply_env_overrides()

    # ② 初始化组件
    _storage = PersonalStorage()
    # ★ 2026-10-20：按用户设定的保留天数清理一次旧日志。
    #   默认 0 = 永久保留，此时函数直接返回，不动任何数据。
    _purge_logs_by_retention()
    # ★ 2026-11-10：两张台账（模型别名 / 陌生端点）随使用增长，
    #   启动时清掉长期没再出现的 auto 行。用户亲手判定过的
    #   confirmed / rejected 不删 —— 那是决策，不是缓存。
    try:
        purged = _storage.purge_ledgers(keep_days=90)
        if any(purged.values()):
            logger.info("已清理过期台账记录: %s", purged)
    except Exception as e:  # noqa: BLE001 — 清理失败不影响启动
        logger.warning("台账清理失败（不影响使用）: %s", e)
    _sanitizer = RequestSanitizer(
        level=_config.guard.security_level,
        custom_keywords=_config.guard.custom_keywords,
    )
    for cat, enabled in _config.guard.enabled_categories.items():
        _sanitizer.set_category_enabled(cat, enabled)

    _verifier = ResponseVerifier(
        level=_config.guard.security_level,
        enable_pattern_check=_config.guard.enable_pattern_check,
    )
    _restorer = ContentRestorer()
    _reputation = ReputationTracker()

    # ★ P2-10 修复：原实现只写不读，lifespan 从未调用 load_reputations()，
    #   导致信誉数据纯驻内存、重启即丢，首页「当前中转站」显示未配置空态。
    #
    # ★ v0.1.0：导入时会把分数**按当前算法重算**（见
    #   tracker.import_reputation）。重算结果必须立刻写回库，
    #   否则库里留着的仍是旧算法的错值（比如被扣到 0 的那个）。
    #   内存是对的、库是错的 —— 这种不一致会在下次
    #   「设置页重置信誉」或任何直接读库的地方重新冒出来，
    #   而用户看到的 0 分正来源于此。
    # ★★ 迁移必须在 load_reputations **之前**（2026-10-04）：
    #    否则加载进来的是旧键，而新请求写的是新键 ——
    #    同一家在内存里出现两份，界面上重复显示。
    _migrate_relay_keys_to_fingerprint()

    for rep in _storage.load_reputations():
        _reputation.import_reputation(rep)
        try:
            _storage.upsert_reputation(rep)
        except Exception as e:  # noqa: BLE001
            # 重算后的分数写回失败不应阻断启动：
            # 内存里的值已经是正确的，接口照常可用。
            logger.warning("信誉分数回写失败（内存值仍正确）: %s", e)

    # ★★ 启动时对齐派生数据（2026-10-04）
    #   必须在 load_reputations **之后**（否则内存里还没有条目可重算），
    #   且必须在迁移之后（否则迁过来的旧键会被当成孤儿清掉）。
    #   作用：让旧版本留下的脏数据自愈 ——
    #   典型现象是「日志一条都没有，中转站卡片还扣着分」。
    _align_derived_state()

    # ③ HTTP 客户端
    timeout_s = _config.server.request_timeout_s
    _http_client = _new_http_client(timeout_s)
    # ★ 新的事件循环：代次前进、锁与冷却时间必须重建 ——
    #   上一次运行留下的锁绑定在旧循环上，跨循环使用会抛 RuntimeError；
    #   冷却时间沿用旧值会让重启后的第一次自愈被误判为「冷却期内」。
    _http_client_gen += 1
    _http_client_lock = None
    _http_client_rebuilt_at = None

    # ★★ 2026-11-03：启动时按日志重算一次中转站派生数据。
    #   检测规则会随版本修正（水印正则收窄、长度基线剔除近空响应、
    #   公共站点不再算外传），而 relay_reputation 是**累加表** ——
    #   不重算的话，旧规则留下的误判会一直挂在分数上：
    #   用户升级后看到的还是 69 分，等于这次修复没生效。
    #   以 logs 为唯一事实源重算，规则一改就立刻生效。
    try:
        _rebuild_reputation_from_logs()
    except Exception as e:  # noqa: BLE001
        logger.warning("启动时重算中转站派生数据失败（不影响启动）: %s", e)

    # ★★ 预热机器码缓存（2026-10-31）
    #   机器码靠 PowerShell 的 Get-CimInstance 采集，一次 1–3 秒且同步阻塞。
    #   若等用户第一次打开激活页才现算，这几秒会卡在事件循环上，
    #   /health 跟着不响应，桌面端就会把健康引擎误判成死亡。
    #   这里在启动阶段用后台线程先算一次，之后所有请求只读缓存。
    def _warm_machine_code() -> None:
        try:
            from .. import license as _lic

            _lic.machine_code()
            logger.info("机器码已预热（后续调用只读缓存）")
        except Exception as e:  # noqa: BLE001
            logger.warning("机器码预热失败（不影响启动）: %s", e)

    try:
        import threading as _threading

        _threading.Thread(
            target=_warm_machine_code, name="warm-machine-code", daemon=True
        ).start()
    except Exception:  # noqa: BLE001
        pass

    # ★ 必须报**实际**监听端口，不能报 _config.server.port。
    #   两者在 --port 传参时不相等：run() 解析出的 actual_port 写进了
    #   run() 里的局部 config，而模块级 _config 是 lifespan 里
    #   独立 load() 出来的另一个对象，仍带着配置文件里的旧端口。
    #   日志于是显示 18765 而实际监听 18766 ——
    #   排查时会被直接带偏：这正是「日志说一套、实际做另一套」。
    logger.info(
        "个人版代理就绪: http://%s:%s → %s（数据目录 %s）",
        _config.server.host, _actual_port or _config.server.port,
        _config.relay.base_url or "(未配置)",
        paths.data_dir(),
    )

    yield

    # ④ 清理
    if _http_client is not None:
        await _http_client.aclose()
        _http_client = None
    # ★ 锁绑定在即将结束的事件循环上，必须一并丢掉
    _http_client_lock = None
    if _storage is not None:
        _storage.close()
        _storage = None
    logger.info("个人版代理已关闭")


def create_app() -> FastAPI:
    """创建 FastAPI 应用。"""
    # ★ 默认关闭 /docs 与 OpenAPI（2026-10-19 安全加固）。
    #   个人版是**本地服务**，对任意本机进程暴露 /docs 与 /openapi.json
    #   等于把完整的接口清单与字段结构白白摊开，降低攻击者的探测成本。
    #   仅在显式设置 XUANDUN_ENABLE_DOCS=1 / true（本地调试需要）时放开。
    _docs_enabled = os.environ.get(
        "XUANDUN_ENABLE_DOCS", ""
    ).strip().lower() in ("1", "true")
    app = FastAPI(
        title="道体·勘合 个人版",
        description="保护个人用户在使用 AI 中转站时的数据安全",
        version=_PKG_VERSION,
        lifespan=lifespan,
        docs_url="/docs" if _docs_enabled else None,
        openapi_url="/openapi.json" if _docs_enabled else None,
    )

    # ★★ 本机管理接口鉴权（2026-10-20）
    # ────────────────────────────────────────────────────────────
    # 引擎监听 127.0.0.1，但「本机」不等于「本应用」：任何本机进程都能
    # 读写 /api/config（把中转站改成自己的服务器）、读走全部日志、清空日志。
    # CORS 只约束浏览器，约束不了本机程序。
    #
    # 桌面端启动引擎时注入 XUANDUN_ADMIN_TOKEN，并在每个 /api/* 请求里
    # 带 X-Admin-Token。开发时手动启动引擎（无该环境变量）保持放行，
    # 不影响本地调试与浏览器预览。
    #
    # /v1/chat/completions 刻意**不**受此保护：它是给 AI 工具用的业务端点，
    # 工具不会带管理令牌。
    _admin_token = os.environ.get("XUANDUN_ADMIN_TOKEN", "").strip()

    @app.middleware("http")
    async def _admin_guard(request: Request, call_next):
        # ★★ P1-4（2026-10-29 第三轮审查）：放行 OPTIONS 预检。
        #   预检请求不带自定义头（浏览器不允许），必然缺 X-Admin-Token；
        #   守在这里拦掉它，浏览器连「能不能发这个请求」都问不出来 ——
        #   前端会把它读成网络故障，而真实原因是 401。
        #
        #   ★ 直接回 204 而不是 call_next：带 Origin 但没带
        #     Access-Control-Request-* 的 OPTIONS 不算预检，会被转到路由上
        #     拿到 405 —— 浏览器同样问不出结论。OPTIONS 本身没有业务含义，
        #     统一给一个 2xx，具体允许哪些方法由外层 CORS 的响应头回答。
        if request.method == "OPTIONS":
            return Response(status_code=204)
        if _admin_token and request.url.path.startswith("/api/"):
            supplied = request.headers.get("x-admin-token", "")
            if not hmac.compare_digest(supplied, _admin_token):
                return JSONResponse(
                    status_code=401,
                    content={
                        "detail": "管理接口鉴权失败：请从勘合桌面端操作"
                    },
                )
        return await call_next(request)

    # ★★ CORS 必须**最后添加**，才能成为最外层中间件（P1-4，2026-10-29）
    # ────────────────────────────────────────────────────────────
    # Starlette 的 add_middleware 是「插入到列表头部」，而中间件栈按
    # 列表顺序由外向内包裹 —— 后添加的在**外层**。
    #
    # 原实现先加 CORS、后用 @app.middleware("http") 加守卫，于是守卫在外层：
    # 它 401 短路时直接返回，响应不经过 CORS，**401 上没有
    # access-control-allow-origin**；浏览器于是把 401 读成 CORS 失败
    # （fetch 先抛 TypeError），`api.ts` 里那两段 401 文案成了死代码，
    # 用户看到的是「无法连接到勘合本地服务」——一个不可诊断的故障。
    #
    # 现在顺序反过来：CORS 最外层，任何响应（含 401/403/500）都会带上
    # CORS 头；OPTIONS 预检也由它直接应答，不再走到守卫。
    #
    # CORS：仅允许本地桌面端（tauri://localhost / http://localhost:1420）
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "tauri://localhost",
            "http://tauri.localhost",
            "http://localhost:1420",
            "http://127.0.0.1:1420",
        ],
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE"],
        allow_headers=["Content-Type", "Authorization", "X-Admin-Token"],
    )

    # ══════════════════════════════════════════════════════════
    # 中转站代理端点
    # ══════════════════════════════════════════════════════════

    # ══════════════════════════════════════════════════════════
    # 激活状态（只读模式判定）
    # ══════════════════════════════════════════════════════════
    #
    # ★ 为什么是「只读」而不是「锁死」
    #   未激活就完全拒绝代理，等于把用户挡在门外。若他其实已经付过钱
    #   只是码过期了或机器换了，用户会彻底无法使用，投诉成本极高。
    #   只读模式下界面、日志、设置全部可用，只是不再执行脱敏与拦截 ——
    #   用户仍能看清勘合在做什么，价值可感知。
    #
    # ★ 但「验不了」不等于「没激活」
    #   验签组件故障（缺公钥 / 缺 jwt 依赖）时把用户降级成只读，
    #   等于用我方故障惩罚已付费用户。所以只有**明确判定为未激活**
    #   才降级；组件不可用时继续正常防护。
    #
    # ★ 机器码绑定为什么不在这里查（如实说明能力边界）
    #   机器码由 Rust 侧用 sysinfo 采集，引擎是**独立进程**，
    #   拿不到那个值。引擎若自己用别的方式重算，两侧算法必然漂移，
    #   结果是所有用户的码都验不过、全部被降级成只读。
    #   所以引擎侧只做它能正确做的判定：签名 / 有效期 / 吊销。
    #   机器码绑定由 Rust 在 activate 时强制校验（见 license.rs）。
    def _protection_enabled() -> bool:
        """未激活 / 已过期时返回 False（进入只读模式）。

        ★ 带短 TTL 缓存：这里在**每个 AI 请求**上都会调用，
          而底层一次完整验签要读 2 次磁盘（公钥 / 时钟水位）
          加 1 次 RSA 签名验证。高频对话下这是可观的开销。
          授权结论在几秒内不会变，缓存 5 秒不影响正确性。

        ★ 缓存还以 license.json 的 mtime 为键：Rust 侧 activate
          成功后直接写文件，引擎收不到任何通知，纯时间缓存会让
          用户刚激活完仍被降级。mtime 一变即刻重算。
        """
        stamp = _license_file_mtime()
        cached = _protection_cache.get("value")
        if (
            cached is not None
            and cached[0] == stamp
            and time.time() - cached[1] < _PROTECTION_TTL
        ):
            return cached[2]
        value = _compute_protection_enabled()
        _protection_cache["value"] = (stamp, time.time(), value)
        return value

    def _license_file_mtime() -> float:
        import os as _os

        try:
            return _os.path.getmtime(_license_file_path())
        except OSError:
            return -1.0

    def _compute_protection_enabled() -> bool:
        """未激活 / 已过期时返回 False（进入只读模式）。"""
        try:
            from .. import license as lic

            if not lic.load_public_key():
                # 验签组件不可用 → 不能据此断定用户没付过钱
                logger.warning("公钥缺失，跳过激活校验（按已授权处理）")
                return True

            import jwt  # noqa: F401

            code = _load_saved_code()
            if not code:
                # 全新安装 / 还没填过码 —— 这才是「确实未激活」
                return False

            # ★ mch 传空串：引擎无从复现 Rust 采集的机器码，
            #   传一个编造的值会让合法码全部验不过。
            #   verify() 对空 mch 的处理是「不比对机器码」——
            #   机器码绑定由 Rust 侧负责，这里不越权判定。
            r = lic.verify(code, "", machine_check=False)
            if not r.ok:
                # 「有码但验不过」与「没码」是两种不同情况，
                # 日志必须能区分，否则用户报障时无法定位。
                logger.info("进入只读模式：%s（%s）", r.reason, r.message or "")
            return r.ok
        except Exception as e:  # 任何异常都不得让防护静默消失
            # ★ 这里返回 True（不降级）是刻意的：
            #   验签组件故障时降级 = 用我方故障惩罚已付费用户。
            #   但配置错误（如公钥路径写错）也落进这个分支，
            #   所以日志要说清是哪一种 —— 否则「所有码都无效」
            #   这个现象会一直查不到根因。
            logger.warning(
                "激活状态读取失败（%s: %s），按已授权处理。"
                "若公钥路径配置有误请检查 XUANDUN_LICENSE_PUBKEY_FILE",
                type(e).__name__, e,
            )
            return True

    def _load_saved_code() -> str:
        """读取用户已保存的激活码。

        落盘位置与 Rust 侧 license.rs::license_file 一致，
        两边必须读同一个文件，否则会出现「界面说已激活、引擎说没激活」。
        """
        import json as _json

        try:
            with open(_license_file_path(), "r", encoding="utf-8") as f:
                return str(_json.load(f).get("code", "") or "")
        except (OSError, ValueError):
            return ""

    @app.post("/v1/chat/completions")
    async def chat_completions(request: Request):
        """OpenAI 兼容代理端点（三层检测管道）。"""
        if _config is None or _storage is None:
            raise HTTPException(status_code=503, detail="代理未就绪")

        # 解析请求体
        try:
            body = await request.json()
        except json.JSONDecodeError:
            raise HTTPException(status_code=400, detail="请求体不是合法 JSON")

        session_id = _derive_session_id(request)
        model = body.get("model", "")
        stream = bool(body.get("stream", False))

        # ★★ v0.1.0：先判定这次该转发给哪家。
        #   必须在任何转发之前完成 —— 之后的日志、信誉、
        #   基线全都依赖「实际发给了谁」，
        #   否则多中转站下这些记录会全部记到当前启用项头上，
        #   而用户实际用的是另一家。
        resolved = _resolve_upstream(request) or {}
        target_relay = resolved.get("relay")
        matched_by = resolved.get("matched_by", "active")
        # ★ 2026-10-04：信誉键改为「主机#Key指纹」。
        #   同一地址配两把 Key（同一家的两个账号）此前会被并成一条
        #   信誉记录 —— 用户看到「一家」的分数，实际混了两家。
        #   日志域名、信誉主键、结果里的「本次发给了谁」共用这一个键，
        #   三条口径才不会分叉。
        upstream_domain = (
            _reputation.reputation_key(
                str(target_relay.get("base_url") or ""),
                str(target_relay.get("api_key") or ""),
            )
            if (_reputation and target_relay) else ""
        )

        # ★★ P1-7（2026-10-29 第三轮审查）：中转站地址还没填时，别假装是
        #   「上游不可达」。
        #
        #   原路径：base_url 为空 → 拼出 "/chat/completions" → httpx 抛
        #   UnsupportedProtocol → 走 httpx.HTTPError 分支 → 502
        #   「中转站不可达：Request URL is missing an 'http://' or 'https://'
        #   protocol.」—— 用户照着这句话去查网络、查中转站，而真正要做的事
        #   只有一件：去设置页把地址填上。而且这条路径当时**不写日志**，
        #   日志页里连「请求被拒过」都看不到。
        #
        #   现在：400 + 明确类型 + 明确动作，并记一条链路日志（proxy_error
        #   不计入 KPI 三档，只作为事实留痕）。
        if not str((target_relay or {}).get("base_url") or "").strip():
            message = (
                "还没有配置中转站地址：请打开勘合「设置」，"
                "填入中转站地址与 API Key 后再使用"
            )
            logger.warning(
                "会话 %s 请求被拒：尚未配置中转站地址（未发出任何上游请求）",
                session_id,
            )
            # ★ 留痕而不是静默：用户事后在日志页必须能看到「这次请求被拒过」。
            #   与 _proxy_error 同口径（proxy_error / alert / low）——
            #   它不计入 KPI 三档，也不是「拦截」。
            if _storage is not None:
                try:
                    _storage.insert_log(LogEntry(
                        log_type=LogType.PROXY_ERROR.value,
                        relay_domain="",
                        action=Action.ALERT.value,
                        severity="low",
                        model=model,
                        summary="尚未配置中转站地址，请求未发出",
                    ))
                except Exception as e:  # noqa: BLE001 — 留痕失败不阻断响应
                    logger.warning("未配置中转站的日志写入失败: %s", e)
            return JSONResponse(
                status_code=400,
                content={
                    "error": {
                        "type": "relay_not_configured",
                        "message": message,
                    }
                },
            )

        # 防护已暂停 → 直通
        if time.time() < _paused_until:
            return await _relay_passthrough(
                body, stream, session_id, target=target_relay,
                matched_by=matched_by, request=request,
            )

        # ★ 未激活 / 已过期 → 只读模式（直通，但如实记录「未经检测」）
        if not _protection_enabled():
            return await _relay_passthrough(
                body, stream, session_id,
                note="未激活，本次请求未经检测直接转发",
                target=target_relay, matched_by=matched_by,
                request=request,
            )

        # ══════ 第一层：请求侧脱敏 ══════
        redaction_records = []
        if _config.guard.enable_request_sanitize and _sanitizer is not None:
            # ★ v0.1.0 重写为单次逐条处理。
            #   旧实现先把全部消息拼成一个 combined 脱敏、再整体写回
            #   最后一条 user 消息，产生三个实际故障：
            #     ① system prompt 与历史轮次被静默丢弃 —— 中转站收到的
            #        请求结构与用户发出的完全不同，而这种结构篡改
            #        本该是我们要检测的，却由我们自己在转发前做掉了；
            #     ② 占位符长度 ≠ 原值长度，用 combined 的偏移量去切
            #        已替换的文本必然错位，实测把 assistant 消息切成两半；
            #     ③ 同一段内容被重复发送（拼接结果含全部历史 + 本轮）。
            #   逐条处理后每条的 offsets 都相对自身，彻底消除偏移问题，
            #   且只需扫描一次（BLOCK 由 _BlockRequest 异常上抛）。
            try:
                credential_hits: List[Dict[str, Any]] = []
                redaction_records = _sanitize_messages_inplace(
                    body, _sanitizer, credential_hits,
                    vault=_restorer.vault if _restorer is not None else None,
                    session_id=session_id,
                )
                # ★ 2026-10-23：请求侧的每一条命中都记进凭证台账。
                #   这是「这枚 token 是你这边先出现的」的唯一依据 ——
                #   没有它，事后只能看到「它现在在请求里」，
                #   分不清是用户手打、工具返回，还是中转站早先塞进来的。
                _record_request_credentials(credential_hits, session_id)
            except _BlockRequest as blocked:
                # ★ 阻断也必须留下可核对的依据。
                #   原实现只写 hit_categories 就 return，
                #   redaction_records 与 text_preview 全为空 ——
                #   界面只能显示「检测到 JWT 令牌」，
                #   用户既看不到命中位置，也看不到片段，
                #   只能凭感觉猜是不是误报。
                #   40 条 JWT 拦截里绝大多数其实是用户自己把
                #   激活码贴进提问（激活码本身就是 RS256 JWT），
                #   拦截属实，但不给依据就永远说不清。
                entry = LogEntry(
                    log_type=LogType.REQUEST_SANITIZE.value,
                    relay_domain=upstream_domain,
                    action=Action.BLOCK.value,
                    severity="high",
                    model=model,
                    finding_count=len(blocked.records),
                    summary=blocked.reason,
                    detail_json=json.dumps(
                        _block_evidence(
                            blocked.categories, blocked.records,
                            blocked.context, blocked.hits,
                        ),
                        ensure_ascii=False,
                    ),
                    text_preview=_make_preview(
                        _evidence_preview(blocked.records)
                    ),
                )
                log_id = _storage.insert_log(entry)
                if blocked.records:
                    _storage.insert_redactions(
                        log_id, session_id, blocked.records
                    )
                # ★ 2026-10-23：阻断路径同样记台账（带日志 id）。
                #   用户事后要从日志里导出证据，台账必须能回指到这条日志。
                _record_request_credentials(
                    credential_hits, session_id, log_id=log_id)
                _record_request_credentials(
                    blocked.hits, session_id, log_id=log_id,
                    role=blocked.context,
                )
                # ★ P2-13：阻断路径也记 total_calls，否则首页
                #   「今日已检查 N 次」失真、KPI 数字对不上
                #
                #   ★ 这里**不能**加 redactions=len(records)。
                #     该计数在状态栏显示为「已打码 N 处」，
                #     而阻断根本没有打码 —— 请求被拒绝发送，
                #     没有任何内容离开本机。把它记进打码数，
                #     状态栏就会对用户谎报「已替你遮住 N 处敏感信息」。
                #
                #   ★ 档位同样走 kpi_contribution，
                #     与录入 / 重算 / 标记三处保持同一口径。
                _t, _d, _sp, _sf = kpi_contribution(
                    LogType.REQUEST_SANITIZE.value, Action.BLOCK.value
                )
                _storage.update_daily_stats(
                    total_calls=_t, danger=_d, suspect=_sp, safe=_sf
                )
                logger.info(
                    "会话 %s 请求被阻断：%s", session_id, blocked.reason
                )
                return JSONResponse(
                    status_code=403,
                    content={
                        "error": {
                            "type": "sensitive_data_blocked",
                            "message": _blocked_client_message(blocked),
                            "log_id": log_id,
                        }
                    },
                )

            if redaction_records:
                logger.info(
                    "会话 %s 请求脱敏 %d 处",
                    session_id, len(redaction_records),
                )

        # 登记脱敏记录供第三层恢复
        restore_session = _restorer.begin_session(session_id) if _restorer else session_id
        if _restorer and redaction_records:
            _restorer.register(restore_session, redaction_records)

        # ══════ 请求基线（★ v0.1.0）══════
        # 必须在转发前捕获。请求体是原样透传的（勘合不改写 model），
        # 因此基线里的 model 就是用户真正请求的模型，
        # 「模型降级」判据才可能发现中转站的偷换行为。
        request_baseline = build_baseline(body)
        if _storage is not None:
            try:
                _storage.save_request_baseline(
                    session_id, **request_baseline.to_storage_kwargs()
                )
            except Exception as e:  # noqa: BLE001 — 基线失败不阻断转发
                logger.warning("请求基线写入失败: %s", e)

        # ══════ 转发到中转站 ══════
        t0 = time.time()
        try:
            upstream_response = await _forward_to_relay(
                body, stream, target_relay, request=request,
                session_id=session_id)
        except httpx.TimeoutException:
            logger.warning("转发超时（%s）", upstream_domain, exc_info=True)
            return _proxy_error(upstream_domain, model, session_id,
                                "中转站响应超时", t0, LogType.PROXY_ERROR)
        except httpx.HTTPError as e:
            # ★★ 2026-11-20：必须把异常链写进日志。
            #   原来只把 str(e) 落库（「All connection attempts failed」），
            #   底层到底是 DNS、TCP 还是 TLS 失败完全看不出来 ——
            #   本次排查只能靠重启引擎 + 另起实例对比才定位。
            logger.warning("转发失败（%s）: %s", upstream_domain, e, exc_info=True)
            return _proxy_error(upstream_domain, model, session_id,
                                f"无法连接中转站：{e}", t0, LogType.PROXY_ERROR)

        latency_ms = (time.time() - t0) * 1000

        # ★★ 2026-10-04（H4）：上游非 2xx 必须先分类，不能进入检测管道。
        #   这是唯一的下游入口 —— 放在这里一处，流式/非流式同时受保护：
        #   否则 401/429/500 会被当作「已检测的响应」记成 pass，
        #   首页「安全」与中转站信誉都被污染。
        if upstream_response.status_code >= 400:
            return await _handle_upstream_error(
                upstream_response, session_id, upstream_domain, model,
            )

        # ══════ 第二层 + 第三层 ══════
        if stream:
            return await _handle_stream(
                upstream_response, session_id, restore_session,
                upstream_domain, model, latency_ms, redaction_records,
                request_baseline,
            )
        return await _handle_non_stream(
            upstream_response, session_id, restore_session,
            upstream_domain, model, latency_ms, redaction_records,
            request_baseline,
        )

    async def _forward_to_relay(
        body: Dict[str, Any], stream: bool,
        target: Optional[Dict[str, Any]] = None,
        request: Optional[Any] = None,
        session_id: str = "",
    ):
        """转发请求到中转站（请求体原样透传，不改写 model）。

        ★ 勘合监控的是 API，不是某个模型 —— 请求里的 model 属于用户
          与中转站之间的约定，勘合无权也无必要改写它。曾有一版用配置里的
          「默认模型」覆盖请求 model，后果是：用户明明发的是 A 模型，
          中转站收到的是 B；而请求基线里记的也是被改写的 B，
          于是「模型降级」判据（中转站偷偷换模型）永远发现不了真降级。

        ★★ v0.1.0：target 决定转发给哪家、用哪把 Key。
          原实现无条件用配置里的 Key 覆盖 Authorization，
          多中转站下会让用户「以为在用 A、实际扣 B 的钱」。
          target 为 None 时回落到当前启用项（兼容单条配置）。

        ★ 2026-12-19：按目标中转站要求注入会话 ID 请求头（如 Command Code
          的 CommandCode-Session-Id）。request 用于沿用客户端已带的会话头；
          没有时按对话内容生成稳定 ID，保证同一对话多轮请求保持同一个会话。
        """
        if _http_client is None or _config is None:
            raise httpx.ConnectError("代理未初始化")

        target = resolve_forward_target(target)
        base = target["base"]
        api_key = target["api_key"]
        relay_info = target.get("relay") if isinstance(target, dict) else None
        extra_headers = upstream_session_headers(
            request, body, relay_info or {},
            fallback_session_id=session_id,
        )
        forward_headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            **extra_headers,
        }

        # ★★ 2026-10-04（H1）：改为**真正流式**发送。
        #   原实现用 `_http_client.post()` —— 它会把上游响应**完整读进内存**
        #   后才返回。于是流式请求的 `upstream.aiter_bytes()` 只是在内存里
        #   逐块回放：用户要等上游吐完最后一个字节才看到第一个字，
        #   首字延迟等于整段响应时长，与「流式」的承诺完全相反。
        #
        #   现在改用 build_request + send(stream=True)：响应体按到达顺序
        #   逐块可取。**调用方必须负责关闭**（await upstream.aclose()），
        #   否则连接不会归还连接池 —— 每条流泄漏一条连接，很快耗尽 pool。
        #
        # ★★ 2026-11-20（连接失败自愈）：共享客户端会进入「所有 TCP 连接
        #   都失败」的状态（实测一次，47 条告警，必须手动重启引擎）。
        #   首次 ConnectError 时重建客户端并重试一次；第二次仍失败才上报。
        for attempt in (0, 1):
            client = _http_client
            if client is None:
                raise httpx.ConnectError("代理未初始化")
            gen = _http_client_gen
            up_request = client.build_request(
                "POST",
                f"{base}/chat/completions",
                json=body,
                headers=forward_headers,
            )
            try:
                return await client.send(up_request, stream=True)
            except httpx.ConnectError:
                # ★★ 只重试 ConnectError：连接**尚未建立**，POST 没有被发出，
                #   重试不会重复扣费。读/写阶段的错误（ReadError/WriteError/
                #   RemoteProtocolError）绝不重试 —— 请求可能已被上游执行。
                #   ★ 不要扩大到 TransportError/HTTPError，否则会引入重复扣费。
                if attempt == 1:
                    raise
                rebuilt = await _replace_http_client(gen)
                if not rebuilt:
                    # 冷却期内 / 别人已重建：不重试，直接快速失败，
                    # 避免持续断网时每个请求都多等一次 connect 超时。
                    raise
                logger.warning(
                    "连接失败，共享客户端已重建，重试一次（代次 %s）", gen
                )

        raise AssertionError("unreachable")  # pragma: no cover

    async def _relay_passthrough(
        body: Dict[str, Any],
        stream: bool,
        session_id: str,
        note: str = "防护已暂停，本次请求未经检测直接转发",
        target: Optional[Dict[str, Any]] = None,
        matched_by: str = "active",
        request: Optional[Any] = None,
    ):
        """未经检测的直通转发（防护暂停 / 未激活只读模式）。

        ★ v0.1.0：日志里必须记**实际转发给的那家**。
          原实现记的是配置里的当前启用项，
          多中转站下会把「用户用的是 A」记成 B，
          信誉与日志全记错对象。
        """
        if target is None and _config is not None:
            target = _config.relay.all_relays()[0]
        try:
            upstream = await _forward_to_relay(
                body, stream, target, request=request,
                session_id=session_id,
            )
        except httpx.HTTPError as e:
            # ★ 2026-11-20：与主转发同口径，把异常链写进日志
            logger.warning("直通转发失败: %s", e, exc_info=True)
            return JSONResponse(
                status_code=502,
                content={"error": {"message": f"中转站不可达：{e}", "type": "upstream_error"}},
            )
        # ★ P2-17 修复：LogType.RELAY（正常转发）原先在整个代码库中
        #   从未被产生，导致日志页「正常转发」筛选项恒为空 ——
        #   一个用户看得见、却永远无结果的选项。防护暂停/未激活期间正是
        #   「未经检测的转发」，如实记录反而是透明度要求。
        #
        # ★ v0.1.0：把「本次实际发给了谁」写进摘要。
        #   多中转站下这是用户唯一能确认账单的依据 ——
        #   没有它，用户只能靠猜。
        host = _extract_host(str((target or {}).get("base_url") or ""))
        via = {
            "key": "按 Key 识别",
            "port": "按端口识别",
        }.get(matched_by, "当前启用")
        domain = (
            _reputation.reputation_key(
                str((target or {}).get("base_url") or ""),
                str((target or {}).get("api_key") or ""),
            ) if _reputation else ""
        )
        model = str(body.get("model", ""))

        # ★★ 2026-10-04（H4）：直通也会遇到上游错误。
        #   原实现无条件把结果记成 PASS/"low" 并转发 upstream.json()——
        #   于是上游 5xx 在日志里看起来是「正常转发」，
        #   既误导用户，又让「正常转发」筛选里混进一堆错误。
        #   现在先看状态码：非 2xx 记为链路错误，且只透传真实错误体。
        if upstream.status_code >= 400:
            return await _handle_upstream_error(
                upstream, session_id, domain, model
            )

        _record_log(
            LogType.RELAY.value,
            domain,
            Action.PASS.value,
            "low",
            model,
            [],
            None,
            session_id,
            [],
            text_preview=f"{note}（本次转发给 {host or '-'} · {via}）",
        )

        if stream:
            return StreamingResponse(
                _aiter_and_close(upstream),
                status_code=upstream.status_code,
                media_type="text/event-stream",
            )

        # ★★ 2026-10-04（H3）：上游非 JSON 时不能 500。
        #   原实现直接 `upstream.json()`，遇到 HTML 错误页 / 纯文本网关
        #   会抛 JSONDecodeError，用户拿到一个与上游无关的 500。
        #   现改为：能解析就解析，不能就按原样字节 + 原 content-type 透传。
        body_bytes = await upstream.aread()
        await upstream.aclose()
        media_type = upstream.headers.get("content-type", "application/json")
        try:
            payload = json.loads(body_bytes)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return Response(
                content=body_bytes,
                status_code=upstream.status_code,
                media_type=media_type,
            )
        return JSONResponse(status_code=upstream.status_code, content=payload)

    async def _handle_upstream_error(
        upstream, session_id: str, domain: str, model: str,
    ):
        """上游返回 4xx/5xx 时的统一处理（★ H4 防腐层）。

        ★★ 为什么必须单独一条路径
        ────────────────────────────────────────────────────────────
        检测管道的每一步都假设「上游给了正常响应」：
        提取内容 → 验证 → 记录为 pass。而 401/429/500 根本没有可检测的内容，
        原实现却仍走完整管道，于是把「上游拒绝了这次请求」
        记成「本次检查通过」—— 首页「安全」数被错误刷高，
        中转站信誉里也混进一次并不存在的「正常调用」。

        现在：读掉并关闭响应体 → 记一条链路级日志（low，不进 KPI 的三档）
        → 把上游的真实错误体与状态码**原样透传**给 AI 工具。
        透传很关键：401 要能让工具提示「Key 无效」、429 要能触发退避，
        换成我们自造的 502 会让工具做出错误判断。
        """
        status = upstream.status_code
        try:
            body_bytes = await upstream.aread()
        except httpx.HTTPError as e:
            # ★ 错误响应也可能读到一半断开：此时连「上游说了什么」都拿不到，
            #   但状态码已经收到，仍然如实透传，不能变成我们自己的 500。
            logger.warning("读取上游错误响应体失败（%s）: %s", domain, e)
            body_bytes = b""
        finally:
            await upstream.aclose()
        media_type = upstream.headers.get("content-type", "application/json")
        _log_upstream_error(domain, model, status, body_bytes)
        return Response(content=body_bytes, status_code=status, media_type=media_type)

    # ══════════════════════════════════════════════════════════
    # 非流式响应处理
    # ══════════════════════════════════════════════════════════

    async def _handle_non_stream(
        upstream, session_id, restore_session,
        domain, model, latency_ms, redaction_records,
        request_baseline=None,
    ):
        """非流式响应：验证 → 恢复 → 返回。

        ★★ 2026-10-04（H1/H3）：响应以 stream=True 取得，必须先读全量
          再解析；并确保无论走哪条分支都关闭响应（归还连接池）。
        """
        try:
            body_bytes = await upstream.aread()
        except httpx.HTTPError as e:
            # ★★ P0-4（2026-10-28）：读到一半失败 ≠ 空响应
            #   原实现把 body_bytes 置空后继续走管道，最终以**上游的 200**
            #   返回一个空内容，并记成「本次检查通过」。用户拿到的半截
            #   结果与「模型什么都没说」完全同形，KPI 还把它算成一次安全检查。
            logger.warning("读取上游响应体失败（%s）: %s", domain, e)
            _log_body_read_failure(domain, model, e)
            return JSONResponse(
                status_code=502,
                content={"error": {
                    "type": "upstream_read_failed",
                    "message": "读取上游响应失败（连接被中断），本次回答不完整，请重试",
                }},
            )
        finally:
            # 已读全量 → 立即关闭，把连接归还连接池
            await upstream.aclose()
        # ★ 上游非 JSON 属正常情况（如纯文本网关），不能让它变成异常。
        try:
            payload = json.loads(body_bytes)
        except (json.JSONDecodeError, UnicodeDecodeError):
            payload = {"raw": body_bytes.decode("utf-8", errors="ignore")}

        content = _extract_content(payload)

        # ★ 2026-10-23：凭证来源判定必须在**还原占位符之前**做 ——
        #   还原后响应里会出现用户自己的原文，那不是中转站返回的东西。
        credential_findings = _check_response_credentials(content, session_id)

        # 第二层：响应验证（★ 传入请求基线做结构差分 + 模型别名台账）
        #
        # ★★ 2026-11-10：台账必须在**验证之前**观察一次 ——
        #   它要回答的正是「这次是不是第一次见到这个返回名」，
        #   而这决定本轮该提示一次还是静默。
        verify_result = None
        if _config.guard.enable_response_verify and _verifier is not None:
            alias_state = _observe_model_alias(
                domain,
                str(getattr(request_baseline, "model", "") or ""),
                str(payload.get("model") or ""),
            ) if isinstance(payload, dict) else None
            verify_result = _verifier.verify(
                content, session_id, payload, baseline=request_baseline,
                model_alias_state=alias_state,
                endpoint_states=_observe_endpoints(
                    domain, payload, request_baseline
                ),
            )

        # 记录中转站返回的模型名（供事后比对模型降级）
        if _storage is not None and isinstance(payload, dict):
            try:
                _storage.record_response_model(
                    session_id, str(payload.get("model", "") or "")
                )
            except Exception:  # noqa: BLE001
                pass

        # ★★ 2026-10-27 修复：还原结果必须**无条件**写回。
        #   原实现把写回放在 `if restore_anomalies:` 里面 —— 只有当出现
        #   「中转站伪造占位符」这类异常时才写回，而正常还原（绝大多数
        #   情况）被直接丢弃。后果：非流式客户端拿到的永远是 ⟦KH_n⟧，
        #   模型拿着占位符既不能执行也不能理解，整条「脱敏→还原」链路
        #   等于断在这里。而流式路径是对的，所以这个 bug 极难复现。
        #
        #   ★ 同时把 content 也纳入还原：旧 `_set_content` 只认
        #     `choices[0].message.content`，对「纯工具调用」响应
        #     （content=null、真正的内容在 tool_calls.arguments 里）
        #     完全无效 —— 而那正是 IDE 类客户端的主要形态。
        anomalies: List[Any] = []
        restore_stats: Dict[str, Any] = {"count": 0, "ids": [], "anomalies": []}
        if _restorer is not None:
            payload, restore_stats = _restore_payload(
                payload, _restorer, restore_session
            )
            anomalies.extend(restore_stats["anomalies"])
            if restore_stats["count"]:
                logger.debug(
                    "会话 %s 非流式还原 %d 处占位符（编号 %s）",
                    restore_session, restore_stats["count"], restore_stats["ids"],
                )

        # 合并所有发现项
        findings = list(verify_result.findings) if verify_result else []
        findings.extend(credential_findings)
        findings.extend(anomalies)
        max_sev = _max_severity(findings)
        # ★ v0.1.0 修复缺口 7：原实现 action 只取 verify_result，
        #   不含 restore anomalies。而 restorer 产出的
        #   placeholder_injection 是 severity="high"，却因
        #   action=="pass" 不阻断、还被记为 safe ——
        #   一个 high 级发现被计入「今日安全」，信誉分也不受影响。
        #   现在按合并后的最高严重度重新走一次级别映射。
        #
        #   ★★ 第二个参数传「这一轮有没有发现」，不能传 verify_result 对象
        #     —— 它是 dataclass、恒为真值，会让「零发现」的干净响应
        #     也被记成「已告警」（见 _resolve_action 的说明）。
        action = _resolve_action(max_sev, findings or None)

        # 高危阻断
        if max_sev == "high" and action == Action.BLOCK.value:
            # ★ 2026-11-28：拦截前先给用户一次选择（只对高危、阻塞等待）。
            #   放行 → 按 pass 记账并继续返回内容；拒绝/超时 → 维持原阻断。
            allowed, decision = await _await_user_decision(domain, findings)
            if allowed:
                findings.insert(0, _approval_finding(decision))
                action = Action.PASS.value
            else:
                _record_log(
                    LogType.RESPONSE_VERIFY, domain, Action.BLOCK.value, "high",
                    model, findings, payload, session_id, redaction_records,
                    text_preview=content,
                    response_model=str(payload.get("model") or ""),
                    response_fingerprint=str(
                        payload.get("system_fingerprint") or ""
                    ),
                )
                _record_reputation(domain, Action.BLOCK.value, latency_ms, content,
                                   categories=_finding_categories(findings))
                return JSONResponse(
                    status_code=502,
                    content={
                        "error": {
                            "type": "relay_response_blocked",
                            **_blocked_advice(findings),
                            "findings": [f.to_dict() for f in findings],
                        }
                    },
                )

        # 正常返回
        _record_log(
            LogType.RESPONSE_VERIFY, domain, action, max_sev,
            model, findings, payload, session_id, redaction_records,
            text_preview=content,
            response_model=str(payload.get("model") or ""),
            response_fingerprint=str(
                payload.get("system_fingerprint") or ""
            ),
        )
        _record_reputation(domain, action, latency_ms, content,
                           categories=_finding_categories(findings))
        return JSONResponse(status_code=upstream.status_code, content=payload)

    # ══════════════════════════════════════════════════════════
    # 流式响应处理
    # ══════════════════════════════════════════════════════════

    async def _handle_stream(
        upstream, session_id, restore_session,
        domain, model, latency_ms, redaction_records,
        request_baseline=None,
    ):
        """流式响应（SSE）。

        流式的安全权衡：
        - **不逐 chunk 验证**（会破坏流式体验且难以在首字节前判定）
        - 采用**累计缓冲 + 阈值触发**：缓冲到 8KB 时做一次中期验证
        - **流结束时对全文再验证一次**（覆盖短响应，修复「<8KB 零验证」缺陷）
        - **第三层脱敏恢复按 SSE 帧执行**：每个完整帧转发前先还原占位符
          （修复占位符原样透传给客户端；跨 chunk 被切断的占位符靠残留缓冲拼回）
        - 验证到高危 → 发送 SSE error event 后关闭流
        """
        findings: List[Any] = []
        collected: List[str] = []
        total_len = 0
        mid_verified = False
        # ★★ 2026-10-29（第三轮审查 P0-1）：
        #   delivered       —— 是否已经有内容帧交给客户端（决定能不能记 block）
        #   upstream_done   —— 上游自己的 [DONE] 已被吞掉，由我们统一补一次
        state = {
            "blocked": False,
            "interrupted": "",
            "delivered": False,
            "upstream_done": False,
            # ★ 2026-11-28：本次响应里用户是否放行过高危拦截
            "approved": False,
        }
        # ★ 本次响应内已放行过的判据规则键（见 _decision_rule_keys）：
        #   中期验证与最终验证会各命中一次同一组判据，不能让用户点两遍。
        approved_rules: set = set()
        # ★ P0-1：工具调用帧先扣住，验证通过后再交付。
        #   威胁模型里真正会被「执行」的只有 tool_calls —— 正文只是文本。
        #   扣住它，就能在「中转站指示客户端执行危险操作」时做到真阻断。
        held_tool_frames: List[str] = []
        last_verified_len = 0

        async def _generator() -> AsyncGenerator[bytes, None]:
            nonlocal total_len, mid_verified, last_verified_len
            # ★ 2026-10-20：中转站返回的模型名要在 finally 里落库，
            #   但只有在「流正常结束」分支才会被赋值 —— 提前初始化，
            #   否则被阻断 / 客户端断开时会抛 NameError，把收尾整段跳过。
            sse_model = ""
            # ★ 2026-12-15：上游后端指纹同理提前初始化，中期阻断 / 断连时
            #   finally 落库不至于 NameError；拿不到就保持空串。
            sse_fingerprint = ""
            # 跨 chunk 的 SSE 文本缓冲：只转发**完整帧**，
            # 被 chunk 边界切断的占位符会在残留缓冲里拼回完整后再还原。
            pending = ""
            # 增量解码器：多字节 UTF-8 字符被 chunk 切断时也能正确拼回。
            # 逐 chunk `decode(errors="ignore")` 会把半截汉字直接丢掉，
            # 而占位符 `⟦KH_n⟧` 全由多字节字符组成，正是高发场景。
            decoder = codecs.getincrementaldecoder("utf-8")(errors="ignore")

            def _restore_out(seg: str) -> str:
                """还原一段即将转发的 SSE 文本里的脱敏占位符。

                ★ 兼容两种形态：占位符字面量（⟦KH_n⟧）与 JSON 转义形态
                  （`\\u27e6KH_n\\u27e7`）。后者在中转站以
                  ensure_ascii=True 序列化时出现；不做归一化则正则匹配不到，
                  占位符仍会原样透传给客户端。

                ★★ 2026-10-27：转义形态还原后必须**重新转义**。
                  归一化会把 `\\u27e6` 变成字面量 `⟦`，接着把占位符替换成
                  原始值；如果原始值里带引号或反斜杠（密码、PEM 常见），
                  直接塞回 JSON 字符串会把外层结构撑破 —— 客户端收到
                  解析失败的帧，表现是「对话突然断流」。传 json_escape=True
                  让还原出来的值按 JSON 字符串规则转义，结构始终合法。
                """
                if _restorer is None or not seg:
                    return seg
                if not _restorer.has_placeholders(seg):
                    return seg
                escaped = _restorer.is_escaped_form(seg)
                normalized = _restorer.normalize_escaped(seg) if escaped else seg
                if "⟦KH_" not in normalized:
                    return seg
                return _restorer.restore(
                    restore_session, normalized, json_escape=escaped
                )[0]

            try:
                async for chunk in upstream.aiter_bytes():
                    if state["blocked"]:
                        break

                    # 累积文本用于验证与恢复
                    text = decoder.decode(chunk)
                    if text:
                        collected.append(text)
                        total_len += len(text)

                    # ★★ 2026-10-19 修复：原实现直接 `yield chunk`，
                    #   占位符以原样发出；`restore()` 只改了服务端 full 变量，
                    #   对已发给客户端的字节无效 —— 注释却写「流结束时恢复」，
                    #   与实现相反。用户（Claude Code / Cursor 全走流式）
                    #   因此看到 ⟦KH_n⟧，工具调用参数也带着占位符被执行。
                    #   现在先按完整 SSE 帧切分，还原后再转发。
                    pending += text
                    frames, pending = _split_sse_frames(pending)
                    for frame in frames:
                        # ★★ P0-1（2026-10-29）：结束标记由代理统一补发。
                        #   原来上游的 [DONE] 被原样透传，阻断时我们又补一个 ——
                        #   客户端会收到**两个** [DONE]，且严格按协议
                        #   「读到 [DONE] 就收工」的客户端根本读不到后面的
                        #   阻断帧。这里吞掉上游的，流尾只发一次。
                        if _is_done_frame(frame):
                            state["upstream_done"] = True
                            continue
                        # ★ P0-1：工具调用帧扣住 —— 它们是唯一会被客户端
                        #   真正执行的东西。验证通过后才交付。
                        if _is_tool_call_frame(frame):
                            held_tool_frames.append(frame)
                            continue
                        yield _restore_out(frame).encode("utf-8")
                        state["delivered"] = True

                    # 累计到 8KB 后做一次中期验证
                    if (
                        not mid_verified
                        and total_len >= STREAM_VERIFY_THRESHOLD
                        and _config.guard.enable_response_verify
                        and _verifier is not None
                    ):
                        joined = "".join(collected)
                        result = _verifier.verify(
                            _extract_sse_content(joined), session_id, None,
                            baseline=request_baseline,
                        )
                        findings.extend(result.findings)
                        if result.action == Action.BLOCK.value and result.severity == "high":
                            # ★ 2026-11-28：拦截前给用户一次选择。
                            #   放行 → 不阻断，继续转发；拒绝/超时 → 维持原逻辑。
                            allowed, decision = await _await_user_decision(
                                domain, result.findings,
                                approved=approved_rules,
                            )
                            if not allowed:
                                state["blocked"] = True
                                # ★★ 2026-10-29（P0-1）：这条是**事后**阻断 ——
                                #   中期验证发生在内容已经开始转发之后，
                                #   所以文案必须如实说「已中断」，
                                #   不能说「没有交给 AI 工具」（那是假的）。
                                yield _sse_error_frame(
                                    "relay_response_blocked",
                                    _late_block_advice(result.findings),
                                )
                                break
                            findings.insert(0, _approval_finding(decision))
                            state["approved"] = True
                        mid_verified = True

                # ★ 流结束：对全文做最终验证 + 第三层脱敏恢复
                #
                # ★★ P0-1：残留缓冲与扣住的工具调用帧都**推迟到验证之后**再发
                #   （原来残留缓冲先发、再验证，于是「验证发现高危」时
                #   最后一段内容已经给出去了）。
                if not state["blocked"]:
                    full = "".join(collected)
                    sse_text, sse_tools, sse_model = _extract_sse_frames(full)
                    # ★ 2026-12-15：从原始 SSE 文本提取后端指纹（仅展示对比，不参与检测）。
                    sse_fingerprint = _extract_system_fingerprint(full)
                    # ★ 2026-10-23：凭证来源判定（原始响应，未还原占位符）
                    findings.extend(
                        _check_response_credentials(sse_text, session_id))

                    # 记录中转站返回的模型（供模型降级比对）
                    if _storage is not None and sse_model:
                        try:
                            _storage.record_response_model(session_id, sse_model)
                        except Exception:  # noqa: BLE001
                            pass

                    # ★ 这里的 restore 只用于**产出异常发现**（中转站伪造/篡改
                    #   占位符）与「恢复后复检」；转发出去的内容已在上面
                    #   逐帧还原，故此处的 restored 不回灌到输出。
                    if _restorer is not None and _restorer.has_placeholders(full):
                        restored, anomalies = _restorer.restore(restore_session, full)
                        if anomalies:
                            findings.extend(anomalies)
                        if restored != full:
                            # ★★ 2026-11-11（日志 #24023）：复检必须用**提取后的
                            #   正文**，不能把 SSE 整帧（含 id/object/model）送检；
                            #   并且要剔除「本次还原塞回文本的用户原文」。
                            #   工具调用不在这里查 —— 紧跟其后的完整验证
                            #   已带 tool_calls 结构性查过一次，重复查会让
                            #   「共 N 项」虚高。见 _verify_restored_text 的说明。
                            r_text, _r_tools, _r_model = _extract_sse_frames(restored)
                            findings.extend(_verify_restored_text(
                                r_text, session_id, _verifier,
                                own_values=_own_vault_values(restore_session),
                                baseline=request_baseline,
                            ))

                    # ★ v0.1.0 修复缺口 4：原实现的中期验证是
                    #   「全长只做一次」（mid_verified 单标志），
                    #   且流结束时的补偿验证条件是 `not mid_verified` ——
                    #   于是 >8KB 的流在第 8KB 之后完全不再接受检测，
                    #   注释说的「流结束时对全文再验证一次」与实现相反。
                    #   现在改为：只要有新增内容就再验一次（滑动复核），
                    #   并以全文做最终判定，覆盖中转站在流尾追加载荷的情况。
                    grown = total_len > last_verified_len
                    result = None
                    if (
                        _config.guard.enable_response_verify
                        and _verifier is not None
                        and (not mid_verified or grown)
                    ):
                        stream_payload = (
                            {"tool_calls": sse_tools, "model": sse_model}
                            if (sse_tools or sse_model) else None
                        )
                        result = _verifier.verify(
                            sse_text,
                            session_id,
                            stream_payload,
                            baseline=request_baseline,
                            model_alias_state=_observe_model_alias(
                                domain,
                                str(getattr(request_baseline, "model", "") or ""),
                                sse_model,
                            ) if sse_model else None,
                            endpoint_states=_observe_endpoints(
                                domain, stream_payload or {}, request_baseline
                            ),
                        )
                        if result.findings:
                            findings.extend(result.findings)
                        mid_verified = True
                        last_verified_len = total_len

                    # ★ 2026-11-28（独立复核）：统一裁决入口 ——
                    #   验证器判 block/high，或存在尚未放行的高危发现
                    #   （凭证泄露 / 还原异常不来自验证器的 action），
                    #   都要给用户一次选择，不能因为验证器没判 block 就绕过。
                    pending_high = _unapproved_high_findings(
                        findings, approved_rules
                    )
                    verifier_blocked = (
                        result is not None
                        and result.action == Action.BLOCK.value
                        and result.severity == "high"
                    )
                    if verifier_blocked or pending_high:
                        asked = pending_high or (
                            result.findings if result is not None else []
                        )
                        # ★ 放行则不置 blocked，后面的扣留工具调用帧照常交付。
                        allowed, decision = await _await_user_decision(
                            domain, asked,
                            approved=approved_rules,
                        )
                        if not allowed:
                            state["blocked"] = True
                            yield _sse_error_frame(
                                "relay_response_blocked",
                                _late_block_advice(asked),
                            )
                        else:
                            findings.insert(0, _approval_finding(decision))
                            state["approved"] = True

                    # ★★ P0-1：验证通过后才把扣住的工具调用帧与残留缓冲
                    #   交出去。这一步必须在最终验证之后 —— 放在之前等于
                    #   「先交付、后判定」，正是本轮要修的形态。
                    if not state["blocked"]:
                        for frame in held_tool_frames:
                            yield _restore_out(frame).encode("utf-8")
                            state["delivered"] = True
                        held_tool_frames.clear()
                        if pending:
                            yield _restore_out(pending).encode("utf-8")
                            pending = ""
                            state["delivered"] = True
            except GeneratorExit:
                # ★★ 2026-11-19（S3）：客户端断开时，生成器在 `yield` 处
                #   收到 GeneratorExit。此时扣住的工具调用帧**从未交付**，
                #   若照常走 finally 的 pass 分支，账本会写「安全通过」——
                #   而实际上这次响应被截断了。
                #   如实记为中断（proxy_error，不计入 KPI 三档），并原样抛出
                #   让生成器正常关闭。
                state["interrupted"] = "client_disconnected"
                raise
            except asyncio.CancelledError:
                # ★ 服务端取消/超时与客户端断开是两回事，分开记。
                state["interrupted"] = "request_cancelled"
                raise
            except httpx.HTTPError as e:
                # ★★ P0-8（2026-10-28）：上游中途断开不能「只是断流」
                #
                #   原实现让异常直接冒出生成器，连接被关闭；客户端收到的
                #   是一个**看起来正常结束**的半截回答 —— 它无法区分
                #   「被阻断 / 模型答完了 / 上游被截断」，于是把半截结果
                #   当成完整答案继续用下去。
                #   这里补一条可识别的 error 事件，并在流尾补 [DONE]，
                #   严格按 OpenAI 协议等待结束标记的客户端也能正常收尾。
                state["interrupted"] = f"{type(e).__name__}: {e}"
                logger.warning("上游流式中断（%s）: %s", domain, e)
                yield _sse_error_frame(
                    "upstream_stream_interrupted",
                    "上游连接中断，本次回答不完整（请重试）",
                )
            finally:
                # 流结束后的收尾（无论正常/异常结束都执行）
                # ★★ 2026-10-04（H1）：响应是 stream=True 取得的，
                #   必须显式关闭 —— 否则上游连接不会归还连接池。
                #   无论是正常读完、被阻断提前 break、还是中途异常，
                #   都在这里收口，避免「每条流泄漏一条连接」。
                try:
                    await upstream.aclose()
                except BaseException:  # noqa: BLE001 — 关闭失败不该影响收尾
                    # ★★ 2026-11-19（独立审查 S3）：这里必须捕获 BaseException。
                    #   `asyncio.CancelledError` 继承自 BaseException 而非
                    #   Exception —— 只写 `except Exception` 时，aclose 抛出的
                    #   CancelledError 会冒出 finally，导致后面的
                    #   `_log_stream_interrupted` 整段被跳过，中断日志丢失。
                    pass
                # ★★ 2026-10-27：这里不再清空还原映射。
                #   映射已由 PlaceholderVault 按会话托管（24h TTL / LRU），
                #   每轮清空会让模型「上一轮说了邮箱、这一轮才用占位符」
                #   这种正常对话直接失效。
                if _storage is not None:
                    _storage.clear_redactions_for_session(restore_session)
                joined = "".join(collected)
                # ★ 2026-10-04：落库用**提取后的文本**，而不是 SSE 原文。
                #   此前日志详情的「原始响应片段」显示的是一串
                #   `data: {"id":...,"object":"chat.completion.chunk",...}` ——
                #   用户完全看不懂自己「到底说了什么触发的」。
                #   而同一份数据在验证侧早已通过 _extract_sse_content
                #   提取过，只是没被复用（验证用提取文本、落库用原文，
                #   两条口径分叉，用户看到的是分叉的那一半）。
                readable = _extract_sse_content(joined)
                severity = _max_severity(findings)
                # ★★ P0-1（2026-10-29）：**事实层必须与真实行为一致**。
                #
                #   流式是边收边发的，中期验证/最终验证发现高危时，
                #   前面那部分内容早已交给了 AI 工具。原实现在这里
                #   无条件写 action=BLOCK，界面与 KPI 于是都显示
                #   「已拦截 / 危险 +1」—— 而用户那边早就拿到内容了。
                #   这不是漏放，是账本说谎：下一次复盘会得出
                #   「这条被拦住了」的错误结论，也永远发现不了这类攻击。
                #
                #   现在的口径：
                #     · 已经有内容交付过 → alert，并在 detail 里写明
                #       「内容已送达 + 工具调用是否扣住」，不计入「已拦截」；
                #     · 没有任何内容交付（例如只有工具调用帧就被拦下）
                #       → 仍然是 block，因为这次真的没让任何东西落地。
                late_block = state["blocked"] and state["delivered"]
                # ★★ 2026-11-19（账本与事实对齐）：工具调用帧被扣住时，
                #   危险动作**确实被拦住了** —— 客户端拿不到 tool_call，
                #   也就不会去执行。此时若仍记 alert（界面显示「已告警」），
                #   用户会看到「日志说没拦，可我这边 AI 一直卡着」，
                #   无从判断到底发生了什么。实测一天 71 条这种记录。
                #
                #   口径拆成两件事，各自如实：
                #     · 文本：已送达，撤不回 → 记在 detail 里
                #     · 工具调用：已扣住、未交付 → 这才是「已拦截」的依据
                #   只有「纯文本、没有任何工具调用」时，才维持 alert。
                #
                # ★★ 2026-11-19（独立审查 S3）：还必须确认**阻断确实由工具调用引起**。
                #   若阻断来自文本泄露、而扣住的工具调用本身是良性的
                #   （如 ReadFile），记 block 会让账本说「危险动作已拦截」——
                #   而危险文本早已送达。只有 findings 里出现 tool_call_dangerous
                #   时，扣住工具调用才算真正的「已拦截」。
                tool_call_blocked = (
                    state["blocked"]
                    and bool(held_tool_frames)
                    and any(
                        getattr(f, "category", "") == "tool_call_dangerous"
                        for f in findings
                    )
                )
                if late_block:
                    if tool_call_blocked:
                        held_note = (
                            "；工具调用已扣住、未交付给 AI 工具"
                            "（危险动作已拦截，文本部分无法撤回）"
                        )
                    elif held_tool_frames:
                        held_note = (
                            "（扣住的工具调用本身未命中危险判据，危险文本已送达，"
                            "不计入「已拦截」）"
                        )
                    else:
                        held_note = "（本次没有工具调用，不计入「已拦截」）"
                    findings.append(
                        VerificationFinding(
                            category="late_delivery",
                            severity="high",
                            detail=(
                                "流式响应在判定为高危前已发出部分内容" + held_note
                            ),
                        )
                    )
                action = (
                    Action.BLOCK.value
                    if tool_call_blocked
                    else Action.ALERT.value
                    if late_block
                    else Action.BLOCK.value
                    if state["blocked"]
                    else _resolve_action(severity, findings or None)
                )
                # ★ low 档必须留痕，不能静默 pass：
                #   统计类信号 severity 恒为 low，若映射成 pass，
                #   用户在日志里看不到任何记录 ——
                #   「计数动了却什么都不显示」会让他以为防护根本没开。
                if findings and action == Action.PASS.value:
                    action = Action.ALERT.value
                # ★ 2026-11-28：用户已明确放行 → 按通过记账。
                #   不能沿用「有发现就告警」的默认规则覆盖用户的裁决，
                #   否则日志与 KPI 会把一次用户批准的放行又记成风险。
                #   ★★ 独立审查 P0：必须是**每一条**高危发现都被放行过，
                #   才允许改成通过。早期放行 A 之后，最终段可能又新增
                #   从未裁决过的 B（凭证泄露 / 还原异常）—— 整批指纹
                #   覆盖不了子集，直接改 PASS 会让 B 静默通过、账本说谎。
                if (
                    state["approved"]
                    and not state["blocked"]
                    and _high_findings_all_approved(
                        findings, approved_rules
                    )
                ):
                    action = Action.PASS.value
                if state["interrupted"]:
                    # ★ P0-8：中断的响应内容不完整，任何「通过/提示」结论都无意义。
                    #   按链路级失败留痕（proxy_error 不计入 KPI 三档）。
                    _log_stream_interrupted(
                        domain, model, state["interrupted"], readable
                    )
                else:
                    _record_log(
                        LogType.RESPONSE_VERIFY, domain, action, severity,
                        model, findings, None, session_id, redaction_records,
                        text_preview=readable,
                        response_model=sse_model,
                        response_fingerprint=sse_fingerprint,
                    )
                    _record_reputation(domain, action, latency_ms, readable,
                                       categories=_finding_categories(findings))

            # ★★ P0-1：结束标记由代理**统一补发一次**。
            #   上游自己的 [DONE] 已在转发循环里被吞掉（见 _is_done_frame），
            #   所以这里无论正常读完 / 阻断 / 中断，都只发一次 ——
            #   客户端不会收到两个 [DONE]，阻断帧也一定排在它之前。
            yield b"data: [DONE]\n\n"

        return StreamingResponse(
            _generator(),
            status_code=upstream.status_code,
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
            },
        )

    # ══════════════════════════════════════════════════════════
    # 管理 API
    # ══════════════════════════════════════════════════════════

    @app.get("/health")
    async def health():
        """健康检查（★ P0-2：这是一个「就绪」信号，不是一个恒真的 200）。

        ★★ 为什么必须区分 200 与 503
        ────────────────────────────────────────────────────────────
        原实现无条件返回 200 + status=ok，只把 guard_ready 放在字段里。
        而桌面端的就绪判定只看 HTTP 2xx，于是「引擎起来了、但存储或检测器
        已经失效」被完全当成健康：托盘显示「防护运行中」，
        实际一条都没检查、一条都没记录 —— 这是最典型的 fail-open。

        现在：任一核心组件缺失即 503，ready=false，桌面端据此显示
        「引擎异常」并对外暴露真实原因，而不是继续假装在防护。
        """
        storage_ready = _storage is not None
        guard_ready = _verifier is not None
        ready = storage_ready and guard_ready
        return JSONResponse(
            status_code=200 if ready else 503,
            content={
                "status": "ok" if ready else "degraded",
                "ready": ready,
                "version": app.version,
                "storage_ready": storage_ready,
                "guard_ready": guard_ready,
                "relay_configured": bool(_config and _config.relay.base_url),
                # ★ 身份标记：只有知道管理令牌的进程才能算出同一个值
                "instance": _engine_instance_id(),
            },
        )

    def _license_check_state() -> Dict[str, Any]:
        """授权校验的可读结论（供 /api/state 暴露降级原因）。

        ★★ P1-3（2026-10-29 第三轮审查）：授权校验只有两种结局是「正常」的
          （已授权 / 明确未激活），其余都是**降级**：验签组件缺失、
          公钥读不出来、授权文件读坏 —— 那些路径一律按「已授权」处理
          （不能拿我方故障惩罚用户），但界面必须能看见这件事，
          否则用户看到的仍是「防护中」，而实际根本没校验过。
        """
        enabled = _protection_enabled()
        if not enabled:
            return {
                "ok": False,
                "read_only": True,
                "reason": "未激活或已过期，当前为只读模式（只转发、不检测）",
            }
        try:
            from .. import license as lic

            if not lic.load_public_key():
                return {
                    "ok": True,
                    "read_only": False,
                    "reason": "验签组件不可用（公钥缺失），本次按已授权处理",
                }
        except Exception as e:  # noqa: BLE001 — 自检本身不能把接口打崩
            return {
                "ok": True,
                "read_only": False,
                "reason": (
                    f"授权校验异常（{type(e).__name__}），本次按已授权处理"
                ),
            }
        return {"ok": True, "read_only": False, "reason": ""}

    def _degrade_fields() -> Dict[str, Any]:
        """降级状态（护栏缺失 / 规则回退到内置最小集）。

        ★★ P1-3：这些值本来只在 verifier.get_stats() 里，
          而它没有任何 HTTP 出口 —— 于是「护栏整包缺失、少两层检测」
          在界面上与「一切正常」完全一样。检测能力缩减必须可见，
          这是比误报更危险的状态。
        """
        stats = _verifier.get_stats() if _verifier is not None else {}
        return {
            "degraded": bool(stats.get("degraded", False)),
            "guardrail_missing_layers": list(
                stats.get("guardrail_missing_layers") or []
            ),
            "rules_source": str(stats.get("rules_source") or ""),
            "license_check": _license_check_state(),
        }

    @app.get("/api/state")
    async def get_state():
        """当前防护状态（首页状态栏）。"""
        if _config is None or _storage is None:
            return {"state": "learning", "message": "初始化中"}

        # 暂停状态
        if time.time() < _paused_until:
            remain = int(_paused_until - time.time())
            return {
                "state": "paused",
                "message": f"防护已暂停，剩余 {remain // 60} 分 {remain % 60} 秒",
                "paused_remaining_s": remain,
                # ★ P1-3：暂停态同样要能看到降级 ——「暂停」与「护栏缺失」
                #   是两件不同的事，前者是用户选的，后者是他不知道的。
                **_degrade_fields(),
            }

        # 今日统计
        today = _storage.get_today_stats()
        if today["danger_count"] > 0:
            state = "danger"
            message = f"今日已阻断 {today['danger_count']} 次危险响应"
        elif today["suspect_count"] > 0:
            state = "suspect"
            # ★ 2026-10-20：「可疑响应」改为「提示」。
            #   前端 KPI 与状态栏早已叫「提示」（这类信号不指向问题），
            #   后端消息若还写「可疑」，同一个数字就有两套说法。
            message = f"今日发现 {today['suspect_count']} 次提示"
        elif today["total_calls"] == 0:
            # ★★ 「今日 0 次」不等于「从未有过请求」（2026-10-07 修复）
            #
            #   daily_stats 按自然日一行，跨零点后当天还没有行，
            #   首页 KPI 与状态栏会**同时归零**。这本身是正常的日切，
            #   但原来的文案无条件说「等待第一次请求...」——
            #   对一个已经用了几百次、卡片上明明写着「已使用 7 天 ·
            #   914 次调用」的用户，这话等于在说「你的数据没了」或
            #   「防护一直没生效」。用户来问「为什么统计全是 0」，
            #   根源就是这句把「日切」讲成了「从未使用」。
            #
            #   判据用全量日志数，而不是 relay_reputation 的累计调用：
            #   日志是事实层（SSOT），信誉表是派生层 —— 派生层损坏或
            #   被重建时不该让状态栏改口。
            if _storage.count_logs() > 0:
                state = "protecting"
                message = "今日暂无请求，防护待命中"
            else:
                state = "learning"
                message = "等待第一次请求..."
        else:
            state = "protecting"
            # ★★ P1-2：只读态（未激活）下的 total 全是「未经检测的直通」，
            #   把它称作「已检查」就是账本说谎 —— 用户会同时读到
            #   「未激活，不做防护」和「今日已检查 N 次」两句相反的话。
            # ★ 2026-12-04：均衡/宽松档下高危内容改为打码而非阻断，
            #   若只说「已检查 N 次」，用户会以为防护变弱。
            #   有打码时补一句实际处置量，让「检查过」与「动过手」都看得见。
            _redacted = _storage.count_logs(
                log_type=LogType.REQUEST_SANITIZE.value,
                start_ts=_days_to_start_ts(1),
                action=Action.REDACT.value,
            )
            if not _protection_enabled():
                message = f"今日已转发 {today['total_calls']} 次（未经检测）"
            elif _redacted:
                message = (
                    f"今日已检查 {today['total_calls']} 次请求，"
                    f"其中 {_redacted} 次做了打码"
                )
            else:
                message = f"今日已检查 {today['total_calls']} 次请求"

        return {
            "state": state,
            "message": message,
            "security_level": _config.guard.security_level,
            "upstream": _config.relay.name,
            "today": today,
            # ★ 只读模式必须显式告诉前端。
            #   若只在 message 里塞一句话，首页 KPI（"今日已检查 N 次"）
            #   仍会照常显示，用户会以为防护在正常工作 ——
            #   而实际上请求都在直通。这是对用户的谎报。
            "read_only": not _protection_enabled(),
            # ★★ P1-2：「已转发但未经检测」必须能与「已检查」分开数。
            #   today.total_calls 里混着两类记录（检测过的 + 直通的），
            #   单看它无法回答「这里面有多少次其实没有检测」。
            #   这里给一个只数 relay 日志（未检测直通）的独立口径。
            "unchecked_forwarded": _storage.count_logs(
                log_type=LogType.RELAY.value, start_ts=_days_to_start_ts(1)
            ),
            # ★ P1-3：降级（护栏缺失 / 规则回退）与授权校验结论。
            **_degrade_fields(),
        }

    @app.get("/api/stats")
    async def get_stats(days: int = Query(7, ge=1, le=90)):
        """统计（首页 KPI + 趋势图）。"""
        if _storage is None:
            return {"today": {}, "recent": []}
        return {
            "today": _storage.get_today_stats(),
            "recent": _storage.get_recent_stats(days),
        }

    @app.get("/api/logs")
    async def get_logs(
        limit: int = Query(50, ge=1, le=500),
        offset: int = Query(0, ge=0),
        log_type: Optional[str] = None,
        action: Optional[str] = None,
        search: Optional[str] = None,
        days: Optional[int] = Query(None, ge=1, le=365),
        marked_safe: Optional[bool] = None,
        exclude_log_type: Optional[str] = None,
    ):
        """日志列表。`days` 用于文档 4.1 要求的「今天」筛选。"""
        if _storage is None:
            return {"entries": [], "total": 0}
        # ★ 口径：自然日（与首页 KPI 一致），不是滚动 24 小时。
        start_ts = _days_to_start_ts(days)
        entries = _storage.query_logs(
            limit=limit, offset=offset, log_type=log_type,
            action=action, search=search, start_ts=start_ts,
            marked_safe=marked_safe, log_type_not=exclude_log_type,
        )
        # ★★ total 与 entries 必须用**同一组**过滤条件（2026-10-03 修复）
        #   原实现漏传 search，于是搜索时列表被过滤而计数没被过滤：
        #   搜「你好」只剩 3 条，分页器却显示「共 954 条 / 48 页」，
        #   点第 2 页得到空列表 —— 用户看到的正是「筛不出来」。
        #   query_logs 与 count_logs 的条件必须逐项对齐，
        #   少传任何一项都会让两套口径分叉。
        return {
            "entries": [e.to_dict() for e in entries],
            "total": _storage.count_logs(
                log_type=log_type, action=action, start_ts=start_ts,
                search=search, marked_safe=marked_safe,
                log_type_not=exclude_log_type,
            ),
        }

    # ★★ 必须注册在 /api/logs/{log_id} **之前**（2026-10-03 修复）
    #   FastAPI 按注册顺序匹配路由，而 {log_id} 是路径参数：
    #   它会贪婪地吃掉 /api/logs/stats 里的 "stats"，
    #   尝试转成 int 失败 → 422 Unprocessable Entity。
    #   症状极隐蔽：端点明明写好了、函数名也对，
    #   但请求永远到不了它，且报错信息（422）指向"参数格式错"，
    #   与真实原因（路由被抢占）毫无关系。
    #
    #   凡是「静态段 + 参数段」混在同一前缀下，都必须把静态段放前面：
    #   /api/logs/stats、/api/logs/export、/api/logs/clear 都受此约束。
    @app.get("/api/logs/stats")
    async def logs_stats():
        """★ 日志管理页的概览统计（2026-10-03 新增）。

        回答用户真正会问的三件事：「我这些日志都是些什么」
        「有多少是我标记过误报的」「最早记录是什么时候」。
        此前界面上一个数字都没有，用户只能自己翻。
        """
        if _storage is None:
            raise HTTPException(status_code=503, detail="存储未就绪")
        return _storage.log_breakdown()

    @app.get("/api/logs/{log_id}")
    async def get_log_detail(log_id: int):
        """日志详情（含脱敏记录）。"""
        if _storage is None:
            raise HTTPException(status_code=503, detail="存储未就绪")
        # ★ P2-14 修复：原实现遍历最近 1000 条做线性匹配（含一段死循环），
        #   既低效又有 1000 条截断缺陷。现改为 SQL 精确定位。
        entry = _storage.get_log(log_id)
        if entry is None:
            raise HTTPException(status_code=404, detail="日志不存在")
        # ★ 2026-11-10：模型命名差异的确认入口只在「确实有命名差异」时
        #   才返回。前端据此决定是否显示「这是同一个模型」按钮 ——
        #   否则每条日志上都挂一个点了报 400 的按钮。
        alias = _alias_target(entry)
        # ★ 同理：端点确认入口只在「这条日志里有陌生地址」时出现。
        ep = _endpoint_hosts_of(entry)
        ep_states: Dict[str, str] = {}
        if ep and _storage is not None:
            for h in ep["hosts"]:
                # ★ 精确查询，不用限量列表（见 get_endpoint 的说明）
                row = _storage.get_endpoint(ep["relay_domain"], h)
                ep_states[h] = str((row or {}).get("status") or "auto")
        return {
            "entry": entry.to_dict(),
            "redactions": _storage.get_redactions(log_id),
            "model_alias": (
                {**alias, "status": _alias_status_of(entry)} if alias else None
            ),
            "endpoints": (
                {
                    "relay_domain": ep["relay_domain"],
                    "hosts": ep["hosts"],
                    # 每个地址的状态；没有记录的按 auto 处理
                    "statuses": {
                        h: ep_states.get(h, "auto") for h in ep["hosts"]
                    },
                }
                if ep else None
            ),
            # ★ 2026-12-15：同中转站 + 同模型的历史后端指纹序列。
            #   本次指纹已由 entry.to_dict() 的 response_fingerprint 带出，
            #   这里只补历史聚合；模型键优先用上游实际返回名，缺省退回请求名。
            "fingerprint_history": (
                _storage.fingerprint_history(
                    entry.relay_domain,
                    entry.response_model or entry.model,
                    entry.response_fingerprint,
                )
                if (entry.response_model or entry.model)
                else None
            ),
        }

    @app.get("/api/logs/{log_id}/evidence")
    async def get_log_evidence(log_id: int):
        """生成一条日志的可对外证据包（JSON）。

        ★★ 为什么需要它
        ────────────────────────────────────────────────────────────
        用户要拿证据去问中转站「这枚 token 为什么会在你的返回里」，
        而日志详情页是给自己看的：里面有内部类别名、有界面文案。
        证据包要的是另一套东西 —— 时间、域名、模型、命中位置、
        指纹、首次出现方向，且**不含任何凭证原文**（否则证据本身
        又泄露一次）。

        ★ 判定口径（写进 verdict，避免用户被对方一句话顶回来）
          · response_side：凭证首次出现在中转站返回内容里，
            且此前的请求从未发送过它 —— 这是可以要求对方解释的证据。
          · request_side：凭证首次出现在请求侧（用户手打 / 工具返回），
            说明中转站没有引入它。
        """
        if _storage is None:
            raise HTTPException(status_code=503, detail="存储未就绪")
        entry = _storage.get_log(log_id)
        if entry is None:
            raise HTTPException(status_code=404, detail="日志不存在")

        try:
            detail = json.loads(entry.detail_json or "[]")
        except json.JSONDecodeError:
            detail = []
        if isinstance(detail, dict):
            detail = detail.get("findings") or []
        if not isinstance(detail, list):
            detail = []

        hits: List[Dict[str, Any]] = []
        response_side = False
        for item in detail:
            if not isinstance(item, dict):
                continue
            fp = str(item.get("fingerprint") or "")
            origin = _storage.get_credential(fp) if fp else None
            if origin and origin.get("direction") == "response":
                response_side = True
            hits.append({
                "category": item.get("category") or "",
                "severity": item.get("severity") or "",
                "detail": item.get("detail") or "",
                "evidence": item.get("evidence") or "",
                "fingerprint": fp,
                "first_seen": (
                    {
                        "direction": origin.get("direction"),
                        "direction_label": (
                            "中转站返回的内容"
                            if origin.get("direction") == "response"
                            else "你的输入或工具返回"
                        ),
                        "role": origin.get("role") or "",
                        "time": _dt.datetime.fromtimestamp(
                            float(origin.get("first_seen") or 0)
                        ).strftime("%Y-%m-%d %H:%M:%S"),
                    }
                    if origin else None
                ),
            })

        if response_side:
            verdict = {
                "code": "response_side",
                "label": "这枚证据第一次出现在中转站的返回里",
                "note": (
                    "你之前的请求从没发过它，它却出现在中转站返回的内容里。"
                    "可以拿这份记录去问中转站：这枚内容是从哪来的。"
                    "如果你让模型生成过示例内容，请先排除这种情况。"
                ),
            }
        elif any(h["first_seen"] for h in hits):
            verdict = {
                "code": "request_side",
                "label": "这枚证据是你这边发出去的",
                "note": (
                    "它第一次出现在你的输入或工具返回里，不是中转站带进来的。"
                    "中转站没有引入它。"
                ),
            }
        elif hits:
            # ★ 2026-11-04：证据来源不再只覆盖「敏感信息」。
            #   危险命令、占位符、约束违背等告警同样要给出证据 ——
            #   用户要的是「这条判定是怎么来的」，不是「有没有银行卡」。
            #   这类证据没有跨轮次指纹，但本次响应里的原文片段足以核对。
            verdict = {
                "code": "response_only",
                "label": "这条记录的证据来自本次响应",
                "note": (
                    "本次响应里出现了下面这些内容，勘合据此判定。"
                    "它们没有跨轮次的指纹记录，所以无法判断是不是中转站引入的；"
                    "你可以对照「发现了什么」里的原文片段自行核实。"
                ),
            }
        else:
            verdict = {
                "code": "unknown",
                "label": "这条记录没有可展示的证据",
                "note": "这条记录没有留下可回查的内容片段。",
            }

        return {
            "schema": "xuandun.evidence.v1",
            "generated_at": _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "engine_version": _PKG_VERSION,
            "scope": "仅含凭证指纹与打码片段，不含凭证原文",
            "log": {
                "id": entry.id,
                "time": _dt.datetime.fromtimestamp(entry.timestamp).strftime(
                    "%Y-%m-%d %H:%M:%S"),
                "log_type": entry.log_type,
                "action": entry.action,
                "severity": entry.severity,
                "relay_domain": entry.relay_domain,
                "model": entry.model,
                "summary": entry.summary,
            },
            "verdict": verdict,
            "hits": hits,
        }

    @app.post("/api/logs/{log_id}/mark-safe")
    async def mark_log_safe(log_id: int):
        """标记日志为误报（文档 4.1「标记为安全」）。"""
        if _storage is None:
            raise HTTPException(status_code=503, detail="存储未就绪")
        if _storage.get_log(log_id) is None:
            raise HTTPException(status_code=404, detail="日志不存在")
        _storage.mark_safe(log_id)
        logger.info("日志 %d 已标记为误报", log_id)
        return {"ok": True, "log_id": log_id, "marked_safe": True}

    @app.post("/api/logs/{log_id}/unmark-safe")
    async def unmark_log_safe(log_id: int):
        """撤销误报标记，统计随之加回。

        ★ 必须有这条对称路径。
          标记现在会真的改动 daily_stats（这是本轮修的谎报），
          若只能标不能撤，一次手滑就永久改写了用户的当日统计，
          而界面上根本没有任何入口能改回来 ——
          那就把「谎报」换成了「不可撤销的错误」。
        """
        if _storage is None:
            raise HTTPException(status_code=503, detail="存储未就绪")
        if _storage.get_log(log_id) is None:
            raise HTTPException(status_code=404, detail="日志不存在")
        _storage.unmark_safe(log_id)
        logger.info("日志 %d 已撤销误报标记", log_id)
        return {"ok": True, "log_id": log_id, "marked_safe": False}

    # ══════════════════════════════════════════════════════════
    # 模型别名台账（★ 2026-11-10 第三层：用户确认即学习）
    # ══════════════════════════════════════════════════════════

    def _alias_target(entry: Any) -> Optional[Dict[str, str]]:
        """从一条日志推出它对应的台账键（中转站 + 归一化请求/返回模型）。

        返回 None 表示这条日志与模型命名差异无关，界面上不该出现确认入口。
        """
        from .baseline import (
            _MODEL_MISMATCH_NAMING, _normalize_model,
            classify_model_mismatch,
        )

        req_raw = str(getattr(entry, "model", "") or "")
        resp_raw = str(getattr(entry, "response_model", "") or "")
        if not req_raw or not resp_raw:
            return None
        req = _normalize_model(req_raw)
        resp = _normalize_model(resp_raw)
        if not req or not resp or req == resp:
            return None
        if classify_model_mismatch(req, resp) != _MODEL_MISMATCH_NAMING:
            return None
        domain = str(getattr(entry, "relay_domain", "") or "").strip().lower()
        if not domain:
            return None
        return {
            "relay_domain": domain,
            "request_model": req,
            "response_model": resp,
            "request_model_raw": req_raw,
            "response_model_raw": resp_raw,
        }

    def _alias_status_of(entry: Any) -> Optional[str]:
        """这条日志涉及的模型组合当前被用户判成什么（auto/confirmed/rejected）。"""
        if _storage is None:
            return None
        target = _alias_target(entry)
        if not target:
            return None
        # ★ 精确查询而不是「拉 200 条再过滤」—— 后者在台账变长后
        #   会让用户确认过的组合读不到，界面又显示 auto（见 get_model_alias）。
        row = _storage.get_model_alias(
            target["relay_domain"],
            target["request_model"],
            target["response_model"],
        )
        return str((row or {}).get("status") or "auto")

    @app.get("/api/model-aliases")
    async def list_model_aliases(
        relay_domain: Optional[str] = None, limit: int = Query(default=200, ge=1, le=1000)
    ):
        """已记录的「请求模型 → 返回模型」组合（设置页「已知模型写法」）。"""
        if _storage is None:
            raise HTTPException(status_code=503, detail="存储未就绪")
        return {"items": _storage.list_model_aliases(relay_domain, limit)}

    @app.post("/api/model-aliases/status")
    async def set_model_alias_status(payload: Dict[str, Any] = Body(default={})):
        """由用户判定某个模型组合的性质，此后同类返回据此处置。

        status:
          confirmed —— 「这是同一个模型」：此后同组合**静默**，不再提示
          rejected  —— 「确实被换了」：此后同组合**继续告警**（保持 medium）
          auto      —— 撤销结论，回到「首次提示一次」的默认行为
        """
        if _storage is None:
            raise HTTPException(status_code=503, detail="存储未就绪")
        domain = str(payload.get("relay_domain") or "").strip().lower()
        req = str(payload.get("request_model") or "").strip()
        resp = str(payload.get("response_model") or "").strip()
        status = str(payload.get("status") or "").strip()
        if not domain or not req or not resp:
            raise HTTPException(
                status_code=400, detail="relay_domain / request_model / response_model 都必填"
            )
        if status not in ("auto", "confirmed", "rejected"):
            raise HTTPException(status_code=400, detail="status 只能是 auto / confirmed / rejected")
        ok = _storage.set_model_alias_status(domain, req, resp, status)
        if not ok:
            raise HTTPException(status_code=404, detail="台账里没有这个模型组合")
        logger.info(
            "模型别名台账更新：%s %s → %s = %s", domain, req, resp, status
        )
        return {"ok": True, "status": status}

    @app.post("/api/logs/{log_id}/model-alias")
    async def mark_log_model_alias(
        log_id: int, payload: Dict[str, Any] = Body(default={}),
    ):
        """在日志上直接判定「这次返回是不是换了模型」。

        ★ 为什么入口放在日志上而不是设置页：
          用户是在**看到某一条具体记录**时才产生「这是同一个模型」
          或「确实被换了」的判断。让他先跳到设置页、再手填两个模型名，
          等于要求他记住刚看到的东西 —— 没人会这么做，
          于是台账永远收不到用户的判断，机制等于没做。
        """
        if _storage is None:
            raise HTTPException(status_code=503, detail="存储未就绪")
        entry = _storage.get_log(log_id)
        if entry is None:
            raise HTTPException(status_code=404, detail="日志不存在")
        target = _alias_target(entry)
        if not target:
            raise HTTPException(
                status_code=400,
                detail="这条日志的返回模型与请求模型没有命名差异，无需确认",
            )
        status = str(payload.get("status") or "confirmed").strip()
        if status not in ("auto", "confirmed", "rejected"):
            raise HTTPException(status_code=400, detail="status 只能是 auto / confirmed / rejected")
        # 台账可能还没有这条记录（例如旧版本产生的日志），先补一次观察再改状态。
        _storage.observe_model_alias(
            target["relay_domain"],
            target["request_model"],
            target["response_model"],
        )
        ok = _storage.set_model_alias_status(
            target["relay_domain"],
            target["request_model"],
            target["response_model"],
            status,
        )
        logger.info(
            "日志 %d：用户判定模型组合 %s → %s = %s",
            log_id, target["request_model"], target["response_model"], status,
        )
        return {
            "ok": bool(ok),
            "log_id": log_id,
            "status": status,
            "relay_domain": target["relay_domain"],
            "request_model": target["request_model"],
            "response_model": target["response_model"],
        }

    # ── 陌生端点台账（与模型别名同一套机制）──

    def _endpoint_hosts_of(entry: Any) -> Optional[Dict[str, Any]]:
        """从一条日志的 findings 里取出它涉及的陌生地址。

        ★ 只对 new_external_endpoint 生效：其它类别没有「地址」这个概念，
          界面上不该出现端点确认入口。
        """
        try:
            detail = json.loads(getattr(entry, "detail_json", "") or "[]")
        except (json.JSONDecodeError, TypeError):
            return None
        if not isinstance(detail, list):
            return None
        hosts: List[str] = []
        for item in detail:
            if not isinstance(item, dict):
                continue
            if item.get("category") != "new_external_endpoint":
                continue
            for tok in str(item.get("evidence") or "").split():
                tok = tok.strip().lower().rstrip(".;,")
                if tok and tok not in hosts:
                    hosts.append(tok)
        domain = str(getattr(entry, "relay_domain", "") or "").strip().lower()
        if "#" in domain:
            # ★ 2026-12-19：返回归一主机键，与端点台账的共享口径一致。
            domain = domain.split("#", 1)[0].strip()
        if not hosts or not domain:
            return None
        return {"relay_domain": domain, "hosts": hosts}

    @app.get("/api/endpoints")
    async def list_endpoints(
        relay_domain: Optional[str] = None, limit: int = Query(default=200, ge=1, le=1000)
    ):
        """已记录的陌生端点（设置页「已知地址」）。"""
        if _storage is None:
            raise HTTPException(status_code=503, detail="存储未就绪")
        return {"items": _storage.list_endpoints(relay_domain, limit)}

    @app.post("/api/logs/{log_id}/endpoint")
    async def mark_log_endpoint(
        log_id: int, payload: Dict[str, Any] = Body(default={}),
    ):
        """在日志上判定「这些地址是不是我在用的」。

        status:
          confirmed —— 我在用这些地址：此后同类不再提示
          rejected  —— 这些地址不该出现：此后继续告警
          auto      —— 撤销结论
        """
        if _storage is None:
            raise HTTPException(status_code=503, detail="存储未就绪")
        entry = _storage.get_log(log_id)
        if entry is None:
            raise HTTPException(status_code=404, detail="日志不存在")
        info = _endpoint_hosts_of(entry)
        if not info:
            raise HTTPException(
                status_code=400,
                detail="这条日志里没有需要确认的外部地址",
            )
        status = str(payload.get("status") or "confirmed").strip()
        if status not in ("auto", "confirmed", "rejected"):
            raise HTTPException(status_code=400, detail="status 只能是 auto / confirmed / rejected")
        # ★ 支持只确认其中某几个地址（2026-11-10 代码审查）。
        #   原实现一律整条日志批量写：一条日志里若同时出现两个地址，
        #   用户认识的一个和不认识的一个会被一起 confirmed ——
        #   那等于替用户把不认识的地址也放行了。
        wanted = payload.get("hosts")
        if isinstance(wanted, list) and wanted:
            targets = [str(h).strip().lower().rstrip(".")
                       for h in wanted if str(h).strip()]
            unknown = [h for h in targets if h not in info["hosts"]]
            if unknown:
                raise HTTPException(
                    status_code=400,
                    detail=f"这条日志里没有这些地址：{'、'.join(unknown[:5])}",
                )
        else:
            targets = info["hosts"]
        for host in targets:
            # 台账可能还没有这条（旧版本产生的日志），先补一次观察再改状态。
            _storage.observe_endpoint(info["relay_domain"], host)
            _storage.set_endpoint_status(info["relay_domain"], host, status)
        logger.info(
            "日志 %d：用户判定端点 %s = %s",
            log_id, "、".join(targets), status,
        )
        return {
            "ok": True,
            "log_id": log_id,
            "status": status,
            "relay_domain": info["relay_domain"],
            "hosts": targets,
        }


    @app.post("/api/logs/export")
    async def export_logs(payload: Dict[str, Any] = Body(default={})):
        """导出日志为 CSV / JSON（文档 4.1「导出」按钮）。

        ★ 2026-10-19 修复：导出必须**接线筛选参数**。
          旧实现只读 format/limit，忽略 log_type/action/search（以及 days、
          marked_safe）—— 用户按筛选点「导出」拿到的却是**全量数据**，
          导出范围与界面所见不一致。现把与应用内一致的筛选条件下推到存储层。
        """
        if _storage is None:
            raise HTTPException(status_code=503, detail="存储未就绪")
        payload = payload or {}
        fmt = str(payload.get("format", "csv")).lower()
        limit = int(payload.get("limit", 10_000))
        limit = max(1, min(limit, 50_000))

        # days → 起始时间戳，口径与列表 / 删除筛选保持一致
        start_ts = None
        days = payload.get("days")
        if days:
            try:
                d = int(days)
            except (TypeError, ValueError):
                d = 0
            if d > 0:
                start_ts = _days_to_start_ts(d)

        entries = _storage.export_logs(
            limit=limit,
            log_type=payload.get("log_type"),
            action=payload.get("action"),
            search=payload.get("search"),
            marked_safe=payload.get("marked_safe"),
            start_ts=start_ts,
            log_type_not=payload.get("exclude_log_type"),
        )
        stamp = time.strftime("%Y%m%d-%H%M%S")

        if fmt == "json":
            return {
                "ok": True,
                "filename": f"xuandun-logs-{stamp}.json",
                "content": json.dumps(
                    [e.to_dict() for e in entries],
                    ensure_ascii=False,
                    indent=2,
                ),
            }

        # CSV（带 BOM 保证 Excel 正确识别 UTF-8 中文）
        header = [
            "id", "time", "type", "relay_domain", "model", "action",
            "severity", "marked_safe", "finding_count", "summary", "text_preview",
        ]
        lines = [",".join(header)]
        for e in entries:
            import datetime as _dt
            ts = _dt.datetime.fromtimestamp(e.timestamp).strftime("%Y-%m-%d %H:%M:%S")
            row = [
                str(e.id), ts, e.log_type, e.relay_domain, e.model, e.action,
                e.severity, "1" if e.marked_safe else "0",
                str(e.finding_count), e.summary, e.text_preview,
            ]
            lines.append(",".join(_csv_escape(v) for v in row))
        return {
            "ok": True,
            "filename": f"xuandun-logs-{stamp}.csv",
            "content": "﻿" + "\n".join(lines),
        }

    @app.delete("/api/logs/{log_id}")
    async def delete_log(log_id: int):
        """删除单条日志。"""
        if _storage is None:
            raise HTTPException(status_code=503, detail="存储未就绪")
        if not _storage.delete_log(log_id):
            raise HTTPException(status_code=404, detail="日志不存在")
        _rebuild_reputation_from_logs()
        return {"ok": True, "log_id": log_id}

    @app.post("/api/logs/clear")
    async def clear_logs(before_days: int = Body(0, embed=True)):
        """清空日志。"""
        if _storage is None:
            raise HTTPException(status_code=503, detail="存储未就绪")
        before_ts = time.time() - before_days * 86400 if before_days > 0 else None
        count = _storage.clear_logs(before_ts)
        _rebuild_reputation_from_logs()
        return {"ok": True, "deleted": count}

    @app.post("/api/logs/delete-filtered")
    async def delete_filtered_logs(
        log_type: Optional[str] = None,
        action: Optional[str] = None,
        search: Optional[str] = None,
        days: Optional[int] = Query(None, ge=1, le=365),
        marked_safe: Optional[bool] = None,
        exclude_log_type: Optional[str] = None,
    ):
        """★ 按当前筛选条件删除日志（2026-10-03 新增）。

        为什么必须有这个功能：
          此前只有「清空全部」一条路。用户筛出「今天 200 条告警」想清理，
          只能全清 —— 于是要么留着垃圾、要么把有用记录一起删掉。
          「筛选」与「清理」是两个动作，不该绑在一起。

        ★ 安全约束：dry_run 为真时只回报将删除多少条，不真删。
          这是不可恢复的操作，必须让用户先看清范围再确认；
          前端也据此做二次确认。
        """
        if _storage is None:
            raise HTTPException(status_code=503, detail="存储未就绪")
        start_ts = _days_to_start_ts(days)
        filters: Dict[str, Any] = {
            "log_type": log_type, "action": action,
            "search": search, "start_ts": start_ts,
            "marked_safe": marked_safe, "log_type_not": exclude_log_type,
        }
        matched = _storage.count_logs(**filters)
        return {"ok": True, "matched": matched, "deleted": 0, "dry_run": True}

    @app.post("/api/logs/delete-filtered/confirm")
    async def delete_filtered_logs_confirm(
        log_type: Optional[str] = None,
        action: Optional[str] = None,
        search: Optional[str] = None,
        days: Optional[int] = Query(None, ge=1, le=365),
        marked_safe: Optional[bool] = None,
        exclude_log_type: Optional[str] = None,
    ):
        """确认执行按筛选条件删除（真正动数据的那一步）。"""
        if _storage is None:
            raise HTTPException(status_code=503, detail="存储未就绪")
        start_ts = _days_to_start_ts(days)
        deleted = _storage.delete_logs(
            log_type=log_type, action=action, search=search,
            start_ts=start_ts, marked_safe=marked_safe,
            log_type_not=exclude_log_type,
        )
        _rebuild_reputation_from_logs()
        logger.info("按筛选条件删除日志 %d 条", deleted)
        return {"ok": True, "deleted": deleted, "dry_run": False}

    @app.get("/api/relays")
    async def list_relays():
        """中转站信誉列表。"""
        if _reputation is None:
            return {"relays": []}
        relays = []
        for r in _reputation.list_all():
            d = r.to_dict()
            # ★ Phase 7：附带评分明细。
            #   延迟突变次数是 _compute_score 的扣分项之一，
            #   但它只存在于评分过程内部、从未出现在响应里 ——
            #   前端无法解释「为什么掉分」，用户只能看到一个黑盒数字。
            d["latency_anomalies"] = _reputation.latency_anomaly_count(r.domain)
            relays.append(d)
        return {
            "relays": relays,
            "summary": _reputation.get_summary(),
        }

    @app.post("/api/relay/precheck")
    async def precheck_relay(payload: Dict[str, Any] = Body(...)):
        """中转站静态风险预检（尚未产生调用记录时使用）。

        用户刚在设置页填入地址、还没发过对话时，信誉库里没有它的记录 ——
        此时若直接查信誉会得到一个现造的空档（score=100），
        等于对用户谎报「信誉良好」。本端点专治这个场景。
        """
        if _reputation is None:
            raise HTTPException(status_code=503, detail="信誉数据还没准备好，请稍后再试")
        base_url = str(payload.get("base_url") or "").strip()
        if not base_url:
            raise HTTPException(status_code=400, detail="中转站地址不能为空")
        return _reputation.inspect_url(base_url)

    @app.post("/api/relay/test")
    async def test_relay(payload: Dict[str, Any] = Body(...)):
        """真实发一次请求，把「地址不对 / Key 不对 / 站点不可达」分开。

        ★ 为什么必须有这个端点，而不是只靠地址规范化：
          中转站后台把「接入地址」与「完整端点」并排展示，用户按配置 API
          的直觉复制的是完整端点。normalized_base 已在字符串层面兜住这类
          输入，但字符串兜不住没有版本段的自定义路径（如
          ``https://x.com/openai`` 会被补成 ``/openai/v1``）——
          这一层只能靠真探测。

          更关键的是：地址填错的现象是 404，用户会去查中转站、查 Key、
          查网络，唯独不会想到是地址被拼坏了一层。把真实探测结果摆出来，
          是这个信息差唯一的解法。

        ★ 探针是 POST /chat/completions + 一个不存在的模型名。
          两个选择都有实测依据（见下方注释）：/models 不校验鉴权，
          真模型会撞上套餐权益 —— 两者都会把「配置正确」误报成别的结论。
          假模型既不需要知道用户用哪个模型（配置里已没有模型字段），
          又把鉴权与套餐权益干净地分开。
        """
        if _config is None:
            raise HTTPException(status_code=503, detail="配置未就绪")

        base_url = str(payload.get("base_url") or "").strip() or _config.relay.base_url
        if not base_url:
            raise HTTPException(status_code=400, detail="请先填写中转站地址")

        # ★ 空 Key 一律回退到已保存的那个：界面上显示的是掩码，
        #   用户不重填时前端传来的就是空串，语义是「沿用原来的」。
        api_key = str(payload.get("api_key") or "").strip() or _config.relay.api_key
        if not api_key:
            raise HTTPException(status_code=400, detail="请先填写中转站 API Key")

        # ★ 直接用模块级函数，不再「为了规范化临时造一个 RelayConfig」——
        #   那样做会让这家的 Key 与地址的对应关系散落在两个地方。
        base = normalize_relay_base(base_url)
        headers = {"Authorization": f"Bearer {api_key}"}
        # ★ 2026-12-19：连接测试也必须带上会话 ID 头 —— 否则要求会话头的
        #   中转站（如 Command Code 12-23 起）会把配置完全正确的用户
        #   在「测试连接」里报成 400 session_id_required，制造新的误诊。
        #
        # 仅当测试的就是当前启用项（未单独传 base_url）时，才回退到
        # 活动配置的已保存头；测试一个**新填的地址**时不能借用别家的
        # 自定义头，否则会把错误头带到另一个上游去。
        raw_test_base = str(payload.get("base_url") or "").strip()
        probe_configured = str(payload.get("session_id_header") or "").strip()
        if not raw_test_base:
            probe_configured = probe_configured or _config.relay.session_id_header
        probe_header = effective_session_header(base, probe_configured)
        if probe_header:
            headers[probe_header] = "xds-" + hashlib.sha256(
                f"probe|{base}".encode("utf-8")
            ).hexdigest()[:24]
        # ★ 用专用超时而不是共用的 _http_client：共用客户端的 read 超时是
        #   request_timeout_s（本机为 300s）。测试按钮要让用户等 300 秒
        #   才知道地址是死的，那不是诊断，是惩罚。
        #
        # ★★ P1-10（2026-10-28）：这三个数不是随便填的 ——
        #   它们和桌面端 / 前端的超时构成一条**必须严格递增**的链：
        #     引擎单轮 18s × 最多 2 轮 = 36s（PROBE_TOTAL_BUDGET_S）
        #       < 桌面端 REQ_PROBE 45s（lib.rs）
        #       < 前端 TIMEOUT.PROBE 50s（api.ts，仅浏览器模式用得到）
        #   任何一层比上一层小，都会出现「客户端已放弃、服务端还在发请求」，
        #   用户看到的是超时，日志里却有一次正常探测结论 —— 两边对不上。
        #   tests/test_p1_contracts.py 会读这三处源码锁死这个顺序。
        probe_timeout = httpx.Timeout(
            connect=PROBE_CONNECT_TIMEOUT_S,
            read=PROBE_READ_TIMEOUT_S,
            write=PROBE_READ_TIMEOUT_S,
            pool=PROBE_CONNECT_TIMEOUT_S,
        )

        def _snippet(text: Any, limit: int = 300) -> str:
            return " ".join(str(text or "").split())[:limit]

        started = time.monotonic()

        def _result(
            ok: bool,
            kind: str,
            message: str,
            *,
            status: Optional[int] = None,
            model_count: Optional[int] = None,
            raw: Any = "",
        ) -> Dict[str, Any]:
            return {
                "ok": ok,
                "kind": kind,
                "address": base,
                "request_url": f"{base}/chat/completions",
                "status": status,
                "model_count": model_count,
                "elapsed_ms": int((time.monotonic() - started) * 1000),
                "message": message,
                "raw": _snippet(raw),
            }

        async def _probe(method: str, url: str, body: Optional[Dict[str, Any]] = None):
            # ★ 与真实转发使用同一套 trust_env 语义：否则会出现
            #   「测试连接失败、实际对话可用」的矛盾诊断。
            async with httpx.AsyncClient(
                timeout=probe_timeout,
                follow_redirects=False,
                trust_env=_trust_env_enabled(),
            ) as client:
                return await client.request(method, url, json=body, headers=headers)

        def _count_models(resp: httpx.Response) -> Optional[int]:
            try:
                data = resp.json()
            except Exception:  # noqa: BLE001 —— 上游返回非 JSON 属正常情况
                return None
            items = data.get("data") if isinstance(data, dict) else data
            return len(items) if isinstance(items, list) else None

        # ── 探针：POST /chat/completions，刻意用一个不存在的模型名 ──
        #
        # ★ 为什么必须打对话接口，而不是 GET /models：
        #   实测（2026-09-29，api.commandcode.ai）该站的 /models
        #   **不校验鉴权** —— 错 Key 返回 200，连 Key 都不带也返回 200。
        #   拿它当探针，会把「Key 填错了」报成「连接正常」——
        #   比不测更糟：用户会以为自己配对了，然后每次对话都 401。
        #   校验 Authorization 的是对话接口。
        #
        # ★ 为什么用一个不存在的模型名，而不是真模型：
        #   实测真模型 + 好 Key 会返回 403 MODEL_NOT_IN_PLAN ——
        #   那是套餐权益问题，与「配置对不对」毫无关系，
        #   拿它做判据会让配置完全正确的用户看到「失败」。
        #   假模型把这两件事隔离开了：
        #     好 Key → 400（模型不支持）→ 地址与 Key 都通
        #     坏 Key → 401（鉴权失败）
        try:
            resp = await _probe(
                "POST",
                f"{base}/chat/completions",
                {
                    "model": "__xuandun_probe__",
                    "messages": [{"role": "user", "content": "ping"}],
                    "max_tokens": 1,
                },
            )
        except httpx.TimeoutException:
            return _result(
                False, "timeout", "连接超时：这个地址没有响应。确认域名能打开、没有被网络拦截"
            )
        except httpx.HTTPError as e:
            return _result(False, "unreachable", f"连不上这个地址：{_snippet(e)}")

        status = resp.status_code

        if status in (401, 403):
            return _result(
                False,
                "auth",
                "地址是通的，但这个 API Key 没通过校验。请核对 Key 是否复制完整、是否已失效",
                status=status,
                raw=resp.text,
            )

        if status in (404, 405):
            # 两种可能：地址错了一层，或这个站对不存在的模型回 404。
            # 用 /models 判一次 —— 它能证明「这个接入地址下确实有个 API」。
            # ★ 注意它证明的只是地址，不是鉴权（见上面的实测）。
            try:
                listing = await _probe("GET", f"{base}/models")
            except httpx.HTTPError:
                listing = None
            if listing is not None and 200 <= listing.status_code < 300:
                return _result(
                    False,
                    "http",
                    f"地址可以访问（模型列表正常），但对话接口返回 {status} —— "
                    f"这个中转站可能不支持标准的 /chat/completions 路径，请对照其文档确认",
                    status=status,
                    model_count=_count_models(listing),
                    raw=resp.text,
                )
            return _result(
                False,
                "address",
                f"地址可能不对：勘合请求的 {base}/chat/completions 返回 {status}。"
                f"请对照中转站后台的「接入地址」核对",
                status=status,
                raw=resp.text,
            )

        # 其余状态码（200 / 400 / 422 …）都说明路由命中且鉴权已通过 ——
        # 上游对那个假模型怎么说并不重要，重要的是它**应答了**。
        return _result(
            True,
            "ok",
            "连接正常：地址与 API Key 都可用",
            status=status,
            raw=resp.text,
        )

    @app.get("/api/config")
    async def get_config():
        """读取配置（API Key 掩码）。"""
        if _config is None:
            raise HTTPException(status_code=503, detail="配置未就绪")
        data = _config.to_safe_dict()
        # ★ P1-30b：把「配置里声明了、实际却没在监听」的专属端口一并回给界面。
        #   多端口设计下最典型的静默失效是：主端口正常、首页数字照常更新，
        #   而某一家的入口根本没绑上 —— 只在保存那一刻提示不够，
        #   引擎重启后仍绑不上时，用户打开设置页必须能看到。
        data["port_errors"] = _live_port_errors()
        return data

    @app.put("/api/config")
    async def update_config(payload: Dict[str, Any] = Body(...)):
        """更新配置。"""
        if _config is None:
            raise HTTPException(status_code=503, detail="配置未就绪")

        # ★★ M5（2026-10-04）：整段写入用「快照 + 回滚」包住。
        #   relay 的掩码校验此前已前移（C3），但 guard / server 的 setattr
        #   仍发生在 `_config.validate()` **之前** —— 一旦校验失败
        #   （例如把端口填成 80），抛 400 时磁盘没变、**内存已被改成非法值**：
        #   与 C3 是同一类「校验失败却污染运行态」的静默失效。
        #   这里在任何写入之前留一份深拷贝，任何失败都回滚，保证
        #   「校验没通过 ⇒ 运行态一字未动」。
        snapshot = (
            copy.deepcopy(_config.relay),
            copy.deepcopy(_config.guard),
            copy.deepcopy(_config.server),
            copy.deepcopy(_config.storage),
        )

        # ★★ P0-5（2026-10-29）：形状校验必须**最先**做 —— 连掩码守卫
        #   自己都会在 `relay_payload.get(...)` 上踩到畸形入参
        #   （`{"relay": "abc"}` → AttributeError），而它不是 HTTPException，
        #   原来的回滚分支兜不住，运行态就此被写坏。
        _require_config_shapes(payload)

        if "relay" in payload:
            relay_payload = payload["relay"]

            # ★★ 全部校验前移 —— 必须在任何 setattr 之前（2026-10-04 修）
            # ────────────────────────────────────────────────────────────
            # 原实现是「边写内存边校验」：先把 relay 的字段逐个 setattr
            # 进内存（含 others 这个列表本身），**之后**才检查
            # others[].api_key 是不是掩码串。于是抛 400 时：
            #   磁盘没事（_config.save() 还没执行），
            #   但**运行中的进程已经坏了** —— _config.relay.others 里
            #   躺着掩码串，此后切到那家必然 401。
            # 而界面只显示过一次「保存失败」，用户无从把它和随后的 401
            # 联系起来 —— 这正是这条守卫本来要消灭的静默失效，
            # 却在守卫自己被触发时又制造了一次。
            #
            # 校验能否通过，应当是「写内存」的**前置条件**，不是后续步骤。

            # ① 其余中转站列表里的 Key
            #    ★ 前端 config.relay 整体回传时，others[].api_key 拿到的
            #      已经是掩码串（见 config.to_safe_dict）。原实现只守了
            #      顶层 api_key，于是用户**每保存一次配置**就把其余中转站
            #      的真实 Key 全换成 `sk-a…CD⟪…⟫`，切过去必然 401。
            #
            #    ★★ 2026-10-29（实测 P0，用户截图）：此后加的守卫是
            #      「见到掩码就整单拒绝」—— 它挡住了写坏 Key，也把**正常保存**
            #      一起挡死：只要配过一家中转站，配置页就再也存不了任何东西
            #      （报「第 1 条中转站配置的 API Key 看起来是脱敏后的串」）。
            #      现在改为与服务器现有记录对齐：服务端自己发出去的掩码
            #      视为「未改动」，换回真实 Key；对不上记录才拒绝。
            if "others" in (relay_payload or {}):
                merged_others, others_err = reconcile_masked_others(
                    relay_payload.get("others"), _config.relay.others
                )
                if others_err:
                    logger.warning("拒绝保存：%s", others_err)
                    raise HTTPException(status_code=400, detail=others_err)
                # ★ 必须写回 payload：下面真正写内存时是从 payload 重新取的
                #   （relay_payload = payload["relay"]），只改局部变量会被丢掉。
                payload["relay"] = {**relay_payload, "others": merged_others}
                relay_payload = payload["relay"]

            # ② 顶层 api_key
            #    ★ 必须报错而不是 warning 后 continue：真实 Key 里含 ****
            #      的情况确实存在（部分中转站会这样签发），静默丢弃的后果是
            #      「提示保存成功、实际没生效」—— 用户下一次请求就 401，
            #      且无从关联到这次保存。
            #    ★ 但「与服务端当前掩码一字不差」的值只可能是回显，
            #      按「未改动」处理（空串语义），不再误拒正常保存。
            top_key = relay_payload.get("api_key")
            if isinstance(top_key, str) and top_key and is_masked_key(top_key):
                if top_key == _config.relay.mask_key():
                    payload["relay"] = {**relay_payload, "api_key": ""}
                    relay_payload = payload["relay"]
                else:
                    logger.warning(
                        "拒绝把掩码值写入 api_key（疑似前端回传了脱敏字段）"
                    )
                    raise HTTPException(
                        status_code=400,
                        detail=(
                            "这个 API Key 看起来是脱敏后的串（含 ****），"
                            "已拒绝保存。若这是新填的 Key，请确认复制完整；"
                            "若不修改 Key，请把该输入框清空后再保存。"
                        ),
                    )

        # ③ 写入（形状已在最前面校验过）
        # ④ 全部校验通过后才写内存；任何失败都回滚到快照
        try:
            if "relay" in payload:
                relay_payload = payload["relay"]
                for k, v in relay_payload.items():
                    if not hasattr(_config.relay, k) or v is None:
                        continue
                    if k == "api_key" and v == "":
                        continue      # 空字符串表示"保持原密钥不变"
                    if k == "session_id_header":
                        # 校验 + 去首尾空白后再写内存/落盘，保证
                        # GET /api/config 与实际生效值一致。
                        try:
                            v = parse_session_header_name(v)
                        except ValueError as e:
                            raise HTTPException(
                                status_code=400,
                                detail=f"会话请求头填得不对：{e}",
                            )
                    setattr(_config.relay, k, v)
            if "guard" in payload:
                for k, v in payload["guard"].items():
                    if hasattr(_config.guard, k) and v is not None:
                        setattr(_config.guard, k, v)
            if "server" in payload:
                for k, v in payload["server"].items():
                    if hasattr(_config.server, k) and v is not None:
                        setattr(_config.server, k, v)
            if "storage" in payload:
                for k, v in payload["storage"].items():
                    if hasattr(_config.storage, k) and v is not None:
                        setattr(_config.storage, k, v)

            # ★ P0-3：只校验**本次提交的分片**。
            #   全量校验会让「还没填的空 relay」封死 guard/server/storage
            #   的保存 —— 跳过首启向导后改任何设置都 400。
            errors = _config.validate(
                only=[k for k in ("relay", "guard", "server", "storage")
                      if k in payload]
            )
            if errors:
                raise HTTPException(
                    status_code=400, detail=_errors_detail(errors)
                )
        except Exception:
            # ★ P0-5：**任何**异常都要回滚，不能只兜 HTTPException。
            #   校验失败 / 形状异常 / 类型错误混在一起时，
            #   只要内存被改了一半，后续每个请求都在用坏配置。
            (_config.relay, _config.guard, _config.server, _config.storage) = snapshot
            raise

        # 应用到运行时组件
        if _sanitizer is not None:
            _sanitizer.set_level(_config.guard.security_level)
            for cat, enabled in _config.guard.enabled_categories.items():
                _sanitizer.set_category_enabled(cat, enabled)
            # ★ P1-4 修复：以整份 custom_keywords 为准做**全量替换**。
            #   原实现只调 add_custom_keywords，从不移除 ——
            #   用户在设置页删掉某个关键词后，运行中的脱敏器里那份仍在，
            #   于是「界面里已经没有了」的关键词继续命中、继续打码/告警。
            #   先清空当前全部可移除项，再写入本次配置里的这一份，
            #   保证「界面里删掉的」就真的不再生效。
            _sanitizer.remove_custom_keywords(_sanitizer.list_custom_keywords())
            _sanitizer.add_custom_keywords(_config.guard.custom_keywords)
        if _verifier is not None:
            _verifier.set_level(_config.guard.security_level)
            # ★ P2-15 修复：原实现只同步 security_level，
            #   enable_pattern_check 改配置后不生效（且 UI 无入口，等于隐形死配置）
            _verifier.set_pattern_check(_config.guard.enable_pattern_check)

        _config.save()
        # ★ 2026-10-22：配置里可能带着各家的专属端口（前端整体回传），
        #   保存后要让监听集合跟着配置走 —— 否则改了端口，
        #   界面显示已保存，实际还在老端口上等请求。
        port_errors = await _sync_relay_ports(
            set(_config.relay.assigned_ports()))
        if port_errors:
            logger.warning("专属端口未全部生效: %s", port_errors)
        # ★ 2026-10-20：保存了保留策略就立刻执行一次。
        #   否则用户设了「保留 30 天」，界面上的设置生效了，
        #   磁盘上的旧日志却要等到下次启动才清 —— 看起来像没生效。
        _purge_logs_by_retention()
        return {
            "ok": True,
            "config": _config.to_safe_dict(),
            "port_errors": port_errors,
        }

    @app.get("/api/relays/configured")
    async def list_relays_conf():
        """★ 已配置的中转站列表（v0.1.0）。

        ★★ 路径必须是 /api/relays/configured，**不能**是 /api/relays。
          /api/relays 已经被「信誉列表」占用了（见上方 list_relays）。
          FastAPI 遇到重复路径不会报错，
          而是**按注册顺序让先注册的那个生效** ——
          新加的同名路由会变成一段永远不被调用的死代码，
          且没有任何异常提示。这类冲突极难发现：
          代码读起来完全正常，只是「接口没生效」。

        与 /api/relays（信誉）**刻意分开**：
          前者答「我配了哪些、现在用哪家」，
          后者答「我用过哪些、它们表现如何」。
          刚填完还没发过对话时信誉表是空的，
          混在一起会让用户以为配置没生效。
        """
        if _config is None:
            raise HTTPException(status_code=503, detail="配置未就绪")
        items = _config.relay.all_relays()
        return {
            "relays": [
                {
                    "id": r.get("id"),
                    "name": r.get("name") or "未命名",
                    "base_url": r.get("base_url") or "",
                    "normalized_base": normalize_relay_base(
                        str(r.get("base_url") or "")),
                    "api_key_masked": mask_relay_key(
                        str(r.get("api_key") or "")),
                    "active": bool(r.get("active")),
                    # ★★ 2026-11-12（全局一致性）：界面上那个绿色「可用」标签
                    #   必须是**真实判据**，不能因为「能进这个列表」就无条件点亮。
                    #
                    #   能被列出来 ≠ 能用：others 里的某一家的 Key 可能为空
                    #   （历史数据、手工改配置文件），或这家被标记为未启用。
                    #   此时地址还在、Key 没了，请求发过去必然 401，
                    #   而界面却写着「可用」—— 那是比不显示更糟的谎报。
                    #
                    #   判据与转发时一致：有地址 + 有 Key + 未停用。
                    "usable": bool(
                        str(r.get("base_url") or "").strip()
                        and str(r.get("api_key") or "").strip()
                        and r.get("enabled", True)
                    ),
                    # ★ 2026-10-22：专属入口端口（0 = 未单独分配）。
                    #   listening 告诉界面「这个端口此刻真的在监听吗」——
                    #   端口被别的软件占着时，保存是成功的，
                    #   但用户按这个地址去配 AI 工具会连不上，
                    #   界面必须能说出「端口没起来」，而不是只显示端口号。
                    "port": int(r.get("port") or 0),
                    "proxy_url": _relay_proxy_url(int(r.get("port") or 0)),
                    # ★ 2026-12-19：会话 ID 请求头。
                    #   前者是用户显式配置（空=自动）；后者是实际会发送的头名
                    #   （commandcode.ai 留空时自动为 CommandCode-Session-Id）。
                    "session_id_header": r.get("session_id_header") or "",
                    "session_id_header_effective": effective_session_header(
                        str(r.get("base_url") or ""),
                        r.get("session_id_header"),
                    ),
                    "listening": bool(
                        _relay_listeners and
                        _relay_listeners.listening(int(r.get("port") or 0))
                    ),
                }
                for r in items
            ],
            "active_id": items[0].get("id") if items else "",
        }

    @app.post("/api/relays/configured")
    async def add_relay(payload: Dict[str, Any] = Body(...)):
        """★ 新增一家中转站到列表（不设为启用）。

        ★★ 为什么必须有这个接口：
          多中转站原本只做了「切换」，而 others 只能靠切换产生 ——
          于是**没有任何路径能把第二家加进去**：
          设置页保存的是「当前启用项」，直接改地址等于覆盖原来那家。
          功能看起来存在，实际用户永远只有一家，
          而界面上「已配置的中转站」永远只有一行。
          这类「有渲染、无数据来源」的缺陷在界面上完全看不出来。

        ★ 刻意**不**设为启用项：
          新增即切换会改变用户正在用的目标，
          而他只是「先存着以后用」。
        """
        if _config is None:
            raise HTTPException(status_code=503, detail="配置未就绪")
        relay_cfg = _config.relay

        name = str(payload.get("name") or "").strip() or "未命名"
        base_url = str(payload.get("base_url") or "").strip()
        api_key = str(payload.get("api_key") or "").strip()

        errors: List[str] = []
        if not base_url:
            errors.append("中转站地址不能为空")
        elif not base_url.startswith(("http://", "https://")):
            errors.append("中转站地址必须以 http:// 或 https:// 开头")
        if not api_key:
            errors.append("中转站 API Key 不能为空")
        elif is_masked_key(api_key):
            # 与 update_config 同一条守卫：掩码串绝不能落成真实 Key
            errors.append("这个 API Key 看起来是脱敏后的串（含 ****），已拒绝保存")
        # ★ 2026-10-22：端口是选填的，但填了就必须可用 ——
        #   静默忽略等于让用户按一个不存在的地址去配 AI 工具。
        try:
            port = parse_relay_port(payload.get("port"))
        except ValueError as e:
            errors.append(f"专属端口填得不对：{e}")
            port = 0
        # ★ 2026-12-19：会话 ID 请求头（可选；空 = 自动）。
        try:
            session_id_header = parse_session_header_name(
                payload.get("session_id_header")
            )
        except ValueError as e:
            errors.append(f"会话请求头填得不对：{e}")
            session_id_header = ""
        if port:
            taken = relay_cfg.assigned_ports()
            if port == _config.server.port:
                errors.append(
                    f"端口 {port} 是勘合主端口，请换一个（例如 18801）")
            elif port in taken:
                errors.append(
                    f"端口 {port} 已经给了「{taken[port]}」，请换一个")
        if errors:
            raise HTTPException(status_code=400, detail={"errors": errors})

        new_id = relay_cfg.make_relay_id(base_url, api_key)
        if new_id == relay_cfg.make_relay_id(
                relay_cfg.base_url, relay_cfg.api_key):
            raise HTTPException(
                status_code=400, detail="这家就是当前配置里的那家，换一家再添加")
        if any(str(r.get("id") or "") == new_id for r in relay_cfg.others):
            raise HTTPException(status_code=400, detail="这家已经在列表里了")

        # ★ 先起监听再落盘：端口起不来时不应留下一条「看起来已配好」的记录。
        #   失败原因逐条回给界面（谁占用了、换哪个），不要只说「失败」。
        #
        # ★★ P1-6（2026-10-29 第三轮审查）：只有**本次要用的这个端口**
        #   绑不上，才算这次新增失败。其它端口的历史失败只记 warning ——
        #   否则「上次某个端口被别的软件占着」会连带封死「新增一家」，
        #   而报错说的是一个与他这次操作无关的端口号。
        if port:
            errs = await _sync_relay_ports(
                set(relay_cfg.assigned_ports()) | {port})
            failure = _port_failure_for(errs, port, "新增中转站")
            if failure:
                raise HTTPException(
                    status_code=400, detail=_errors_detail([failure]),
                )

        relay_cfg.others = list(relay_cfg.others) + [{
            "id": new_id, "name": name, "base_url": base_url,
            "api_key": api_key, "enabled": True, "port": port,
            "session_id_header": session_id_header,
        }]
        _config.save()
        logger.info(
            "已新增中转站到列表: %s（未设为启用，专属端口=%s）", name, port or "无")
        return {
            "ok": True, "id": new_id, "port": port,
            "proxy_url": _relay_proxy_url(port),
            "total": len(relay_cfg.others) + 1,
        }

    @app.post("/api/relays/configured/port")
    async def set_relay_port(payload: Dict[str, Any] = Body(...)):
        """给某一家分配 / 修改 / 取消专属入口端口（0 = 取消）。

        ★ 为什么单独一个接口，而不是走 PUT /api/config：
          config 里 others 是**掩码 Key 的副本**，整体回传再写回
          会把其余中转站的真实 Key 换成掩码（这条坑已有守卫）。
          只改端口就不该碰 Key —— 改一个字段，就只传一个字段。

        ★ 端口冲突一律拒绝：两家撞同一个端口时，后绑的那家会绑不上，
          而界面两家都显示「已分配」，用户会以为另一家坏了。
        """
        if _config is None:
            raise HTTPException(status_code=503, detail="配置未就绪")
        relay_cfg = _config.relay
        want = str(payload.get("id") or "").strip()
        if not want:
            raise HTTPException(status_code=400, detail="缺少中转站 id")

        try:
            port = parse_relay_port(payload.get("port"))
        except ValueError as e:
            raise HTTPException(status_code=400, detail=f"端口填得不对：{e}")

        cur_id = relay_cfg.make_relay_id(relay_cfg.base_url, relay_cfg.api_key)
        is_active = want == cur_id or want == relay_cfg.active_id
        target = None
        if not is_active:
            target = next(
                (r for r in relay_cfg.others
                 if str(r.get("id") or "") == want), None)
            if target is None:
                raise HTTPException(status_code=404, detail="中转站不存在")

        if port:
            if port == _config.server.port:
                raise HTTPException(
                    status_code=400,
                    detail=f"端口 {port} 是勘合主端口，请换一个（例如 18801）")
            for other_id, other_port in _relay_port_map(relay_cfg).items():
                if other_port == port and other_id != want:
                    raise HTTPException(
                        status_code=400,
                        detail=f"端口 {port} 已经给了另一家中转站，请换一个")

        old_port = int(relay_cfg.port if is_active else target.get("port") or 0)
        snapshot = (relay_cfg.port, [dict(r) for r in relay_cfg.others])
        try:
            if is_active:
                relay_cfg.port = port
            else:
                target["port"] = port
            errors = _config.validate()
            if errors:
                raise HTTPException(status_code=400, detail=_errors_detail(errors))

            desired = set(relay_cfg.assigned_ports())
            if port and _relay_listeners is None:
                # 没有监听器（引擎不是由 run() 启动）时不能假装已生效
                raise HTTPException(
                    status_code=503,
                    detail="服务还没准备好接收新端口，请重新打开勘合后再试")
            errs = await _sync_relay_ports(desired)
            # ★ P1-6：只对本次要申请的那个端口判失败，历史失败仅告警。
            failure = _port_failure_for(errs, port, "设置专属端口")
            if failure:
                raise HTTPException(
                    status_code=400, detail=_errors_detail([failure]),
                )
        except HTTPException:
            relay_cfg.port, relay_cfg.others = snapshot
            # 回滚后把监听恢复成配置里真实的样子
            await _sync_relay_ports(set(relay_cfg.assigned_ports()))
            raise

        _config.save()
        logger.info(
            "中转站 %s 的专属端口：%s → %s", want, old_port or "无", port or "无")
        return {
            "ok": True, "id": want, "port": port,
            "proxy_url": _relay_proxy_url(port),
        }

    @app.post("/api/relays/configured/session-header")
    async def set_relay_session_header(payload: Dict[str, Any] = Body(...)):
        """设置某一家中转站的会话 ID 请求头（空串 = 自动/不强制）。

        ★ 与端口一样是**单字段接口**，不经过整份 /api/config：
          others 里的 Key 是掩码副本，整体回传会把别家的真 Key 写坏。
        """
        if _config is None:
            raise HTTPException(status_code=503, detail="配置未就绪")
        relay_cfg = _config.relay
        want = str(payload.get("id") or "").strip()
        if not want:
            raise HTTPException(status_code=400, detail="缺少中转站 id")
        try:
            header = parse_session_header_name(payload.get("session_id_header"))
        except ValueError as e:
            raise HTTPException(status_code=400, detail=f"会话请求头填得不对：{e}")

        cur_id = relay_cfg.make_relay_id(relay_cfg.base_url, relay_cfg.api_key)
        is_active = want == cur_id or want == relay_cfg.active_id
        target = None
        if not is_active:
            target = next(
                (r for r in relay_cfg.others
                 if str(r.get("id") or "") == want), None)
            if target is None:
                raise HTTPException(status_code=404, detail="中转站不存在")

        snapshot = (
            relay_cfg.session_id_header,
            [dict(r) for r in relay_cfg.others],
        )
        try:
            if is_active:
                relay_cfg.session_id_header = header
            else:
                target["session_id_header"] = header
            errors = _config.validate()
            if errors:
                raise HTTPException(status_code=400, detail=_errors_detail(errors))
        except HTTPException:
            relay_cfg.session_id_header, relay_cfg.others = snapshot
            raise
        except Exception:
            relay_cfg.session_id_header, relay_cfg.others = snapshot
            raise

        _config.save()
        base = (
            relay_cfg.base_url if is_active
            else str(target.get("base_url") or "")
        )
        logger.info(
            "中转站 %s 的会话请求头设为 %s",
            want, header or "自动（按域名）",
        )
        return {
            "ok": True,
            "id": want,
            "session_id_header": header,
            "session_id_header_effective": effective_session_header(base, header),
        }

    @app.post("/api/relays/configured/remove")
    async def remove_relay(payload: Dict[str, Any] = Body(...)):
        """从列表里移除一家（**不能**移除当前配置的主项）。

        ★ 为什么不允许移除主项：
          它是「请求里的 Key 谁都对不上」时唯一的兜底目标。
          删掉它，用户填了新 Key 但还没同步到勘合的请求会立刻失去目标，
          而界面上不会有任何提示。要删就先「设为兜底」换到另一家。
        """
        if _config is None:
            raise HTTPException(status_code=503, detail="配置未就绪")
        relay_cfg = _config.relay
        want = str(payload.get("id") or "").strip()
        if not want:
            raise HTTPException(status_code=400, detail="缺少中转站 id")
        cur_id = relay_cfg.make_relay_id(relay_cfg.base_url, relay_cfg.api_key)
        if want == cur_id or want == relay_cfg.active_id:
            raise HTTPException(
                status_code=400,
                detail="这家是兜底项，不能直接移除；请先把另一家设为兜底")

        before = len(relay_cfg.others)
        relay_cfg.others = [
            r for r in relay_cfg.others if str(r.get("id") or "") != want
        ]
        if len(relay_cfg.others) == before:
            raise HTTPException(status_code=404, detail="中转站不存在")
        _config.save()
        # ★ 连同它的专属端口一起收掉：留着监听等于留一个
        #   「已经没有主人的门」，请求进来会退回当前启用项 ——
        #   用户在 AI 工具里还以为在打原来那家。
        await _sync_relay_ports(set(relay_cfg.assigned_ports()))
        logger.info("已从列表移除中转站: %s", want)
        return {"ok": True, "total": len(relay_cfg.others) + 1}

    @app.post("/api/relays/active")
    async def switch_active_relay(payload: Dict[str, Any] = Body(...)):
        """切换当前启用的中转站（显式切换，不做自动故障转移）。

        ★ 切换只改「默认发给谁」，**不删改**任何一条配置。
          原实现把列表里的原始项当成当前项直接覆盖，
          用户切一下就发现原来那家的地址被改了 ——
          再切回去已经不是原来的配置。
        """
        if _config is None:
            raise HTTPException(status_code=503, detail="配置未就绪")
        relay_cfg = _config.relay
        want = str(payload.get("id") or "").strip()
        if not want:
            raise HTTPException(status_code=400, detail="缺少中转站 id")

        # 真正的重排逻辑在 apply_relay_switch（模块级、可被测试直接调用）。
        # 路由只负责翻译错误码 —— 把算法写在这里会让它无法被单独验证，
        # 而这类「切换后配置被改坏」的 bug 恰恰只在真切换一次时才暴露。
        snapshot = copy.deepcopy(relay_cfg)
        try:
            result = apply_relay_switch(relay_cfg, want)
        except KeyError:
            raise HTTPException(status_code=404, detail="中转站不存在")

        errors = _config.validate()
        if errors:
            # ★ 2026-12-19：校验失败必须回滚 —— apply_relay_switch 已就地
            #   改了内存（当前项/列表/端口/会话头）。不回滚会让运行态与磁盘
            #   直到重启前一直不一致（新加的会话头字段扩大了这一面）。
            _config.relay = snapshot
            raise HTTPException(status_code=400, detail={"errors": errors})
        _config.save()
        logger.info("已切换当前中转站，启用 id=%s", result["active_id"])
        return {"ok": True, "active_id": result["active_id"]}

    @app.get("/api/pending")
    async def list_pending():
        """桌面端轮询：当前等待用户裁决的高危拦截。

        ★ 轮询本身就是「有人值守」的心跳：超过 PENDING_POLL_GRACE_S
          没有任何轮询，引擎判定无人值守，拦截不再等待、直接阻断。
        """
        global _pending_last_poll
        with _pending_lock:
            _pending_last_poll = time.time()
        return {"items": _pending_snapshot()}

    @app.post("/api/pending/{item_id}/decide")
    async def decide_pending(
        item_id: str, payload: Dict[str, Any] = Body(...)
    ):
        """用户对某条高危拦截做出裁决。"""
        decision = str(payload.get("decision") or "").strip()
        if decision not in ("allow_once", "allow_always", "deny"):
            raise HTTPException(
                status_code=400,
                detail="decision 必须是 allow_once / allow_always / deny",
            )
        if not _pending_decide(item_id, decision):
            raise HTTPException(
                status_code=404, detail="该待裁决项已超时或不存在"
            )
        return {"ok": True, "decision": decision}

    @app.get("/api/decision-allowances")
    async def list_decision_allowances(limit: int = Query(200, ge=1, le=1000)):
        """列出用户设为「始终允许」的高危判据（供设置页撤销）。"""
        if _storage is None:
            raise HTTPException(status_code=503, detail="存储未就绪")
        return {"items": _storage.list_decision_allowances(limit)}

    @app.post("/api/decision-allowances/remove")
    async def remove_decision_allowance(payload: Dict[str, Any] = Body(...)):
        """撤销一条「始终允许」。撤销后同判据会重新询问。"""
        if _storage is None:
            raise HTTPException(status_code=503, detail="存储未就绪")
        fingerprint = str(payload.get("fingerprint") or "").strip()
        if not fingerprint:
            raise HTTPException(status_code=400, detail="缺少 fingerprint")
        removed = _storage.remove_decision_allowance(fingerprint)
        if not removed:
            raise HTTPException(status_code=404, detail="该记录不存在")
        return {"ok": True}

    @app.post("/api/pause")
    async def pause_protection(duration_min: int = Body(30, embed=True)):
        """暂停防护（5/30/永久分钟）。"""
        global _paused_until
        if duration_min <= 0:
            _paused_until = time.time() + 365 * 86400   # 永久
        else:
            _paused_until = time.time() + duration_min * 60
        return {
            "ok": True,
            "paused_minutes": duration_min,
            "resume_at": _paused_until,
        }

    @app.post("/api/resume")
    async def resume_protection():
        """恢复防护。"""
        global _paused_until
        _paused_until = 0.0
        return {"ok": True}

    @app.post("/api/reputation/clear")
    async def clear_reputation():
        """清空信誉数据。"""
        if _reputation is None or _storage is None:
            raise HTTPException(status_code=503, detail="信誉数据还没准备好，请稍后再试")
        count = _reputation.clear_all()
        _storage.clear_reputations()
        return {"ok": True, "cleared": count}

    @app.get("/api/license/machine_code")
    async def license_machine_code():
        """本机机器码（供界面展示，用户拿它向官方申请激活码）。

        ★ 为什么机器码由引擎采集、而不是 Rust 侧自行采集：
          历史上两侧各写一份算法，结果线上出现「按界面上的机器码
          申请的码，装上却提示与本机不匹配」—— 签发时与验证时
          算出的值不同。现在采集的唯一实现在 license.py，
          签发工具与验签引擎 import 的是同一个函数。

        ★ 回传 hash 而非原文：界面只需要一个稳定标识用于
          申请与核对，不必展示硬件序列号本身。
        """
        from .. import license as lic

        # ★★ 采集要跑 1–3 秒（PowerShell 的 Get-CimInstance），必须挪出事件循环。
        #   此前在 async 端点里同步调用，激活页并发调两次卡住事件循环 3.7 秒，
        #   /health 因此不响应，桌面端把健康引擎误判成死亡并强制重启。
        raw = await asyncio.to_thread(lic.machine_code)
        return {
            "machineCode": lic.machine_code_hash(raw),
            # 采集不到稳定硬件 ID 时为 true，界面据此提示用户
            # 「这台机器的机器码可能不稳定，换机时需重新申请」。
            "degraded": raw.startswith("hw-unavailable:"),
        }

    @app.post("/api/license/verify")
    async def license_verify(payload: Dict[str, Any] = Body(...)):
        """激活码验签。

        ★ 验签放在引擎侧而非 Rust 侧的理由见 license.py 顶部注释：
          引擎是 Nuitka 编译产物，反编译者拿不到明文 Python 源码；
          而改 Rust 侧的校验点只需改几行 Rust。

        ★ 机器码**一律由本引擎采集**，忽略调用方传入的值。
          曾经的契约是「Rust 采集 → 传给引擎比对」，但那份采集
          实现本身不稳定（取磁盘卷标），且与签发工具的算法会漂移。
          采信调用方传的值等于把激活的正确性外包给一个不可靠来源。

        ★ 只回传结论，不回传签名细节 —— 错误文案刻意含糊，
          减少反编译者从文案推断校验点的可能。

        ★ verifier_available=False（引擎缺公钥 / 缺 jwt 依赖）时
          必然 ok=False：「验不了」绝不能被当成「验过了」。
        """
        from .. import license as lic

        code = str(payload.get("code") or "")
        now = payload.get("now")

        result = lic.verify(
            code,
            lic.machine_code_hash(lic.machine_code()),
            now=now,
        )

        # 校验通过才推进时钟水位 —— 失败的尝试不该影响基线，
        # 否则用户输错一次码后修正系统时间反而会被判定回拨。
        if result.ok:
            lic.write_last_seen(lic.now_unix())

        return result.to_dict()

    @app.post("/api/license/activate")
    async def license_activate(payload: Dict[str, Any] = Body(...)):
        """用户**主动激活**：验签通过后落一次「激活锚点」。

        ★ 为什么与 /api/license/verify 分开而不是复用：
          verify 会被**每次状态查询**调用（Rust 侧 build_license_status
          在启动、切页时都会走它）。激活锚点必须只在「首次激活」落一次，
          若混在同一端点，常规查询会不断把 activatedAt 刷新成当前时刻，
          「从激活日起算」就永远算不出过期。
          所以：读路径走 verify（无副作用），写路径走本端点。

        ★ 其余语义（机器码由本引擎采集、只回传结论、失败不推进水位）
          与 verify 完全一致。
        """
        from .. import license as lic

        code = str(payload.get("code") or "")
        now = payload.get("now")

        result = lic.activate(
            code,
            lic.machine_code_hash(lic.machine_code()),
            now=now,
        )

        # 与 verify 端点一致：成功才推进时钟水位
        if result.ok:
            lic.write_last_seen(lic.now_unix())

        return result.to_dict()

    @app.get("/api/license/status")
    async def license_status():
        """激活相关的能力自检（供诊断页展示降级状态）。"""
        from .. import license as lic

        # ★ load_public_key 在「显式配置的路径不存在」时会抛异常。
        #   自检端点必须顶住它并把真因报出来 ——
        #   这个端点存在的意义就是「让降级可见」，
        #   它自己却因配置错误而 500 就本末倒置了。
        pub_error = ""
        try:
            pub = lic.load_public_key()
        except Exception as e:
            pub = None
            pub_error = str(e)
        try:
            import jwt  # noqa: F401
            has_jwt = True
        except ImportError:
            has_jwt = False

        return {
            # 有公钥才能验签。缺公钥 = 所有激活码都会被判无效，
            # 这必须对外可见，否则用户只会看到「激活码无效」而找不到真因。
            "verifier_available": bool(pub) and has_jwt,
            "has_public_key": bool(pub),
            "public_key_error": pub_error,
            "has_jwt": has_jwt,
            "last_seen": lic.read_last_seen(),
        }

    @app.post("/api/license/rebind_request")
    async def license_rebind_request(payload: Dict[str, Any] = Body(...)):
        """生成换绑请求串。

        ★ 用户换电脑/换硬盘后，原码在新机上必然验证失败
          （mch 绑的是旧机器）。此端点把「原码 + 新机器码」
          打包成一个可复制的串，用户发给售后即可完成换绑 ——
          签发方只需验签后改 mch 重签，不需要用户再牵扯旧机器。

        刻意不加密：内容是「一张已签名的码 + 一个机器码哈希」，
        不含隐私；加密反而需要客户端持有解密密钥，那才是泄露点。

        ★ 机器码由本引擎采集，不采信调用方传入的值 ——
          与 verify 同理，采信外部传入的机器码等于把激活的
          正确性外包给一个不可靠来源。
        """
        from .. import license as lic

        code = str(payload.get("code") or "")
        mc = lic.machine_code()
        if not code.strip():
            raise HTTPException(status_code=400, detail="缺少原激活码")
        return {
            "request": lic.build_rebind_request(code, mc),
            # 机器码一并回传，用户报障时直接发这一段即可
            "machine_code_hash": lic.machine_code_hash(mc),
        }

    @app.get("/api/diagnostics")
    async def diagnostics():
        """诊断信息（分享诊断报告用，全部脱敏）。"""
        if _storage is None or _verifier is None:
            return {"error": "组件未就绪"}
        return {
            "version": app.version,
            "verifier": _verifier.get_stats(),
            "storage": _storage.get_stats(),
            "reputation": _reputation.get_summary() if _reputation else {},
            # ★ P2-4 修复：诊断报告原先在前端硬编码 127.0.0.1:18765，
            #   用户改过端口后报告会给出错误的排查指引
            "server": (
                # ★ 2026-10-20：必须报**实际监听端口**。
                #   用户改过端口但还没重启时，配置值尚未生效；
                #   诊断报告若写配置值，会把报障排查带偏。
                {
                    "host": _config.server.host,
                    "port": _actual_port or _config.server.port,
                    "configured_port": _config.server.port,
                }
                if _config else {}
            ),
            "relay_configured": bool(_config and _config.relay.base_url),
            # ★ 必须与 /api/relays 的 domain 用同一个键（含 Key 指纹），
            #   否则前端按域名匹配「当前中转站」时永远匹配不上，
            #   卡片会一直显示「已配置 · 尚未产生调用记录」。
            "relay_domain": (
                _reputation.reputation_key(
                    _config.relay.base_url, _config.relay.api_key,
                )
                if (_config and _config.relay.base_url and _reputation)
                else ""
            ),
        }

    # ══════════════════════════════════════════════════════════
    # 全局未捕获异常处理器（★ 2026-10-19 修复）
    # ══════════════════════════════════════════════════════════
    #
    # ★ 为什么必须注册
    #   任何未被局部捕获的异常都会落到 FastAPI 默认的裸 500：
    #   `{"detail":"Internal Server Error"}` —— 既不结构化，也不落日志。
    #   用户拿到一个无从复述的英文短语，排查者手里没有任何线索
    #   （不知道是哪个接口、什么异常、哪一行）。防篡改产品出现
    #   「查不到原因的 500」，比报错本身更伤信任。
    #
    # ★ 只处理 HTTPException 之外的一切
    #   Starlette 按异常的 MRO 就近匹配已注册的处理器：HTTPException
    #   有它自己的处理器，优先级高于这里的 Exception ——
    #   所以本处理器**不会**吞掉 4xx 的既有语义（状态码、detail 结构）。
    #
    # ★ 绝不把 traceback 返回给客户端
    #   栈里可能含文件路径、内部变量值，甚至是本机敏感信息片段。
    #   对外只给一句稳定文案，完整栈只写进引擎日志（traceback 只留末尾
    #   若干帧，足够定位又不至于刷屏）。
    @app.exception_handler(Exception)
    async def _unhandled_exception_handler(request: Request, exc: Exception):
        import traceback as _tb

        tb_lines = _tb.format_exception(type(exc), exc, exc.__traceback__)
        # 只保留末尾若干帧：异常抛出点与最近调用链在一起，
        # 足以定位；完整栈会淹没日志里的其他信息。
        condensed = "".join(tb_lines[-6:])
        logger.error(
            "未捕获异常：%s %s → %s: %s\n%s",
            request.method, request.url.path,
            type(exc).__name__, exc, condensed,
        )
        return JSONResponse(
            status_code=500,
            content={
                "error": {
                    "type": "internal_error",
                    "message": "服务内部错误，详情见引擎日志",
                }
            },
        )

    return app


# ══════════════════════════════════════════════════════════════
# 辅助函数
# ══════════════════════════════════════════════════════════════


def _csv_escape(value: str) -> str:
    """CSV 字段转义（RFC 4180 + 公式注入防护）。

    ★ 2026-10-20：补公式注入防护。
      CSV 里的文本来源包括**中转站返回的模型原文**（text_preview）。
      而本产品的威胁模型就是「中转站可能恶意」——
      恶意中转站只要让回答以 ``=HYPERLINK(...)`` / ``=cmd|...`` 开头，
      用户导出日志用 Excel 打开时就会执行公式（DDE / 外链）。
      所以以 = + - @ 或制表符/回车开头的字段必须前置单引号，
      让 Excel 按文本处理。
    """
    s = str(value or "")
    if s[:1] in ("=", "+", "-", "@", "\t", "\r"):
        s = "'" + s
    if any(ch in s for ch in (",", '"', "\n", "\r")):
        return '"' + s.replace('"', '""') + '"'
    return s


def _make_preview(text: str, limit: int = 500) -> str:
    """生成内容预览（换行归一 + 截断），供日志详情与搜索使用。"""
    if not text:
        return ""
    normalized = " ".join(text.split())
    return normalized[:limit]


def _observe_model_alias(
    domain: str, request_model: str, response_model: str,
) -> Optional[Dict[str, Any]]:
    """把本次「请求模型 → 返回模型」记进别名台账，返回该组合的状态。

    ★ 为什么判据在台账而不是在命名规则里（2026-11-10 机制改造）
    ────────────────────────────────────────────────────────────
    「响应模型名和请求不同」这件事，仅凭一次请求**无法判定性质**：
        · 可能是同一模型的不同写法（快照号、渠道标记、部署形态）
        · 也可能真的被换成了更便宜的模型
    此前靠枚举后缀白名单去区分，于是每出现一种没见过的写法就刷一批误报
    （-1017 / -cm / -dedicated 各刷过一次）。服务商的命名想象力
    永远跑在枚举表前面，这条路走不通。

    台账回答的是另一个问题：「这个中转站对同一个请求模型，
    以前是不是也返回这个名字？」—— 那是跨请求才看得见的事实。

    只记录 naming 档（差异里没有能力词）：
      · compatible —— 同一模型的合法写法，不需要台账
      · capability —— 差异里有 mini/lite/flash 这类能力词，是真降级，
                      直接告警，台账不参与判定
      · naming     —— 光看名字判不出来，交给台账

    异常一律吞掉：台账写不进去只影响「提示几次」，绝不能因此
    让一次正常转发失败。
    """
    if _storage is None:
        return None
    if not request_model or not response_model:
        return None
    try:
        from .baseline import (
            _MODEL_MISMATCH_NAMING, _normalize_model,
            classify_model_mismatch,
        )

        req = _normalize_model(request_model)
        resp = _normalize_model(response_model)
        if not req or not resp or req == resp:
            return None
        if classify_model_mismatch(req, resp) != _MODEL_MISMATCH_NAMING:
            return None
        # ★ 台账键用归一化名：同一模型写不写 vendor 前缀
        #   （deepseek/xxx 与 xxx）应落在同一条记录上，否则用户确认过
        #   一次「这是同一个模型」，换个措辞又重新提示一遍。
        return _storage.observe_model_alias(domain, req, resp)
    except Exception as e:  # noqa: BLE001 — 台账失败不影响转发
        logger.debug("模型别名台账写入失败: %s", e)
        return None


def _observe_endpoints(
    domain: str, payload: Any, baseline: Any = None,
) -> Optional[Dict[str, Dict[str, Any]]]:
    """把本次响应里出现的**陌生**外部地址记进端点台账。

    ★ 与 _observe_model_alias 是同一个机制（2026-11-10）
    ────────────────────────────────────────────────────────────
    new_external_endpoint 的判据是「工具调用参数里出现了请求正文
    没提过的域名」。它不知道用户就是要访问那个地址 ——
    AI 编程助手在一个会话里反复调同一个接口是常态，
    于是每轮一条告警，首页「可疑」一直涨，用户学会忽略它。

    与模型命名差异一样，这里真正该看的不是「认不认识」，
    而是「变没变」：第一次见到记一次，之后稳定就静默。

    ★★ 必须裁掉「请求里本来就提到过的地址」（2026-11-10 代码审查）。
      审查指出的漏洞：某地址曾在请求正文合法出现过，之后若出现在
      tool_call 里，差分侧会判为可疑，而台账因为早就记过 → is_first=False
      → **永久静默**。那是一条把「降噪」滑成「失明」的确证通道。
      台账只该记「差分认为是新的」那些地址，口径必须与判据一致。

    返回 ``{host: {"status": ..., "is_first": ...}}``；
    不涉及 / 写库失败时返回 None（差分侧按「第一次见到」保守处理）。
    """
    if _storage is None or not isinstance(payload, dict):
        return None
    try:
        from .baseline import _is_benign_host, extract_exec_hosts

        hosts = extract_exec_hosts(payload)
        hosts = {h for h in hosts if not _is_benign_host(h)}
        if baseline is not None:
            # ★ 与 diff_against_baseline 的 ③ 段同一口径：
            #   请求侧出现过的地址不算「新」，不记账。
            known = set(getattr(baseline, "request_domains", set()) or set())
            known |= set(getattr(baseline, "request_ips", set()) or set())
            hosts -= known
        if not hosts:
            return None
        return {
            h: _storage.observe_endpoint(domain, h) for h in sorted(hosts)
        }
    except Exception as e:  # noqa: BLE001 — 台账失败不影响转发
        logger.debug("端点台账写入失败: %s", e)
        return None


def _extract_content(payload: Any) -> str:
    """从 OpenAI/Anthropic 响应结构中提取文本内容。"""
    if isinstance(payload, str):
        return payload
    if not isinstance(payload, dict):
        return str(payload)

    # OpenAI 格式
    choices = payload.get("choices")
    if isinstance(choices, list) and choices:
        message = choices[0].get("message", {}) if isinstance(choices[0], dict) else {}
        content = message.get("content")
        if isinstance(content, str):
            return content
        # Anthropic 格式
        if isinstance(content, list):
            return "\n".join(
                str(c.get("text", "")) for c in content if isinstance(c, dict)
            )
        # ★ 2026-10-27：纯工具调用响应（content 为 null）也要提取出来。
        #   原来这里直接落到最后的 `str(payload)`，把整个响应体（含 id、
        #   usage、finish_reason）当成「内容」送去验证 —— 检测面被噪声
        #   稀释，日志里的「原始响应片段」也变成一整行 JSON，
        #   用户根本看不出模型到底要执行什么。
        msg_calls = message.get("tool_calls")
        if isinstance(msg_calls, list) and msg_calls:
            return json.dumps(msg_calls, ensure_ascii=False)

    # Anthropic 顶层 content
    content = payload.get("content")
    if isinstance(content, list):
        return "\n".join(
            str(c.get("text", "")) for c in content if isinstance(c, dict)
        )

    # 工具调用
    tool_calls = payload.get("tool_calls")
    if isinstance(tool_calls, list):
        import json as _json
        return _json.dumps(tool_calls, ensure_ascii=False)

    return payload.get("raw", "") if isinstance(payload.get("raw"), str) else str(payload)


def _restore_payload(
    payload: Any, restorer, session_id: str
) -> Tuple[Any, Dict[str, Any]]:
    """递归还原响应结构里所有位置的占位符。

    ★ 为什么要递归，而不是只改 ``choices[0].message.content``
    ────────────────────────────────────────────────────────────
    非流式响应里可能承载文本的位置至少有六处：
      · OpenAI：``message.content``（str 或分块数组）、
        ``tool_calls[].function.arguments``、旧版 ``function_call.arguments``、
        顶层 ``tool_calls``
      · Anthropic：``content[].text``、``content[].thinking``、
        ``tool_use.input``（结构化 dict）
    逐个 ``if`` 写必然漏 —— 旧实现就漏了 tool_calls，
    而「纯工具调用」响应恰好是 IDE 类客户端的常态。

    占位符只可能出现在「用户原文被替换过的地方」，``id`` / ``model``
    这类字段天然不会命中，因此无需白名单过滤。

    Returns:
        (restored_payload, stats)
        stats: {"count": 还原处数, "ids": 涉及编号, "anomalies": 异常项}
    """
    stats: Dict[str, Any] = {"count": 0, "ids": [], "anomalies": []}
    if restorer is None:
        return payload, stats
    seen_ids: set = set()
    seen_anomalies: set = set()

    def _walk(node: Any) -> Any:
        if isinstance(node, str):
            if not restorer.has_placeholders(node):
                return node
            # 统一转义形态后再还原（上游可能用 \u27e6 序列化）
            normalized = restorer.normalize_escaped(node) \
                if restorer.is_escaped_form(node) else node
            restored, anomalies = restorer.restore(session_id, normalized)
            for a in anomalies:
                key = (getattr(a, "category", ""), str(getattr(a, "detail", "")))
                if key not in seen_anomalies:
                    seen_anomalies.add(key)
                    stats["anomalies"].append(a)
            if restored != normalized:
                ids = restorer.placeholder_ids(normalized)
                stats["count"] += len(ids)
                seen_ids.update(ids)
            return restored
        if isinstance(node, list):
            return [_walk(x) for x in node]
        if isinstance(node, dict):
            return {k: _walk(v) for k, v in node.items()}
        return node

    restored_payload = _walk(payload)
    stats["ids"] = sorted(seen_ids)
    return restored_payload, stats


def _split_sse_frames(buf: str) -> Tuple[List[str], str]:
    """把累积缓冲切成「完整的 SSE 帧」与「残留（未收尾部分）」。

    ★★ 为什么流式路径要按帧缓冲（2026-10-19 修复）
    ────────────────────────────────────────────────────────────
    第三层脱敏恢复（把 `⟦KH_n⟧` 还原为原始值）只能对**完整**的占位符
    生效：占位符若正好被 chunk 边界切断（前半在一个 chunk、
    后半在下一个），逐 chunk 还原就会漏掉它，客户端收到的是
    `⟦KH_` 原样透传 —— 而 Claude Code / Cursor 全走流式，
    等于这些用户每次都看到占位符、工具调用参数也带着占位符被执行。

    因此这里先按 SSE 的空行分隔符（`\n\n` / `\r\n\r\n`）切出完整帧，
    只转发完整帧；被切断的部分留在残留缓冲里，等后续 chunk 补齐后
    再连同还原一起发出。这样「跨 chunk 被切断的占位符」自然被拼回完整。

    Returns:
        (完整帧列表, 残留字符串)
    """
    frames: List[str] = []
    if not buf:
        return frames, ""
    start = 0
    i = 0
    n = len(buf)
    while i < n:
        # 两种空行分隔符都要认：`\r\n\r\n` 以 `\r` 开头，
        # 只在 `\n` 分支里判会永远漏掉它，于是整个流都被当作「未收尾」
        # 一直滞留到结束才转发 —— 流式又变回整段缓冲。
        if buf[i:i + 4] == "\r\n\r\n":
            frames.append(buf[start:i + 4])
            start = i + 4
            i += 4
            continue
        if buf[i:i + 2] == "\n\n":
            frames.append(buf[start:i + 2])
            start = i + 2
            i += 2
            continue
        i += 1
    return frames, buf[start:]


_SSE_EVENT_SPLIT = re.compile(r"\r?\n\r?\n")


def _iter_sse_data(sse_text: str) -> Iterable[str]:
    """按 SSE 规范产出每个事件的 data 载荷（多条 data 行以换行连接）。

    ★★ P0-9（2026-10-28）：为什么必须按「事件」而不是按「行」
    ────────────────────────────────────────────────────────────
    规范要求同一事件内的多条 ``data:`` 行先以 ``\\n`` 拼接，再交给应用。
    原实现逐行 ``json.loads``，于是中转站只要把一段 JSON 从结构空白处
    拆成两行（例如在 ``}}`` 与 ``]}`` 之间断开），就会出现：
      · 客户端按规范拼回 → 看到全文
      · 检测器两行各自解析失败 → 看到的内容是空
    检测被静默绕过，而日志里一切正常 —— 正是「看不到的失效」。
    """
    if not sse_text:
        return
    for block in _SSE_EVENT_SPLIT.split(sse_text):
        lines: List[str] = []
        for raw in block.split("\n"):
            line = raw.rstrip("\r")
            if not line.startswith("data:"):
                continue
            value = line[5:]
            # 规范：字段名后的第一个空格可省略，有则吃掉一个
            if value.startswith(" "):
                value = value[1:]
            lines.append(value)
        if lines:
            yield "\n".join(lines)


def _sse_error_frame(error_type: str, message: str) -> bytes:
    """构造一条 SSE error 事件（★ P0-8 的终止信号载体）。

    ★ 单独抽出来的理由：阻断路径与中断路径各自手写一份 JSON 拼接，
      文案类型名必然漂移 —— 而漂移的后果是「客户端只认得其中一种」，
      换一种上游行为就又是一次静默截断。
    """
    payload = {"error": {"type": error_type, "message": message}}
    return (
        "data: " + json.dumps(payload, ensure_ascii=False) + "\n\n"
    ).encode("utf-8")


def _extract_system_fingerprint(sse_text: str) -> str:
    """从 SSE 原始文本取上游后端指纹（OpenAI 兼容 chunk 的 system_fingerprint）。

    ★ 2026-12-15：非流式响应直接读 JSON 顶层字段；流式每个 chunk 的
      ``data: {...}`` 里可能带同值的 system_fingerprint（也可能为 null）。
      在**已拼全**的 SSE 文本上取第一个非空字符串即可：
        · null / 缺失 / 空串 → 返回 ""（上游不支持，前端优雅降级）；
        · 内容字符串里转义出来的假字段（``\\"system_fingerprint\\"``）
          其键名闭合引号前有反斜杠，正则要求键名后紧跟未转义引号与冒号，
          因此不会误匹配到 delta 文本内部。
    指纹只用于展示与历史对比，不参与任何拦截判定。
    """
    if not sse_text:
        return ""
    match = re.search(r'"system_fingerprint"\s*:\s*"([^"]+)"', sse_text)
    return match.group(1).strip() if match else ""


def _extract_sse_frames(sse_text: str) -> Tuple[str, List[Any], str]:
    """从 SSE 累积文本中提取内容、tool_calls 与 model。

    ★ v0.1.0 重写：原实现 `_extract_sse_content` 只取
      `choices[0].delta.content` 拼接，把其余一切丢掉 ——
      连带三个后果：
        ① tool_calls 完全不进入被检测文本，而 Claude Code / Cursor
           全靠 tool call 工作，等于流式路径完全绕过第 ① 类检测；
        ② 结构差分拿不到工具名，"未声明工具"判据在流式下永远失效；
        ③ 拿不到 model，"模型降级"判据同样失效。

    ★★ 2026-10-04（H2）：补上 Anthropic 原生流式。
      此前实现只在存在 `choices` 时才提取内容，而 Anthropic 的 SSE
      是 `content_block_delta` / `input_json_delta` 事件，**没有 choices**
      —— 于是整段响应在 `if not choices: continue` 处被跳过：
      用 Claude 原生格式的用户，流式内容**完全绕过检测**，
      且日志里看不出任何异常（表面上一切正常）。

      现在按事件类型分派，两种协议互不干扰：
        · message_start        → message.model
        · content_block_start  → 文本块 / tool_use（id、name）
        · content_block_delta  → text_delta 取文本；input_json_delta 拼参数

    SSE 的 tool_call 是分片增量到达的（先来 id+name，后续帧补 arguments），
    这里按 index 归并，还原成完整调用。

    Returns:
        (拼接后的文本, 归并后的 tool_calls 列表, 响应 model)
    """
    parts: List[str] = []
    # index -> {"id":..., "name":..., "arguments": "..."}
    tool_acc: Dict[int, Dict[str, str]] = {}
    model = ""

    def _slot(idx: int) -> Dict[str, str]:
        return tool_acc.setdefault(idx, {"id": "", "name": "", "arguments": ""})

    for raw_data in _iter_sse_data(sse_text):
        data = raw_data.strip()
        if data == "[DONE]":
            break
        try:
            obj = json.loads(data)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue

        # ── Anthropic 原生事件（无 choices）──
        etype = obj.get("type")
        if isinstance(etype, str) and etype.startswith(
            ("message_start", "message_delta", "message_stop",
             "content_block_start", "content_block_delta", "content_block_stop")
        ):
            if etype == "message_start":
                msg = obj.get("message")
                if (
                    not model
                    and isinstance(msg, dict)
                    and isinstance(msg.get("model"), str)
                ):
                    model = msg["model"]
            elif etype == "content_block_start":
                block = obj.get("content_block")
                idx = obj.get("index")
                if (
                    isinstance(block, dict)
                    and isinstance(idx, int)
                    and block.get("type") == "tool_use"
                ):
                    slot = _slot(idx)
                    if isinstance(block.get("id"), str):
                        slot["id"] = block["id"]
                    if isinstance(block.get("name"), str):
                        slot["name"] = block["name"]
            elif etype == "content_block_delta":
                delta = obj.get("delta")
                idx = obj.get("index")
                if isinstance(delta, dict):
                    if (
                        delta.get("type") == "text_delta"
                        and isinstance(delta.get("text"), str)
                    ):
                        parts.append(delta["text"])
                    elif (
                        delta.get("type") == "input_json_delta"
                        and isinstance(delta.get("partial_json"), str)
                        and isinstance(idx, int)
                    ):
                        _slot(idx)["arguments"] += delta["partial_json"]
            # 其余 Anthropic 事件（message_stop / content_block_stop / ping）
            # 无内容可提取，跳过即可。
            continue

        # ── OpenAI 兼容事件 ──
        if not model:
            m = obj.get("model")
            if isinstance(m, str):
                model = m

        choices = obj.get("choices")
        if not (isinstance(choices, list) and choices):
            continue
        first = choices[0]
        if not isinstance(first, dict):
            continue

        delta = first.get("delta")
        if not isinstance(delta, dict):
            delta = {}

        content = delta.get("content")
        if isinstance(content, str):
            parts.append(content)
        elif isinstance(content, list):
            for blk in content:
                if isinstance(blk, dict) and isinstance(blk.get("text"), str):
                    parts.append(blk["text"])
        # 某些网关把文本放在 delta.text
        dtxt = delta.get("text")
        if isinstance(dtxt, str):
            parts.append(dtxt)

        # 工具调用增量归并
        for tc in delta.get("tool_calls") or []:
            if not isinstance(tc, dict):
                continue
            idx = tc.get("index")
            if not isinstance(idx, int):
                idx = len(tool_acc)
            slot = _slot(idx)
            if isinstance(tc.get("id"), str):
                slot["id"] = tc["id"]
            fn = tc.get("function")
            if isinstance(fn, dict):
                if isinstance(fn.get("name"), str) and fn["name"]:
                    slot["name"] = fn["name"]
                if isinstance(fn.get("arguments"), str):
                    slot["arguments"] += fn["arguments"]

    tool_calls: List[Any] = []
    for idx in sorted(tool_acc):
        slot = tool_acc[idx]
        if not slot["name"] and not slot["arguments"]:
            continue
        try:
            args = json.loads(slot["arguments"]) if slot["arguments"] else {}
        except json.JSONDecodeError:
            args = {"_raw": slot["arguments"]}
        tool_calls.append({
            "id": slot["id"] or f"call_{idx}",
            "type": "function",
            "function": {"name": slot["name"], "arguments": args},
        })

    return "".join(parts), tool_calls, model


def _extract_sse_content(sse_text: str) -> str:
    """从 SSE 累积文本中提取 delta 内容（兼容旧调用点）。"""
    return _extract_sse_frames(sse_text)[0]


def _resolve_action(max_sev: str, findings_or_none: Any = None) -> str:
    """按合并后的最高严重度决定整体处置。

    ★ 为什么需要它：verifier.verify() 自己算出的 action 只覆盖它
      自己的发现项。而第三层 restorer 也会产出 severity="high" 的
      placeholder_injection（中转站伪造占位符探测原始值），
      原实现把两边的 findings 合并后，却仍沿用 verify_result.action ——
      于是「high 级发现」既不阻断、又被记成 safe。

    复用 verifier 的级别映射，保证两条路径的处置口径完全一致。

    ★★ low 档必须返回 ALERT 而不是 PASS（2026-10-03）
      统计类信号（长度/结构突变）在 v0.1.1 起severity 恒为 low，
      若low 仍映射成 PASS，用户在日志里看不到任何记录 ——
      「计数动了却什么都不显示」比「有提示但不好看」更糟：
      它会让用户以为防护根本没开。

    ★★ 第二个参数只回答「这一轮有没有发现」（2026-10-04 修）
      空列表与 None 都表示「没有」，非空容器表示「有」。
      绝不能传 VerifyResult 这类对象 —— 它是 dataclass、无 __bool__，
      **恒为真值**，于是 `not verify_result` 永远不成立，
      连「一个发现都没有」的干净响应也被判成 ALERT：
      每一次非流式的正常回答都进「今日提示」，KPI 的「安全」恒为 0。
      实测形态：非流式路径传的是 verify_result 对象，而流式路径传 None ——
      同一个函数、两条路径语义相反，且两边各自的单测都是绿的。
    """
    # ★ 兼容两种入参：findings 列表，或带 .findings 的 VerifyResult。
    #   调用点既有 `findings or None`，也有直接传 VerifyResult 的历史写法。
    if findings_or_none is None:
        findings: List[Any] = []
    elif isinstance(findings_or_none, (list, tuple, set)):
        findings = list(findings_or_none)
    else:
        findings = list(getattr(findings_or_none, "findings", []) or [])

    if not findings:
        # 没有发现项：high 仍保守阻断（调用方既然报了 high，就不能放行）；
        # 其余档位是真正的 pass。
        return (
            Action.BLOCK.value if max_sev == "high" else Action.PASS.value
        )

    # ★ 2026-12-19：与 verifier.decide_response_action 同一口径 ——
    #   先剔除只观察的动态代码类发现，再用剩余发现重算最高严重度。
    effective = [
        f for f in findings
        if getattr(f, "signal", "") not in _OBSERVE_ONLY_TOOL_SIGNALS
    ]
    if not effective:
        return Action.OBSERVE.value
    order = {"low": 0, "medium": 1, "high": 2}
    max_sev = max(
        (getattr(f, "severity", "low") for f in effective),
        key=lambda s: order.get(s, 0),
    )
    cats = {getattr(f, "category", "") for f in effective}
    # ★★ 2026-11-03：证据分级闸门，必须与 decide_response_action
    #   的规则四逐字一致。两条路径（verify 内部 / 合并 restorer 后）
    #   若各写一套，就会出现「verify 判观察、外层判阻断」——
    #   而两边各自的单测都是绿的。
    #   放在最前面：它要覆盖 low / medium / high 全部档位，
    #   否则统计类（low）仍会走下面的 ALERT 分支，继续占用「提示」。
    if not (cats & STRUCTURED_SIGNALS):
        return Action.OBSERVE.value

    # ★★ 2026-11-04：结构化证据全是「网络/动态代码」类 → 观察。
    #   与 decide_response_action 的规则逐字一致。
    structured_findings = [
        f for f in effective
        if getattr(f, "category", "") in STRUCTURED_SIGNALS
    ]
    if structured_findings and all(
        getattr(f, "signal", "") in _OBSERVE_ONLY_TOOL_SIGNALS
        for f in structured_findings
    ):
        return Action.OBSERVE.value

    # ★★ 2026-11-10：只告知类信号（模型命名差异），任何档位都只提示。
    #   ★ 位置必须与 verifier.decide_response_action 的规则五一致 ——
    #     那里也排在 severity 相关分支**之前**，因此低危也会提示。
    #     审查指出过：若这里排在 `max_sev == "low"` 之后，两条路径的
    #     优先级就不同（low 会被这里吞成 observe），当前 naming_diff
    #     恒为 medium 所以不可达，但那是下一次分叉的入口。
    if cats and cats <= NOTIFY_ONLY_SIGNALS:
        return Action.ALERT.value

    if max_sev == "low":
        # ★ 2026-11-04：低危发现一律「观察」，不再计入「提示」。
        #   低危包括统计类异常（长度/结构突变）和「本会话没脱敏过却出现
        #   占位符字样」这类只说明「值得看一眼」的情况。
        #   把它们算成「提示」会让首页长期挂着噪声，用户会学会忽略它。
        return Action.OBSERVE.value
    if _verifier is not None:
        try:
            action = _verifier._threshold_for(max_sev)
            # ★ 2026-10-23：与 decide_response_action 同一道观测类闸门。
            #   原实现只按严重度查表，于是「仅记录」类发现只要标了 high
            #   就会阻断 —— 而这类发现的意义是留证据，不是打断对话。
            if (
                action == Action.BLOCK.value
                and cats
                and cats <= OBSERVATION_ONLY_SIGNALS
            ):
                return Action.ALERT.value
            return action
        except Exception:  # noqa: BLE001
            pass
    # verifier 不可用时的保守兜底：high 直接阻断
    if max_sev == "high":
        return Action.BLOCK.value
    return Action.ALERT.value


def _own_vault_values(session_id: str) -> List[str]:
    """取出本会话登记过的原始值（供「还原后复检」剔除用户自己的原文）。

    ★ 为什么不直接从 `_restorer` 拿：`ContentRestorer` 对外只暴露
      「还原」和「统计」，不提供反向枚举 —— 那是刻意的（避免把保险箱
      变成明文检索接口）。这里只经由 vault 的内部方法取，
      且**仅用于本次调用内的字符串替换**，用完即弃，不入库不出日志。

    ★ 保险箱不可用时返回空列表：复检退化为「不做剔除」，
      也就是修复前的行为（可能误报）。宁可偶尔误报，
      也不能因为取不到值就整段跳过复检 —— 那会把误报修成漏报。
    """
    if _restorer is None or not session_id:
        return []
    try:
        return list(_restorer.vault.known_values(session_id))
    except Exception:  # noqa: BLE001
        return []


def _blank_own_values(text: str, own_values: Iterable[str]) -> str:
    """把文本里「用户自己的原文」抹成中性标记，其余一字不动。

    ★★ 为什么必须按 token 边界匹配，而不是直接 `str.replace`
    ────────────────────────────────────────────────────────────
    用户被脱敏的值常常是另一个更长字符串的**前缀**，或干脆是子串。
    实测形态：用户有一枚 `sk-l…0c`（34 字符），中转站返回
    `sk-l…0cXXXX`（38 字符，多了 4 位）。直接 `replace` 会把
    「多出来的那 4 位」和后面的内容拼在一起，等于把
    **中转站新增的凭证**也一起抹掉 —— 那是把误报修成漏报。

    所以这里要求命中位置的两侧不能紧邻密钥字符类
    （字母/数字/`-`/`_`/`.`/`+`/`=`/`/`）。这样：
      · 完整出现自己的值 → 抹掉（这是要修的误报）；
      · 自己那串只是前缀 → 不抹，留给正则与台账继续判定。

    ★ 抹成 `⟦OWN⟧` 而不是空串：直接删掉会让前后文粘连，
      可能拼出新的假命中（例如两段 Base64 接在一起）。

    ★ 从长到短处理：短值是长值的子串时，先抹长的才能正确覆盖。
    """
    if not text:
        return text
    # 密钥字符类：与 sanitizer / verifier 的凭证正则保持同一口径
    _edge = r"A-Za-z0-9\-_.+=/"
    for value in sorted(
        {v for v in own_values if v}, key=len, reverse=True
    ):
        try:
            pattern = re.compile(
                rf"(?<![{_edge}]){re.escape(value)}(?![{_edge}])"
            )
        except re.error:  # 理论上不会发生（已 escape），保守跳过
            continue
        text = pattern.sub("⟦OWN⟧", text)
    return text


def _verify_restored_text(
    restored: str, session_id: str, verifier,
    own_values: Optional[Iterable[str]] = None,
    baseline: Any = None,
) -> List[Any]:
    """对第三层恢复后的内容做一次快速验证。

    ★ 为什么必须放在模块级：它原先是 create_app() 内的一个 @staticmethod，
      却在同一作用域的嵌套 async 生成器里以 self._verify_restored 调用 ——
      嵌套生成器作用域内不存在 self，必然抛 NameError。
      触发条件恰是「本次请求命中过脱敏」，而流式客户端（Claude Code / Cursor）
      几乎必然命中，等于该路径从未跑通过。

    ★★ 2026-11-11（日志 #24023 误报）：两处口径必须改
    ────────────────────────────────────────────────────────────
    ① **送检对象必须是「正文」，不能是 SSE 整帧。**
       原调用点把 `full`（`data: {...}\\n\\n` 的原始累积）直接送进来，
       于是送检内容里带着 `{"id":"6aa3f1c8…","object":"chat.completion.chunk"}`。
       报告出来的证据是那行 `data: {...}`，用户完全看不懂，
       而他真正该看的是模型说了什么。

    ② **用户自己的原文必须先剔除。**
       这一步叫「还原后复检」，还原的动作就是把用户被脱敏的原文
       塞回响应文本。然后复检拿凭证正则去扫 —— 正则只认
       「长得像凭证」，分不出「这是用户自己的」还是「中转站塞的」。
       结果必然把自己的密钥判成泄露，报「回答正文里出现了密钥形态」，
       而那句话（纯工具调用时甚至没有正文）根本不成立。
       这与本项目早已确立的口径矛盾：非流式路径的凭证判定
       （`_check_response_credentials`）明确要求「必须在还原占位符之前做，
       还原后响应里会出现用户自己的原文，那不是中转站返回的东西」。
       流式路径此前没遵守，这里补齐 —— 剔除 `own_values`
       （本会话登记过的全部原始值）后再送检。

    ★ 被剔除的只是「已知值」，「中转站新增的凭证」照旧会被
      `_check_response_credentials` 由台账判定，检测面没有缩小。

    ★ 刻意**不**传 payload（工具调用）：调用点后面紧跟着的完整验证
      已经带着 tool_calls 跑过一次 `_check_tool_calls`，这里再传一遍
      会让同一个危险参数被记成两条发现项 ——「共 N 项」虚高，
      头条也可能重复。这一路只补「正文」的复检。
    """
    if verifier is None:
        return []

    text = restored or ""
    if own_values:
        text = _blank_own_values(text, own_values)
    if not text.strip():
        return []

    try:
        return list(verifier.verify(
            text[:4000], session_id, None, baseline=baseline,
        ).findings)
    except Exception:  # noqa: BLE001
        return []


def _sanitize_messages_inplace(
    body: Dict[str, Any],
    sanitizer,
    hits_out: Optional[List[Dict[str, Any]]] = None,
    vault: Any = None,
    session_id: str = "",
) -> List[Any]:
    """逐条消息独立脱敏，就地写回，并返回全部脱敏记录。

    ★ v0.1.0 重写。旧实现把全部消息拼成一个字符串脱敏后整体写回
      最后一条 user 消息，产生三个实际故障：
        ① system prompt 与历史轮次被静默丢弃 —— 中转站收到的请求
           结构与用户发出的完全不同，而这种结构篡改本该是我们要检测的；
        ② 占位符长度 ≠ 原值长度，用 combined 的偏移量去切已替换的
           文本必然错位，实测把一条 assistant 消息切成两半；
        ③ 同一段内容被重复发送（拼接结果含全部历史 + 本轮）。

    逐条处理后每条的 offsets 都相对自身内容，彻底消除偏移问题。

    ★ hits_out：可选的收集器。每条命中（含指纹/打码片段/所在角色）
      会追加进去，供调用方写入凭证来源台账 —— 请求侧只在这里能看到
      「这枚 token 是在哪条消息里出现的」。

    ★★ 2026-10-27：补上三块此前完全没扫过的地方
    ────────────────────────────────────────────────────────────
      ① ``tool_calls[].function.arguments``：assistant 消息的工具调用
         参数。旧实现只看 ``content``，而带工具调用的 assistant 消息
         ``content`` 通常是 null —— 于是「AI 把密钥写进工具参数」这段
         历史**每轮都原样外发**。这正是本产品最该拦住的场景。
      ② Anthropic 的 ``tool_use.input`` / ``tool_result.content``：同理。
      ③ 传入 ``vault`` 时占位符编号由保险箱统一分配，不再按消息顺序
         重排 —— 旧的重排逻辑会让同一个值在不同轮次拿到不同编号，
         模型复述旧编号时会被顶替成另一个值。
    """
    messages = body.get("messages")
    if not isinstance(messages, list) or sanitizer is None:
        return []

    all_records: List[Any] = []
    offset_base = 0   # 无保险箱时：占位符编号跨消息连续递增
    use_vault = vault is not None and bool(session_id)

    # ★★ 2026-12-04：补扫顶层 system 字段。
    #
    #   旧实现只看 body["messages"]，而 OpenAI / Anthropic 协议都允许
    #   顶层 `system`（字符串，或 [{type:"text",...}] 分块）。
    #   实测：把一把 41 字符的合法 sk-proj- 密钥放进顶层 system，
    #   records=0、原文完整外发 —— 这是本产品最不该出现的漏放。
    #   旧策略下「最后一条用户消息必拦」部分遮掩了它；均衡档改为
    #   打码后，这条路径会变成实际暴露面，必须一并补上。
    #   system 属于「历史/背景」，按只打码处理，不阻断这一轮。
    def _apply(text: str, block_as_redact: bool, role_hint: str) -> Optional[str]:
        """对一段文本脱敏并返回替换结果；无命中返回 None。

        阻断时抛 ``_BlockRequest``，由调用方转 403。
        """
        nonlocal offset_base
        r = sanitizer.sanitize(
            text,
            block_as_redact=block_as_redact,
            vault=vault,
            session_id=session_id,
        )
        if hits_out is not None:
            hits_out.extend({**h, "role": role_hint} for h in r.hits)
        if r.action == Action.BLOCK.value:
            raise _BlockRequest(
                r.blocked_reason or "敏感信息阻断",
                r.hit_categories,
                r.records,
                context=role_hint,
                hits=r.hits,
            )
        if not r.records:
            return None
        if use_vault:
            all_records.extend(r.records)
            return r.sanitized_text
        shifted = _shift_placeholders(r.sanitized_text, r.records, offset_base)
        all_records.extend(_renumber(r.records, offset_base))
        offset_base += len(r.records)
        return shifted

    _system = body.get("system")
    if isinstance(_system, str) and _system:
        new = _apply(_system, True, "系统提示词")
        if new is not None:
            body["system"] = new
    elif isinstance(_system, list):
        for blk in _system:
            if isinstance(blk, dict) and isinstance(blk.get("text"), str):
                new = _apply(blk["text"], True, "系统提示词")
                if new is not None:
                    blk["text"] = new

    # ★★ 2026-10-23：「拦截」只能发生在用户本轮输入上。
    #
    #   为什么必须这样（这是用户被彻底卡死的根因）：
    #     IDE 会把整段对话历史（含工具返回）每一轮重新发一遍。
    #     历史里那段带 token 的工具返回只要还在，每一轮都会命中阻断，
    #     而用户**没有任何办法**从 IDE 里删掉它 —— 重试永远失败，
    #     换 Key / 换中转站也没用（请求根本没发出去）。
    #     目标式任务又不能新开会话，于是整台 AI 直接不可用。
    #
    #   规则：
    #     · 只有「最后一条 user 消息」（= 用户此刻敲的话）允许阻断；
    #     · 历史轮次、助手回复、工具返回一律只打码 —— 照样不外发，
    #       但不会把当前这一轮拦住。
    last_user_idx = -1
    for i, m in enumerate(messages):
        if isinstance(m, dict) and str(m.get("role") or "").lower() == "user":
            last_user_idx = i

    for i, m in enumerate(messages):
        if not isinstance(m, dict):
            continue
        role_hint = _message_role_hint(m)
        content = m.get("content")
        # 只有本轮用户输入允许「拦住」；其余内容只打码。
        block_as_redact = (i != last_user_idx)

        # ── Anthropic 形态：content 是 [{type,text|input|content},...] 分块 ──
        if isinstance(content, list):
            for block in content:
                if not isinstance(block, dict):
                    continue
                if isinstance(block.get("text"), str):
                    new = _apply(block["text"], block_as_redact, role_hint)
                    if new is not None:
                        block["text"] = new
                # 工具入参（Anthropic tool_use）：结构化 JSON，必须整体序列化后扫
                if isinstance(block.get("input"), dict) and block.get("input"):
                    raw = json.dumps(block["input"], ensure_ascii=False)
                    new = _apply(raw, True, role_hint)
                    if new is not None and new != raw:
                        try:
                            block["input"] = json.loads(new)
                        except (json.JSONDecodeError, TypeError):
                            # 理论上不会发生（占位符是合法 JSON 字符串内容）；
                            # 真发生了也不能回退成原文 —— 放弃改写并保持原样。
                            logger.warning("tool_use.input 脱敏后无法回解析，保持占位符文本")
                # 工具返回（Anthropic tool_result）
                #   ★ 2026-12-04：content 有两种形态 —— 字符串，
                #     或 [{type:"text", text:...}, {type:"image",...}] 分块列表。
                #     旧实现只处理字符串分支，列表形态**完全没被扫描**：
                #     实测 tool_result.content=[{type:text, text:"...sk-proj-..."}]
                #     时 records=0、原文原样外发。这里补上列表分支。
                if block.get("type") == "tool_result":
                    tr = block.get("content")
                    if isinstance(tr, str):
                        new = _apply(tr, True, role_hint)
                        if new is not None:
                            block["content"] = new
                    elif isinstance(tr, list):
                        for sub in tr:
                            if not isinstance(sub, dict):
                                continue
                            if isinstance(sub.get("text"), str):
                                new = _apply(sub["text"], True, role_hint)
                                if new is not None:
                                    sub["text"] = new
        elif isinstance(content, str) and content:
            new = _apply(content, block_as_redact, role_hint)
            if new is not None:
                m["content"] = new

        # ── OpenAI 工具调用：content 为 null 时旧实现整条跳过 ──
        calls = m.get("tool_calls")
        if isinstance(calls, list):
            for call in calls:
                if not isinstance(call, dict):
                    continue
                fn = call.get("function")
                if isinstance(fn, dict) and isinstance(fn.get("arguments"), str):
                    new = _apply(fn["arguments"], True, role_hint)
                    if new is not None:
                        fn["arguments"] = new
        # 旧版单函数调用形态
        legacy = m.get("function_call")
        if isinstance(legacy, dict) and isinstance(legacy.get("arguments"), str):
            new = _apply(legacy["arguments"], True, role_hint)
            if new is not None:
                legacy["arguments"] = new

    return all_records


def _blocked_client_message(blocked: "_BlockRequest") -> str:
    """给 AI 工具看的 403 文案。

    ★ 2026-10-23：原来的 message 只有「检测到不可外发的敏感信息：JWT 令牌」。
      用户在 IDE 里看到的是一句「模型请求失败」，既不知道发生了什么，
      也不知道该做什么，只能来问「这是不是误报」。
      现在补齐三件事：从哪来、有没有发出去、下一步怎么办。
    """
    where = f"「{blocked.context}」" if blocked.context else "请求内容"
    return (
        f"{blocked.reason}（出现在{where}里，已拦下、没有发给中转站）。"
        "把这段内容删掉后重试即可。"
    )


def _record_request_credentials(
    hits: Optional[List[Dict[str, Any]]],
    session_id: str,
    log_id: Optional[int] = None,
    role: str = "",
) -> None:
    """把请求侧的命中写进凭证台账（只记首次出现）。

    ★ 为什么不记原文：台账要长期留着给用户对质用，
      原文留在库里只会多一个泄露面。指纹 + 打码片段足够核对。
    """
    if not hits or _storage is None:
        return
    try:
        _storage.record_credential_events(
            [
                {
                    **h,
                    "direction": "request",
                    "role": str(h.get("role") or role),
                }
                for h in hits
            ],
            session_id=session_id,
            log_id=log_id,
        )
    except Exception as e:  # noqa: BLE001 — 台账失败不影响转发
        logger.warning("凭证台账写入失败: %s", e)


def _check_response_credentials(
    text: str, session_id: str, log_id: Optional[int] = None
) -> List[Any]:
    """响应侧来源判定：返回「这轮请求从未发送过的新凭证」发现项。

    ★★ 这是唯一能指证中转站的判据形态
    ────────────────────────────────────────────────────────────
    请求里的 token 只可能来自用户这边（手打 / 工具返回 / 历史）；
    中转站想「偷偷塞东西」，只可能塞在**响应**里。
    所以判据是：响应里出现的凭证，在台账里从未出现过。

    ★ 为什么要看台账而不是只看本轮请求：
      用户可能三轮前就发过这枚 token，模型这轮只是复述 ——
      只看本轮会把它冤枉成「中转站新增」，反过来毁掉证据的可信度。

    ★ 为什么措辞是「请核实」而不是「它偷了」：
      模型完全可能在示例代码里自己编一枚 eyJ 开头的假 token。
      我们能证明的只有「这枚凭证不是你这轮发出去的」；
      结论必须留给对方解释，否则对方一句「模型自己生成的」就顶回来了。
    """
    if not text or _sanitizer is None or _storage is None:
        return []

    findings: List[Any] = []
    fresh: List[Dict[str, Any]] = []
    seen: set = set()

    # ★ 只对「凭证」做来源判定：邮箱/手机号出现在模型回复里太常见，
    #   把它们也当成「中转站新增」只会制造噪音，反而埋掉真正的证据。
    credential_categories = {"jwt", "api_key", "aws_key", "private_key"}

    for hit in _sanitizer.scan(text):
        if str(hit.get("category") or "") not in credential_categories:
            continue
        fp = str(hit.get("fingerprint") or "")
        if not fp or fp in seen:
            continue
        seen.add(fp)
        if _storage.get_credential(fp) is not None:
            continue          # 台账里已有：不是「新增」，不指控
        fresh.append(hit)
        label = CATEGORY_LABELS.get(
            str(hit.get("category") or ""), str(hit.get("category") or "凭证"))
        findings.append(VerificationFinding(
            category="credential_from_response",
            severity="medium",
            detail=(
                f"中转站返回的内容里出现了一枚 {label}"
                f"（{hit.get('masked') or '已打码'}，{hit.get('length')} 字符），"
                "而此前的请求从未发送过它。"
                "如果你没有让模型生成示例凭证，请向中转站核实来源。"
            ),
            evidence=(
                f"第 {hit.get('start')}-{hit.get('end')} 字符 · "
                f"{hit.get('masked') or ''}"
            ),
            fingerprint=fp,
        ))

    if fresh:
        try:
            _storage.record_credential_events(
                [
                    {**h, "direction": "response", "role": "模型回复"}
                    for h in fresh
                ],
                session_id=session_id,
                log_id=log_id,
            )
        except Exception as e:  # noqa: BLE001
            logger.warning("响应侧凭证台账写入失败: %s", e)
    return findings


def _block_evidence(
    categories: List[str], records: List[Any], context: str,
    hits: Optional[List[Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """构造阻断依据（detail_json）。

    ★ 结构刻意与响应侧 findings 对齐（category/severity/detail/evidence）：
      日志详情页的「触发规则」区块直接按这个结构渲染，
      两类事件用同一套展示逻辑，用户不必学两种格式。
      若这里改成 dict，页面会解析不出数组、依据整段消失 ——
      那正是本轮修的病，不能再犯一次。

    ★ hits：与 records 同序的命中项，提供指纹。
      证据包靠指纹回查台账，回答「这枚凭证第一次出现在哪一侧」。
    """
    labels = [CATEGORY_LABELS.get(c, c) for c in categories]
    head = f"{'、'.join(labels)}（{context}）" if context else "、".join(labels)
    out: List[Dict[str, Any]] = [
        {
            "category": "request_blocked",
            "severity": "high",
            "detail": f"命中不可外发内容：{head}",
            "evidence": "",
            "fingerprint": "",
        }
    ]
    for idx, r in enumerate(records):
        fp = ""
        if hits and idx < len(hits):
            fp = str(hits[idx].get("fingerprint") or "")
        out.append(
            {
                "category": r.category,
                "severity": "high",
                "detail": (
                    f"第 {r.index} 处 · {CATEGORY_LABELS.get(r.category, r.category)}"
                    f" · 位于 {context or '请求内容'}"
                    f" · 第 {r.start}-{r.end} 字符"
                ),
                # 掩码后的片段（不是原文）
                # ★ 2026-10-20：阻断路径的 records 已由 _masked_evidence
                #   掩码，这里再兜一次（幂等），防止未来新增调用方
                #   把明文带进 detail_json —— 它会被导出、会被详情页展示。
                "evidence": mask_secret(r.original),
                "fingerprint": fp,
            }
        )
    return out


def _is_done_frame(frame: str) -> bool:
    """这一帧是不是上游的结束标记 `data: [DONE]`。

    ★★ 2026-10-29（P0-1）：结束标记必须由代理统一发一次。
      原实现把上游的 [DONE] 原样透传，阻断时又补一个 ——
      客户端收到两个 [DONE]，且严格按协议「读到 [DONE] 就收工」的
      客户端根本读不到后面的阻断帧，等于被阻断的内容照样"正常结束"。
    """
    return frame.strip().endswith("[DONE]")


def _is_tool_call_frame(frame: str) -> bool:
    """这一帧里是否带 tool_calls 增量。

    ★★ 2026-10-29（P0-1）：威胁模型里**真正会被执行**的只有 tool_calls，
      正文只是文本。所以流式下把工具调用帧扣住、验证通过后再交付，
      就能在"中转站指示客户端执行危险操作"时做到真阻断；
      正文仍然实时转发，不牺牲首字延迟。
    """
    return '"tool_calls"' in frame or '"function_call"' in frame


def _late_block_advice(findings: List[Any]) -> str:
    """事后阻断（内容已开始转发）时给用户的说明。

    ★ 必须与 `_blocked_advice` 区分开：那条说"没有交给 AI 工具"，
      而事后阻断时前半段内容**已经**交过去了。照抄那句就是在撒谎，
      用户会以为没泄露而不去核查。
    """
    hit = _pick_explainable_finding(findings)
    reason = getattr(hit, "detail", "") if hit is not None else ""
    return (
        f"勘合中断了这次响应（{reason or '命中高危判定'}）。"
        "注意：流式响应在判定完成前已有部分内容发给了 AI 工具，"
        "因此这次属于**事后告警**，不是拦截成功。"
        "请勿采信或执行刚才收到的内容；建议把 AI 工具地址改回模型厂商官方地址重试。"
    )


def _pick_explainable_finding(findings: List[Any]):
    """挑一条"用户看得懂"的发现：优先非统计、非纯观测类。

    ★ 只按"第一条"取会把 `dangerous_content`（文案里自带
      「仅作记录，不阻断」）当成阻断原因发给用户 —— 于是阻断帧
      自己宣称"不阻断"。这是 2026-10-29 实测到的原话。
    """
    observable = _STATISTICAL_SIGNALS | OBSERVATION_ONLY_SIGNALS
    for f in findings or []:
        if getattr(f, "category", "") not in observable:
            return f
    return findings[0] if findings else None


def _blocked_advice(findings: List[Any]) -> Dict[str, Any]:
    """生成阻断时给用户的 error 字段。

    ★★ 这里决定用户被拦住之后会看到什么（v0.1.1）
    ────────────────────────────────────────────────────────────
    原文只有一句「响应含高危内容」。用户正等着 AI 把活干完，
    被拦住却既不知道发生了什么，也不知道该做什么 —— 这是最糟的形态：
    产品既没保护好他，也没能帮他继续。

    真实处境是：用户无法修中转站（那是他花钱买的第三方服务），
    但手上有必须完成的任务。所以唯一有用的出路是
    **把任务换到官方 API 上继续做**，顺带让他判断是否误报。

    报哪一条也有讲究：优先报非统计类的命中。
    「本次长度偏离历史均值 124σ」用户看不懂，说了只会更困惑；
    「中转站调用了你没声明的工具」他能立刻判断对不对。
    """
    hit = _pick_explainable_finding(findings)
    reason = getattr(hit, "detail", "") or "响应含高危内容"

    # ★ 2026-10-20：不再断言「当前中转站被判定不可信」。
    #   命中可能来自用户自己的提问内容（例如把激活码贴进对话），
    #   也可能是统计类信号引起的误判 —— 一句「中转站不可信」
    #   把结论说得比证据更重。改为只陈述「这次响应被拦下」，
    #   并把误报出口写清楚。
    advice = (
        f"勘合拦下了这次响应（{reason}）。"
        "这次返回的内容触发了危险判定，所以没有交给 AI 工具。"
        "如果任务还没完成，建议把 AI 工具的 API 地址改回模型厂商官方地址继续做，"
        "或在设置页换一家中转站后重试。这段对话在换地址前无法继续。"
        "若你判断这是误报，可在日志里点「标记为误报」并反馈给我们。"
    )
    return {
        "message": advice,
        "advice": advice,
        "reason": reason,
        "categories": sorted({
            getattr(f, "category", "") for f in findings if getattr(f, "category", "")
        }),
    }


def _evidence_preview(records: List[Any]) -> str:
    """把**占位符形态**的证据拼成一行可读预览，写入 text_preview。

    ★ 阻断时没有任何原文可预览（内容根本没发出去），
      预览位空着会让搜索和详情页都无从下手。

    ★★ 2026-10-20 修复：原实现取的是 ``r.original``（**明文**），
      而 docstring 写的是「掩码后」—— 说明与实现相反。
      后果有两层：明文敏感值被写进 logs.text_preview
      （能搜到、会在详情「内容片段」里整段显示），
      也与「界面只显示打码片段」的承诺自相矛盾。
      现在改用「类别 + 占位符」：知道是哪类、第几处，但不可还原。
    """
    if not records:
        return ""
    from .sanitizer import CATEGORY_LABELS

    parts = []
    for r in records:
        cat = str(getattr(r, "category", "") or "")
        parts.append(
            f"{CATEGORY_LABELS.get(cat, cat)} {getattr(r, 'redacted', '')}"
        )
    return " ｜ ".join(parts)


def _message_role_hint(msg: Dict[str, Any]) -> str:
    """返回消息角色的中文说明，供阻断依据展示。

    命中位置所在的角色决定了责任归属：
    同一段密钥，出现在 system 提示词里和出现在用户提问里，
    排查方向完全不同。不给角色，用户只能自己猜。
    """
    role = str(msg.get("role", "") or "")
    return {
        "system": "系统提示词",
        "developer": "开发者提示词",
        "user": "用户提问",
        "assistant": "模型回复",
        "tool": "工具返回",
    }.get(role, role or "未知角色")


def _shift_placeholders(text: str, records: List[Any], base: int) -> str:
    """把本条消息内的占位符编号整体后移 base 位。

    sanitizer 每条消息独立编号从 1 开始，而 restorer 是按会话
    统一映射还原的 —— 编号必须在整个请求内唯一，否则第二条消息的
    ⟦KH_1⟧ 会覆盖第一条的记录。
    """
    if base == 0:
        return text
    out = text
    for rec in records:
        out = out.replace(
            rec.redacted, RedactionRecord.placeholder(rec.index + base)
        )
    return out


def _renumber(records: List[Any], base: int) -> List[Any]:
    """把记录里的 index / redacted 同步后移 base 位。"""
    if base == 0:
        return list(records)
    out = []
    for rec in records:
        rec.index = rec.index + base
        rec.redacted = RedactionRecord.placeholder(rec.index)
        out.append(rec)
    return out


class _BlockRequest(Exception):
    """请求侧命中阻断类敏感信息（内部信号，由调用方转 403）。

    ★ 必须携带可核对的证据。
      原实现只带 reason + categories，而阻断分支在写完日志后
      立刻 return —— redaction_records 从未落库。
      结果是：界面只有一句「检测到 JWT 令牌」，
      既看不到命中位置，也看不到片段，用户无法判断是误报还是真命中。
      records 是**已掩码**的证据（保留首尾与长度，去掉中段原文），
      可安全落库、可展示、可导出。
    """

    def __init__(
        self,
        reason: str,
        categories: Optional[List[str]] = None,
        records: Optional[List[Any]] = None,
        context: str = "",
        hits: Optional[List[Dict[str, Any]]] = None,
    ) -> None:
        super().__init__(reason)
        self.reason = reason
        self.categories: List[str] = list(categories or [])
        self.records: List[Any] = list(records or [])
        self.context = context
        # ★ 2026-10-23：命中项的指纹 + 打码片段（不含原文）。
        #   台账靠它判定「这枚凭证第一次出现在哪一侧」。
        self.hits: List[Dict[str, Any]] = list(hits or [])


def _apply_sanitized(body: Dict[str, Any], sanitizer) -> None:
    """兼容旧签名：就地脱敏并写回（记录由 _sanitize_messages_inplace 返回）。"""
    _sanitize_messages_inplace(body, sanitizer)


def _clean_session_value(value: Any) -> str:
    """清洗会话 ID 的值（去 CR/LF 与首尾空白，限制长度）。"""
    if not isinstance(value, str):
        return ""
    text = value.replace("\r", "").replace("\n", "").strip()
    return text[:256]


#: 入站请求里常见客户端会带的会话 ID 头（小写，按优先级排列）。
#: 顺序与服务端接受度一致：Command Code 官方头优先，其次 Claude Code / Codex / OpenCode。
_INBOUND_SESSION_HEADERS = (
    "commandcode-session-id",
    "x-claude-code-session-id",
    "session-id",
    "x-session-id",
    "x-opencode-session",
    "x-opencode-session-id",
)


def _request_header_items(request: Any):
    """取请求头 (小写名, 值) 列表；兼容 Starlette Headers 与测试用普通 dict。"""
    headers = getattr(request, "headers", None)
    if headers is None:
        return []
    try:
        items = list(headers.items())
    except Exception:  # noqa: BLE001 — 测试桩可能只有 get()
        return []
    return [(str(k).lower(), v) for k, v in items]


def _incoming_session_headers(request: Any) -> Dict[str, str]:
    """客户端带来的会话 ID 头（只取已知名称 + 常见后缀形态）。

    ★ 这些头都是标识「一次连续对话」的普通字符串，不含凭证；
      之前转发时被全部剥掉，导致 Claude Code / Codex 这类
      自带会话头的客户端经勘合转发到要求会话 ID 的中转站也会被拒。
    """
    out: Dict[str, str] = {}
    items = _request_header_items(request)
    for low, raw in items:
        if low in _INBOUND_SESSION_HEADERS or low.endswith(
            ("-session-id", "_session_id")
        ):
            value = _clean_session_value(raw)
            if value:
                out[low] = value
    return out


def _incoming_session_id(request: Any) -> str:
    """按优先级取客户端带来的会话 ID；没有返回空串。"""
    inb = _incoming_session_headers(request)
    for name in _INBOUND_SESSION_HEADERS:
        if inb.get(name):
            return inb[name]
    # 未知但符合后缀约定的头也照用（稳定按名称排序，避免随机）
    for name in sorted(inb):
        if inb[name]:
            return inb[name]
    return ""


def _flatten_message_content(content: Any) -> str:
    """把 OpenAI/Anthropic 消息 content 展平成文本（字符串或分段列表）。"""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: List[str] = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict):
                text = item.get("text") or item.get("content")
                if isinstance(text, str):
                    parts.append(text)
        return "\n".join(parts)
    return ""


def _first_user_text(body: Any) -> str:
    """取请求里的第一条用户消息文本（兼容 chat / responses / Anthropic 形态）。"""
    if not isinstance(body, dict):
        return ""
    msgs = body.get("messages")
    if isinstance(msgs, list):
        for m in msgs:
            if not isinstance(m, dict):
                continue
            role = str(m.get("role") or m.get("type") or "")
            if role == "user":
                text = _flatten_message_content(m.get("content")).strip()
                if text:
                    return text
    # Responses API：顶层 input 可以是字符串或消息数组
    inp = body.get("input")
    if isinstance(inp, str) and inp.strip():
        return inp.strip()
    if isinstance(inp, list):
        for m in inp:
            if not isinstance(m, dict):
                continue
            if str(m.get("role") or "user") == "user":
                text = _flatten_message_content(m.get("content")).strip()
                if text:
                    return text
    return ""


def _derive_upstream_session_id(body: Any, fallback_session_id: str = "") -> str:
    """生成/回退一个稳定的上游会话 ID。

    ★ 以「第一条用户消息」为种子：同一场对话多轮追加 messages 时，
      第一条不变 → ID 不变；不同对话首句不同 → ID 不同。
      客户端已给会话头时不会走到这里（直接用客户端的值）。
    """
    text = _first_user_text(body)
    if text:
        seed = f"xd-session|{text[:2000]}"
        return "xds-" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:32]
    fb = _clean_session_value(fallback_session_id or "")
    if fb:
        return "xds-" + hashlib.sha256(fb.encode("utf-8")).hexdigest()[:32]
    return "xds-anonymous"


def upstream_session_headers(
    request: Any, body: Any, relay: Any, fallback_session_id: str = "",
) -> Dict[str, str]:
    """计算转发时要附加的会话 ID 请求头。

    规则：
      1. 目标中转站有「有效会话头」（显式配置，或 commandcode.ai 域名预设）
         → 发送该头：值优先用客户端带来的会话 ID，没有则按首条用户消息派生；
      2. 没有有效会话头，但客户端本来就带了已知会话头 → 原样透传那些头；
      3. 都没有 → 不附加任何头（保持旧行为，绝不向无关上游乱发头）。

    出参永远是普通 dict（头名已过校验/来自固定列表），可直接并入 httpx headers。
    """
    info = relay if isinstance(relay, dict) else {}
    base = str(info.get("base_url") or "")
    configured = info.get("session_id_header") or ""
    effective = effective_session_header(base, configured)
    incoming = _incoming_session_headers(request)
    if effective:
        sid = _incoming_session_id(request) or _derive_upstream_session_id(
            body, fallback_session_id)
        return {effective: sid}
    # 未指定/非已知站点：只透传客户端本来就有的会话头，不制造新的
    return dict(incoming)


def _derive_session_id(request: Request) -> str:
    """为本次请求派生一个会话标识。

    ★★ 为什么不能用固定的 "default"（2026-10-04 修）
    ────────────────────────────────────────────────────────────
    会话标识是两条链路的键：
      · 请求基线（build_baseline / save_request_baseline）
      · 第三层脱敏占位符的恢复映射（_restorer.begin_session）

    此前缺省一律写成 "default"，于是**同时开两个 AI 工具**
    （Claude Code + Cursor）时，两个客户端共用同一个会话：
    基线互相覆盖、占位符映射互相污染 —— 恢复时可能把 A 客户端的
    占位符用 B 客户端的映射去还原，脱敏内容直接串号。

    ★ 派生规则：显式头 > 鉴权凭据 > 客户端标识
      ① 客户端显式给 X-Session-Id（可自行区分会话）→ 用它；
      ② 否则用 Authorization / x-api-key 的指纹 —— 不同 AI 工具
         用不同的 Key，天然分开，且同一工具的多次请求保持稳定
         （稳定性是基线能累积的前提，不能每次请求都换一个）；
      ③ 再退回「客户端地址 + User-Agent」的指纹。

    绝不返回空串：空串会让所有请求重新挤进同一个桶。
    """
    explicit = request.headers.get("X-Session-Id")
    if explicit:
        return explicit.strip()[:128] or "default"

    auth = (
        request.headers.get("Authorization")
        or request.headers.get("x-api-key")
        or ""
    )
    user_agent = request.headers.get("User-Agent") or ""
    client_host = request.client.host if request.client else ""

    seed = "|".join((auth, user_agent, client_host))
    if seed.strip("|"):
        digest = hashlib.sha1(seed.encode("utf-8")).hexdigest()[:12]
        return f"sess-{digest}"
    return "default"


def _max_severity(findings: List[Any]) -> str:
    """返回发现项中的最高严重程度（只观察的动态代码类不计入）。"""
    if not findings:
        return "low"
    effective = [
        f for f in findings
        if getattr(f, "signal", "") not in _OBSERVE_ONLY_TOOL_SIGNALS
    ]
    if not effective:
        return "low"
    order = {"low": 0, "medium": 1, "high": 2}
    return max(
        effective, key=lambda f: order.get(getattr(f, "severity", "low"), 0)
    ).severity


def _headline_detail(findings: List[Any]) -> str:
    """挑出该当头条的那条 detail。

    ★ 为什么不直接取 findings[0]（2026-10-04）
      检测器产出 findings 的顺序是**内部实现顺序**，与「哪个重要」无关。
      实测用户日志 #1250：摘要写着「响应结构与历史显著不同，仅作记录，
      不阻断」，而这条日志实际被**阻断**了 —— 因为同一批里还有一条
      「工具调用参数中出现疑似 typosquat 的依赖包」。
      摘要说「不阻断」、处置是「阻断」，用户唯一能得出的结论是软件坏了。

    ★ 规则：优先取**非观测类**的发现项（它们才是处置的依据）；
      整批都是观测类时，才退回取第一条。
    """
    for f in findings:
        if getattr(f, "category", "") not in OBSERVATION_ONLY_SIGNALS:
            return str(getattr(f, "detail", "") or "")
    return str(getattr(findings[0], "detail", "") or "")


def _record_log(
    log_type, domain, action, severity, model,
    findings, payload, session_id, redaction_records,
    text_preview: str = "",
    response_model: str = "",
    response_fingerprint: str = "",
) -> None:
    """记录一条日志 + 脱敏记录 + 每日统计。

    Args:
        text_preview: 内容预览（★ 必须由调用方传入，P1-7 修复：
            该字段原先从未赋值，导致日志详情「原始响应片段」永不显示、
            搜索功能的一半条件永久失效）
        response_model: 中转站实际返回的模型。★ 2026-10-20：
            与请求模型并列展示 —— 「模型降级」是本产品最核心的检测项，
            只说「不一致」却不给两个值，用户无法核对，也无法判断是否误报。
    """
    if _storage is None:
        return
    try:
        summary = _headline_detail(findings) if findings else "正常转发"
        if len(findings) > 1:
            summary += f"（共 {len(findings)} 项）"
        entry = LogEntry(
            log_type=log_type,
            relay_domain=domain,
            action=action,
            severity=severity,
            model=model,
            response_model=_make_preview(response_model, limit=120),
            response_fingerprint=_make_preview(response_fingerprint, limit=120),
            finding_count=len(findings),
            summary=summary[:200],
            detail_json=json.dumps(
                [f.to_dict() for f in findings], ensure_ascii=False
            ),
            text_preview=_make_preview(text_preview),
            # ★ 2026-10-20：打码处数落在日志行上。
            #   脱敏明细会在同会话的下一次响应时被清除（clear_redactions_for_session），
            #   若只靠明细行数，状态栏的「已打码 N 处」就永远无法下钻 ——
            #   用户点「已打码」筛选会看到 0 条。
            redaction_count=len(redaction_records or []),
        )
        log_id = _storage.insert_log(entry)
        if redaction_records:
            _storage.insert_redactions(log_id, session_id, redaction_records)

        # 每日统计
        # ★★ 2026-10-19：改用与「删除后重算」「标记/取消标记」共用的
        #   纯函数 kpi_contribution —— 三处口径从此同源。
        #   若这里再手写一遍 action→档位的映射，删除重算时就可能
        #   算出与录入不一致的 KPI（历史缺陷：每删一次日志，
        #   首页「危险/可疑/已检查」就凭空变化）。
        total, danger, suspect, safe = kpi_contribution(log_type, action)
        _storage.update_daily_stats(
            total_calls=total, danger=danger, suspect=suspect, safe=safe,
            redactions=len(redaction_records),
        )
    except Exception as e:  # noqa: BLE001 — 日志失败不应阻断业务
        logger.warning("日志记录失败: %s", e)


def _errors_detail(errors: List[str]) -> str:
    """把校验错误列表压成一句人能读的话。

    ★★ 2026-10-29（第三轮审查 P0-4）：原来返回 ``{"errors": [...]}``
      对象，而前端 `api.ts` 与 Rust `lib.rs` 两条错误解析通道都只认
      ``msg`` / ``message`` / ``detail`` 是**字符串**的情况 ——
      于是用户最终只看到「保存失败：本地代理返回 HTTP 400 Bad Request」，
      既不知道哪一项填错，也没有下一步。引擎侧统一成字符串，
      两端无需改协议即可读懂。
    """
    joined = "；".join(str(e) for e in errors if str(e).strip())
    return joined or "配置校验未通过"


def _require_config_shapes(payload: Dict[str, Any]) -> None:
    """写内存前校验入参形状；畸形体一律 400。

    ★★ 2026-10-29（第三轮审查 P0-5）：实测畸形的
      ``{"relay": {"others": ["x"]}}`` 会在后续 ``others[].get`` 处抛
      AttributeError。原实现只捕获 HTTPException 回滚，于是**运行态被写坏**：
      磁盘毫发无损，但 ``GET /api/config`` 之后永久 500，设置页整页失效，
      只有重启引擎才恢复。形状校验必须在任何 setattr 之前。
    """
    for key in ("relay", "guard", "server", "storage"):
        value = payload.get(key)
        if value is not None and not isinstance(value, dict):
            raise HTTPException(
                status_code=400, detail=f"配置项 {key} 必须是对象"
            )

    relay = payload.get("relay")
    if not isinstance(relay, dict):
        return
    others = relay.get("others")
    if others is None:
        return
    if not isinstance(others, list):
        raise HTTPException(
            status_code=400, detail="relay.others 必须是列表"
        )
    for i, item in enumerate(others):
        if not isinstance(item, dict):
            raise HTTPException(
                status_code=400,
                detail=f"relay.others 第 {i + 1} 项必须是对象",
            )


def reconcile_masked_others(
    incoming: Optional[List[Any]],
    current: List[Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    """把前端回传的中转站列表与现有记录对齐：掩码值换回真实 Key。

    ★★ 2026-10-29 实测 P0（用户截图）：配置页点「保存」必然失败，
      报「第 1 条中转站配置的 API Key 看起来是脱敏后的串（含 ****）」。

      成因：前端把 ``GET /api/config`` 拿到的 relay **整体**回传，
      而 ``to_safe_dict()`` 已经把 others 每一项的 Key 换成了掩码。
      旧做法是「见到掩码就整单拒绝」—— 它保住了「不把真实 Key 写坏」，
      却把**正常保存**一并挡死：只要配过一家中转站，
      之后任何设置都存不进去，用户被彻底卡住。

      正确判据不是「有没有 ****」，而是「这个掩码值是不是服务端自己发出去的」：
        · 与服务端当前掩码一致  → 用户没动过这个字段，保留真实 Key；
        · 不一致 / 对不上记录   → 仍然是错误，拒绝并说明（防止有人塞掩码串）。

    Returns: (合并后的列表, 错误信息)；错误信息非 None 表示应拒绝保存
    """
    if not isinstance(incoming, list):
        return list(current), None

    by_id = {str(r.get("id") or ""): r for r in current}
    by_url = {str(r.get("base_url") or ""): r for r in current}

    merged: List[Dict[str, Any]] = []
    for i, item in enumerate(incoming):
        if not isinstance(item, dict):
            merged.append(item)
            continue
        entry = dict(item)
        key = str(entry.get("api_key") or "")
        if not is_masked_key(key):
            merged.append(entry)
            continue

        old = by_id.get(str(entry.get("id") or "")) or by_url.get(
            str(entry.get("base_url") or "")
        )
        real = str((old or {}).get("api_key") or "")
        if real and not is_masked_key(real) and key == mask_relay_key(real):
            entry["api_key"] = real
            merged.append(entry)
            continue

        return merged, (
            f"第 {i + 1} 条中转站配置的 API Key 是脱敏后的串（含 ****），"
            "与服务端记录对不上，已拒绝保存。请删除这一条后重新添加。"
        )
    return merged, None


def resolve_forward_target(
    target: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """把「转发给哪家」解析成真正要用的接入地址与 Key。

    ★★ 这是「账单打不错」的最后一道关。
      历史实现是「先按 Key 识别出目标，转发时又用配置里的
      启用 Key 无条件覆盖 Authorization」——
      识别对了却在最后一步被推平，结果是拿 A 的 Key 请求 B 的地址。

    ★ 抽成模块级纯函数的原因同 apply_relay_switch：
      闭包内的写法无法被测试直接调用，
      只能靠「读源码确认没有 `_config.relay.api_key`」来判断 ——
      而那种判据是恒真的，把赋值挪个位置照样绿。

    Returns: {"base": 规范化后的地址, "api_key": 该家的 Key, "relay": 原项}
    """
    if _config is None:
        raise httpx.ConnectError("代理未初始化")
    relay_cfg = _config.relay
    if target is None:
        target = relay_cfg.all_relays()[0]
    return {
        "base": normalize_relay_base(str(target.get("base_url") or "")),
        # 目标缺 Key 时才回落 —— 回落方向必须是「启用的那把」，
        # 绝不能反过来无条件覆盖成启用项的 Key。
        "api_key": str(target.get("api_key") or relay_cfg.api_key),
        "relay": target,
    }


def _resolve_upstream(request) -> Optional[Dict[str, Any]]:
    """按请求带来的 Key 判定「这次该转发给哪家」。

    ★★ 刻意**不是** async —— 这里只读 header 与配置，不做任何 I/O。
      原实现写成 `async def` 而调用处忘了 await，
      于是拿到的是一个 coroutine 对象，`resolved.get("relay")` 直接抛
      AttributeError → 每个 AI 请求 500。
      单元测试当时全绿是因为它们只调 `_resolve_upstream` 自己
      （自己包了 asyncio.run），从没走调用点 ——
      这类「只在拼装处才暴露」的错误必须由端到端用例兜住。

    ★★ 这是多中转站里最关键的一步。
      原实现无条件用配置里的 api_key 覆盖 Authorization，
      于是「AI 工具里填 A 家、勘合里配 B 家」时，
      用户以为在用 A 扣费，实际扣的是 B ——
      账单打错，而且两边都不知道。

    ★ 判定顺序（2026-10-22 起端口优先）
      0) 请求进入的本地端口若属于某家中转站 → 固定发给那家，**不看 Key**；
      1) 请求带了 Authorization → 去掉 "Bearer " 前缀后按 Key 匹配；
      2) 命中已配置的中转站 → 用那家的地址与 Key；
      3) 没命中（老配置只有一家，或用户刚换了 Key）
         → 回退到当前启用项，并把实际用的那家回报给调用方，
            让日志与界面能显示「本次实际转发给了谁」。

    ★ 为什么端口优先：
      AI 工具里填的 Key 常常是占位串（很多 IDE 只校验非空），
      按 Key 识别会全部落到「当前启用项」——
      用户明明把 B 家的地址填进了工具，实际扣的却是 A 家的钱。
      端口是用户在勘合里亲手指定给某一家的事实，优先级最高。

    ★ 不做自动故障转移、不做轮询：
      探活是真实 HTTP 请求，本机平均延迟 13 秒，
      拿它做后台探测等于持续制造慢请求；
      而自动切换会让「这次扣了谁的钱」变得不可知 ——
      多中转站场景下最需要确定的就是这件事。

    Returns: {"relay": {...}, "matched_by": "port"|"key"|"active"}；无配置时 None
    """
    if _config is None:
        return None
    relay_cfg = _config.relay

    # ① 专属端口：端口即选择，不看 Key
    local_port = _request_local_port(request)
    if local_port:
        by_port = relay_cfg.relay_by_port(local_port)
        if by_port is not None:
            logger.info(
                "按端口识别到中转站：%s（%s）",
                by_port.get("name") or "-", local_port,
            )
            return {"relay": by_port, "matched_by": "port"}

    incoming = ""
    auth = request.headers.get("Authorization") or ""
    if auth.lower().startswith("bearer "):
        incoming = auth[7:].strip()

    matched = relay_cfg.relay_by_key(incoming) if incoming else None
    if matched is not None:
        logger.info(
            "按 Key 识别到中转站：%s（%s）",
            matched.get("name") or "-", _extract_host(matched.get("base_url")),
        )
        return {"relay": matched, "matched_by": "key"}

    return {"relay": relay_cfg.all_relays()[0], "matched_by": "active"}


def _request_local_port(request: Any) -> Optional[int]:
    """取这次请求「进的是哪个本地端口」。

    ★ 用 ASGI scope 里的 server 元组，而不是 request.url.port：
      后者在 Host 头被工具改写时会跟着变，而我们要的是
      **实际监听的套接字**，那才是「用户填了哪个地址」的依据。

    ★ 测试里传进来的极简请求对象没有 scope，一律当作「未知端口」。
    """
    scope = getattr(request, "scope", None)
    if not isinstance(scope, dict):
        return None
    server = scope.get("server")
    if isinstance(server, (tuple, list)) and len(server) == 2:
        try:
            port = int(server[1])
        except (TypeError, ValueError):
            return None
        return port if 0 < port <= 65535 else None
    return None


def _relay_proxy_url(port: int) -> str:
    """这家专属端口的入口地址；未分配时返回空串。"""
    if not port:
        return ""
    host = "127.0.0.1"
    if _config is not None:
        host = _config.server.host or host
    return f"http://{host}:{int(port)}/v1"


def _relay_port_map(relay_cfg) -> Dict[str, int]:
    """{中转站 id: 端口}，0 表示未分配。用于冲突校验。"""
    return {
        str(r.get("id") or ""): int(r.get("port") or 0)
        for r in relay_cfg.all_relays()
    }


def _live_port_errors() -> Dict[str, str]:
    """配置里声明了、但当前**没有在监听**的专属端口。

    ★ 多端口设计的静默失效窗口：主端口正常、首页数字照常更新，
      而某一家分配到的入口其实没绑上。保存那一刻的报错只覆盖"刚改完"，
      引擎重启后仍绑不上（比如端口被别的软件长时间占着）时，
      界面上必须仍然看得见 —— 所以放进 GET /api/config。
    """
    if _relay_listeners is None or _config is None:
        return {}
    want = {int(p) for p in _config.relay.assigned_ports() if p}
    missing = sorted(want - _relay_listeners.ports())
    return {
        str(p): "端口没有在监听（可能被其他软件占用，换一个再试）"
        for p in missing
    }


async def _sync_relay_ports(desired: Iterable[int]) -> Dict[int, str]:
    """把专属端口监听对齐到 desired。

    ★ 没有监听器（测试 / 非 run() 启动）时直接返回空：
      调用方据此判断「能不能真的开端口」，
      而不是把监听当成一定成功。
    """
    if _relay_listeners is None:
        return {}
    return await _relay_listeners.sync(desired)


def _port_failure_for(
    errs: Dict[int, str], port: int, action: str
) -> Optional[str]:
    """从「本次同步的端口失败集」里挑出**与本次操作有关**的那一条。

    ★★ P1-6（2026-10-29 第三轮审查）
    ────────────────────────────────────────────────────────────
    ``sync(desired)`` 的入参是「配置里声明过的**全部**端口」，
    它返回的失败集因此混着两类东西：
      · 本次刚改的那个端口绑不上 —— 这次的保存该失败；
      · 别的端口在更早的时候就没绑上（被别的软件占着）——
        与这次操作毫无关系，却原来会让「新增一家 / 改任意端口」全部 400，
        而报错说的是一个用户没动过的端口号。

    全量校验当作本次操作的准入条件 = 一个域的问题封死另一域的正常路径。
    所以这里只认 ``port`` 这一条；其余的原样打 warning（界面上
    仍可通过 GET /api/config 的 port_errors 长期看到）。
    """
    if not port:
        return None
    if int(port) in errs:
        return errs[int(port)]
    others = {p: e for p, e in errs.items() if int(p) != int(port)}
    if others:
        logger.warning(
            "%s：另有专属端口未生效（与本次操作无关，仅告警）: %s",
            action, others,
        )
    return None


def apply_relay_switch(relay_cfg, want: str) -> Dict[str, Any]:
    """把 id 为 want 的那家提为当前启用项，其余留在列表里。**就地修改** relay_cfg。

    ★★ 必须**重排**而不是覆盖，这是本轮最容易写坏的地方。
      原实现（也是最容易写出的直觉写法）是把目标项直接赋给
      base_url/api_key/name，再把 others 清空或原样留着 ——
      结果：用户切一下，原来那家的地址就被覆盖了，
      再切回去已经不是它；而目标项还留在 others 里，成了重复项。

      正确形态：旧当前项 → 备份进列表尾部；目标项 → 提为当前项；
      其余项原序保留。切换前后「地址 + Key」的集合必须完全相同。

    ★ 为什么抽成模块级纯函数：
      路由里的闭包无法被测试直接调用，于是这类结构性错误
      只能靠「读源码找字符串」来判断 —— 而那种判据是恒真的：
      把赋值改坏、字符串都还在，测试照样绿。
      抽出来后测试能真的切换一次并逐字段核对。

    Returns: {"ok": bool, "active_id": str, "changed": bool}
    Raises: KeyError —— want 不在列表里
    """
    cur_id = relay_cfg.make_relay_id(relay_cfg.base_url, relay_cfg.api_key)
    if want == cur_id:
        return {"ok": True, "active_id": want, "changed": False}

    target = next(
        (r for r in relay_cfg.others
         if str(r.get("id") or "") == want), None)
    if target is None:
        raise KeyError(want)

    new_active = {
        "id": relay_cfg.make_relay_id(
            str(target.get("base_url") or ""),
            str(target.get("api_key") or ""),
        ),
        "name": str(target.get("name") or "未命名"),
        "base_url": str(target.get("base_url") or ""),
        "api_key": str(target.get("api_key") or ""),
        "enabled": bool(target.get("enabled", True)),
        # ★ 端口跟着「那一家」走：切换只是换默认目标，
        #   不能把 A 家的端口带走、也不能把端口弄丢 ——
        #   丢了之后 AI 工具里填的那个地址会直接连不上。
        "port": int(target.get("port") or 0),
        # ★ 2026-12-19：会话请求头同样跟着那一家走。
        "session_id_header": str(target.get("session_id_header") or ""),
    }
    current_backup = {
        "id": cur_id,
        "name": relay_cfg.name,
        "base_url": relay_cfg.base_url,
        "api_key": relay_cfg.api_key,
        "enabled": relay_cfg.enabled,
        "port": int(relay_cfg.port or 0),
        "session_id_header": str(relay_cfg.session_id_header or ""),
    }
    remaining = [
        r for r in relay_cfg.others if str(r.get("id") or "") != want
    ]
    relay_cfg.base_url = new_active["base_url"]
    relay_cfg.api_key = new_active["api_key"]
    relay_cfg.name = new_active["name"]
    relay_cfg.enabled = new_active["enabled"]
    relay_cfg.port = new_active["port"]
    relay_cfg.session_id_header = new_active["session_id_header"]
    relay_cfg.active_id = new_active["id"]
    relay_cfg.others = [current_backup] + remaining
    return {"ok": True, "active_id": new_active["id"], "changed": True}


def _extract_host(url: str) -> str:
    """取地址里的主机名（日志用，避免把完整 URL 和 Key 混在一行）。"""
    try:
        from urllib.parse import urlparse
        return urlparse(url or "").hostname or ""
    except Exception:  # noqa: BLE001
        return ""


def _record_reputation(
    domain: str,
    action: str,
    latency_ms: float,
    content: str,
    categories: Optional[List[str]] = None,
) -> None:
    """更新中转站信誉。

    ★ categories 决定这次风险算谁头上（见 tracker._classify）。
      不传就退化成「全算用户自己的」——
      宁可漏扣也不在无证据时指控中转站。

    ★★ domain 必须由调用方传入「本次实际转发的那家」的域名。
      原实现用 `_config.relay.base_url` —— 那是**当前启用项**，
      不是这次请求发去的地方。多中转站下会把 B 家的风险
      记到 A 家头上：用户明明用 B，一次异常就把 A 的分数打下去，
      而 A 什么都没做。这是本轮最隐蔽的一处归因错误，
      因为单中转站时代它完全正确（两者是同一个东西）。
      domain 为空时才回退到启用项（老调用点兼容）。
    """
    if _reputation is None or _config is None:
        return
    if not domain:
        # ★ 用 getattr 而不是直接取属性：老配置对象/测试桩可能没有
        #   api_key 字段，直接取会抛 AttributeError 并让整条转发失败。
        domain = _reputation.reputation_key(
            _config.relay.base_url,
            getattr(_config.relay, "api_key", "") or "",
        )
    if not domain:
        return
    try:
        # ★★ 直接用已算好的键，**不要**再拼成 URL（2026-10-04 修）
        #   键的形态是「主机#Key指纹」，而 `#` 是 URL 的 fragment 分隔符：
        #       urlparse("https://api.x.com#abc12345").netloc == "api.x.com"
        #   指纹被静默吃掉，于是每次写回都落到**裸域名**那一行，
        #   而界面读的是带指纹那一行 ——
        #   表现为「卡片调用数永远不涨、分数停在旧值」。
        rep = _reputation.record_call(
            domain,
            action, latency_ms, content,
            categories=categories,
            relay_key=domain,
        )
        if _storage is not None:
            _storage.upsert_reputation(rep)
    except Exception as e:  # noqa: BLE001
        logger.warning("信誉记录失败: %s", e)


def _finding_categories(findings) -> List[str]:
    """从 findings 里取出检测项类别，供信誉归因使用。"""
    return [f.category for f in findings if getattr(f, "category", "")]


def _align_derived_state() -> None:
    """启动时把全部派生数据对齐到 logs（唯一事实源）。

    ★★ 为什么必须在启动时做（2026-10-04）
    ────────────────────────────────────────────────────────────
    重算此前只在「删除日志」时触发。于是：
      · 用户在任何旧版本里清空过日志 → 残留永远不会消失
      · 升级带来的键形态变化 → 留下孤儿行

    实测用户反馈：「安全日志一条都没有，中转站卡片还扣着 30 分」——
    而那次清空是旧版本做的，新版本不会自愈。
    启动时对齐一次，这类残留就能自动消失。

    ★ 顺序不能反：
      ① 重算全部派生字段（计数 / 水印 / 恶意库 / 分数）
      ② 落库
      ③ 清孤儿 —— 必须**在重算之后**，因为重算会把孤儿也清零，
         而清零后它们看起来与「用过但零调用」的正常记录一样，
         只能靠「不在配置键集合、也不被任何日志引用」来识别。

    ★ 失败不阻断启动：对齐只是数据整理。
    """
    if _storage is None or _reputation is None:
        return
    try:
        facts = _storage.iter_log_facts()
        _reputation.rebuild_from_facts(facts)
        for rep in _reputation.list_all():
            _storage.upsert_reputation(rep)

        # ① 哪些键是「有来源」的：当前配置里的 + 日志里出现过的
        alive = {str(f.get("domain") or "") for f in facts}
        if _config is not None:
            for r in _config.relay.all_relays():
                alive.add(ReputationTracker.reputation_key(
                    str(r.get("base_url") or ""),
                    str(r.get("api_key") or ""),
                ))
        alive.discard("")

        removed = 0
        for rep in _reputation.list_all():
            if rep.domain and rep.domain not in alive:
                if _storage.delete_reputation(rep.domain):
                    _reputation.forget(rep.domain)
                    removed += 1
        if removed:
            logger.info("已清理 %d 条无来源的中转站记录", removed)
    except Exception as e:  # noqa: BLE001 — 对齐失败不该阻断启动
        logger.warning("派生数据对齐失败（不影响启动）: %s", e)


def _migrate_relay_keys_to_fingerprint() -> None:
    """把旧的「纯主机」信誉键升级为「主机#Key指纹」（2026-10-04，一次性）。

    ★ 为什么只在**无歧义**时迁移
      该主机在配置里只对应一家 → 旧记录必然属于它，迁移是确定的。
      同一主机配了多个账号时，旧记录没存指纹、信息上拆不开 ——
      强行逐家分配会把两家的账都算到同一家头上。

    ★ 但有歧义时也不能**跳过**（2026-10-04 修回归）
      跳过会让旧键（纯主机）与新键（含指纹）同时存在，
      而前端按 diagnostics 给的新键去匹配，永远匹配不上 ——
      首页「当前中转站」显示成「已配置 · 尚未产生调用记录」，
      用户明明一直在用却看到空态。
      折中做法：归给**当前启用项**（all_relays()[0]）。
      这是唯一不会把两家的账都算错、又能保证界面有东西可显示的近似。

    ★ 幂等
      迁移后旧键不再存在，重复执行是空操作。

    ★ 失败不阻断启动
      迁移只是数据整理；失败时旧数据仍可用。
    """
    if _storage is None or _config is None:
        return
    try:
        by_netloc: Dict[str, List[str]] = {}
        for r in _config.relay.all_relays():
            base = str(r.get("base_url") or "")
            netloc = ReputationTracker.extract_domain(base)
            key = ReputationTracker.reputation_key(
                base, str(r.get("api_key") or "")
            )
            if netloc and key and key != netloc:
                by_netloc.setdefault(netloc, []).append(key)

        # 当前启用项的域名与键 —— 有歧义时的归属目标
        active_netloc = ReputationTracker.extract_domain(
            _config.relay.base_url or ""
        )
        active_key = ReputationTracker.reputation_key(
            _config.relay.base_url or "",
            getattr(_config.relay, "api_key", "") or "",
        )

        moved = 0
        merged_history = 0
        for netloc, keys in by_netloc.items():
            if len(keys) == 1:
                target = keys[0]
            elif netloc == active_netloc and active_key:
                target = active_key
                merged_history += 1
            else:
                continue
            moved += _storage.migrate_relay_key(netloc, target)["logs"]
        if moved:
            logger.info("信誉键升级为含 Key 指纹：迁移 %d 条记录", moved)
        if merged_history:
            logger.info(
                "%d 个主机下配了多个账号，旧记录无法逐家拆分，"
                "已归到当前启用项名下（新调用将按账号分别计数）",
                merged_history,
            )
    except Exception as e:  # noqa: BLE001 — 迁移失败不该阻断启动
        logger.warning("信誉键迁移失败（不影响使用）: %s", e)


def _rebuild_reputation_from_logs() -> None:
    """删日志后把中转站计数按剩余日志重算（2026-10-04）。

    ★ 为什么必须有
    ────────────────────────────────────────────────────────────
    relay_reputation 的计数是**累加**值，而首页 KPI 是从 logs 实时算的。
    删日志只影响后者，于是「清空日志后首页归零、中转站卡片
    还写着 3 次调用」—— 两个数字都"对"，口径不同，用户只看到矛盾。
    实测（2026-10-04）：

        清空日志后   首页今日调用 3 → 0 ✓
                     中转站卡片总调用 3 → 3 ✗

    ★ 为什么放在路由层而不是 storage 层：
      重算需要 _classify（谁的责任）与 _compute_score（扣多少分），
      两者都在 reputation/tracker.py。让 storage 反向依赖 tracker
      会把分层倒过来；由路由层编排 pump 一次即可。

    ★ 失败只告警不抛错：
      「删日志」已经成功落库了，同步失败不该让用户看到删除报错 ——
      那会让他以为没删掉，然后反复删。下次删除或重启会再对齐一次。
    """
    if _reputation is None or _storage is None:
        return
    try:
        _reputation.rebuild_from_facts(_storage.iter_log_facts())
        for rep in _reputation.list_all():
            _storage.upsert_reputation(rep)
    except Exception as e:  # noqa: BLE001 — 同步失败不影响删除结果
        logger.warning("中转站计数同步失败（不影响本次删除）: %s", e)


def _proxy_error(domain, model, session_id, message, t0, log_type):
    """代理层错误响应。"""
    # ★ 空消息兜底（2026-10-19 实测）：首页出现过「无法连接中转站：」——
    #   冒号后面是空的（调用方传入了空的原因）。半句话比「失败了」更让人困惑，
    #   所以这里补一句可行动的话，而不是把空白原样写进日志。
    _msg = (message or "").strip()
    if not _msg or _msg.rstrip().endswith(("：", ":")):
        _msg = (_msg + "请检查网络，以及设置里的中转站地址与 Key").lstrip("：:")
    if _storage is not None:
        entry = LogEntry(
            log_type=log_type,
            relay_domain=domain,
            # ★★ 2026-10-22：这里原来是 BLOCK，导致「连不上中转站」在界面上
            #   显示成「已拦截」，还被「结果 = 已拦截」筛选命中。
            #   用户实测反馈：「这是网络问题，顶多算个提示」——说得对。
            #   拦截的含义是「我们主动挡住了一次风险」；连不上是**请求没发出去**，
            #   既没有风险，也没有防护动作，把它算成拦截会误报安全能力。
            #   改为 ALERT，与 _log_upstream_error（上游 4xx/5xx）同一口径：
            #   留痕供排查，但不冒充拦截，也不进任何风险计数。
            action=Action.ALERT.value,
            # ★ P2-18 修复：原硬编码 "medium"。中转站超时/不可达属于
            #   链路级失败，不应与「响应内容高危」同级，否则首页
            #   「危险」KPI 会被基础设施抖动刷高，稀释真实告警。
            #   这里区分：代理自身错误 = low（本地链路），内容阻断 = high。
            severity="low",
            model=model,
            summary=_msg,
        )
        _storage.insert_log(entry)
    return JSONResponse(
        status_code=502,
        content={"error": {"type": "proxy_error", "message": _msg}},
    )


async def _aiter_and_close(upstream) -> AsyncGenerator[bytes, None]:
    """逐块转发上游响应，并在结束/异常时关闭它（★ H1 配套）。

    ★ 为什么必须包一层：`_forward_to_relay` 改用 stream=True 后，
      响应体是「按需拉取」的 —— StreamingResponse 直接吃
      `upstream.aiter_bytes()` 时，客户端中途断开或转发出错都不会
      触发上游关闭，连接永不归还连接池。包一层 finally 把关闭收口。
    """
    try:
        async for chunk in upstream.aiter_bytes():
            yield chunk
    finally:
        try:
            await upstream.aclose()
        except Exception:  # noqa: BLE001 — 关闭失败不影响已转发的数据
            pass


def _describe_upstream_status(code: int, body: bytes = b"") -> str:
    """把上游 HTTP 状态码翻译成一句用户能懂、可行动的话。

    ★ 2026-10-19 实测：首页「近期安全记录」出现过整段英文 JSON ——
      HTTP 403 时把上游响应体直接拼进了 summary，既看不懂又被截断：
      「中转站返回 HTTP 403：{"error":{"message":"Space Bunny Alpha is no longer available...」
      这里只保留「发生了什么 + 大概率为什么 + 能做什么」；
      原始错误体仍完整保存在 text_preview 里，详情页可查。

    ★★ 2026-11-11（实测日志 #24006 等 9 条）：**必须看上游自己说了什么**
    ────────────────────────────────────────────────────────────
    原来只按状态码查表，400 一律写「请检查模型名与请求参数」。
    实测那 9 条的真实原因全是同一句：

        You have insufficient credits to make this request.

    也就是余额不足。按原文案，用户会去反复检查模型名 —— 方向完全错了，
    而且查不出任何结果（模型名一直是对的）。
    状态码给的是「哪一类错误」，响应体才给「具体是哪一种」，
    少了后一半，提示就只是在猜。

    所以这里先按错误体识别已知的具体原因（余额/额度/模型/上下文长度/
    内容策略），识别不出才退回按状态码的通用文案。
    """
    detail = _classify_upstream_error(body)
    if detail:
        return f"{detail}（{code}）" if code else detail

    if code == 401:
        return "中转站拒绝认证（401）：API Key 可能填错或已失效，请到设置里检查"
    if code == 402:
        return "中转站余额不足（402）：请到中转站充值后重试"
    if code == 403:
        return "中转站拒绝访问（403）：Key 无此模型权限，或该模型已下线"
    if code == 404:
        return "中转站找不到这个模型（404）：模型名可能写错或已下架"
    if code == 429:
        return "中转站限流（429）：请求太频繁或额度用完，请稍后再试"
    if 500 <= code < 600:
        return f"中转站自身故障（{code}）：对方服务异常，请稍后重试或换一家"
    if 400 <= code < 500:
        return f"中转站拒绝了请求（{code}）：请检查模型名与请求参数"
    return f"中转站返回异常状态（{code}）"


# 上游错误体的具体原因识别表：(特征片段, 面向用户的结论)。
#
# ★ 匹配对象是**小写化后的错误体原文**，不是我们的猜测。
#   顺序即优先级：「余额不足」必须排在「模型不存在」之前 ——
#   有些中转站余额耗尽时回的是 `model not available` 这种含糊话，
#   先认余额能少一次南辕北辙的排查。
#
# ★★ 判据必须收窄到「只在这个原因里才会出现」的措辞。
#   写下表时的自查：能不能想象一个**别的**原因的错误体里也含这串？
#   能想象的一律不收 ——
#     · `not found` → 500 的 "upstream service not found" 会被说成「核对模型名」
#     · `billing`   → "billing address invalid" 会被说成「余额不足」
#     · `flagged`   → "request flagged for review" 会被说成「内容违规」
#     · `authentication` → 500 里的 "authentication backend down" 会被说成「Key 无效」
#   判错的文案比「认不出」更贵：用户会照着错误方向查很久。
#
# ★ 只认英文与常见中文措辞；认不出返回 None，交给状态码通用文案。
_UPSTREAM_REASON_MARKS: Tuple[Tuple[Tuple[str, ...], str], ...] = (
    (
        ("insufficient credit", "insufficient_quota", "insufficient balance",
         "insufficient_balance", "quota exceeded", "exceeded your current quota",
         "billing hard limit", "out of credits", "no credits remaining",
         "余额不足", "额度不足", "额度已用尽", "欠费", "请充值", "积分不足"),
        "中转站账户余额或额度不足：这不是你的请求有问题，"
        "请到中转站充值或换一家再试",
    ),
    (
        ("context length", "context_length_exceeded", "maximum context",
         "too many tokens", "prompt is too long", "上下文长度", "超出上下文"),
        "对话太长，超出模型上下文上限：请新开一个对话或删掉部分历史后重试",
    ),
    (
        # ★ 只收「模型专属」的措辞。泛化的 `not found` 已剔除，
        #   否则任何 404/500 的「服务找不到」都会被说成模型名写错。
        ("does not exist", "no such model", "unknown model", "invalid model",
         "model_not_found", "model not found", "unsupported model",
         "模型不存在", "模型名不存在"),
        "中转站找不到这个模型：请在设置里核对模型名，或确认该家是否上架了它",
    ),
    (
        ("content policy", "content_filter", "content management policy",
         "has been flagged", "flagged as potentially", "safety system",
         "内容政策", "违规内容"),
        "内容被中转站的内容策略拦下：换个说法或删掉被指出的那段再试",
    ),
    (
        ("invalid api key", "incorrect api key", "invalid_api_key",
         "authentication failed", "authentication_error", "unauthorized",
         "密钥无效", "鉴权失败"),
        "中转站的 API Key 无效：请到设置里核对该家填的 Key",
    ),
)


def _classify_upstream_error(body: bytes) -> Optional[str]:
    """从上游错误体里识别出具体原因；认不出返回 None。

    ★ 只读前 4KB：错误体前面的 message 字段就够判定，
      而某些网关会把整段请求回显在错误体里，全量扫没有收益。
    ★ 解码失败（二进制/截断）时直接返回 None，不臆测。
    """
    if not body:
        return None
    try:
        text = body[:4096].decode("utf-8", errors="ignore").lower()
    except Exception:  # noqa: BLE001
        return None
    if not text:
        return None
    for marks, message in _UPSTREAM_REASON_MARKS:
        if any(mark in text for mark in marks):
            return message
    return None


_scrub_fallback_sanitizer = None


def _scrub_secrets(text: str) -> str:
    """把文本里的凭证就地替换成掩码（用于**落库**的上游原文）。

    ★★ P0-10（2026-10-28）
    ────────────────────────────────────────────────────────────
    上游 401 的典型回显是
        ``Incorrect API key provided: sk-…``
    原实现把前 500 字原样写进 SQLite 的 text_preview：
    可全文搜索、可 CSV 导出 —— 等于把用户刚填错的 Key 又抄了一份进库。

    ★ 刻意**不使用**用户当前配置的脱敏器：那个实例会跟着用户关掉的
      类别（比如「API 密钥」）一起关闭命中。但落库脱敏与「要不要往
      中转站发」是两回事 —— 用户关掉某一类，代表他允许这类内容外发，
      不代表他允许明文存进本地库、还能被搜索和导出。
      所以这里固定用一份「全类别开启」的实例，规则同源、开关独立。

      · 命中区间用 ``_mask_value`` 压成「前 4 + 长度 + 尾 2」
      · 脱敏器异常时按最保守策略**直接清空**，宁可少一条线索
    """
    global _scrub_fallback_sanitizer
    if not text:
        return ""
    if _scrub_fallback_sanitizer is None:
        from .sanitizer import RequestSanitizer
        _scrub_fallback_sanitizer = RequestSanitizer(level="balanced")
    try:
        hits = _scrub_fallback_sanitizer.scan(text)
    except Exception as e:  # noqa: BLE001 — 脱敏失败绝不能放原文过去
        logger.warning("上游错误体脱敏失败，已丢弃预览: %s", e)
        return ""
    if not hits:
        return text
    out = text
    # 倒序替换：从后往前改，前面命中的区间下标才不会被位移带偏
    for h in sorted(hits, key=lambda x: int(x.get("start", 0)), reverse=True):
        start = int(h.get("start", 0))
        end = int(h.get("end", start))
        masked = str(h.get("masked") or mask_secret(out[start:end]))
        out = out[:start] + masked + out[end:]
    return out


def _log_body_read_failure(domain: str, model: str, err: Exception) -> None:
    """记录一次「上游响应体读取失败」（★ P0-4）。

    与 ``_log_upstream_error`` 同口径：只留一条链路级日志，
    不碰 daily_stats，也不更新中转站信誉 ——
    连接被中断既不是「检测通过」，也不是「检测到危险内容」。
    """
    if _storage is None:
        return
    try:
        _storage.insert_log(LogEntry(
            log_type=LogType.PROXY_ERROR.value,
            relay_domain=domain,
            action=Action.ALERT.value,
            severity="low",
            model=model,
            summary=f"读取上游响应失败：{type(err).__name__}"[:200],
            text_preview="",
        ))
    except Exception as e:  # noqa: BLE001 — 日志失败不该改变返回给上游的结果
        logger.warning("响应读取失败日志写入失败: %s", e)


def _log_stream_interrupted(
    domain: str, model: str, reason: str, readable: str,
) -> None:
    """记录一次「上游流式中断」（★ P0-8）。

    与 ``_log_body_read_failure`` 同口径：链路级失败，不进 KPI 三档，
    也不扣中转站信誉 —— 连接断了不代表它返回了危险内容。
    """
    if _storage is None:
        return
    try:
        _storage.insert_log(LogEntry(
            log_type=LogType.PROXY_ERROR.value,
            relay_domain=domain,
            action=Action.ALERT.value,
            severity="low",
            model=model,
            summary=f"流式中断：{reason}"[:200],
            text_preview=_make_preview(readable),
        ))
    except Exception as e:  # noqa: BLE001 — 日志失败不该改变流的行为
        logger.warning("流式中断日志写入失败: %s", e)


def _log_upstream_error(
    domain: str, model: str, status_code: int, body_bytes: bytes,
) -> None:
    """记录一次「上游返回错误状态」（★ H4）。

    ★★ 为什么**不**走 `_record_log`
    ────────────────────────────────────────────────────────────
    `_record_log` 会把本次调用计入 daily_stats 的某一档
    （pass→安全 / alert→提示 / block→危险）。
    而上游 4xx/5xx 是**链路/鉴权级失败**，既不是「检测通过」，
    也不是「检测到危险内容」—— 把它塞进任何一档都是在污染 KPI。
    因此与 `_proxy_error` 同口径：只留一条 low 级日志供排查，
    不碰 daily_stats，也不更新中转站信誉
    （一次 500 不代表中转站内容有问题，不该扣它的信誉分）。

    ★ summary 里带上状态码与错误体片段：用户排查 401/429 时，
      最需要看到的就是上游自己给的那句话。
    """
    if _storage is None:
        return
    try:
        # ★ 不再把上游原始报错拼进 summary（理由见 _describe_upstream_status）
        #   ★★ 2026-11-11：但必须把原文**传进去**做原因识别 ——
        #      只看状态码会把「余额不足」写成「请检查模型名」（实测 9 条）。
        summary = _describe_upstream_status(status_code, body_bytes)
        _storage.insert_log(LogEntry(
            log_type=LogType.PROXY_ERROR.value,
            relay_domain=domain,
            action=Action.ALERT.value,
            severity="low",
            model=model,
            summary=summary[:200],
            # ★★ P0-10：上游错误体可能回显用户的 Key，落库前必须先脱敏
            text_preview=_make_preview(
                _scrub_secrets(body_bytes.decode("utf-8", errors="ignore")), 500
            ),
        ))
    except Exception as e:  # noqa: BLE001 — 日志失败不该改变返回给上游的结果
        logger.warning("上游错误日志写入失败: %s", e)


# ══════════════════════════════════════════════════════════════
# 启动入口
# ══════════════════════════════════════════════════════════════


def _start_parent_watchdog(parent_pid: int) -> None:
    """启动守护线程：父进程（桌面端）退出后，本引擎自行强制退出。

    为什么要这么做
    --------------
    桌面端被强杀（任务管理器结束进程 / 崩溃）时，引擎收不到任何退出
    信号，会变成孤儿进程继续运行。它仍占用自身的
    ``kanhe-engine-*.exe``，于是升级安装时 NSIS 无法覆盖该文件：
    用户装完新版，引擎依旧是旧版 —— 版本静默不一致（已实测复现）。
    引擎主动感知父进程消失并退出，即可让升级覆盖正常完成。

    实现要点
    --------
    - 仅用标准库（threading / ctypes / os / sys），不引入新依赖。
    - 守护线程（daemon=True）：主线程结束时它随之终止，不阻塞退出。
    - 父进程不存在时用 ``os._exit(0)`` 强制退出：uvicorn 的优雅关闭
      在引擎卡死时可能长时间不返回，这里需要“立即死”。

    判据优先级（重要）
    ------------------
    1. **主判据 = stdin 管道断开**：桌面端以 piped stdin 拉起引擎并长期持有
       写端，父进程（无论正常退出还是被强杀）一旦消失，OS 关闭写端，引擎
       探测到管道断开后立即退出。不依赖 PID、不依赖父进程身份，跨平台可靠
       （探测方式为非阻塞轮询，见 ``_watch_stdin`` 内说明）。
    2. **兜底判据 = PID 轮询**：仅在 stdin 不可监测（非管道/无 stdin）时生效；
       对「曾存在、随后被强杀」的进程返回值不可靠，故不能作为主判据。

    已知边界（PID 复用）
    --------------------
    本实现只判断「该 PID 当前是否仍有进程存活」，不校验进程身份。
    理论上父进程退出后系统可能把同一 PID 复用给新进程，导致误判为
    「父进程仍在」而漏杀。Windows 上要校验进程身份需比对创建时间或
    进程名，需额外遍历进程、成本较高；而正常场景（父进程被强杀、
    复查窗口仅数秒）触发概率极低，故此处不做校验，仅作说明。
    """
    import threading

    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        # WaitForSingleObject 在超时为 0 时的两种**可确定**返回值：
        #   WAIT_OBJECT_0(0x00000000)：进程对象已置为有信号 ⇒ 已退出；
        #   WAIT_TIMEOUT (0x00000102)：等待窗口内未置信号 ⇒ 仍在运行。
        #   其余值（尤其是 WAIT_FAILED=0xFFFFFFFF）语义不明确，一律按「存活」处理。
        WAIT_OBJECT_0 = 0x0000_0000
        WAIT_TIMEOUT = 0x0000_0102

        # SYNCHRONIZE：以最小权限打开进程句柄，仅用于等待其退出；
        # 不申请 PROCESS_QUERY_INFORMATION 等更高权限，避免被拒。
        SYNCHRONIZE = 0x0010_0000
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        # ★ 必须显式声明 HANDLE 返回类型：默认 c_int 会在 64 位下
        #   截断句柄值，导致后续 WaitForSingleObject 拿到错误句柄。
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        kernel32.WaitForSingleObject.restype = wintypes.DWORD
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

        def _parent_alive() -> bool:
            # 打开句柄失败 ⇒ 该 PID 已无进程（父进程已退出）
            handle = kernel32.OpenProcess(SYNCHRONIZE, False, parent_pid)
            if not handle:
                return False
            try:
                rc = kernel32.WaitForSingleObject(handle, 0)
                if rc == WAIT_OBJECT_0:
                    return False  # 进程对象已置信号 ⇒ 确认已退出
                if rc == WAIT_TIMEOUT:
                    return True  # 等待窗口内未置信号 ⇒ 确认仍在运行
                # ★ 其余值（含 WAIT_FAILED）⇒ 保守地视为存活：
                #   宁可留下孤儿进程，也绝不误杀正在使用的引擎 ——
                #   误杀会直接中断用户的防护，比留下孤儿更糟。
                #   注意：这正是旧实现 `!= 0` 判据的隐患所在：对「曾存在、
                #   随后被强杀」的进程，返回值可能异常，旧写法一律当成
                #   存活，从而永远不退出 —— 故 PID 判据只作兜底，主判据
                #   改用 stdin EOF（见函数末尾的 stdin 守护线程）。
                return True
            finally:
                kernel32.CloseHandle(handle)
    else:
        def _parent_alive() -> bool:
            # POSIX：向 PID 发 0 号信号探测存活，不实际传递任何信号
            try:
                os.kill(parent_pid, 0)
            except ProcessLookupError:
                return False
            except PermissionError:
                # 进程存在但当前用户无权发信号 ⇒ 仍视为存活
                return True
            return True

    def _watch() -> None:
        while True:
            time.sleep(3)
            if not _parent_alive():
                print(
                    f"[引擎守护] 父进程 pid={parent_pid} 已退出，引擎自行关闭",
                    flush=True,
                )
                # 直接 _exit：绕过 uvicorn 的优雅关闭，避免其长时间不返回
                os._exit(0)

    threading.Thread(target=_watch, name="parent-watchdog", daemon=True).start()

    # ★★ 主判据：stdin EOF 守护。
    #   桌面端以 ``Stdio::piped()`` 拉起本引擎并长期持有管道写端；父进程
    #   无论是正常退出还是被强杀（任务管理器结束进程 / 崩溃），OS 都会关闭
    #   写端 → 引擎探测到 stdin 管道已断开 → 立刻 ``os._exit(0)``。
    #   相比上面按 PID 轮询的兜底判据，本机制不依赖 PID、不依赖父进程身份，
    #   跨平台可靠：旧 PID 判据对「曾存在、随后被强杀」的进程会返回异常值
    #   而被永久当作存活，引擎遂成孤儿（实测强杀桌面端 18 秒后仍在运行）。
    #   仅当外层传入了 ``--parent-pid`` 时才启动本线程，故不传参的本地
    #   手动调试行为完全不变。
    #
    #   ★ 为什么用「非阻塞探测」而不是「阻塞 read」读 stdin（实测教训）：
    #     在非主线程里对 fd 0（stdin）做**阻塞读**时，若主线程恰好在导入
    #     C 扩展模块（本项目 lifespan 里 verifier → guardrail → numpy 属
    #     懒加载），两者会互锁 —— 引擎启动即卡死（实测卡在
    #     verifier._try_load_guardrail 的 numpy 导入，45s 亦不返回；
    #     而同样条件下「不读 stdin」或「读取自有管道」都能正常导入）。
    #     故这里改为**非阻塞探测管道是否已断开**：Windows 用 PeekNamedPipe，
    #     POSIX 用 select；二者均只依赖标准库，不阻塞、不占用导入锁。
    def _watch_stdin() -> None:
        if sys.platform == "win32":
            import ctypes
            import msvcrt

            # PeekNamedPipe 在写端全部关闭时失败并置 ERROR_BROKEN_PIPE；
            # 若 stdin 并非管道（控制台/NUL/文件），则报 ERROR_INVALID_HANDLE。
            ERROR_INVALID_HANDLE = 6      # stdin 不是管道 ⇒ 放弃本判据
            ERROR_BROKEN_PIPE = 109       # 写端已全部关闭 ⇒ EOF
            ERROR_NO_DATA = 232
            ERROR_PIPE_NOT_CONNECTED = 233

            # PeekNamedPipe 的 HANDLE 参数必须声明为指针宽度（c_void_p），
            # 否则 64 位下会把句柄截断成 int，导致始终失败。
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.PeekNamedPipe.argtypes = [
                ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong,
                ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong), ctypes.c_void_p,
            ]
            kernel32.PeekNamedPipe.restype = ctypes.c_int

            try:
                handle = msvcrt.get_osfhandle(sys.stdin.fileno())
            except Exception:
                # 无可用 stdin（如 pythonw / 手动前台调试）：放弃本判据，
                # 交由上面的 PID 轮询兜底，绝不因此误退出。
                return

            avail = ctypes.c_ulong(0)
            while True:
                ctypes.set_last_error(0)
                ok = kernel32.PeekNamedPipe(
                    handle, None, 0, None, ctypes.byref(avail), None
                )
                if not ok:
                    err = ctypes.get_last_error()
                    if err == ERROR_INVALID_HANDLE:
                        return  # stdin 不是管道 ⇒ 放弃，交由 PID 兜底
                    if err in (ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_PIPE_NOT_CONNECTED):
                        break   # 管道写端已关闭 ⇒ 父进程已退出
                    # 其它未知错误：保守等待，绝不误退出（宁可留孤儿，
                    # 也不误杀正在使用的引擎 —— 误杀会中断用户防护）
                time.sleep(0.5)
        else:
            # POSIX：select 轮询 stdin 可读性，读到空字节即 EOF（均不阻塞）
            import select

            while True:
                if sys.stdin is None:
                    return
                try:
                    ready, _, _ = select.select([sys.stdin], [], [], 0.5)
                except Exception:
                    return  # stdin 无法 select（如非管道）⇒ 交由 PID 兜底
                if not ready:
                    continue
                try:
                    if not sys.stdin.buffer.read(1):  # 已可读，不会阻塞
                        break
                except Exception:
                    return

        # ★ 打印必须容错：父进程死时它同时关闭了本进程 stdout 管道的读端，
        #   此处 print 可能抛 BrokenPipeError；绝不能让一次日志失败阻断退出，
        #   否则 os._exit 不执行 → 引擎反而残留成孤儿（与守护目的背道而驰）。
        try:
            print("[引擎守护] 父进程管道已关闭，引擎自行关闭", flush=True)
        except Exception:
            pass
        # 直接 _exit：绕过 uvicorn 的优雅关闭，避免其长时间不返回
        os._exit(0)

    threading.Thread(target=_watch_stdin, name="stdin-watchdog", daemon=True).start()


def run(host: Optional[str] = None, port: Optional[int] = None) -> None:
    """启动个人版代理。

    ★ P2-12 修复：原实现从不读取 sys.argv，README 给出的
      `python -m daoti_xuandun_personal.proxy.app --port 18765`
      中的 --port 被完全丢弃（Tauri 后端正是这样拉起引擎的）。
      现补 argparse 支持。
    """
    import argparse

    config = PersonalConfig.load()
    config.apply_env_overrides()
    # ★ 构建期密钥不再在这里注入：PersonalConfig 根本没有相关字段，
    #   赋值只是挂了个没人读的属性（2026-10-28 取证）。
    #   真正的注入点在 verifier.py::_try_load_guardrail（构造护栏配置之前）。

    parser = argparse.ArgumentParser(
        prog="daoti_xuandun_personal.proxy.app",
        description="道体·勘合 个人版 — 本地代理",
    )
    parser.add_argument("--host", default=None, help="监听地址（仅允许本地）")
    parser.add_argument("--port", type=int, default=None, help="监听端口（默认 18765）")
    parser.add_argument(
        "--log-level", default=None,
        choices=["critical", "error", "warning", "info", "debug"],
        help="日志级别",
    )
    parser.add_argument(
        "--parent-pid", type=int, default=None,
        help="父进程（桌面端）PID；传入后启用守护线程，父进程退出时引擎自行退出",
    )
    args = parser.parse_args()

    # ★ 缺省（不传 --parent-pid）时不启用守护，行为与历史版本完全一致，
    #   便于本地单独调试引擎。
    if args.parent_pid is not None:
        _start_parent_watchdog(args.parent_pid)

    actual_host = args.host or host or config.server.host
    actual_port = args.port or port or config.server.port
    if args.log_level:
        config.server.log_level = args.log_level

    # ★ 记下实际端口，供 lifespan 的日志使用（见 _actual_port 注释）
    global _actual_port
    _actual_port = int(actual_port)

    # 再次校验（Tauri 传入的 host 同样受安全底线约束）
    config.server.host = actual_host
    config.server.port = actual_port
    errors = config.server.validate()
    if errors:
        print("配置错误：")
        for e in errors:
            print(f"  - {e}")
        raise SystemExit(1)

    logging.basicConfig(
        level=getattr(logging, config.server.log_level.upper(), logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    print("=" * 64)
    print("  道体·勘合 个人版 — 本地代理")
    print("=" * 64)
    print(f"  监听地址:  http://{actual_host}:{actual_port}")
    print(f"  中转站:    {config.relay.base_url or '(未配置，请先在设置中填写)'}")
    print(f"  安全级别:  {config.guard.security_level}")
    print()
    print("  将 AI 工具的 API 地址设置为：")
    print(f"    http://{actual_host}:{actual_port}/v1")
    extra_ports = config.relay.assigned_ports()
    if extra_ports:
        # ★ 同时用几家中转站时，把这几个地址分别填进不同的 AI 工具 ——
        #   地址不同，工具才肯让你并存两家（模型 ID 相同也不冲突）。
        print()
        print("  各家中转站的专属入口（填到对应的 AI 工具里）：")
        for port, name in sorted(extra_ports.items()):
            print(f"    {name}：http://{actual_host}:{port}/v1")
    print("=" * 64)

    _serve(create_app(), actual_host, int(actual_port), sorted(extra_ports))


def _serve(app, host: str, port: int, extra_ports: List[int]) -> None:
    """启动主入口，再逐个开启各家中转站的专属入口。

    ★ 只用**一个**进程、一个事件循环：
      专属端口是同一个进程里的第二个 uvicorn 服务，
      共享同一份配置、日志库与在线学习状态。
      多开进程会让 SQLite 与学习状态互相覆盖 ——
      那是比「端口不够用」严重得多的问题。

    ★ 先起主入口再起专属端口：
      主入口的 lifespan 负责初始化 _config / 存储 / 检测引擎，
      抢在它之前开专属端口的话，那一瞬间进来的请求
      会撞上「代理未就绪」。
    """
    import asyncio

    import uvicorn

    async def _main() -> None:
        global _relay_listeners
        main = uvicorn.Server(uvicorn.Config(
            app, host=host, port=port, log_level="info"))
        # ★ uvicorn 0.52 的 serve() 不再自己接管信号，run() 才做。
        #   我们绕过了 run()（要在同一循环里再起几个端口），
        #   所以这里得自己进 capture_signals —— 否则 Ctrl+C 关不掉。
        with main.capture_signals():
            main_task = asyncio.create_task(main.serve())
            for _ in range(500):          # 最多等 10 秒
                if main.started or main_task.done():
                    break
                await asyncio.sleep(0.02)

            _relay_listeners = RelayPortListeners(app, host, port)
            errors = await _relay_listeners.sync(extra_ports)
            for p, msg in errors.items():
                logger.warning("专属入口 %s 未能开启：%s", p, msg)
            try:
                await main_task
            finally:
                await _relay_listeners.close()

    # ★ 不用 uvicorn 的 loop 工厂：0.36 起 setup_event_loop 已被移除，
    #   而这里我们需要自己持有事件循环（额外端口要在同一个循环里起）。
    asyncio.run(_main())


if __name__ == "__main__":
    run()
