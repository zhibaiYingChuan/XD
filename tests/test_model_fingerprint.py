# SPDX-License-Identifier: DaoTi-Research-1.0
# Copyright (c) 2026 独立研究者，知白

"""模型指纹（system_fingerprint）采集与历史对比的回归测试（★ 2026-12-15）。

用户需求：日志详情里显示本次模型指纹，并与同中转站 + 同模型的历史指纹对比，
同一模型名背后出现多个不同指纹时提示后端可能被切换。

本文件锁住四段：
  ① 流式 SSE 从原始文本提取 system_fingerprint（null / 缺失 / 转义假字段）；
  ② LogEntry → logs 表 → 读回 的落库往返（新列默认空串）；
  ③ fingerprint_history 聚合：同域同模型分组、变化判定、空指纹过滤、
     域名大小写与 ``#信誉指纹`` 后缀的精确匹配、模型键 COALESCE 回退；
  ④ 详情端点 GET /api/logs/{id} 真的把本次指纹与历史序列返回
     （历史失效形态是「存储方法对、路由没接」，故判据要落在 HTTP 上）。
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
# ★ 与 test_model_alias_ledger 同款：无条件把 personal/src 置顶，
#   避免 editable .pth 里的根目录旧副本抢先 import。
if str(REPO / "src") in sys.path:
    sys.path.remove(str(REPO / "src"))
sys.path.insert(0, str(REPO / "src"))

from daoti_xuandun_personal.proxy import app as app_mod  # noqa: E402
from daoti_xuandun_personal.storage.db import PersonalStorage  # noqa: E402
from daoti_xuandun_personal.types import (  # noqa: E402
    Action,
    LogEntry,
    LogType,
)

# 与线上 logs.relay_domain 一致：带信誉指纹后缀。
# 历史聚合必须按完整值精确匹配，不能先剥成裸域名（否则匹配不到带后缀的行）。
DOMAIN = "api.relay-example.com#ab12cd34"
MODEL_REQ = "gpt-4o"
MODEL_RESP = "gpt-4o-2024-11-20"


# ══════════════════════════════════════════════════════════════
# ① 流式提取纯函数
# ══════════════════════════════════════════════════════════════

class TestExtractSystemFingerprint:
    def test_openai_chunk(self):
        sse = 'data: {"id":"1","choices":[],"system_fingerprint":"fp_abc123"}\n\n'
        assert app_mod._extract_system_fingerprint(sse) == "fp_abc123"

    def test_picks_value_across_chunks(self):
        # 第一个 chunk 没有该字段，第二个 chunk 才带 —— 取第一个非空匹配。
        sse = (
            'data: {"choices":[{"delta":{"content":"hi"}}]}\n\n'
            'data: {"choices":[],"system_fingerprint":"fp_second"}\n\n'
            'data: [DONE]\n\n'
        )
        assert app_mod._extract_system_fingerprint(sse) == "fp_second"

    def test_null_is_skipped_for_later_value(self):
        sse = (
            'data: {"system_fingerprint":null}\n\n'
            'data: {"system_fingerprint":"fp_real"}\n\n'
        )
        assert app_mod._extract_system_fingerprint(sse) == "fp_real"

    def test_all_null_returns_empty(self):
        assert app_mod._extract_system_fingerprint(
            'data: {"system_fingerprint":null}\n\n'
        ) == ""

    @pytest.mark.parametrize("sse", [
        "",
        'data: {"choices":[]}\n\n',
        "data: [DONE]\n\n",
        "data: not-json\n\n",
    ])
    def test_missing_or_malformed_returns_empty(self, sse):
        assert app_mod._extract_system_fingerprint(sse) == ""

    def test_escaped_fake_field_in_content_not_matched(self):
        # delta 内容里转义出一个假字段（键名引号带反斜杠），
        # 正则要求键名后紧跟未转义的闭合引号，因此不能误匹配到内容内部。
        fake = (
            'data: {"choices":[{"delta":{"content":'
            '"note: \\"system_fingerprint\\":\\"fp_fake\\""}}]}\n\n'
        )
        assert app_mod._extract_system_fingerprint(fake) == ""

        # 真假同时存在：内容里的转义假值不算数，取真正的顶层字段。
        both = (
            'data: {"choices":[{"delta":{"content":'
            '"note: \\"system_fingerprint\\":\\"fp_fake\\""}}]}\n\n'
            'data: {"system_fingerprint":"fp_real"}\n\n'
        )
        assert app_mod._extract_system_fingerprint(both) == "fp_real"


# ══════════════════════════════════════════════════════════════
# ② 落库往返
# ══════════════════════════════════════════════════════════════

@pytest.fixture()
def store(tmp_path):
    s = PersonalStorage(db_path=tmp_path / "fingerprint.db")
    yield s
    s.close()


def _seed(store, *, domain=DOMAIN, model=MODEL_REQ, response_model=MODEL_RESP,
          fingerprint="fp_a", ts=1_700_000_000.0, action=Action.PASS.value):
    entry = LogEntry(
        timestamp=ts,
        log_type=LogType.RESPONSE_VERIFY.value,
        relay_domain=domain,
        action=action,
        severity="low",
        model=model,
        response_model=response_model,
        response_fingerprint=fingerprint,
        finding_count=0,
        summary="seed",
        detail_json="[]",
    )
    return store.insert_log(entry)


class TestFingerprintRoundTrip:
    def test_insert_and_get_log(self, store):
        lid = _seed(store, fingerprint="fp_xyz")
        got = store.get_log(lid)
        assert got is not None
        assert got.response_fingerprint == "fp_xyz"
        # to_dict 走 asdict，新字段必须自动带出，详情端点才拿得到。
        assert got.to_dict()["response_fingerprint"] == "fp_xyz"

    def test_default_empty(self, store):
        # 不传指纹（老调用路径 / 老库迁移后的默认值）应为空串而非 None。
        entry = LogEntry(
            timestamp=time.time(),
            log_type=LogType.RESPONSE_VERIFY.value,
            relay_domain=DOMAIN,
            action=Action.PASS.value,
            severity="low",
            model=MODEL_REQ,
            summary="no-fp",
        )
        lid = store.insert_log(entry)
        got = store.get_log(lid)
        assert got is not None
        assert got.response_fingerprint == ""


# ══════════════════════════════════════════════════════════════
# ③ fingerprint_history 聚合
# ══════════════════════════════════════════════════════════════

class TestFingerprintHistory:
    def test_single_fingerprint_is_stable(self, store):
        for i in range(3):
            _seed(store, fingerprint="fp_same", ts=1000.0 + i)
        h = store.fingerprint_history(DOMAIN, MODEL_RESP, "fp_same")
        assert h["current"] == "fp_same"
        assert h["distinct_count"] == 1
        assert h["changed"] is False
        item = h["items"][0]
        assert item["fingerprint"] == "fp_same"
        assert item["count"] == 3
        assert item["first_seen"] == 1000.0
        assert item["last_seen"] == 1002.0

    def test_two_fingerprints_mark_changed(self, store):
        _seed(store, fingerprint="fp_old", ts=1000.0)
        _seed(store, fingerprint="fp_old", ts=1100.0)
        _seed(store, fingerprint="fp_new", ts=2000.0)
        h = store.fingerprint_history(DOMAIN, MODEL_RESP, "fp_new")
        assert h["distinct_count"] == 2
        assert h["changed"] is True
        assert h["current"] == "fp_new"
        # 按最近出现倒序：fp_new 最后出现，排第一。
        assert [it["fingerprint"] for it in h["items"]] == ["fp_new", "fp_old"]
        by_fp = {it["fingerprint"]: it for it in h["items"]}
        assert by_fp["fp_old"]["count"] == 2
        assert by_fp["fp_new"]["count"] == 1
        assert by_fp["fp_old"]["first_seen"] == 1000.0
        assert by_fp["fp_old"]["last_seen"] == 1100.0

    def test_empty_fingerprints_are_filtered(self, store):
        _seed(store, fingerprint="fp_a", ts=1000.0)
        _seed(store, fingerprint="", ts=1100.0)  # 上游不返回指纹
        h = store.fingerprint_history(DOMAIN, MODEL_RESP, "fp_a")
        assert h["distinct_count"] == 1
        assert [it["fingerprint"] for it in h["items"]] == ["fp_a"]

    def test_domain_case_insensitive(self, store):
        _seed(store, domain="API.Example.COM#Ab12", fingerprint="fp_a")
        # 入参域名小写；SQL 两侧 LOWER，域名与后缀大小写都被归一。
        h = store.fingerprint_history("api.example.com#ab12", MODEL_RESP, "fp_a")
        assert h["distinct_count"] == 1
        assert h["items"][0]["fingerprint"] == "fp_a"

    def test_domain_suffix_exact_match(self, store):
        """★ 带 #信誉指纹后缀的域名必须按完整值精确匹配。

        历史聚合若先剥成裸域名，反而匹配不到 logs 里带后缀的行；
        不同后缀代表不同中转站身份，也不能共用指纹历史。
        """
        _seed(store, domain=DOMAIN, fingerprint="fp_a")
        # 同完整后缀：命中。
        assert store.fingerprint_history(DOMAIN, MODEL_RESP)["distinct_count"] == 1
        # 不同后缀：视为不同中转站身份，不串历史。
        other_suffix = DOMAIN.split("#", 1)[0] + "#zz9999"
        assert store.fingerprint_history(other_suffix, MODEL_RESP)["items"] == []
        # 裸域名（剥掉后缀）匹配不到带后缀的存储值 —— 端点必须传 entry 原始域名。
        bare = DOMAIN.split("#", 1)[0]
        assert store.fingerprint_history(bare, MODEL_RESP)["items"] == []

    def test_model_key_isolation(self, store):
        _seed(store, response_model="model-a", fingerprint="fp_a")
        _seed(store, response_model="model-b", fingerprint="fp_b")
        ha = store.fingerprint_history(DOMAIN, "model-a", "fp_a")
        hb = store.fingerprint_history(DOMAIN, "model-b", "fp_b")
        assert [it["fingerprint"] for it in ha["items"]] == ["fp_a"]
        assert ha["changed"] is False
        assert [it["fingerprint"] for it in hb["items"]] == ["fp_b"]

    def test_model_key_coalesce_fallback(self, store):
        # 防御形态：有指纹但 response_model 为空时，COALESCE 退回请求 model。
        _seed(store, model="fallback-m", response_model="", fingerprint="fp_c")
        h = store.fingerprint_history(DOMAIN, "fallback-m", "fp_c")
        assert h["distinct_count"] == 1
        assert h["items"][0]["fingerprint"] == "fp_c"

    def test_empty_args_return_empty(self, store):
        h = store.fingerprint_history("", MODEL_RESP, "fp_x")
        assert h["items"] == []
        assert h["changed"] is False
        assert h["distinct_count"] == 0
        assert h["current"] == "fp_x"
        h2 = store.fingerprint_history(DOMAIN, "", "fp_x")
        assert h2["items"] == []
        assert h2["current"] == "fp_x"


# ══════════════════════════════════════════════════════════════
# ④ 写入路径 + 详情端点接线
# ══════════════════════════════════════════════════════════════

class TestRecordLogPersistsFingerprint:
    def test_record_log_writes_column(self, store, monkeypatch):
        # _record_log 走模块全局 _storage；注入临时库即可，无需起 HTTP。
        monkeypatch.setattr(app_mod, "_storage", store)
        app_mod._record_log(
            LogType.RESPONSE_VERIFY.value,
            DOMAIN,
            Action.PASS.value,
            "low",
            MODEL_REQ,
            [],
            {"model": MODEL_RESP, "system_fingerprint": "fp_rec"},
            "sess-fp",
            [],
            text_preview="ok",
            response_model=MODEL_RESP,
            response_fingerprint="fp_rec",
        )
        row = store._conn.execute(
            "SELECT response_model, response_fingerprint FROM logs "
            "WHERE relay_domain=? ORDER BY id DESC LIMIT 1",
            (DOMAIN,),
        ).fetchone()
        assert row is not None, "_record_log 没有写入日志"
        assert row["response_model"] == MODEL_RESP
        assert row["response_fingerprint"] == "fp_rec"


@pytest.fixture()
def client(tmp_path, monkeypatch):
    """真实 app + lifespan + 临时数据目录。

    同 test_delete_e2e 的可靠写法：必须靠 XUANDUN_DATA_DIR 指向临时目录，
    且在进入 TestClient lifespan 之后再取 app_mod._storage 写种子数据 ——
    lifespan 会用自己的 PersonalStorage() 覆盖手工注入的 _storage。
    """
    monkeypatch.setenv("XUANDUN_DATA_DIR", str(tmp_path))
    # 管理端鉴权：测试环境不注入 token；显式清空，避免宿主机环境里的 token 导致 401。
    monkeypatch.delenv("XUANDUN_ADMIN_TOKEN", raising=False)
    import importlib

    from fastapi.testclient import TestClient

    from daoti_xuandun_personal import paths
    importlib.reload(paths)

    try:
        with TestClient(app_mod.create_app()) as c:
            c.store = app_mod._storage
            assert c.store is not None, "lifespan 跑完后 _storage 仍为 None"
            yield c
    finally:
        monkeypatch.delenv("XUANDUN_DATA_DIR", raising=False)
        importlib.reload(paths)


class TestLogDetailFingerprintAPI:
    def test_detail_returns_current_and_history(self, client):
        store = client.store
        _seed(store, fingerprint="fp_old", ts=1000.0)
        lid = _seed(store, fingerprint="fp_new", ts=2000.0)

        resp = client.get(f"/api/logs/{lid}")
        assert resp.status_code == 200, resp.text
        data = resp.json()

        # 本次指纹随 entry 返回（to_dict/asdict 自动带出）。
        assert data["entry"]["response_fingerprint"] == "fp_new"
        assert data["entry"]["response_model"] == MODEL_RESP

        fh = data.get("fingerprint_history")
        assert fh is not None, (
            "详情端点没有返回 fingerprint_history —— 存储方法对、路由没接"
        )
        assert fh["current"] == "fp_new"
        assert fh["changed"] is True
        assert fh["distinct_count"] == 2
        assert {it["fingerprint"] for it in fh["items"]} == {"fp_old", "fp_new"}

    def test_detail_empty_history_when_no_fingerprint(self, client):
        # 老日志 / 上游不返回指纹：entry 为空串、history 为空序列，而不是报错。
        store = client.store
        lid = _seed(store, fingerprint="", ts=1000.0)

        resp = client.get(f"/api/logs/{lid}")
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["entry"]["response_fingerprint"] == ""

        fh = data.get("fingerprint_history")
        assert fh is not None
        assert fh["items"] == []
        assert fh["changed"] is False
        assert fh["distinct_count"] == 0

    def test_empty_current_with_others_history(self, client):
        """P2-1：本次日志无指纹（老日志 / RELAY 直通 / 上游本次未返回），
        但同域同模型已存在历史指纹 —— 后端不短路、不返回 None，仍聚合他人指纹；
        「没有本次锚点就不渲染历史块」由前端 Logs.tsx 守卫负责，这里锁住数据契约。
        """
        store = client.store
        _seed(store, fingerprint="fp_old", ts=1000.0)
        lid = _seed(store, fingerprint="", ts=2000.0)

        resp = client.get(f"/api/logs/{lid}")
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["entry"]["response_fingerprint"] == ""

        fh = data["fingerprint_history"]
        assert fh is not None, "空 current 时后端仍返回聚合对象（契约），不能改成 None"
        assert fh["current"] == ""
        assert [it["fingerprint"] for it in fh["items"]] == ["fp_old"]
        assert fh["changed"] is False
        assert fh["distinct_count"] == 1
