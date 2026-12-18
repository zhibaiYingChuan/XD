# SPDX-License-Identifier: DaoTi-Research-1.0
# Copyright (c) 2026 独立研究者，知白

"""上游会话 ID 请求头注入（★ 2026-12-19，v0.3.7）。

背景：Command Code 等中转站要求请求头携带会话 ID
（默认 CommandCode-Session-Id，也接受 X-Claude-Code-Session-Id /
session-id / x-session-id 等备选头），缺头会返回 400 session_id_required。
Trae 这类客户端不能自定义请求头，而勘合本来就是本地代理 —— 由勘合
自动注入最自然，也不只限于 Command Code：每一家中转站都能配置自己的
会话请求头名，已知站点按域名自动预设。
"""

from __future__ import annotations

import asyncio
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "src") in sys.path:
    sys.path.remove(str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "src"))

from starlette.datastructures import Headers  # noqa: E402

from daoti_xuandun_personal.config import (  # noqa: E402
    RelayConfig,
    default_session_header_for_base,
    effective_session_header,
    normalize_relay_base,
    parse_session_header_name,
)
from daoti_xuandun_personal.proxy import app as app_mod  # noqa: E402

APP_PY = ROOT / "src" / "daoti_xuandun_personal" / "proxy" / "app.py"
CONFIG_PY = ROOT / "src" / "daoti_xuandun_personal" / "config.py"
API_TS = ROOT / "desktop" / "src" / "services" / "api.ts"
SETTINGS_TSX = ROOT / "desktop" / "src" / "pages" / "Settings.tsx"
LIB_RS = ROOT / "desktop" / "src-tauri" / "src" / "lib.rs"

KEY_A = "sk-relay-a-key-0123456789"
URL_COMMANDCODE = "https://api.commandcode.ai/provider/v1/chat/completions"
URL_OTHER = "https://api.other.invalid/v1"


def _req(headers: dict | None = None):
    return SimpleNamespace(headers=Headers(headers or {}))


def _chat_body(first_user: str = "写一个排序脚本") -> dict:
    return {
        "model": "m",
        "messages": [{"role": "user", "content": first_user}],
    }


# ══════════════════════════════════════════════════════════════
# 1. 配置字段与校验
# ══════════════════════════════════════════════════════════════


class TestSessionHeaderConfig:
    def test_commandcode_gets_default_header(self):
        assert default_session_header_for_base(
            URL_COMMANDCODE
        ) == "CommandCode-Session-Id"
        assert default_session_header_for_base(
            "https://commandcode.ai/v1"
        ) == "CommandCode-Session-Id"

    def test_other_site_has_no_default(self):
        assert default_session_header_for_base(URL_OTHER) == ""

    def test_explicit_header_overrides_default(self):
        assert effective_session_header(
            URL_COMMANDCODE, "x-session-id"
        ) == "x-session-id"
        assert effective_session_header(
            URL_COMMANDCODE, ""
        ) == "CommandCode-Session-Id"

    def test_invalid_configured_header_fails_safe_at_runtime(self):
        # 坏配置不能让 httpx 因非法头名把整条转发打挂：运行期按空处理。
        assert effective_session_header(URL_OTHER, "bad header") == ""
        assert effective_session_header(URL_COMMANDCODE, "bad\r\nheader") == ""

    @pytest.mark.parametrize("bad", [
        "bad header", "x-session-id\r\nX-Injected: 1", "x:y",
        "authorization", "Host", "Content-Type", "cookie",
        "a" * 65,
    ])
    def test_bad_header_names_rejected(self, bad):
        with pytest.raises(ValueError):
            parse_session_header_name(bad)

    def test_non_string_header_rejected(self):
        with pytest.raises(ValueError):
            parse_session_header_name(True)
        with pytest.raises(ValueError):
            parse_session_header_name(123)
        assert effective_session_header(URL_OTHER, True) == ""

    @pytest.mark.parametrize("good", [
        "", "   ", "CommandCode-Session-Id", "x-session-id",
        "session-id", "X-Claude-Code-Session-Id", "x_custom-session",
    ])
    def test_valid_or_blank_names_accepted(self, good):
        assert parse_session_header_name(good) == good.strip()

    def test_validate_checks_active_and_others(self):
        cfg = RelayConfig(
            name="A", base_url=URL_OTHER, api_key=KEY_A,
            session_id_header="bad header",
        )
        assert any("会话请求头" in e for e in cfg.validate())
        cfg2 = RelayConfig(
            name="A", base_url=URL_OTHER, api_key=KEY_A,
            others=[{
                "name": "B", "base_url": URL_OTHER, "api_key": "k-other",
                "session_id_header": "authorization",
            }],
        )
        assert any("会话请求头" in e for e in cfg2.validate())

    def test_all_relays_carries_field(self):
        cfg = RelayConfig(
            name="A", base_url=URL_OTHER, api_key=KEY_A,
            session_id_header="x-session-id",
            others=[{
                "id": "r2", "name": "B", "base_url": URL_OTHER,
                "api_key": "k2", "enabled": True,
                "session_id_header": "session-id",
            }],
        )
        relays = cfg.all_relays()
        assert relays[0]["session_id_header"] == "x-session-id"
        assert relays[1]["session_id_header"] == "session-id"

    def test_switch_keeps_header_with_its_owner(self):
        key_b = "sk-b-key-9876543210"
        url_b = "https://api.beta.invalid/v1"
        cfg = RelayConfig(
            name="A", base_url=URL_OTHER, api_key=KEY_A,
            session_id_header="x-session-id",
            others=[{
                "id": RelayConfig.make_relay_id(url_b, key_b),
                "name": "B", "base_url": url_b, "api_key": key_b,
                "enabled": True, "port": 0,
                "session_id_header": "session-id",
            }],
        )
        target_id = cfg.others[0]["id"]
        app_mod.apply_relay_switch(cfg, target_id)
        assert cfg.session_id_header == "session-id"
        old = next(r for r in cfg.others if r["id"] != target_id)
        assert old["session_id_header"] == "x-session-id"


# ══════════════════════════════════════════════════════════════
# 2. 会话头解析与注入
# ══════════════════════════════════════════════════════════════


class TestUpstreamSessionHeaders:
    def test_commandcode_auto_maps_incoming_header_to_its_header(self):
        relay = {"base_url": URL_COMMANDCODE, "session_id_header": ""}
        h = app_mod.upstream_session_headers(
            _req({"x-claude-code-session-id": "claude-sess-1"}),
            _chat_body(), relay,
        )
        assert h == {"CommandCode-Session-Id": "claude-sess-1"}

    def test_incoming_x_session_id_can_feed_custom_header(self):
        relay = {"base_url": URL_OTHER, "session_id_header": "x-opencode-session"}
        h = app_mod.upstream_session_headers(
            _req({"x-session-id": "abc"}), _chat_body(), relay,
        )
        assert h == {"x-opencode-session": "abc"}

    def test_derived_id_stable_across_turns_and_differs_by_conversation(self):
        relay = {"base_url": URL_COMMANDCODE, "session_id_header": ""}
        body1 = _chat_body("请帮我写一个排序脚本")
        body2 = {
            "model": "m",
            "messages": body1["messages"] + [
                {"role": "assistant", "content": "..."},
                {"role": "user", "content": "再加注释"},
            ],
        }
        h1 = app_mod.upstream_session_headers(_req(), body1, relay)
        h2 = app_mod.upstream_session_headers(_req(), body2, relay)
        sid1 = h1["CommandCode-Session-Id"]
        assert sid1 == h2["CommandCode-Session-Id"]
        assert sid1.startswith("xds-")
        # 不同对话首句不同 → 不同 ID
        h3 = app_mod.upstream_session_headers(
            _req(), _chat_body("完全不同的话题：讲个笑话"), relay)
        assert h3["CommandCode-Session-Id"] != sid1

    def test_list_content_parts_are_readable(self):
        body = {
            "messages": [{
                "role": "user",
                "content": [{"type": "text", "text": "第一条用户消息"}],
            }]
        }
        relay = {"base_url": URL_COMMANDCODE, "session_id_header": ""}
        h = app_mod.upstream_session_headers(_req(), body, relay)
        assert h["CommandCode-Session-Id"].startswith("xds-")

    def test_no_effective_header_and_no_inbound_adds_nothing(self):
        relay = {"base_url": URL_OTHER, "session_id_header": ""}
        assert app_mod.upstream_session_headers(
            _req(), _chat_body(), relay) == {}

    def test_inbound_known_header_passed_through_when_no_config(self):
        relay = {"base_url": URL_OTHER, "session_id_header": ""}
        h = app_mod.upstream_session_headers(
            _req({"x-session-id": "keep-me"}), _chat_body(), relay)
        assert h == {"x-session-id": "keep-me"}

    def test_crlf_and_length_cleaned(self):
        relay = {"base_url": URL_COMMANDCODE, "session_id_header": ""}
        h = app_mod.upstream_session_headers(
            _req({"x-session-id": " a\r\nb "}), _chat_body(), relay)
        assert h["CommandCode-Session-Id"] == "ab"

    def test_unrelated_headers_never_forwarded(self):
        relay = {"base_url": URL_COMMANDCODE, "session_id_header": ""}
        h = app_mod.upstream_session_headers(
            _req({"authorization": "Bearer leak", "x-admin-token": "secret"}),
            _chat_body(), relay)
        assert all("authorization" not in k.lower() for k in h)
        assert "x-admin-token" not in {k.lower() for k in h}


# ══════════════════════════════════════════════════════════════
# 3. 真实路由转发：实际发到上游的请求头
# ══════════════════════════════════════════════════════════════


def test_route_forwards_session_header_and_keeps_auth():
    """端到端：真跑 /v1/chat/completions（暂停直通），抓实际发出的 headers。"""
    from starlette.requests import Request

    from daoti_xuandun_personal.storage.db import PersonalStorage

    sent = {}

    class _FakeResp:
        status_code = 200
        headers = {"content-type": "application/json"}

        async def aread(self):
            return b'{"ok": true}'

        async def aclose(self):
            return None

    class _FakeClient:
        def build_request(self, method, url, json=None, headers=None):
            sent["url"] = url
            sent["headers"] = headers or {}
            return {"method": method, "url": url}

        async def send(self, request, stream=False):
            return _FakeResp()

    relay_cfg = RelayConfig(
        name="CC", base_url=URL_COMMANDCODE, api_key=KEY_A,
        session_id_header="",
    )

    class _Cfg:
        relay = relay_cfg

        class guard:  # noqa: N801
            enable_request_sanitize = False
            security_level = "balanced"

    body = b'{"model":"m","messages":[{"role":"user","content":"hello cc"}]}'
    scope = {
        "type": "http", "method": "POST",
        "path": "/v1/chat/completions",
        "headers": [(b"authorization", f"Bearer {KEY_A}".encode())],
        "query_string": b"",
    }

    async def _receive():
        return {"type": "http.request", "body": body, "more_body": False}

    old = (app_mod._config, app_mod._http_client, app_mod._storage,
           app_mod._reputation, app_mod._paused_until)
    tmpdir = tempfile.TemporaryDirectory()
    storage = PersonalStorage(Path(tmpdir.name) / "hdr.db")
    app_mod._config = _Cfg()
    app_mod._http_client = _FakeClient()
    app_mod._storage = storage
    app_mod._reputation = None
    app_mod._paused_until = time.time() + 3600
    try:
        app = app_mod.create_app()
        endpoint = next(
            r.endpoint for r in app.routes
            if getattr(r, "path", "") == "/v1/chat/completions"
        )
        req = Request(scope, _receive)
        asyncio.run(endpoint(req))
    finally:
        storage.close()
        tmpdir.cleanup()
        (app_mod._config, app_mod._http_client, app_mod._storage,
         app_mod._reputation, app_mod._paused_until) = old

    headers = sent.get("headers", {})
    assert headers.get("Authorization") == f"Bearer {KEY_A}"
    sid = headers.get("CommandCode-Session-Id", "")
    assert sid.startswith("xds-"), (
        f"commandcode.ai 自动会话头没注入：headers={headers!r}"
    )
    assert sent.get("url") == normalize_relay_base(URL_COMMANDCODE) + "/chat/completions"


# ══════════════════════════════════════════════════════════════
# 4. 接口与前后端接线（静态契约）
# ══════════════════════════════════════════════════════════════


@pytest.fixture()
def client(tmp_path, monkeypatch):
    """真实 app + lifespan + 临时数据目录（不触碰用户配置）。"""
    monkeypatch.setenv("XUANDUN_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("XUANDUN_ADMIN_TOKEN", raising=False)
    import importlib

    from fastapi.testclient import TestClient

    from daoti_xuandun_personal import paths
    importlib.reload(paths)
    try:
        with TestClient(app_mod.create_app()) as c:
            c.store = app_mod._storage
            assert c.store is not None
            yield c
    finally:
        monkeypatch.delenv("XUANDUN_DATA_DIR", raising=False)
        importlib.reload(paths)


class TestSessionHeaderEndpoints:
    def test_config_and_relay_session_header_roundtrip(self, client):
        # 当前中转站设为 commandcode.ai 且留空 → 生效头为预设
        r = client.put("/api/config", json={"relay": {
            "name": "CC", "base_url": URL_COMMANDCODE, "api_key": KEY_A,
            "enabled": True, "port": 0, "session_id_header": "",
        }})
        assert r.status_code == 200, r.text
        assert r.json()["config"]["relay"]["session_id_header"] == ""

        lst = client.get("/api/relays/configured").json()
        row = lst["relays"][0]
        active_id = lst["active_id"]
        assert row["session_id_header"] == ""
        assert row["session_id_header_effective"] == "CommandCode-Session-Id"

        # 显式改自定义头
        r = client.post(
            "/api/relays/configured/session-header",
            json={"id": active_id, "session_id_header": "x-session-id"},
        )
        assert r.status_code == 200, r.text
        assert r.json()["session_id_header_effective"] == "x-session-id"

        # 非法头名必须 400，而不是写进去让 httpx 发请求时才炸
        r = client.post(
            "/api/relays/configured/session-header",
            json={"id": active_id, "session_id_header": "bad header"},
        )
        assert r.status_code == 400

        # 新增其他中转站时可带会话头（留空后无预设 → 不注入）
        r = client.post("/api/relays/configured", json={
            "name": "Other", "base_url": "https://api.other.invalid/v1",
            "api_key": "sk-other-key-0123456789", "port": 0,
            "session_id_header": "X-Custom-Session",
        })
        assert r.status_code == 200, r.text
        rid2 = r.json()["id"]
        row2 = next(
            x for x in client.get("/api/relays/configured").json()["relays"]
            if x["id"] == rid2
        )
        assert row2["session_id_header"] == "X-Custom-Session"
        assert row2["session_id_header_effective"] == "X-Custom-Session"

        r = client.post(
            "/api/relays/configured/session-header",
            json={"id": rid2, "session_id_header": ""},
        )
        assert r.status_code == 200, r.text
        assert r.json()["session_id_header_effective"] == ""


class TestApiAndUiWiring:
    def test_backend_has_session_header_endpoint(self):
        src = APP_PY.read_text(encoding="utf-8")
        assert "/api/relays/configured/session-header" in src
        assert "parse_session_header_name" in src
        # 列表接口应回传显式值与生效值（前端据此展示「自动」）
        assert "session_id_header_effective" in src

    def test_forward_includes_session_headers(self):
        src = APP_PY.read_text(encoding="utf-8")
        assert "upstream_session_headers(" in src
        # 直通和正常路径都要把 request 传给转发函数（否则拿不到客户端会话头）
        assert "request=request" in src

    def test_frontend_api_and_settings_wired(self):
        api_src = API_TS.read_text(encoding="utf-8")
        assert "setRelaySessionHeader" in api_src
        assert "sessionIdHeader" in api_src
        assert "session_id_header_effective" in api_src
        settings = SETTINGS_TSX.read_text(encoding="utf-8")
        assert "relay-session-header" in settings
        assert "saveRelaySessionHeader" in settings
        assert "session_id_header" in settings

    def test_rust_bridges_new_command(self):
        rust = LIB_RS.read_text(encoding="utf-8")
        assert "set_relay_session_header" in rust
        assert "/api/relays/configured/session-header" in rust
        handler = rust.split("generate_handler![")[1].split("]")[0]
        assert "set_relay_session_header" in handler, (
            "set_relay_session_header 定义了却没注册进 invoke_handler"
        )
        assert "session_id_header" in rust
