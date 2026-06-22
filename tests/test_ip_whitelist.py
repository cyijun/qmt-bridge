"""IP 白名单中间件单元测试。"""

import asyncio

import pytest

from qmt_bridge.server.ip_whitelist import IPWhitelistMiddleware, _parse_allowed_ips


def _run(coro):
    """辅助函数：在事件循环中运行协程。"""
    return asyncio.run(coro)


def _make_allowed_app(called_ref: list[bool]):
    """构造一个会设置标志位的假 ASGI app。"""

    async def app(_scope, _receive, _send):
        called_ref[0] = True

    return app


def _make_rejected_app():
    """构造一个不应被调用的假 ASGI app。"""

    async def app(_scope, _receive, _send):
        raise AssertionError("should not reach app")

    return app


async def _call_middleware(app, allowed_ips: str, scope, send=None):
    """创建中间件并调用；send 为空时使用空协程。"""
    middleware = IPWhitelistMiddleware(app, allowed_ips=allowed_ips)
    if send is None:

        async def _noop_send(_message):
            pass

        send = _noop_send
    await middleware(scope, None, send)


def test_empty_whitelist_allows_all():
    """未配置白名单时，所有 IP 均可访问。"""
    called = [False]
    scope = {
        "type": "http",
        "path": "/api/market/full_tick",
        "client": ("1.2.3.4", 12345),
    }

    async def run():
        await _call_middleware(_make_allowed_app(called), "", scope)

    _run(run())
    assert called[0]


def test_exact_ip_allowed():
    """精确 IPv4 地址命中时放行。"""
    called = [False]
    scope = {
        "type": "http",
        "path": "/api/market/full_tick",
        "client": ("192.168.1.10", 12345),
    }

    async def run():
        await _call_middleware(_make_allowed_app(called), "192.168.1.10", scope)

    _run(run())
    assert called[0]


def test_cidr_allowed():
    """CIDR 子网内的 IP 放行。"""
    called = [False]
    scope = {
        "type": "http",
        "path": "/api/market/full_tick",
        "client": ("192.168.1.100", 12345),
    }

    async def run():
        await _call_middleware(_make_allowed_app(called), "192.168.1.0/24", scope)

    _run(run())
    assert called[0]


def test_not_allowed_returns_403():
    """未命中白名单的 HTTP 请求返回 403 JSON。"""
    messages = []
    scope = {
        "type": "http",
        "path": "/api/market/full_tick",
        "client": ("10.0.0.5", 12345),
    }

    async def send(message):
        messages.append(message)

    async def run():
        await _call_middleware(_make_rejected_app(), "192.168.1.0/24", scope, send)

    _run(run())

    assert len(messages) == 2
    assert messages[0]["type"] == "http.response.start"
    assert messages[0]["status"] == 403
    assert (b"content-type", b"application/json") in messages[0]["headers"]
    assert messages[1]["type"] == "http.response.body"
    assert b"IP not allowed" in messages[1]["body"]


def test_websocket_not_allowed_closes_403():
    """未命中白名单的 WebSocket 连接以 403 关闭。"""
    messages = []
    scope = {
        "type": "websocket",
        "path": "/ws/realtime",
        "client": ("10.0.0.5", 12345),
    }

    async def send(message):
        messages.append(message)

    async def run():
        await _call_middleware(_make_rejected_app(), "192.168.1.0/24", scope, send)

    _run(run())

    assert len(messages) == 1
    assert messages[0]["type"] == "websocket.close"
    assert messages[0]["code"] == 403


@pytest.mark.parametrize(
    "path",
    ["/docs", "/openapi.json", "/redoc"],
)
def test_non_protected_paths_allowed(path):
    """非业务路径不受白名单限制。"""
    called = [False]
    scope = {"type": "http", "path": path, "client": ("10.0.0.5", 12345)}

    async def run():
        await _call_middleware(_make_allowed_app(called), "192.168.1.0/24", scope)

    _run(run())
    assert called[0]


def test_parse_allowed_ips_empty():
    """空字符串解析为空列表。"""
    assert _parse_allowed_ips("") == []


def test_parse_allowed_ips_cidr_and_address():
    """混合解析 CIDR 与精确地址。"""
    networks = _parse_allowed_ips("192.168.1.0/24, 10.0.0.5")
    assert len(networks) == 2
    assert "192.168.1.0/24" in [str(n) for n in networks]
    assert "10.0.0.5/32" in [str(n) for n in networks]


@pytest.mark.parametrize(
    "value",
    ["not-an-ip", "192.168.1.1, not-an-ip", "192.168.1.0/33"],
)
def test_parse_allowed_ips_invalid(value):
    """非法格式抛出 ValueError。"""
    with pytest.raises(ValueError):
        _parse_allowed_ips(value)
