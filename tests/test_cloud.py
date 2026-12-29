import asyncio
from http.cookies import SimpleCookie
from unittest.mock import AsyncMock, Mock

import pytest
from aiohttp import ClientSession

from xiaomi_ble.cloud import (
    XiaomiCloudCaptchaRequiredException,
    XiaomiCloudConnector,
    XiaomiCloudException,
    XiaomiCloudInvalidPasswordException,
    XiaomiCloudTwoFactorAuthenticationException,
)


@pytest.mark.parametrize(
    ("status", "body", "error", "message"),
    [
        (
            200,
            '{"code": 70016}',
            XiaomiCloudInvalidPasswordException,
            "Invalid password",
        ),
        (
            200,
            '{"code": 70016, "captchaUrl": "/pass/captcha"}',
            XiaomiCloudCaptchaRequiredException,
            "CAPTCHA verification required",
        ),
        (
            200,
            '{"notificationUrl": "https://account.xiaomi.com/verify"}',
            XiaomiCloudTwoFactorAuthenticationException,
            "Two factor authentication required",
        ),
        (429, "", XiaomiCloudException, "rate limit exceeded"),
        (503, "", XiaomiCloudException, "HTTP 503"),
        (
            200,
            '{"code": 99999}',
            XiaomiCloudException,
            r"Unexpected Xiaomi login response \(code 99999\)",
        ),
        (
            200,
            '{"code": "unrecognized"}',
            XiaomiCloudException,
            "Unexpected Xiaomi login response",
        ),
        (200, "[]", XiaomiCloudException, "Invalid Xiaomi login response"),
        (200, "<html>", XiaomiCloudException, "Invalid Xiaomi login response"),
        (
            200,
            '{"ssecurity": "secret"}',
            XiaomiCloudException,
            "Incomplete Xiaomi login response",
        ),
    ],
)
def test_login_failure(
    status: int, body: str, error: type[XiaomiCloudException], message: str
) -> None:
    session = Mock(spec=ClientSession, get=AsyncMock(), post=AsyncMock())
    session.get.return_value = Mock(
        status=200, text=AsyncMock(return_value='{"_sign": "sign"}')
    )
    session.post.return_value = Mock(status=status, text=AsyncMock(return_value=body))
    connector = XiaomiCloudConnector("account", "password", session)

    with pytest.raises(error, match=message) as exc_info:
        asyncio.run(connector.login())

    assert type(exc_info.value) is error
    session.get.assert_awaited_once()


@pytest.fixture
def token_exchange_session() -> Mock:
    session = Mock(spec=ClientSession, get=AsyncMock(), post=AsyncMock())
    session.get.side_effect = [
        Mock(status=200, text=AsyncMock(return_value='{"_sign": "sign"}')),
        Mock(status=200, cookies=SimpleCookie("serviceToken=token")),
    ]
    session.post.return_value = Mock(
        status=200,
        text=AsyncMock(
            return_value=(
                '&&&START&&&{"ssecurity": "secret", "userId": "123", "cUserId": "id", '
                '"passToken": "token", "location": "https://example.com", "code": 0}'
            )
        ),
    )
    return session


def test_login_success(token_exchange_session: Mock) -> None:
    connector = XiaomiCloudConnector("account", "password", token_exchange_session)

    assert asyncio.run(connector.login()) is True
    assert connector.userId == "123"
    assert token_exchange_session.get.await_count == 2


@pytest.mark.parametrize(
    ("status", "body", "message"),
    [
        (429, "", "rate limit exceeded"),
        (503, "", "HTTP 503"),
        (200, "<html>", "Invalid Xiaomi login response"),
        (200, "[]", "Invalid Xiaomi login response"),
        (200, "{}", "Missing sign in Xiaomi login response"),
    ],
)
def test_login_step_1_failure(status: int, body: str, message: str) -> None:
    session = Mock(spec=ClientSession, get=AsyncMock(), post=AsyncMock())
    session.get.return_value = Mock(status=status, text=AsyncMock(return_value=body))
    connector = XiaomiCloudConnector("account", "password", session)

    with pytest.raises(XiaomiCloudException, match=message):
        asyncio.run(connector.login())

    session.post.assert_not_awaited()


@pytest.mark.parametrize(
    ("status", "cookie", "message"),
    [
        pytest.param(200, "", "Unable to get service token", id="missing-cookie"),
        pytest.param(
            200, "serviceToken=", "Unable to get service token", id="empty-cookie"
        ),
        pytest.param(429, "", "rate limit exceeded", id="rate-limited"),
        pytest.param(503, "", "HTTP 503", id="server-error"),
    ],
)
def test_login_token_exchange_failure(
    token_exchange_session: Mock, status: int, cookie: str, message: str
) -> None:
    token_exchange_session.get.side_effect = [
        Mock(status=200, text=AsyncMock(return_value='{"_sign": "sign"}')),
        Mock(status=status, cookies=SimpleCookie(cookie)),
    ]
    connector = XiaomiCloudConnector("account", "password", token_exchange_session)

    with pytest.raises(XiaomiCloudException, match=message):
        asyncio.run(connector.login())
