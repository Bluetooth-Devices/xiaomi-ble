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


def test_login_success() -> None:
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
    connector = XiaomiCloudConnector("account", "password", session)

    assert asyncio.run(connector.login()) is True
    assert connector.userId == "123"
    assert session.get.await_count == 2
