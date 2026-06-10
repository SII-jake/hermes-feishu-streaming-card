from __future__ import annotations

import asyncio
import base64
import json
import math
import time
from dataclasses import dataclass
from numbers import Real
from typing import Any, Dict, Union
from urllib.parse import quote, urlparse

import aiohttp


class FeishuAPIError(RuntimeError):
    pass


@dataclass(frozen=True)
class FeishuClientConfig:
    app_id: str
    app_secret: str
    base_url: str = "https://open.feishu.cn/open-apis"
    accounts_base_url: str = "https://accounts.feishu.cn"
    timeout_seconds: Union[int, float] = 30

    def __post_init__(self) -> None:
        if not isinstance(self.app_id, str) or not self.app_id.strip():
            raise ValueError("app_id is required")
        if not isinstance(self.app_secret, str) or not self.app_secret.strip():
            raise ValueError("app_secret is required")
        if not isinstance(self.base_url, str) or not self.base_url.strip():
            raise ValueError("base_url is required")
        _validate_http_base_url(self.base_url, "base_url")
        _validate_http_base_url(self.accounts_base_url, "accounts_base_url")
        if (
            isinstance(self.timeout_seconds, bool)
            or not isinstance(self.timeout_seconds, Real)
            or not math.isfinite(self.timeout_seconds)
            or self.timeout_seconds <= 0
        ):
            raise ValueError("timeout_seconds must be a positive number")


class FeishuClient:
    def __init__(self, config: FeishuClientConfig):
        self.config = config
        self._tenant_access_token: str | None = None
        self._tenant_access_token_expires_at = 0.0

    def build_message_payload(self, chat_id: str, card: Dict[str, Any]) -> Dict[str, str]:
        if not isinstance(chat_id, str) or not chat_id.strip():
            raise ValueError("chat_id is required")
        if not isinstance(card, dict):
            raise TypeError("card must be a dict")

        return {
            "receive_id": chat_id,
            "msg_type": "interactive",
            "content": json.dumps(card, ensure_ascii=False),
        }

    async def send_card(self, chat_id: str, card: Dict[str, Any]) -> str:
        token = await self._tenant_token()
        payload = self.build_message_payload(chat_id, card)
        body = await self._request_json(
            "POST",
            "/im/v1/messages",
            token=token,
            params={"receive_id_type": "chat_id"},
            json_body=payload,
        )
        data = body.get("data")
        if not isinstance(data, dict) or not isinstance(data.get("message_id"), str):
            raise FeishuAPIError("Feishu send message response missing message_id")
        return data["message_id"]

    async def update_card_message(self, message_id: str, card: Dict[str, Any]) -> None:
        if not isinstance(message_id, str) or not message_id.strip():
            raise ValueError("message_id is required")
        if not isinstance(card, dict):
            raise TypeError("card must be a dict")
        token = await self._tenant_token()
        content = json.dumps(card, ensure_ascii=False)
        await self._request_json(
            "PATCH",
            f"/im/v1/messages/{quote(message_id, safe='')}",
            token=token,
            json_body={"content": content},
        )

    async def _tenant_token(self) -> str:
        now = time.time()
        if self._tenant_access_token and now < self._tenant_access_token_expires_at:
            return self._tenant_access_token

        body = await self._request_json(
            "POST",
            "/auth/v3/tenant_access_token/internal",
            json_body={
                "app_id": self.config.app_id,
                "app_secret": self.config.app_secret,
            },
        )
        token = body.get("tenant_access_token")
        if not isinstance(token, str) or not token:
            raise FeishuAPIError("Feishu token response missing tenant_access_token")
        expire = body.get("expire", 0)
        if not isinstance(expire, int) or expire <= 0:
            expire = 7200
        self._tenant_access_token = token
        self._tenant_access_token_expires_at = now + max(0, expire - 60)
        return token

    async def request_device_authorization(self, scope: str) -> dict[str, Any]:
        effective_scope = _ensure_offline_access(scope)
        basic = base64.b64encode(
            f"{self.config.app_id}:{self.config.app_secret}".encode("utf-8")
        ).decode("ascii")
        payload = await self._request_oauth_json(
            "POST",
            f"{self.config.accounts_base_url.rstrip('/')}/oauth/v1/device_authorization",
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Authorization": f"Basic {basic}",
            },
            data={
                "client_id": self.config.app_id,
                "scope": effective_scope,
            },
        )
        if payload.get("error"):
            raise FeishuAPIError(
                f"Feishu OAuth device authorization failed: "
                f"{self._redact_sensitive_text(str(payload.get('error_description') or payload['error']))}"
            )
        device_code = payload.get("device_code")
        verification_uri = payload.get("verification_uri")
        if not isinstance(device_code, str) or not device_code:
            raise FeishuAPIError("Feishu OAuth device response missing device_code")
        if not isinstance(verification_uri, str) or not verification_uri:
            raise FeishuAPIError("Feishu OAuth device response missing verification_uri")
        return {
            "device_code": device_code,
            "user_code": str(payload.get("user_code") or ""),
            "verification_uri": verification_uri,
            "verification_uri_complete": str(
                payload.get("verification_uri_complete") or verification_uri
            ),
            "expires_in": _positive_int(payload.get("expires_in"), 240),
            "interval": _positive_int(payload.get("interval"), 5),
            "scope": effective_scope,
        }

    async def poll_device_token(
        self,
        device_code: str,
        *,
        interval: int,
        expires_in: int,
        signal: asyncio.Event | None = None,
    ) -> dict[str, Any]:
        if not isinstance(device_code, str) or not device_code.strip():
            raise ValueError("device_code is required")
        poll_interval = max(1, int(interval or 5))
        deadline = time.monotonic() + max(1, int(expires_in or 240))
        while time.monotonic() < deadline:
            try:
                await _sleep_or_cancel(poll_interval, signal)
            except asyncio.CancelledError:
                return {"ok": False, "error": "cancelled", "message": "authorization cancelled"}
            payload = await self._request_oauth_json(
                "POST",
                f"{self.config.base_url.rstrip('/')}/authen/v2/oauth/token",
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                data={
                    "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                    "device_code": device_code,
                    "client_id": self.config.app_id,
                    "client_secret": self.config.app_secret,
                },
            )
            error = payload.get("error")
            if not error and isinstance(payload.get("access_token"), str):
                return {"ok": True, "token": payload}
            if error == "authorization_pending":
                continue
            if error == "slow_down":
                poll_interval += 5
                continue
            message = str(payload.get("error_description") or error or "authorization failed")
            return {"ok": False, "error": str(error or "unknown"), "message": message}
        return {"ok": False, "error": "expired_token", "message": "authorization timed out"}

    async def _request_json(
        self,
        method: str,
        path: str,
        *,
        token: str | None = None,
        params: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        url = f"{self.config.base_url.rstrip('/')}/{path.lstrip('/')}"
        headers = {"Content-Type": "application/json; charset=utf-8", "Accept-Encoding": "gzip, deflate"}
        if token:
            headers["Authorization"] = f"Bearer {token}"

        timeout = aiohttp.ClientTimeout(total=float(self.config.timeout_seconds))
        try:
            async with aiohttp.ClientSession(timeout=timeout) as session:
                async with session.request(
                    method,
                    url,
                    params=params,
                    json=json_body,
                    headers=headers,
                ) as response:
                    try:
                        payload = await response.json(content_type=None)
                    except (aiohttp.ContentTypeError, json.JSONDecodeError) as exc:
                        raise FeishuAPIError(
                            f"Feishu API returned non-json response: HTTP {response.status}"
                        ) from exc
        except aiohttp.ClientError as exc:
            raise FeishuAPIError(f"Feishu API request failed: {exc.__class__.__name__}") from exc

        if not isinstance(payload, dict):
            raise FeishuAPIError("Feishu API returned non-object response")
        if response.status >= 400:
            detail = self._format_error_payload(payload)
            suffix = f": {detail}" if detail else ""
            raise FeishuAPIError(f"Feishu API HTTP {response.status}{suffix}")
        code = payload.get("code")
        if code != 0:
            msg = payload.get("msg", "")
            if not isinstance(msg, str):
                msg = ""
            msg = self._redact_sensitive_text(msg)
            raise FeishuAPIError(f"Feishu API error {code}: {msg}")
        return payload

    async def _request_oauth_json(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str],
        data: dict[str, str],
    ) -> dict[str, Any]:
        timeout = aiohttp.ClientTimeout(total=float(self.config.timeout_seconds))
        try:
            async with aiohttp.ClientSession(timeout=timeout) as session:
                async with session.request(
                    method,
                    url,
                    data=data,
                    headers={**headers, "Accept-Encoding": "gzip, deflate"},
                ) as response:
                    try:
                        payload = await response.json(content_type=None)
                    except (aiohttp.ContentTypeError, json.JSONDecodeError) as exc:
                        raise FeishuAPIError(
                            f"Feishu OAuth returned non-json response: HTTP {response.status}"
                        ) from exc
        except aiohttp.ClientError as exc:
            raise FeishuAPIError(f"Feishu OAuth request failed: {exc.__class__.__name__}") from exc

        if not isinstance(payload, dict):
            raise FeishuAPIError("Feishu OAuth returned non-object response")
        if response.status >= 400:
            detail = self._format_error_payload(payload)
            suffix = f": {detail}" if detail else ""
            raise FeishuAPIError(f"Feishu OAuth HTTP {response.status}{suffix}")
        return payload

    def _format_error_payload(self, payload: dict[str, Any]) -> str:
        parts = []
        code = payload.get("code")
        if isinstance(code, (int, str)) and not isinstance(code, bool):
            parts.append(f"code={code}")
        msg = payload.get("msg")
        if isinstance(msg, str) and msg:
            parts.append(f"msg={self._redact_sensitive_text(msg)}")
        return " ".join(parts)

    def _redact_sensitive_text(self, text: str) -> str:
        if self._tenant_access_token:
            text = text.replace(self._tenant_access_token, "[redacted-token]")
        text = text.replace(self.config.app_secret, "[redacted-secret]")
        return text


def _validate_http_base_url(value: str, name: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} is required")
    if any(char.isspace() for char in value):
        raise ValueError(f"{name} must not contain whitespace")
    parsed = urlparse(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"{name} must be an http(s) URL with a host")
    if parsed.username or parsed.password:
        raise ValueError(f"{name} must not include userinfo")
    try:
        parsed.port
    except ValueError as exc:
        raise ValueError(f"{name} must include a valid port") from exc


def _ensure_offline_access(scope: str) -> str:
    scopes = [item for item in str(scope or "").split() if item]
    if "offline_access" not in scopes:
        scopes.append("offline_access")
    return " ".join(scopes)


def _positive_int(value: Any, default: int) -> int:
    if isinstance(value, bool):
        return default
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    return number if number > 0 else default


async def _sleep_or_cancel(seconds: int, signal: asyncio.Event | None) -> None:
    if signal is None:
        await asyncio.sleep(seconds)
        return
    sleep = asyncio.create_task(asyncio.sleep(seconds))
    cancel = asyncio.create_task(signal.wait())
    done, pending = await asyncio.wait({sleep, cancel}, return_when=asyncio.FIRST_COMPLETED)
    for task in pending:
        task.cancel()
    if cancel in done:
        raise asyncio.CancelledError()
