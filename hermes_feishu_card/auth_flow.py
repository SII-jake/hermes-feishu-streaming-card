from __future__ import annotations

import asyncio
import json
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote


@dataclass
class AuthFlow:
    flow_id: str
    user_open_id: str
    chat_id: str
    message_id: str
    scope: str
    status: str = "pending"
    error: str = ""
    created_at: float = field(default_factory=time.time)
    task: asyncio.Task | None = None
    cancel_event: asyncio.Event = field(default_factory=asyncio.Event)


class InMemoryTokenStore:
    def __init__(self) -> None:
        self._tokens: dict[str, dict[str, Any]] = {}

    async def set_token(self, user_open_id: str, token: dict[str, Any]) -> None:
        self._tokens[user_open_id] = dict(token)

    async def get_token(self, user_open_id: str) -> dict[str, Any] | None:
        token = self._tokens.get(user_open_id)
        return dict(token) if token is not None else None


class FileTokenStore(InMemoryTokenStore):
    def __init__(self, path: str | Path) -> None:
        super().__init__()
        self.path = Path(path).expanduser()
        self._loaded = False

    async def set_token(self, user_open_id: str, token: dict[str, Any]) -> None:
        await self._ensure_loaded()
        await super().set_token(user_open_id, token)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(
            json.dumps(self._tokens, ensure_ascii=False, indent=2, sort_keys=True),
            encoding="utf-8",
        )

    async def get_token(self, user_open_id: str) -> dict[str, Any] | None:
        await self._ensure_loaded()
        return await super().get_token(user_open_id)

    async def _ensure_loaded(self) -> None:
        if self._loaded:
            return
        self._loaded = True
        if not self.path.exists():
            return
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        if isinstance(payload, dict):
            self._tokens = {
                str(key): value
                for key, value in payload.items()
                if isinstance(value, dict)
            }


class FeishuAuthFlowManager:
    def __init__(self, token_store: InMemoryTokenStore | None = None) -> None:
        self.token_store = token_store or InMemoryTokenStore()
        self.flows: dict[str, AuthFlow] = {}

    async def start(
        self,
        *,
        client: Any,
        chat_id: str,
        user_open_id: str,
        scopes: list[str],
    ) -> AuthFlow:
        if not chat_id.strip():
            raise ValueError("chat_id is required")
        if not user_open_id.strip():
            raise ValueError("user_open_id is required")
        clean_scopes = [str(scope).strip() for scope in scopes if str(scope).strip()]
        if not clean_scopes:
            raise ValueError("at least one scope is required")

        scope = " ".join(dict.fromkeys(clean_scopes))
        device = await client.request_device_authorization(scope)
        card = build_user_auth_card(
            verification_uri_complete=str(device["verification_uri_complete"]),
            expires_in=int(device["expires_in"]),
            scope=str(device.get("scope") or scope),
        )
        message_id = await client.send_card(chat_id, card)
        flow = AuthFlow(
            flow_id=secrets.token_urlsafe(12),
            user_open_id=user_open_id,
            chat_id=chat_id,
            message_id=message_id,
            scope=str(device.get("scope") or scope),
        )
        self.flows[flow.flow_id] = flow
        flow.task = asyncio.create_task(self._finish_flow(client, flow, device))
        return flow

    async def status(self, flow_id: str) -> dict[str, Any] | None:
        flow = self.flows.get(flow_id)
        if flow is None:
            return None
        return {
            "flow_id": flow.flow_id,
            "user_open_id": flow.user_open_id,
            "chat_id": flow.chat_id,
            "message_id": flow.message_id,
            "scope": flow.scope,
            "status": flow.status,
            "error": flow.error,
        }

    async def _finish_flow(self, client: Any, flow: AuthFlow, device: dict[str, Any]) -> None:
        try:
            result = await client.poll_device_token(
                str(device["device_code"]),
                interval=int(device.get("interval") or 5),
                expires_in=int(device.get("expires_in") or 240),
                signal=flow.cancel_event,
            )
            if result.get("ok"):
                token = _stored_token(flow.user_open_id, flow.scope, result["token"])
                await self.token_store.set_token(flow.user_open_id, token)
                flow.status = "completed"
                await client.update_card_message(flow.message_id, build_user_auth_success_card())
                return
            flow.status = "failed"
            flow.error = str(result.get("message") or result.get("error") or "authorization failed")
            await client.update_card_message(flow.message_id, build_user_auth_failed_card(flow.error))
        except Exception as exc:
            flow.status = "failed"
            flow.error = exc.__class__.__name__
            try:
                await client.update_card_message(flow.message_id, build_user_auth_failed_card(flow.error))
            except Exception:
                pass


def build_user_auth_card(
    *,
    verification_uri_complete: str,
    expires_in: int,
    scope: str,
) -> dict[str, Any]:
    in_app_url = _in_app_web_url(verification_uri_complete)
    scopes = [item for item in scope.split() if item]
    content = "授权后，Hermes 将可以通过飞书用户身份继续执行相关操作。"
    if scopes:
        content += "\n\n所需权限：\n" + "\n".join(f"- {item}" for item in scopes)
    expires_min = max(1, round(expires_in / 60))
    return {
        "schema": "2.0",
        "config": {"wide_screen_mode": False},
        "header": {
            "template": "blue",
            "title": {"tag": "plain_text", "content": "需要您的授权才能继续"},
            "icon": {"tag": "standard_icon", "token": "lock-chat_filled"},
        },
        "body": {
            "elements": [
                {"tag": "markdown", "content": content},
                {
                    "tag": "button",
                    "text": {"tag": "plain_text", "content": "前往授权"},
                    "type": "primary",
                    "multi_url": {
                        "url": in_app_url,
                        "pc_url": in_app_url,
                        "android_url": in_app_url,
                        "ios_url": in_app_url,
                    },
                },
                {
                    "tag": "markdown",
                    "content": f"<font color='grey'>授权链接将在 {expires_min} 分钟后失效。</font>",
                    "text_size": "notation",
                },
            ]
        },
    }


def build_user_auth_success_card() -> dict[str, Any]:
    return {
        "schema": "2.0",
        "config": {"wide_screen_mode": False},
        "header": {
            "template": "green",
            "title": {"tag": "plain_text", "content": "授权成功"},
            "icon": {"tag": "standard_icon", "token": "yes_filled"},
        },
        "body": {
            "elements": [
                {
                    "tag": "markdown",
                    "content": "您的飞书账号已成功授权，可以继续执行之前的操作。",
                }
            ]
        },
    }


def build_user_auth_failed_card(reason: str) -> dict[str, Any]:
    return {
        "schema": "2.0",
        "config": {"wide_screen_mode": False},
        "header": {
            "template": "yellow",
            "title": {"tag": "plain_text", "content": "授权未完成"},
            "icon": {"tag": "standard_icon", "token": "warning_filled"},
        },
        "body": {
            "elements": [
                {
                    "tag": "markdown",
                    "content": f"授权未完成：{reason or '授权链接已过期，请重新发起。'}",
                }
            ]
        },
    }


def _stored_token(user_open_id: str, scope: str, token: dict[str, Any]) -> dict[str, Any]:
    now = int(time.time())
    expires_in = _positive_int(token.get("expires_in"), 7200)
    refresh_expires_in = _positive_int(token.get("refresh_token_expires_in"), expires_in)
    return {
        "user_open_id": user_open_id,
        "access_token": str(token.get("access_token") or ""),
        "refresh_token": str(token.get("refresh_token") or ""),
        "scope": str(token.get("scope") or scope),
        "granted_at": now,
        "expires_at": now + expires_in,
        "refresh_expires_at": now + refresh_expires_in,
    }


def _positive_int(value: Any, default: int) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    return number if number > 0 else default


def _in_app_web_url(target_url: str) -> str:
    meta = quote(
        json.dumps(
            {"page-meta": {"showNavBar": "false", "showBottomNavBar": "false"}},
            separators=(",", ":"),
        ),
        safe="",
    )
    return (
        "https://applink.feishu.cn/client/web_url/open"
        f"?mode=sidebar-semi&max_width=800&reload=false&url={quote(target_url, safe='')}"
        f"&lk_meta={meta}"
    )
