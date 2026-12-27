from __future__ import annotations

# Most specific first. A dotted key is looked up both flat ("agent.name") and nested ({"agent": {"name": ...}}).
_HOST_KEYS = ("hostname", "host", "agent.name", "host.name", "computer", "device", "src_host", "dest_host")
_USER_KEYS = ("user", "username", "user.name", "account", "actor", "src_user",
              "data.user", "data.dstuser", "data.srcuser", "data.win.eventdata.targetUserName")
_NOT_AN_ENTITY = ("", "-", "system")


def _find(raw: dict | None, keys: tuple[str, ...]) -> str | None:
    raw = raw or {}
    for key in keys:
        value = raw.get(key)
        if value is None:
            value = raw
            for part in key.split("."):
                value = value.get(part) if isinstance(value, dict) else None
        if isinstance(value, str) and value.strip().lower() not in _NOT_AN_ENTITY:
            return value.strip().lower()
    return None


def find_host(raw: dict | None) -> str | None:
    """Host in an alert's raw fields (Wazuh, ECS or flat)."""
    return _find(raw, _HOST_KEYS)


def find_user(raw: dict | None) -> str | None:
    """User in an alert's raw fields (Wazuh, ECS or flat)."""
    return _find(raw, _USER_KEYS)
