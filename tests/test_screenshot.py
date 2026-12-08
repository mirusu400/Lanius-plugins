from __future__ import annotations

import asyncio
import base64
import json

import pytest

from app.plugin_registry import ContributionRegistry
from lanius_sdk import PluginApiError
from conftest import load_plugin

plugin = load_plugin("lanius.screenshot")
PNG = b"\x89PNG\r\n\x1a\n" + b"pixels"


def _registry(requests: list[tuple[str, dict]]) -> ContributionRegistry:
    registry = ContributionRegistry(None)

    async def ui_request(action: str, params: dict, *, owner: str) -> dict:
        assert owner == "lanius.screenshot"
        requests.append((action, params))
        return {"ok": True, "png": PNG} if action == "capture" else {"ok": True}

    registry.ui_request = ui_request
    plugin.activate(registry.context(
        "lanius.screenshot", permissions=["ui.navigate", "ui.capture"],
    ))
    return registry


async def _call(registry: ContributionRegistry, name: str, arguments: dict):
    item = registry._get("mcp_tools", f"lanius.screenshot.{name}")
    return await registry.invoke_mcp_tool(item.id, item.handler, arguments)


def test_target_never_replaces_files_and_needs_absolute_paths(tmp_path) -> None:
    (tmp_path / "shot.png").write_bytes(b"old")
    assert plugin._target(str(tmp_path / "shot.png"), tmp_path) == tmp_path / "shot-2.png"
    folder = plugin._target(str(tmp_path / "out"), tmp_path)
    assert folder.parent == tmp_path / "out" and folder.suffix == ".png"
    assert plugin._target(None, tmp_path / "default").parent == tmp_path / "default"
    with pytest.raises(PluginApiError, match="absolute"):
        plugin._target("relative.png", tmp_path)


def test_tools_navigate_capture_and_save(tmp_path) -> None:
    requests: list[tuple[str, dict]] = []
    registry = _registry(requests)

    async def run():
        opened = await _call(registry, "navigate", {"tab": "history"})
        shot = await _call(registry, "capture", {"path": str(tmp_path / "evidence.png")})
        return opened, shot

    opened, shot = asyncio.run(run())
    assert json.loads(opened.content[0].text) == {"tab": "history"}
    image, details = shot.content
    assert image.type == "image" and base64.b64decode(image.data) == PNG
    assert json.loads(details.text) == {"path": str(tmp_path / "evidence.png"), "bytes": len(PNG)}
    assert (tmp_path / "evidence.png").read_bytes() == PNG
    assert [action for action, _ in requests] == ["navigate", "capture"]


def test_invalid_path_is_refused_before_capturing() -> None:
    requests: list[tuple[str, dict]] = []
    registry = _registry(requests)
    with pytest.raises(PluginApiError, match="absolute"):
        asyncio.run(_call(registry, "capture", {"path": "relative.png"}))
    assert requests == []


def test_capture_requires_declared_permission() -> None:
    registry = ContributionRegistry(None)
    plugin.activate(registry.context("lanius.screenshot"))
    with pytest.raises(PluginApiError, match="ui.capture"):
        asyncio.run(_call(registry, "capture", {}))
