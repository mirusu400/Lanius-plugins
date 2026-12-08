"""Window screenshots for reports through plugin-owned MCP tools; no network access.

An agent opens the view it wants with ``navigate`` and then calls ``capture``.
The image goes back to the MCP client and is also saved as a PNG file.
"""

from __future__ import annotations

import asyncio
import inspect
import time
from pathlib import Path

from lanius_sdk import Image, PluginApiError, PluginContext, SettingDefinition, UiTab

DEFAULT_DIRECTORY = Path.home() / "Pictures" / "Lanius"


def _target(path: str | None, directory: Path) -> Path:
    stamp = time.strftime("%Y%m%d-%H%M%S")
    if path:
        candidate = Path(path).expanduser()
        if not candidate.is_absolute():
            raise PluginApiError("path must be absolute")
        if candidate.suffix.lower() != ".png":
            candidate = candidate / f"lanius-{stamp}.png"
    else:
        candidate = directory.expanduser() / f"lanius-{stamp}.png"
    # Never replace an existing file; add a counter instead.
    target, counter = candidate, 2
    while target.exists():
        target = candidate.with_name(f"{candidate.stem}-{counter}{candidate.suffix}")
        counter += 1
    return target


def _save(target: Path, data: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("xb") as file:
        file.write(data)


def activate(context: PluginContext) -> None:
    context.settings.define(
        SettingDefinition(
            key="directory",
            title="Save folder",
            description="Where screenshots go when a capture gives no path.",
            default=str(DEFAULT_DIRECTORY),
            scope="user",
        )
    )

    async def navigate(tab: UiTab, flow_id: str | None = None) -> dict:
        if not flow_id:
            await context.ui.navigate(tab)
            return {"tab": tab}
        # Lanius builds before flow selection have no flow_id parameter.
        if "flow_id" not in inspect.signature(context.ui.navigate).parameters:
            raise PluginApiError("this Lanius version cannot open a flow; update Lanius")
        await context.ui.navigate(tab, flow_id=flow_id)
        return {"tab": tab, "flow_id": flow_id}

    async def capture(path: str | None = None) -> list[Image | dict]:
        directory = Path(context.settings.get("directory") or DEFAULT_DIRECTORY)
        target = _target(path, directory)
        image = await context.ui.capture()
        await asyncio.to_thread(_save, target, image.data)
        context.log.info("Saved window capture to %s", target)
        return [image, {"path": str(target), "bytes": len(image.data)}]

    context.mcp.register_tool(
        "navigate", navigate,
        description=(
            "Open a Lanius workspace view before a capture: history (Proxy HTTP "
            "history), intercept, replay, fuzzer, target, dashboard, decoder, "
            "diff, issues or logger. With tab=history, flow_id (from list_flows) "
            "selects that flow and waits until its request and response are shown."
        ),
    )
    context.mcp.register_tool(
        "capture", capture,
        description=(
            "Capture the Lanius window as currently shown and return the PNG. "
            "It is also saved to `path` (an absolute .png file or folder) or to "
            "the plugin's save folder. Existing files are never replaced."
        ),
    )
