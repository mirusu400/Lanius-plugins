# Screenshot

Lets an MCP agent put Lanius evidence in a report. Requires Lanius SDK 1.8
(`context.ui`) and the desktop app on macOS, Windows or Linux with a project
open.

## What it does

Two tools on Lanius's existing local HTTP MCP endpoint:

- `lanius.screenshot.navigate` opens a workspace view: `history` (Proxy HTTP
  history), `intercept`, `replay`, `fuzzer`, `target`, `dashboard`,
  `decoder`, `diff`, `issues` or `logger`. Settings and Plugins cannot be
  opened. With `tab` set to `history`, `flow_id` (from Lanius's `list_flows`
  tool) selects that flow and returns once its request and response are on
  screen. Older Lanius builds cannot open a flow and say Lanius must be
  updated.
- `lanius.screenshot.capture` returns a PNG of the window as currently shown,
  together with `{"path": ..., "bytes": ...}`. The file goes to `path` (an
  absolute `.png` file or folder) or to the **Save folder** setting,
  `~/Pictures/Lanius` by default. Existing files are never replaced; a
  counter is added instead.

A typical agent call sequence is `navigate {"tab": "replay"}` and then
`capture {"path": "/abs/report/images"}`. For one request and its response,
use `navigate {"tab": "history", "flow_id": "..."}` before `capture`.

## Permissions and privacy

The manifest declares `ui.navigate` and `ui.capture`. Lanius shows a notice
each time the plugin captures the window. The image contains exactly what is
on screen, including unmasked headers and cookies, so review it before
sharing. The plugin uses only the Python standard library and opens no
network connection. Like every plugin it is suspended in Lockdown Mode.
