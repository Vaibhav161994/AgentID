"""Side-by-side TUI: the same MCP client, with and without AgentID.

Two panes run the identical four tool calls against the unmodified
``mcp-server-git`` reference server:

* **Left — no AgentID.** The client calls the tools directly. Every call
  reaches the server, including the out-of-scope ``git_commit`` and the
  replayed request.
* **Right — with AgentID.** The same client, but each call is authorized by an
  :class:`enforcement.AgentIDEnforcementPoint` first. Out-of-scope, replayed,
  and revoked calls are denied locally and never reach the server.

The point of the recording is the contrast: the left pane shows what an MCP
server sees today, the right shows what it sees once AgentID is in the path.

Run it with::

    examples/mcp-git-agentid/.venv/bin/python examples/mcp-git-agentid/tui.py

Set ``AGENTID_DEMO_PAUSE`` to pace the steps; it defaults to 3 seconds for a readable interactive run. ``AGENTID_TUI_FINAL_PAUSE`` controls how long the final frame remains visible.
"""

from __future__ import annotations

import asyncio
import os
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from mcp import ClientSession
from mcp.client.stdio import stdio_client
from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from demo import (
    AUDIENCE,
    CAPABILITY,
    DELEGATEE,
    ISSUER,
    ORCHESTRATOR,
    REPO_PATH,
    ROOT_CAPABILITIES,
    server_parameters,
)
from enforcement import AgentIDEnforcementPoint

# Keep a bare run readable; set AGENTID_DEMO_PAUSE=0 for a fast run.
PAUSE = float(os.environ.get("AGENTID_DEMO_PAUSE", "3"))
FINAL_PAUSE = float(os.environ.get("AGENTID_TUI_FINAL_PAUSE", "8"))

# The four scripted calls. Each is run in both panes.
STEPS: List[Dict[str, Any]] = [
    {
        "label": "1. Out-of-scope tool",
        "context": "Sub-agent calls git_commit, but its hop only delegates ['git_diff'].",
        "problem": "The sub-agent asks for git_commit. Nothing in the MCP path checks whether it was ever granted that.",
        "fix": "The hop's tool_allowlist caveat is checked first, so git_commit is denied before it reaches the server.",
        "tool": "git_commit",
        "args": {"repo_path": REPO_PATH, "message": "should never happen"},
    },
    {
        "label": "2. Legitimate scoped diff",
        "context": "Sub-agent calls git_diff within its delegated scope.",
        "problem": "A legitimate-looking call still needs bounded authority: who delegated it, to whom, and for which tool.",
        "fix": "Signature, expiry, audience, capability and caveats all verify, so the call is forwarded within its delegated scope.",
        "tool": "git_diff",
        "args": {"repo_path": REPO_PATH, "target": "HEAD~1"},
    },
    {
        "label": "3. Replay of the same hop nonce",
        "context": "The same hop is presented twice; the nonce was already used.",
        "problem": "The client sends the same request again. Without protocol state, the server sees another valid-looking diff call.",
        "fix": "The nonce is single-use, so AgentID recognizes the replay and rejects it locally before the server sees it.",
        "tool": "git_diff",
        "args": {"repo_path": REPO_PATH, "target": "HEAD~1"},
    },
    {
        "label": "4. Revoked hop",
        "context": "The hop's jti is revoked; the credential stops working immediately.",
        "problem": "The left path has no active withdrawal check: a still-valid credential can keep reaching the server until expiry.",
        "fix": "AgentID checks the revocation store, so the hop is denied immediately even though its signature is still valid.",
        "tool": "git_diff",
        "args": {"repo_path": REPO_PATH, "target": "HEAD~1"},
    },
]


@dataclass
class PaneState:
    """What one pane has to show for one step."""

    status: str = "pending"
    detail: str = ""
    reached_server: bool = False
    wire: str = ""


@dataclass
class RunState:
    """The whole TUI's state: one entry per pane per step."""

    step_index: int = -1
    without: List[PaneState] = field(default_factory=lambda: [PaneState() for _ in STEPS])
    with_agentid: List[PaneState] = field(default_factory=lambda: [PaneState() for _ in STEPS])
    footer: str = ""
    constructs: List[tuple] = field(default_factory=list)
    show_constructs: bool = False
    narrative: List[tuple] = field(default_factory=list)


def _summarize(text: str, limit: int = 46) -> str:
    """Collapse a tool result to something that fits in a pane."""
    text = " ".join(text.split())
    if len(text) <= limit:
        return text
    return text[: limit - 1] + "\u2026"


def _result_summary(tool: str, text: str) -> str:
    """A short, legible summary of a tool result.

    The full diff body is in the README; on screen only the shape matters.
    """
    if tool == "git_diff":
        return "real diff returned"
    return _summarize(text)


def _render_constructs(rows: List[tuple]) -> Panel:
    """Render the AgentID constructs the right pane is checking."""
    body = Table.grid(padding=(0, 1))
    body.add_column(style="bold cyan", no_wrap=True)
    body.add_column(overflow="fold")

    for name, value in rows:
        body.add_row(name, Text(value, style="white"))

    return Panel(
        body,
        title="[bold]AgentID constructs in play[/bold]",
        subtitle="what the enforcement point verifies",
        border_style="cyan",
        padding=(0, 1),
    )


def _render_pane(title: str, subtitle: str, states: List[PaneState], accent: str) -> Panel:
    """Render one side of the comparison."""
    body = Table.grid(padding=(0, 1))
    body.add_column(overflow="fold")

    for step, state in zip(STEPS, states):
        marker = "✓" if state.status == "allowed" else "✕" if state.status in {"blocked", "error"} else "○"
        marker_style = "bold green" if state.status == "allowed" else "bold red" if state.status in {"blocked", "error"} else "dim"
        header = Text.assemble(
            (f"{marker} ", marker_style),
            (step["label"], f"bold {accent}"),
        )
        body.add_row(header)

        if state.status == "pending":
            body.add_row(Text("    \u00b7 waiting", style="dim"))
        elif state.status == "allowed":
            body.add_row(Text(f"    ALLOWED  {state.detail}", style="green"))
        elif state.status == "blocked":
            body.add_row(Text(f"    BLOCKED  {state.detail}", style="bold red"))
        elif state.status == "error":
            body.add_row(Text(f"    ERROR    {state.detail}", style="yellow"))

        if state.status != "pending":
            reached = "reached server" if state.reached_server else "never reached server"
            style = "red" if state.reached_server and state.status == "blocked" else "dim"
            body.add_row(Text(f"    \u2192 {reached}", style=style))
            if state.wire:
                body.add_row(Text(f"    wire: {state.wire}", style="dim italic"))
        body.add_row(Text(""))

    return Panel(
        body,
        title=f"[bold]{title}[/bold]",
        subtitle=subtitle,
        border_style=accent,
        padding=(0, 1),
    )


def _render_header() -> Panel:
    """The top-level banner: what this screen is and what it is not."""
    body = Text.assemble(
        ("AGENTID", "bold cyan"),
        ("  /  MCP AUTHORIZATION DEMO", "bold white"),
        ("\nSame client. Same unmodified ", "dim"),
        ("mcp-server-git", "dim bold"),
        (". One request path is protected; one is not.", "dim"),
        ("\n\u25cf DIRECT", "bold yellow"),
        ("  client \u2192 server    ", "dim"),
        ("\u25cf ENFORCED", "bold cyan"),
        ("  client \u2192 AgentID \u2192 server", "dim"),
    )
    return Panel(body, title="[bold cyan]THE REQUEST PATH[/bold cyan]", border_style="cyan", padding=(0, 1))


def _render_narrative(state: RunState) -> Panel:
    """The running story: problem first, then the protocol response.

    Rows are revealed one at a time as the run progresses, so the viewer reads
    the problem before the resolution.
    """
    body = Table.grid(padding=(0, 1))
    body.add_column(style="bold", no_wrap=True)
    body.add_column(overflow="fold")

    if not state.narrative:
        body.add_row(Text("\u00b7", style="dim"), Text("starting\u2026", style="dim"))
    for kind, text in state.narrative:
        if kind == "problem":
            body.add_row(Text("PROBLEM", style="bold yellow"), Text(text, style="yellow"))
        elif kind == "fix":
            body.add_row(Text("SOLVED", style="bold green"), Text(text, style="green"))
        else:
            body.add_row(Text("", style=""), Text(text, style="white"))

    return Panel(
        body,
        title="[bold]What is happening[/bold]",
        subtitle="problem \u2192 how the right pane answers it",
        border_style="magenta",
        padding=(0, 1),
    )


def render(state: RunState) -> Group:
    """Build the full frame."""
    header = _render_header()

    left = _render_pane(
        "WITHOUT AgentID",
        "client calls the server directly",
        state.without,
        "yellow",
    )
    right = _render_pane(
        "WITH AgentID",
        "enforcement point authorizes each call",
        state.with_agentid,
        "cyan",
    )

    grid = Table.grid(expand=True)
    grid.add_column(ratio=1)
    grid.add_column(ratio=1)
    grid.add_row(left, right)

    parts: List[Any] = [header, Text(""), grid, _render_narrative(state)]
    if state.show_constructs and state.constructs:
        parts.append(_render_constructs(state.constructs))
    if state.footer:
        parts.append(Text(state.footer, style="bold white"))
    return Group(*parts)


async def _call(session: ClientSession, tool: str, args: Dict[str, Any]) -> str:
    """Call a tool and return its text content."""
    result = await session.call_tool(tool, args)
    return "".join(part.text for part in result.content if getattr(part, "type", "") == "text")


def _wire_view(tool: str, args: Dict[str, Any], with_agentid: bool, hop) -> str:
    """Describe what actually goes over the wire for one call.

    Kept short so it stays legible at recording scale; the full untruncated
    request strings are in the README.
    """
    if not with_agentid:
        return f"tools/call {tool}"
    return f"tools/call {tool} + passport, chain"


def _construct_rows(hop, enforcement) -> List[tuple]:
    """The AgentID constructs the right pane is checking, with live values.

    Values are shortened to stay legible at recording scale; the full payloads
    are in the README.
    """
    return [
        ("passport", f"{ISSUER} \u2192 {ORCHESTRATOR}"),
        ("scope", f"cap=[{CAPABILITY}]  (root)"),
        ("hop 1", f"\u2192 {DELEGATEE}  cap=[{CAPABILITY}]"),
        ("caveats", "tool_allowlist=['git_diff'], nonce"),
        ("jti", f"{hop.hop_jti[:8]}\u2026  (revocable)"),
        ("nonce", f"{hop.nonce[:8]}\u2026  (single use)"),
        ("verify", "sig \u2192 exp \u2192 aud \u2192 cap \u2192 caveats \u2192 nonce \u2192 revoke"),
    ]


async def run_tui() -> None:
    console = Console()
    state = RunState()

    enforcement = AgentIDEnforcementPoint(
        issuer=ISSUER,
        orchestrator=ORCHESTRATOR,
        delegatee=DELEGATEE,
        audience=AUDIENCE,
        issuer_key=Ed25519PrivateKey.generate(),
        delegate_key=Ed25519PrivateKey.generate(),
    )
    hop = enforcement.mint_hop(
        capabilities=[CAPABILITY],
        allowed_tools=["git_diff"],
        nonce=str(uuid.uuid4()),
        ttl_seconds=60,
        root_capabilities=list(ROOT_CAPABILITIES),
    )

    with Live(render(state), console=console, refresh_per_second=4, screen=True) as live:

        async def refresh() -> None:
            live.update(render(state))
            if PAUSE > 0:
                await asyncio.sleep(PAUSE)

        async with stdio_client(server_parameters()) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()

                for index, step in enumerate(STEPS):
                    state.step_index = index
                    state.footer = f"{step['label']} \u2014 {step['context']}"
                    # Reveal the problem first, then the resolution, so the
                    # viewer reads the question before the answer.
                    state.narrative.append(("problem", step["problem"]))
                    await refresh()

                    # -- left pane: no AgentID, call goes straight through --
                    left = state.without[index]
                    left.wire = _wire_view(step["tool"], step["args"], False, hop)
                    try:
                        text = await _call(session, step["tool"], step["args"])
                        left.status = "allowed"
                        left.reached_server = True
                        left.detail = _result_summary(step["tool"], text)
                    except Exception as exc:  # noqa: BLE001 - surfaced in the pane
                        left.status = "error"
                        left.reached_server = True
                        left.detail = _summarize(str(exc))
                    await refresh()

                    # -- right pane: same call, authorized first --
                    right = state.with_agentid[index]
                    right.wire = _wire_view(step["tool"], step["args"], True, hop)
                    decision = enforcement.evaluate(
                        hop, step["tool"], step["args"], required_capability=CAPABILITY
                    )
                    if not decision.allowed:
                        right.status = "blocked"
                        right.reached_server = False
                        right.detail = f"[{decision.code}] {decision.detail}"
                    else:
                        try:
                            text = await _call(session, step["tool"], step["args"])
                            right.status = "allowed"
                            right.reached_server = True
                            right.detail = _result_summary(step["tool"], text)
                        except Exception as exc:  # noqa: BLE001 - surfaced in the pane
                            right.status = "error"
                            right.reached_server = True
                            right.detail = _summarize(str(exc))
                    state.narrative.append(("fix", step["fix"]))
                    await refresh()

                    if index == 2:
                        # Revoke before the final step so step 4 is denied.
                        enforcement.revoke(hop.hop_jti)

                # Reveal the constructs panel only after the panes are complete,
                # so the viewer reads the contrast first and the detail second.
                state.constructs = _construct_rows(hop, enforcement)
                state.constructs.append(("revoked", f"jti {hop.hop_jti[:8]}\u2026 added to store"))
                state.show_constructs = True
                state.footer = "Same client, same server. Only the right pane had a protocol in the path."
                await refresh()
                if FINAL_PAUSE > 0:
                    await asyncio.sleep(FINAL_PAUSE)


def main() -> None:
    asyncio.run(run_tui())


if __name__ == "__main__":
    main()
