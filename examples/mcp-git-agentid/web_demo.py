"""Local web dashboard for the AgentID + ``mcp-server-git`` demo.

Serves a single-page UI and streams the four scripted scenarios over
Server-Sent Events. Everything the UI shows is produced by the *real* stack:
the reference ``mcp-server-git`` server is spawned as a subprocess over MCP
stdio, and every decision comes from a real Ed25519 verification performed by
:class:`enforcement.AgentIDEnforcementPoint`.

No third-party web dependencies: this uses only the standard library.

Run it with::

    examples/mcp-git-agentid/.venv/bin/python examples/mcp-git-agentid/web_demo.py

Then open http://127.0.0.1:8765/ and press **Next step** (or **Auto-run all**).
"""

from __future__ import annotations

import asyncio
import base64
import json
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, AsyncIterator, Dict, Iterator, List, Optional
from urllib.parse import parse_qs, urlparse

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from mcp import ClientSession
from mcp.client.stdio import stdio_client

from demo import (
    AUDIENCE,
    CAPABILITY,
    DELEGATEE,
    ISSUER,
    ORCHESTRATOR,
    REPO_PATH,
    ROOT_CAPABILITIES,
    _claims,
    server_parameters,
)
from enforcement import AgentIDEnforcementPoint

HOST = "127.0.0.1"
PORT = 8765

UI_PATH = Path(__file__).with_name("ui.html")

# The four scripted scenarios. Each runs twice: once with no AgentID in the
# path, once with the enforcement point authorizing the call first.
SCENARIOS: List[Dict[str, Any]] = [
    {
        "id": "out-of-scope",
        "label": "Out-of-scope tool",
        "context": "Sub-agent calls git_commit, but its hop only delegates ['git_diff'].",
        "problem": "The sub-agent asks for git_commit. Nothing in the MCP path checks whether it was ever granted that.",
        "fix": "The hop's tool_allowlist caveat is checked first, so git_commit is denied before it reaches the server.",
        "tool": "git_commit",
        "args": {"repo_path": REPO_PATH, "message": "should never happen"},
    },
    {
        "id": "scoped-diff",
        "label": "Legitimate scoped diff",
        "context": "Sub-agent calls git_diff within its delegated scope.",
        "problem": "A legitimate-looking call still needs bounded authority: who delegated it, to whom, and for which tool.",
        "fix": "Signature, expiry, audience, capability and caveats all verify, so the call is forwarded within its delegated scope.",
        "tool": "git_diff",
        "args": {"repo_path": REPO_PATH, "target": "HEAD~1"},
    },
    {
        "id": "replay",
        "label": "Replay of the same hop nonce",
        "context": "The same hop is presented twice; the nonce was already used.",
        "problem": "The client sends the same request again. Without protocol state, the server sees another valid-looking diff call.",
        "fix": "The nonce is single-use, so AgentID recognizes the replay and rejects it locally before the server sees it.",
        "tool": "git_diff",
        "args": {"repo_path": REPO_PATH, "target": "HEAD~1"},
    },
    {
        "id": "revoked",
        "label": "Revoked hop",
        "context": "The hop's jti is revoked; the credential stops working immediately.",
        "problem": "The left path has no active withdrawal check: a still-valid credential can keep reaching the server until expiry.",
        "fix": "AgentID checks the revocation store, so the hop is denied immediately even though its signature is still valid.",
        "tool": "git_diff",
        "args": {"repo_path": REPO_PATH, "target": "HEAD~1"},
    },
]

# The verification stages the enforcement point walks, in order. The UI lights
# these up as the real check runs.
VERIFY_STAGES = ["sig", "exp", "aud", "cap", "caveats", "nonce", "revoke"]


class DemoSession:
    """Per-browser-run state so steps can be executed one at a time.

    Each step is a separate HTTP request, so the enforcement point, the minted
    hop, and the revocation store have to outlive a single response. Keeping
    them here is what lets step 3 detect the nonce step 2 already spent, and
    step 4 see the revocation applied after step 3.
    """

    def __init__(self) -> None:
        self.enforcement = AgentIDEnforcementPoint(
            issuer=ISSUER,
            orchestrator=ORCHESTRATOR,
            delegatee=DELEGATEE,
            audience=AUDIENCE,
            issuer_key=Ed25519PrivateKey.generate(),
            delegate_key=Ed25519PrivateKey.generate(),
        )
        self.hop = self.enforcement.mint_hop(
            capabilities=[CAPABILITY],
            allowed_tools=["git_diff"],
            nonce=str(uuid.uuid4()),
            ttl_seconds=60,
            root_capabilities=list(ROOT_CAPABILITIES),
        )
        self.completed = 0

    def credentials(self) -> Dict[str, Any]:
        return _credentials(self.hop)

    def revoke(self) -> None:
        self.enforcement.revoke(self.hop.hop_jti)


_SESSIONS: Dict[str, DemoSession] = {}
_SESSIONS_LOCK = threading.Lock()


def _session(session_id: Optional[str]) -> tuple[str, DemoSession]:
    """Fetch or create the session for ``session_id``."""
    with _SESSIONS_LOCK:
        if session_id and session_id in _SESSIONS:
            return session_id, _SESSIONS[session_id]
        new_id = uuid.uuid4().hex
        _SESSIONS[new_id] = DemoSession()
        return new_id, _SESSIONS[new_id]


def _decode_chain(chain_header: str) -> List[dict]:
    """Decode the delegation chain header into its hop claim sets."""
    padded = chain_header + "=" * (-len(chain_header) % 4)
    tokens = json.loads(base64.urlsafe_b64decode(padded))
    return [_claims(token) for token in tokens]


def _credentials(hop) -> Dict[str, Any]:
    """The decoded passport and hop claims, for the artifacts drawer."""
    passport = _claims(hop.passport_token)
    hops = _decode_chain(hop.chain_header)
    return {
        "passport": passport,
        "hops": hops,
        "leaf": hops[-1],
        "nonce": hop.nonce,
        "hop_jti": hop.hop_jti,
        "chain_header": hop.chain_header,
        "passport_token": hop.passport_token,
    }


def _result_text(result) -> str:
    return "".join(part.text for part in result.content if getattr(part, "type", "") == "text")


def _sse(event: str, payload: Dict[str, Any]) -> str:
    """Format one Server-Sent Event."""
    return f"event: {event}\ndata: {json.dumps(payload)}\n\n"


async def _run_step(session: DemoSession, index: int) -> AsyncIterator[str]:
    """Yield SSE frames for a single scenario, executed against the real stack.

    ``index`` is 0-based. The session carries the minted hop and the revocation
    store across requests, so replay and revocation behave exactly as they do
    in the all-at-once run.
    """
    enforcement = session.enforcement
    hop = session.hop
    scenario = SCENARIOS[index]

    yield _sse(
        "step_start",
        {
            "index": index,
            "id": scenario["id"],
            "label": scenario["label"],
            "context": scenario["context"],
            "problem": scenario["problem"],
            "fix": scenario["fix"],
            "tool": scenario["tool"],
        },
    )

    async with stdio_client(server_parameters()) as (read, write):
        async with ClientSession(read, write) as session_client:
            await session_client.initialize()

            # -- left lane: no AgentID, the call goes straight through --
            started = time.perf_counter()
            try:
                result = await session_client.call_tool(scenario["tool"], scenario["args"])
                text = _result_text(result).strip()
                left = {
                    "status": "allowed",
                    "reached_server": True,
                    "detail": text or "tool returned no text",
                    # The reference server reports tool-level failures as text
                    # content rather than setting isError, so detect them here.
                    "is_error": bool(getattr(result, "isError", False))
                    or text.startswith("Error executing tool"),
                }
            except Exception as exc:  # noqa: BLE001 - surfaced in the UI
                left = {
                    "status": "error",
                    "reached_server": True,
                    "detail": str(exc),
                    "is_error": True,
                }
            left["latency_ms"] = round((time.perf_counter() - started) * 1000, 2)
            yield _sse(
                "lane",
                {"index": index, "lane": "without", "tool": scenario["tool"], **left},
            )

            # -- right lane: same call, authorized first --
            started = time.perf_counter()
            decision = enforcement.evaluate(
                hop, scenario["tool"], scenario["args"], required_capability=CAPABILITY
            )
            latency = round((time.perf_counter() - started) * 1000, 2)

            if not decision.allowed:
                right = {
                    "status": "blocked",
                    "reached_server": False,
                    "code": decision.code,
                    "detail": decision.detail,
                    "latency_ms": latency,
                }
            else:
                try:
                    result = await session_client.call_tool(scenario["tool"], scenario["args"])
                    right = {
                        "status": "allowed",
                        "reached_server": True,
                        "code": decision.code,
                        "detail": _result_text(result).strip() or "tool returned no text",
                        "latency_ms": latency,
                    }
                except Exception as exc:  # noqa: BLE001 - surfaced in the UI
                    right = {
                        "status": "error",
                        "reached_server": True,
                        "code": decision.code,
                        "detail": str(exc),
                        "latency_ms": latency,
                    }
            yield _sse(
                "lane",
                {
                    "index": index,
                    "lane": "with",
                    "tool": scenario["tool"],
                    "fix": scenario["fix"],
                    **right,
                },
            )

    session.completed = max(session.completed, index + 1)

    if index == 2:
        # Revoke after the replay step so step 4 is denied.
        session.revoke()
        yield _sse("revoked", {"hop_jti": hop.hop_jti})

    yield _sse(
        "done",
        {
            "index": index,
            "last": index == len(SCENARIOS) - 1,
            "message": "Same client, same server. Only the right lane had a protocol in the path.",
        },
    )


async def _run_scenarios() -> AsyncIterator[str]:
    """Yield SSE frames as the four scenarios execute against the real stack."""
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

    yield _sse(
        "start",
        {
            "scenarios": [
                {"id": s["id"], "label": s["label"], "context": s["context"]} for s in SCENARIOS
            ],
            "credentials": _credentials(hop),
            "verify_stages": VERIFY_STAGES,
            "repo_path": REPO_PATH,
            "capability": CAPABILITY,
        },
    )

    async with stdio_client(server_parameters()) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            for index, scenario in enumerate(SCENARIOS):
                yield _sse(
                    "step_start",
                    {
                        "index": index,
                        "id": scenario["id"],
                        "label": scenario["label"],
                        "context": scenario["context"],
                        "problem": scenario["problem"],
                        "fix": scenario["fix"],
                        "tool": scenario["tool"],
                    },
                )

                # -- left lane: no AgentID, the call goes straight through --
                started = time.perf_counter()
                try:
                    result = await session.call_tool(scenario["tool"], scenario["args"])
                    text = _result_text(result).strip()
                    left = {
                        "status": "allowed",
                        "reached_server": True,
                        "detail": text or "tool returned no text",
                        # The reference server reports tool-level failures as text
                        # content rather than setting isError, so detect them here.
                        "is_error": bool(getattr(result, "isError", False))
                        or text.startswith("Error executing tool"),
                    }
                except Exception as exc:  # noqa: BLE001 - surfaced in the UI
                    left = {
                        "status": "error",
                        "reached_server": True,
                        "detail": str(exc),
                        "is_error": True,
                    }
                left["latency_ms"] = round((time.perf_counter() - started) * 1000, 2)
                yield _sse(
                    "lane",
                    {"index": index, "lane": "without", "tool": scenario["tool"], **left},
                )

                # -- right lane: same call, authorized first --
                started = time.perf_counter()
                decision = enforcement.evaluate(
                    hop, scenario["tool"], scenario["args"], required_capability=CAPABILITY
                )
                latency = round((time.perf_counter() - started) * 1000, 2)

                if not decision.allowed:
                    right = {
                        "status": "blocked",
                        "reached_server": False,
                        "code": decision.code,
                        "detail": decision.detail,
                        "latency_ms": latency,
                    }
                else:
                    try:
                        result = await session.call_tool(scenario["tool"], scenario["args"])
                        right = {
                            "status": "allowed",
                            "reached_server": True,
                            "code": decision.code,
                            "detail": _result_text(result).strip() or "tool returned no text",
                            "latency_ms": latency,
                        }
                    except Exception as exc:  # noqa: BLE001 - surfaced in the UI
                        right = {
                            "status": "error",
                            "reached_server": True,
                            "code": decision.code,
                            "detail": str(exc),
                            "latency_ms": latency,
                        }
                yield _sse(
                    "lane",
                    {
                        "index": index,
                        "lane": "with",
                        "tool": scenario["tool"],
                        "fix": scenario["fix"],
                        **right,
                    },
                )

                if index == 2:
                    # Revoke before the final scenario so step 4 is denied.
                    enforcement.revoke(hop.hop_jti)
                    yield _sse("revoked", {"hop_jti": hop.hop_jti})

    yield _sse(
        "done",
        {"message": "Same client, same server. Only the right lane had a protocol in the path."},
    )


def _parse_sse(stream: str) -> List[Dict[str, Any]]:
    """Parse an SSE transcript into ``{event, data}`` frames."""
    frames: List[Dict[str, Any]] = []
    event: Optional[str] = None
    for line in stream.splitlines():
        if line.startswith("event: "):
            event = line[len("event: "):]
        elif line.startswith("data: ") and event:
            frames.append({"event": event, "data": json.loads(line[len("data: "):])})
            event = None
    return frames


def _replay_frames(frames: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Assign each frame a delay so the replay paces like the live run."""
    out: List[Dict[str, Any]] = []
    for index, frame in enumerate(frames):
        name = frame["event"]
        if name == "start":
            delay = 0
        elif name == "step_start":
            delay = 900
        elif name == "lane":
            delay = 700
        elif name == "revoked":
            delay = 500
        else:
            delay = 1200
        out.append({"event": name, "data": frame["data"], "delay_ms": delay})
        del index
    return out


def build_replay(transcript: str, out_path: Path) -> Path:
    """Write a self-contained replay page from a recorded SSE transcript."""
    frames = _replay_frames(_parse_sse(transcript))
    html = UI_PATH.read_text(encoding="utf-8")
    banner = (
        '<div class="replay-banner">Static replay of a real run — '
        "no backend attached. Every value below was produced by the live "
        "<code>mcp-server-git</code> subprocess and the real Ed25519 checks.</div>"
    )
    html = html.replace("<body>", "<body>\n" + banner, 1)
    html = html.replace(
        "</head>",
        "<style>.replay-banner{background:#1b2a3a;border-bottom:1px solid #2f4a63;"
        "color:#9fc4e0;font-size:13px;padding:10px 24px;text-align:center}"
        ".replay-banner code{color:#7fd4ff}</style>\n</head>",
        1,
    )
    html = html.replace(
        "<script>",
        "<script>\nwindow.AGENTID_REPLAY = "
        + json.dumps(frames, separators=(",", ":"))
        + ";",
        1,
    )
    out_path.write_text(html, encoding="utf-8")
    return out_path


def _drain(agen: AsyncIterator[str]) -> Iterator[str]:
    """Drive an async generator to completion on a private event loop.

    The whole generator is consumed inside a single ``run_until_complete`` call
    so that anyio's cancel scopes are entered and exited in the same task.
    Stepping the generator with one ``run_until_complete`` per item would exit
    the scope from a different task and raise ``RuntimeError``.
    """
    loop = asyncio.new_event_loop()
    try:
        asyncio.set_event_loop(loop)
        frames: List[str] = []

        async def collect() -> None:
            async for frame in agen:
                frames.append(frame)

        loop.run_until_complete(collect())
        yield from frames
    finally:
        loop.close()


class Handler(BaseHTTPRequestHandler):
    """Serves the UI and the SSE stream. Standard library only."""

    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003 - stdlib signature
        """Keep the console quiet so the demo output stays readable."""

    def _send(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _stream(self, agen: AsyncIterator[str]) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            for frame in _drain(agen):
                self.wfile.write(frame.encode("utf-8"))
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self) -> None:  # noqa: N802 - stdlib signature
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)

        if parsed.path in {"/", "/index.html"}:
            self._send(200, "text/html; charset=utf-8", UI_PATH.read_bytes())
            return

        if parsed.path == "/api/start":
            session_id, session = _session(None)
            body = json.dumps(
                {
                    "session_id": session_id,
                    "scenarios": [
                        {
                            "id": s["id"],
                            "label": s["label"],
                            "context": s["context"],
                            "problem": s["problem"],
                            "fix": s["fix"],
                            "tool": s["tool"],
                        }
                        for s in SCENARIOS
                    ],
                    "credentials": session.credentials(),
                    "verify_stages": VERIFY_STAGES,
                    "repo_path": REPO_PATH,
                    "capability": CAPABILITY,
                }
            ).encode("utf-8")
            self._send(200, "application/json; charset=utf-8", body)
            return

        if parsed.path == "/api/step":
            session_id = (query.get("session") or [None])[0]
            raw_index = (query.get("index") or ["0"])[0]
            try:
                index = int(raw_index)
            except ValueError:
                self._send(400, "text/plain; charset=utf-8", b"index must be an integer")
                return
            if not 0 <= index < len(SCENARIOS):
                self._send(400, "text/plain; charset=utf-8", b"index out of range")
                return
            _, session = _session(session_id)
            self._stream(_run_step(session, index))
            return

        if parsed.path == "/api/run":
            self._stream(_run_scenarios())
            return

        self._send(404, "text/plain; charset=utf-8", b"not found")


def main(argv: Optional[List[str]] = None) -> None:
    args = list(argv or [])
    if args and args[0] == "--build-replay":
        transcript = Path(args[1]).read_text(encoding="utf-8")
        out = build_replay(transcript, Path(args[2]))
        print(f"Wrote {out}")
        return
    port = int(args[0]) if args else PORT
    server = ThreadingHTTPServer((HOST, port), Handler)
    print(f"AgentID web demo: http://{HOST}:{port}/")
    print(f"Demo repo: {REPO_PATH}")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main(sys.argv[1:])
