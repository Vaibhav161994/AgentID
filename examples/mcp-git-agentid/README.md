<div align="center">

<img src="../../docs/assets/logo-mark.png" alt="AgentID" width="96">

# AgentID enforcement point in front of `mcp-server-git`

</div>

An AgentID v0.2 enforcement point sitting at the boundary in front of the **unmodified**
official [`mcp-server-git`](https://github.com/modelcontextprotocol/servers/tree/main/src/git)
reference server. The server is spawned as a real subprocess over MCP stdio;
every tool call is verified locally by `agentid-core` **before** it is
forwarded. A denied call never reaches the server.

The enforcement point is a thin adapter over the real SDK — it mints a genuine
`Passport` + `DelegationChain` and authorizes with `verify_request`. It does not
re-implement any cryptography or caveat logic.

## What it shows

| # | Call | Result |
| --- | --- | --- |
| 1 | `git_commit` outside the delegated `tool_allowlist` | **Blocked** `AGENTID_CAVEAT_UNSATISFIED` |
| 2 | `git_diff` with a valid delegated chain | **Allowed** — real diff from the server |
| 3 | Replay of the same hop nonce | **Blocked** `AGENTID_REPLAY_DETECTED` |
| 4 | Call after the hop `jti` is revoked | **Blocked** `AGENTID_REVOKED` |

Calls 1, 3 and 4 are decided by the enforcement point and are never sent to `mcp-server-git`.

## Three ways to run it

### `web_demo.py` — animated dashboard (recommended for recording)

A single-page dashboard that runs the **same client** twice against the **same
server**: once with no AgentID in the path, once with the enforcement point
authorizing each call. A request packet animates along each lane, so
`reached server` versus `never reached server` is visible rather than inferred.

```bash
examples/mcp-git-agentid/.venv/bin/python examples/mcp-git-agentid/web_demo.py
# then open http://127.0.0.1:8765/ and press "Next step" (or "Auto-run all")
```

The page is served by the standard library only — no Node, no build step, no
CDN. It streams the run over Server-Sent Events, so the browser shows the real
latency of each decision and the real diff text returned by the server.

What is on screen:

- **Two lanes.** `WITHOUT AgentID` (amber) sends every call straight to
  `mcp-server-git`. `WITH AgentID` (cyan) routes through the enforcement point,
  which either stops the packet or forwards it.
- **One scenario at a time.** `Next step` runs the next scenario and `Auto-run
  all` plays the whole sequence; `Reset` clears the board. The active scenario
  is highlighted and the rest are dimmed, so the eye stays on the pair of cards
  being compared.
- **An active-scenario callout** that updates per step with a `PROBLEM` line
  describing what the unprotected path cannot see and a `SOLVED` line
  describing the check that catches it.
- **A constructs strip** showing the root `Passport`, the narrowed hop, the
  dropped capabilities, the caveats, the nonce and the hop `jti` — plus a
  `View raw JSON` drawer with the full decoded credentials.

Each step is a separate request to `/api/step`, so the enforcement point, the
minted hop and the revocation store live in a server-side session. That is what
lets step 3 detect the nonce step 2 spent, and step 4 see the revocation applied
after step 3.

#### Static replay page

The same UI can be built as a self-contained page with no backend, for GitHub
Pages or a link you can share:

```bash
# Record a transcript from a live run.
curl -s http://127.0.0.1:8765/api/start > /tmp/start.json
SID=$(python3 -c 'import json,sys;print(json.load(open("/tmp/start.json"))["session_id"])')
{ cat /tmp/start.json | python3 -c 'import json,sys;d=json.load(sys.stdin);print("event: start\ndata: "+json.dumps(d)+"\n")'
  for i in 0 1 2 3; do curl -sN "http://127.0.0.1:8765/api/step?session=$SID&index=$i"; done
} > /tmp/transcript.sse

# Bake it into a single HTML file.
examples/mcp-git-agentid/.venv/bin/python \
  examples/mcp-git-agentid/web_demo.py --build-replay /tmp/transcript.sse replay.html
```

The replay page carries a banner stating it is a static replay of a real run, and
paces itself like the live version. Every value in it came from the live
`mcp-server-git` subprocess and real Ed25519 verification.

### `tui.py` — terminal fallback

The original side-by-side terminal view. Kept for environments without a
browser, and for recording when a terminal is preferred.

```bash
examples/mcp-git-agentid/.venv/bin/python examples/mcp-git-agentid/tui.py
```

```text
╭──────────────────────────────────────────────────────────────────────────────╮
│ AgentID — cryptographic identity and delegation for AI agents                │
│ Same MCP client, same unmodified mcp-server-git reference server. The only   │
│ difference is whether a protocol sits in the path.                           │
╰──────────────────────────────────────────────────────────────────────────────╯

╭──────────────── WITHOUT AgentID ────────────────╮╭───────────────── WITH AgentID ─────────────────╮
│ 1. Out-of-scope tool                            ││ 1. Out-of-scope tool                           │
│     ALLOWED  Error executing tool git_commit:   ││     BLOCKED  [AGENTID_CAVEAT_UNSATISFIED]      │
│ No changes staged for commit…                   ││ tool 'git_commit' not in allowlist             │
│     → reached server                            ││     → never reached server                     │
│     wire: tools/call git_commit                 ││     wire: tools/call git_commit + passport,    │
│                                                 ││           chain                                │
│ 2. Legitimate scoped diff                       ││ 2. Legitimate scoped diff                      │
│     ALLOWED  real diff returned                 ││     ALLOWED  real diff returned                │
│     → reached server                            ││     → reached server                           │
│     wire: tools/call git_diff                   ││     wire: tools/call git_diff + passport,      │
│                                                 ││           chain                                │
│ 3. Replay of the same hop nonce                 ││ 3. Replay of the same hop nonce                │
│     ALLOWED  real diff returned                 ││     BLOCKED  [AGENTID_REPLAY_DETECTED]         │
│     → reached server                            ││ nonce has already been used                    │
│     wire: tools/call git_diff                   ││     → never reached server                     │
│                                                 ││     wire: tools/call git_diff + passport,      │
│                                                 ││           chain                                │
│ 4. Revoked hop                                  ││ 4. Revoked hop                                 │
│     ALLOWED  real diff returned                 ││     BLOCKED  [AGENTID_REVOKED] delegation      │
│     → reached server                            ││ hop has been revoked                           │
│     wire: tools/call git_diff                   ││     → never reached server                     │
╰─────────────────────────────────────────────────╯╰────────────────────────────────────────────────╯
╭──────────────────────────── What is happening ─────────────────────────────╮
│ PROBLEM The sub-agent asks for git_commit. Nothing in the MCP path checks  │
│         whether it was ever granted that.                                  │
│ SOLVED  The hop's tool_allowlist caveat is checked first, so git_commit is │
│         denied before it reaches the server.                               │
│ PROBLEM A legitimate call still has to prove who is asking and what they   │
│         were delegated.                                                    │
│ SOLVED  Signature, expiry, audience, capability and caveats all verify, so │
│         the call is forwarded unchanged.                                   │
│ PROBLEM A captured credential can be replayed. The server has no way to    │
│         tell the second request from the first.                            │
│ SOLVED  The nonce is single-use, so the replay is rejected locally and     │
│         never reaches the server.                                          │
│ PROBLEM A credential that is still cryptographically valid may need to be  │
│         withdrawn before it expires.                                       │
│ SOLVED  The hop's jti is in the revocation store, so the call is denied    │
│         even though the signature is valid.                                │
╰──────────────────────── problem → how the right pane answers it ───────────╯
╭────────────────────── AgentID constructs in play ──────────────────────╮
│ passport did:agentid:org:acme → did:agentid:agent:orchestrator-01      │
│ scope    cap=[tool:git_commit, tool:git_diff, tool:git_log,            │
│              tool:git_status]  (root)                                  │
│ hop 1    → did:agentid:agent:reviewer-subagent  cap=[tool:git_diff]    │
│ dropped  tool:git_commit, tool:git_log, tool:git_status                │
│ caveats  tool_allowlist=['git_diff'], nonce                            │
│ jti      1f6cf6ba…  (revocable)                                        │
│ nonce    9d54a5ed…  (single use)                                       │
│ verify   sig → exp → aud → cap → caveats → nonce → revoke              │
│ revoked  jti 1f6cf6ba… added to store                                  │
╰────────────────────────────────────────────────────────────────────────╯
Same client, same server. Only the right pane had a protocol in the path.
```

The frame builds up in order rather than appearing all at once: the header and
panes are drawn first, then each step appends its `PROBLEM` row, then its
`SOLVED` row, and only once all four steps are done does the **AgentID
constructs in play** panel appear. That pacing lets a viewer read the question
before the answer.

Three things to point at on camera:

1. **The left pane's step 1.** Without AgentID the out-of-scope `git_commit`
   **reaches the server** and is only stopped by git's own "nothing staged"
   error. With AgentID it is denied at the protocol boundary, before the tool
   runs.
2. **The `wire:` lines.** Both panes send the same `tools/call`; the right pane's
   request additionally carries the passport and delegation chain. That is the
   entire difference in the request — the server itself is unmodified.
3. **The `What is happening` panel.** Each `PROBLEM` row is the gap in the
   unguarded path; the `SOLVED` row directly beneath it is the check the right
   pane performed. Read them in pairs.

The **AgentID constructs in play** panel shows the live values the enforcement
point checks: the root passport's scope, the narrowed hop, the two caveats, the
revocable `jti`, the single-use `nonce`, and the verification order. The
`revoked` row appears once step 4's hop is revoked.

The full untruncated request strings and credential payloads are in
[Credential payloads](#credential-payloads) below; the on-screen `wire:` lines
are deliberately shortened to stay legible at recording scale.

### `demo.py` — single-pane walkthrough

A linear run that prints the decoded credential claims and then each decision in
turn. Useful when you want the signed payloads on screen.

```bash
examples/mcp-git-agentid/.venv/bin/python examples/mcp-git-agentid/demo.py
```

## Run

Requires Python 3.10+ (the MCP SDK requirement). From the repository root:

```bash
python3.12 -m venv examples/mcp-git-agentid/.venv
examples/mcp-git-agentid/.venv/bin/python -m pip install \
  -e ./sdks/python -e ./middleware/mcp-python \
  -e './examples/mcp-git-agentid[test]'

# Seed a disposable repo (idempotent; safe to re-run between takes).
./examples/mcp-git-agentid/setup_demo_repo.sh

# Animated web dashboard (recommended for recording).
examples/mcp-git-agentid/.venv/bin/python examples/mcp-git-agentid/web_demo.py

# Side-by-side TUI (terminal fallback).
examples/mcp-git-agentid/.venv/bin/python examples/mcp-git-agentid/tui.py

# Linear walkthrough.
examples/mcp-git-agentid/.venv/bin/python examples/mcp-git-agentid/demo.py

# Tests (unit tests always run; the end-to-end test runs when the server is installed).
examples/mcp-git-agentid/.venv/bin/python -m pytest -q examples/mcp-git-agentid/tests
```

All entry points launch the server with `uvx mcp-server-git --repository
/tmp/agentid-demo/demo-repo`, falling back to `python -m mcp_server_git` when
`uv` is not installed. The `--repository` flag confines the reference server to
the demo repo, so `repo_path` is checked twice: once by the reference server and
once by the AgentID enforcement point.

## Credential payloads

`demo.py` prints a compact summary of the signed claims so the attenuation is
visible on screen:

```text
Signed credentials (decoded claims):
  passport  iss=did:agentid:org:acme  sub=did:agentid:agent:orchestrator-01
            aud=mcp://git.acme.internal  cap=['tool:git_commit', 'tool:git_diff', 'tool:git_log', 'tool:git_status']
  hop 1     iss=did:agentid:agent:orchestrator-01  sub=did:agentid:agent:reviewer-subagent
            cap=['tool:git_diff']  cav=['tool_allowlist', 'nonce']
            nonce=de3c4042...  exp=1797182601
  -> authority narrows from the passport to the hop; the enforcement point checks the hop.
```

The root passport is deliberately **broader** than the hop: the orchestrator may
use four git tools, but it delegates only `tool:git_diff` to the sub-agent. The
three capabilities that were not delegated (`tool:git_commit`, `tool:git_log`,
`tool:git_status`) are unreachable for the sub-agent no matter what it asks for,
which is what makes the attenuation visible rather than asserted.

The full payloads are below. Both are compact JWS tokens; the JSON shown is the
decoded payload (signatures omitted for readability).

**Root passport** (`X-Agent-Passport`) — issued by the org to the orchestrator:

```json
{
  "iss": "did:agentid:org:acme",
  "sub": "did:agentid:agent:orchestrator-01",
  "aud": "mcp://git.acme.internal",
  "cap": ["tool:git_commit", "tool:git_diff", "tool:git_log", "tool:git_status"],
  "cnf": { "jkt": "HloYXngCHrXOe27wltC1PrlzMoKc-eGvfNROMakPDRU" },
  "iat": 1797182547,
  "exp": 1797182607,
  "jti": "476945c9-0c01-4e55-bd01-957bbcf05bea"
}
```

**Delegated hop 1** (`X-Delegation-Chain`) — the orchestrator narrows authority
to the sub-agent. `parent_jti` links it to the passport above, and `cav` carries
the two caveats the enforcement point applies:

```json
{
  "iss": "did:agentid:agent:orchestrator-01",
  "sub": "did:agentid:agent:reviewer-subagent",
  "aud": "mcp://git.acme.internal",
  "cap": ["tool:git_diff"],
  "cav": [
    { "type": "tool_allowlist", "value": ["git_diff"] },
    { "type": "nonce", "value": "de3c4042-1f7a-4c2e-9b6d-8a5e0f3c7d21" }
  ],
  "hop": 0,
  "parent_jti": "476945c9-0c01-4e55-bd01-957bbcf05bea",
  "iat": 1797182547,
  "exp": 1797182607,
  "jti": "b5d04e09-9025-4459-ab83-1773d6b126c2"
}
```

Each denial maps back to a field above:

| Denial | Field that caused it |
| --- | --- |
| `AGENTID_CAVEAT_UNSATISFIED` | `cav[tool_allowlist]` does not contain the requested tool |
| `AGENTID_REPLAY_DETECTED` | `cav[nonce]` was already consumed by a prior request |
| `AGENTID_REVOKED` | the hop's `jti` is present in the revocation store |

## Notes for recording

A recorded take is available at `agentid-git-agentid-demo.cast` in the repository
root (~73s). Play it back with `asciinema play agentid-git-agentid-demo.cast`.

- The reference server is **unmodified**; the v0.2 verification and caveat
  checks happen locally at the boundary before the tool executes.
- `setup_demo_repo.sh` wipes and recreates the repo, so every take starts clean.
- For the web dashboard, record the browser window rather than a terminal: the
  packet animation and the `reached server` / `never reached server` contrast
  carry the point without any font-size tuning. Press **Next step** four times
  (or **Auto-run all**) so each scenario animates down the wire and the
  active-scenario callout updates; the whole run takes about 15 seconds. The
  layout fits a single 16:9 viewport with no scrolling.
- `tui.py` defaults to a readable 3-second pause between transitions and leaves
  the final frame visible for 8 seconds. Set `AGENTID_DEMO_PAUSE=0` for a fast
  run, or use `AGENTID_TUI_FINAL_PAUSE=<seconds>` to change the final hold.
- Bump the terminal font to 16pt+ and hide unrelated prompts.

This is a local integration example, **not production-ready**: the demo process
holds both signing keys and supplies the public keys to its own enforcement point. A
deployed boundary must obtain trusted issuer keys independently, secure its
transport, and handle credential lifecycle and revocation-list distribution
separately.
