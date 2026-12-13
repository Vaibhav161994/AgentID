# Launch materials

Drafts for the AgentID v0.2 alpha announcement. **Nothing here has been posted.**
Review, edit, and fact-check before publishing.

## Ground rules

- AgentID is a **draft** protocol. Say so.
- AgentID does **not** prevent prompt injection. It limits what a compromised or
  confused agent can do by enforcing capability limits on tool requests.
- Do not claim production readiness, an independent audit, or benchmarked
  latency. None of those exist yet.
- Link to [THREAT_MODEL.md](../../THREAT_MODEL.md) whenever security is discussed.

## Terminal recording

Record the end-to-end MCP example for the README and launch posts. The script is
short and deterministic, so the recording stays honest.

```sh
# Requires: asciinema (or vhs) and a clean checkout.
cd /path/to/AgentID
asciinema rec agentid-mcp-demo.cast \
  --command "python3.12 -m venv examples/mcp-secured-server/.venv && \
             examples/mcp-secured-server/.venv/bin/python -m pip install \
               -e ./sdks/python -e ./middleware/mcp-python \
               -e './examples/mcp-secured-server[test]' && \
             examples/mcp-secured-server/.venv/bin/python \
               examples/mcp-secured-server/client.py"
```

Expected output:

```text
ALLOWED sql_read: rows for 'select 1'
DENIED sql_write: AGENTID_CAPABILITY_DENIED
DENIED sql_read: AGENTID_MALFORMED
ALLOWED delegated sql_read: rows for 'select 2'
DENIED sql_write: AGENTID_CAVEAT_UNSATISFIED
```

### Enforcement point in front of `mcp-server-git`

A second, shorter recording puts the enforcement point in front of the **unmodified**
official `mcp-server-git` reference server. It runs the **same client** twice —
once with no AgentID in the path, once with the enforcement point authorizing
each call — so the contrast is visible side by side.

#### Web dashboard (recommended)

The dashboard is the better recording surface: a request packet animates along
each lane, so `reached server` versus `never reached server` is something the
viewer sees rather than reads. There is no terminal font-size tuning to do.

```sh
cd /path/to/AgentID
python3.12 -m venv examples/mcp-git-agentid/.venv
examples/mcp-git-agentid/.venv/bin/python -m pip install \
  -e ./sdks/python -e ./middleware/mcp-python \
  -e './examples/mcp-git-agentid[test]'
./examples/mcp-git-agentid/setup_demo_repo.sh
examples/mcp-git-agentid/.venv/bin/python examples/mcp-git-agentid/web_demo.py
```

Open <http://127.0.0.1:8765/>, start the screen recording, then press **Run all
4**. The run takes about 15 seconds. Point at, in order:

1. The two lanes — same client, same server, one path has a protocol in it.
2. Step 1: the packet stops at the enforcement point and the left lane still
   reaches the server.
3. Step 2: the one call that is legitimately in scope passes through.
4. Steps 3 and 4: replay and revocation are both stopped locally.
5. The artifacts drawer — the real decoded passport, hop, and verification order.

For a shareable link with no backend, bake the same UI into a static page:

```sh
curl -sN http://127.0.0.1:8765/api/run > /tmp/transcript.sse
examples/mcp-git-agentid/.venv/bin/python \
  examples/mcp-git-agentid/web_demo.py --build-replay /tmp/transcript.sse replay.html
```

#### Terminal fallback

```sh
# Requires: asciinema (or vhs) and a clean checkout.
cd /path/to/AgentID
asciinema rec agentid-git-agentid-demo.cast \
  --command "python3.12 -m venv examples/mcp-git-agentid/.venv && \
             examples/mcp-git-agentid/.venv/bin/python -m pip install \
               -e ./sdks/python -e ./middleware/mcp-python \
               -e './examples/mcp-git-agentid[test]' && \
             ./examples/mcp-git-agentid/setup_demo_repo.sh && \
             env AGENTID_DEMO_PAUSE=6 \
               examples/mcp-git-agentid/.venv/bin/python \
                 examples/mcp-git-agentid/tui.py"
```

`AGENTID_DEMO_PAUSE` adds a pause between steps so the take is readable; leave
it unset for a fast, non-interactive run. The recording is written to
`agentid-git-agentid-demo.cast` in the repository root.

Expected output (final frame):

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
│ scope    cap=[tool:git_diff]  (root)                                   │
│ hop 1    → did:agentid:agent:reviewer-subagent  cap=[tool:git_diff]    │
│ caveats  tool_allowlist=['git_diff'], nonce                            │
│ jti      1f6cf6ba…  (revocable)                                        │
│ nonce    9d54a5ed…  (single use)                                       │
│ verify   sig → exp → aud → cap → caveats → nonce → revoke              │
│ revoked  jti 1f6cf6ba… added to store                                  │
╰────────────────────────────────────────────────────────────────────────╯
Same client, same server. Only the right pane had a protocol in the path.
```

The frame builds up in order: header and panes first, then each step appends its
`PROBLEM` row followed by its `SOLVED` row, and the **AgentID constructs in
play** panel appears only once all four steps are done.

The line to point at on camera is the left pane's step 1: without AgentID the
out-of-scope `git_commit` **reaches the server** and is only stopped by git's own
"nothing staged" error. With AgentID it is denied at the protocol boundary,
before the tool runs. The `What is happening` panel pairs each `PROBLEM` with the
`SOLVED` check the right pane performed.

Record at **118 columns or wider** and a terminal font of **16pt or larger**;
the frame is laid out to fit 118 columns without wrapping.

For a linear walkthrough that prints the decoded credential claims instead, run
`demo.py` with `AGENTID_DEMO_PAUSE=12`. The full passport and hop payloads are in
[`examples/mcp-git-agentid/README.md`](../../examples/mcp-git-agentid/README.md#credential-payloads).

`setup_demo_repo.sh` wipes and recreates the demo repo, so every take starts
clean.

## Show HN draft

> **Show HN: AgentID – local cryptographic identity and delegation for MCP agents**
>
> AgentID is a draft protocol and reference SDK for giving AI agents a verifiable
> identity and a way to delegate authority that narrows at every hop.
>
> The problem: MCP servers and A2A agents usually authenticate with static API
> keys. Those keys are ambient authority — any agent that holds one can use all
> of its scope, and a multi-hop workflow has no cryptographic boundary between
> the orchestrator and the sub-agent it spawns.
>
> AgentID adds two headers:
>
> - `X-Agent-Passport` — an Ed25519-signed JWT issued locally at agent startup.
> - `X-Delegation-Chain` — signed hops that can only narrow capabilities, never
>   widen them.
>
> A verifier checks both locally, before the tool handler runs, and fails closed
> with a stable error code such as `AGENTID_CAPABILITY_DENIED`.
>
> What it is not: it does not stop prompt injection, and it has not been
> independently audited. Revocation is local-first (short TTLs plus cached
> signed revocation lists), replay protection and proof-of-possession are
> opt-in per capability, and there is no control plane or key discovery. The
> threat model documents the gaps.
>
> Repo: https://github.com/Vaibhav161994/AgentID · Docs: https://vaibhav161994.github.io/AgentID/ · Spec: https://github.com/Vaibhav161994/AgentID/blob/main/SPEC.md · Example: https://github.com/Vaibhav161994/AgentID/tree/main/examples/mcp-secured-server
>
> I would especially like feedback from people running MCP servers in
> production: does local capability attenuation solve a real problem for you, or
> is centralized policy the only thing that works in practice?

## Social thread draft

1. Multi-agent systems inherit a bad habit from microservices: static API keys.
   A key is ambient authority. Any agent holding it can use its full scope.
2. When an orchestrator spawns a sub-agent, there is no cryptographic boundary
   between them. The sub-agent usually gets the same key, or a broader one.
3. AgentID is a draft protocol for local agent identity and delegation.
   Passports are Ed25519-signed JWTs. Delegation chains can only narrow
   authority, never widen it.
4. Verification happens locally, before the tool runs. No cloud IAM round-trip.
   Failures are fail-closed with stable error codes.
5. It does not prevent prompt injection. It limits the blast radius: a
   compromised agent still cannot call a tool its chain never granted.
6. Reference SDKs in Python and TypeScript, plus drop-in MCP middleware.
   Draft spec, no audit yet. Docs: https://vaibhav161994.github.io/AgentID/ ·
   Feedback welcome: https://github.com/Vaibhav161994/AgentID/issues

## Pre-launch checklist

- [x] Confirm package ownership and publish `v0.2.0-alpha.1` to PyPI and npm.
- [x] Replace link placeholders with real URLs.
- [x] Record the terminal cast (`agentid-git-agentid-demo.cast`).
- [x] Build the animated web dashboard (`examples/mcp-git-agentid/web_demo.py`)
      and its static replay page.
- [x] Re-read [THREAT_MODEL.md](../../THREAT_MODEL.md) and confirm every claim in
      the drafts is still accurate.
- [ ] Share the spec privately with 10–15 MCP maintainers and AI security
      researchers before posting publicly.
