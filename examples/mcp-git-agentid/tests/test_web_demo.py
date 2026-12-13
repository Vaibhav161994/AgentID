"""Replay-page tests: parse a recorded transcript and build the static page."""

from __future__ import annotations

import json
import re
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from demo import CAPABILITY
from web_demo import _parse_sse, _replay_frames, build_replay

TRANSCRIPT = Path(__file__).resolve().parent / "data" / "transcript.sse"


@pytest.fixture(scope="module")
def frames():
    return _parse_sse(TRANSCRIPT.read_text(encoding="utf-8"))


def test_transcript_has_the_full_scenario_sequence(frames):
    names = [f["event"] for f in frames]
    assert names[0] == "start"
    assert names[-1] == "done"
    assert names.count("step_start") == 4
    assert names.count("lane") == 8
    assert names.count("revoked") == 1


def test_every_step_emits_its_own_done_frame(frames):
    """Each step settles on its own ``done`` so the UI never has to guess."""
    dones = [f["data"] for f in frames if f["event"] == "done"]
    assert [d["index"] for d in dones] == [0, 1, 2, 3]
    assert [d["last"] for d in dones] == [False, False, False, True]


def test_done_frames_follow_their_own_step(frames):
    """A ``done`` must appear after its step's lanes and before the next step."""
    current = None
    seen: dict[int, bool] = {}
    for frame in frames:
        if frame["event"] == "step_start":
            current = frame["data"]["index"]
        elif frame["event"] == "lane":
            assert not seen.get(current), f"lane after done for step {current}"
        elif frame["event"] == "done":
            assert frame["data"]["index"] == current
            seen[current] = True
    assert seen == {0: True, 1: True, 2: True, 3: True}


def test_every_scenario_has_both_lanes(frames):
    lanes = [(f["data"]["index"], f["data"]["lane"]) for f in frames if f["event"] == "lane"]
    assert sorted(lanes) == sorted((i, lane) for i in range(4) for lane in ("without", "with"))


def test_right_lane_denials_carry_the_expected_codes(frames):
    codes = {
        f["data"]["index"]: f["data"].get("code")
        for f in frames
        if f["event"] == "lane" and f["data"]["lane"] == "with"
    }
    assert codes == {
        0: "AGENTID_CAVEAT_UNSATISFIED",
        1: "AGENTID_VERIFIED",
        2: "AGENTID_REPLAY_DETECTED",
        3: "AGENTID_REVOKED",
    }


def test_blocked_calls_never_reach_the_server(frames):
    for frame in frames:
        if frame["event"] != "lane":
            continue
        data = frame["data"]
        if data["status"] == "blocked":
            assert data["reached_server"] is False
        if data["lane"] == "without":
            assert data["reached_server"] is True


def test_replay_frames_are_ordered_and_paced(frames):
    replay = _replay_frames(frames)
    assert [f["event"] for f in replay] == [f["event"] for f in frames]
    assert replay[0]["delay_ms"] == 0
    assert all(f["delay_ms"] > 0 for f in replay[1:])


def test_build_replay_embeds_the_transcript(tmp_path):
    out = build_replay(TRANSCRIPT.read_text(encoding="utf-8"), tmp_path / "replay.html")
    html = out.read_text(encoding="utf-8")

    match = re.search(r"window\.AGENTID_REPLAY = (\[.*?\]);", html, re.S)
    assert match, "replay payload not embedded"

    embedded = json.loads(match.group(1))
    assert [f["event"] for f in embedded] == [f["event"] for f in _parse_sse(TRANSCRIPT.read_text(encoding="utf-8"))]
    assert "Static replay of a real run" in html
    assert "EventSource" in html


def test_replay_payload_is_defined_before_the_ui_script_runs(tmp_path):
    """The UI reads ``window.AGENTID_REPLAY`` at load, so it must come first."""
    out = build_replay(TRANSCRIPT.read_text(encoding="utf-8"), tmp_path / "replay.html")
    html = out.read_text(encoding="utf-8")
    assert html.index("window.AGENTID_REPLAY =") < html.index("if (window.AGENTID_REPLAY)")


# ---- live endpoints -------------------------------------------------------


def _git_server_available() -> bool:
    """Whether the reference git MCP server can actually be launched here.

    The live tests drive a real ``mcp-server-git`` subprocess, so they only
    mean something where that server is installed. CI installs the example
    without it, so skip rather than fail there.
    """
    import shutil
    import subprocess

    from demo import server_parameters

    params = server_parameters()
    command = shutil.which(params.command) or params.command
    try:
        probe = subprocess.run(
            [command, *params.args, "--help"],
            capture_output=True,
            timeout=60,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return probe.returncode == 0


requires_git_server = pytest.mark.skipif(
    not _git_server_available(),
    reason="mcp-server-git is not installed; live endpoint tests need it",
)


@pytest.fixture(scope="module")
def server():
    """A real server on an ephemeral port, torn down after the module."""
    from http.server import ThreadingHTTPServer

    import web_demo

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), web_demo.Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{httpd.server_address[1]}"
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


def _get(url: str) -> str:
    with urllib.request.urlopen(url, timeout=60) as response:
        return response.read().decode("utf-8")


def test_start_returns_a_session_and_the_scenarios(server):
    payload = json.loads(_get(f"{server}/api/start"))
    assert payload["session_id"]
    assert [s["id"] for s in payload["scenarios"]] == [
        "out-of-scope",
        "scoped-diff",
        "replay",
        "revoked",
    ]
    assert payload["credentials"]["leaf"]["cap"] == [CAPABILITY]


def test_step_rejects_an_out_of_range_index(server):
    session_id = json.loads(_get(f"{server}/api/start"))["session_id"]
    for bad in (-1, 4):
        with pytest.raises(urllib.error.HTTPError) as excinfo:
            _get(f"{server}/api/step?session={session_id}&index={bad}")
        assert excinfo.value.code == 400


def test_step_rejects_a_non_integer_index(server):
    session_id = json.loads(_get(f"{server}/api/start"))["session_id"]
    with pytest.raises(urllib.error.HTTPError) as excinfo:
        _get(f"{server}/api/step?session={session_id}&index=abc")
    assert excinfo.value.code == 400


@requires_git_server
def test_steps_share_one_session_so_replay_and_revocation_are_detected(server):
    """The whole point of session state: step 3 sees the nonce step 2 spent."""
    session_id = json.loads(_get(f"{server}/api/start"))["session_id"]
    codes = []
    for index in range(4):
        frames = _parse_sse(_get(f"{server}/api/step?session={session_id}&index={index}"))
        codes.append(
            next(
                f["data"]["code"]
                for f in frames
                if f["event"] == "lane" and f["data"]["lane"] == "with"
            )
        )
    assert codes == [
        "AGENTID_CAVEAT_UNSATISFIED",
        "AGENTID_VERIFIED",
        "AGENTID_REPLAY_DETECTED",
        "AGENTID_REVOKED",
    ]


@requires_git_server
def test_each_step_ends_with_its_own_done_frame(server):
    session_id = json.loads(_get(f"{server}/api/start"))["session_id"]
    for index in range(4):
        frames = _parse_sse(_get(f"{server}/api/step?session={session_id}&index={index}"))
        dones = [f["data"] for f in frames if f["event"] == "done"]
        assert len(dones) == 1, f"step {index} emitted {len(dones)} done frames"
        assert dones[0]["index"] == index
        assert dones[0]["last"] is (index == 3)
