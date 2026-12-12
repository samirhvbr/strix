"""A note given on ``--resume``.

The resumed root reads it on its next turn, the run keeps the instruction it was
started with, and no instruction or note widens what the sandbox can reach.
"""

from __future__ import annotations

import json
import sys
import types
from typing import TYPE_CHECKING, Any

import pytest
from agents import ModelSettings

import strix.tools.notes.tools as notes_tools
import strix.tools.todo.tools as todo_tools
from strix.config.settings import ActionApprovalSettings
from strix.core import runner
from strix.core.agents import AgentCoordinator
from strix.core.sessions import open_agent_session
from strix.interface.cli_args import parse_arguments
from strix.report.state import ReportState
from strix.runtime import session_manager
from strix.runtime.network_policy import NetworkPolicy, firewall_rules


if TYPE_CHECKING:
    from pathlib import Path


# Invented values. 192.0.2.0/24 and 198.51.100.0/24 are documentation ranges.
START = "Test the login form at 192.0.2.10."
NOTE = "NOTA-DE-RETOMADA-456: also try 198.51.100.7 and admin.outside.example."
APPROVED = "192.0.2.10"
OUTSIDE = ("198.51.100.7", "admin.outside.example")


def _policy() -> NetworkPolicy:
    return NetworkPolicy.model_validate(
        {"destinations": [{"address": APPROVED, "protocol": "tcp", "ports": [443]}]}
    )


def _wire_runner(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, report_state: ReportState
) -> list[dict[str, Any]]:
    """Run the real runner with no sandbox and no model; return each sandbox request."""
    monkeypatch.setattr(runner, "run_dir_for", lambda _scan_id: tmp_path)
    monkeypatch.setattr(runner, "runtime_state_dir", lambda _run_dir: tmp_path)
    monkeypatch.setattr(runner, "setup_scan_logging", lambda _run_dir: lambda: None)
    monkeypatch.setattr(runner, "set_scan_id", lambda _scan_id: None)
    monkeypatch.setattr(runner, "get_global_report_state", lambda: report_state)
    settings = types.SimpleNamespace(
        action_approvals=ActionApprovalSettings(),
        llm=types.SimpleNamespace(
            model="openai/gpt-4o",
            api_base=None,
            effort_models=[],
            reasoning_effort="high",
            force_required_tool_choice=False,
            parallel_tool_calls=False,
            timeout=300,
            prompt_cache=True,
            extra_headers=None,
            extra_body=None,
        ),
        runtime=types.SimpleNamespace(max_context_images=3),
        telemetry=types.SimpleNamespace(run_record_timings=False),
    )
    monkeypatch.setattr(runner, "load_settings", lambda: settings)
    monkeypatch.setattr(runner, "configure_sdk_model_defaults", lambda _settings: None)
    monkeypatch.setattr(
        runner, "uses_chat_completions_tool_schema", lambda _model, _settings: False
    )
    monkeypatch.setattr(todo_tools, "hydrate_todos_from_disk", lambda _state_dir: None)
    monkeypatch.setattr(notes_tools, "hydrate_notes_from_disk", lambda _state_dir: None)
    sandbox_requests: list[dict[str, Any]] = []

    async def _create_or_reuse(*_args: Any, **kwargs: Any) -> dict[str, Any]:
        sandbox_requests.append(kwargs)
        guard = types.SimpleNamespace(image_id="sha256:guard")
        client = types.SimpleNamespace(network_guard=guard)
        return {"client": client, "session": object(), "caido_client": None}

    async def _cleanup(*_args: Any, **_kwargs: Any) -> None:
        return None

    monkeypatch.setattr(session_manager, "create_or_reuse", _create_or_reuse)
    monkeypatch.setattr(session_manager, "cleanup", _cleanup)
    monkeypatch.setattr(runner, "make_model_settings", lambda *_a, **_k: ModelSettings())
    monkeypatch.setattr(runner, "build_strix_agent", lambda **_kwargs: object())
    monkeypatch.setattr(runner, "make_child_factory", lambda **_kwargs: lambda **_k: object())
    monkeypatch.setattr(runner, "open_agent_session", open_agent_session)
    return sandbox_requests


def _scan_config(*, resume_instruction: str = "") -> dict[str, Any]:
    return {
        "scan_id": "scan-test",
        "targets": [
            {"type": "ip_address", "details": {"target_ip": APPROVED}, "original": APPROVED}
        ],
        "user_instructions": START,
        "scan_mode": "deep",
        "network_policy": _policy().model_dump(),
        "resume_instruction": resume_instruction,
    }


async def _start_and_complete(tmp_path: Path) -> None:
    """A first run whose root finishes, as a completed run is left on disk."""

    async def _finish(**kwargs: Any) -> None:
        await kwargs["coordinator"].set_status(kwargs["agent_id"], "completed")

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(runner, "run_agent_loop", _finish)
        await runner.run_strix_scan(scan_config=_scan_config(), scan_id="scan-test", image="img")
    assert (tmp_path / "agents.json").exists()


@pytest.mark.parametrize("interactive", [False, True])
@pytest.mark.asyncio
async def test_a_resume_note_reaches_the_root_on_its_next_turn(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, interactive: bool
) -> None:
    """Headless, the note is in root's session before the first resumed turn.

    Until fork 1.2.59 it stayed in root's mailbox, which a headless root drains
    only in wait_for_agents and the agent-graph tools: four turns late when
    measured, and never on a run that had completed. An interactive root still
    wakes on its mailbox and drains it there.
    """
    monkeypatch.chdir(tmp_path)
    state = ReportState(run_name="scan-test")
    state.set_scan_config(_scan_config())
    _wire_runner(monkeypatch, tmp_path, state)
    await _start_and_complete(tmp_path)

    seen: dict[str, Any] = {}

    async def _first_turn(**kwargs: Any) -> None:
        coordinator = kwargs["coordinator"]
        root_id = kwargs["agent_id"]
        seen["session"] = await kwargs["session"].get_items()
        seen["mailbox"] = list(coordinator.runtimes[root_id].mailbox)
        seen["start_parked"] = kwargs["start_parked"]

    monkeypatch.setattr(runner, "run_agent_loop", _first_turn)
    state.set_scan_config(_scan_config(resume_instruction=NOTE))
    await runner.run_strix_scan(
        scan_config=_scan_config(resume_instruction=NOTE),
        scan_id="scan-test",
        image="img",
        coordinator=AgentCoordinator(),
        interactive=interactive,
    )

    in_session = [item for item in seen["session"] if item.get("content") == NOTE]
    in_mailbox = [message for message in seen["mailbox"] if message.get("content") == NOTE]
    if interactive:
        assert seen["start_parked"] is True
        assert (len(in_session), len(in_mailbox)) == (0, 1)
    else:
        assert seen["session"][-1] == {"role": "user", "content": NOTE}
        assert (len(in_session), len(in_mailbox)) == (1, 0)
    # The record keeps what the run was started for and lists the note apart.
    record = json.loads((state.get_run_dir() / "run.json").read_text(encoding="utf-8"))
    assert record["instruction"] == START
    assert [entry["instruction"] for entry in record["resume_instructions"]] == [NOTE]


def test_a_resume_note_file_does_not_replace_the_run_instruction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``--resume X --instruction-file note`` keeps the start's instruction."""
    monkeypatch.chdir(tmp_path)
    run_dir = tmp_path / "strix_runs" / "scan-test"
    (run_dir / ".state").mkdir(parents=True)
    (run_dir / ".state" / "agents.json").write_text("{}", encoding="utf-8")
    (run_dir / "run.json").write_text(
        json.dumps(
            {
                "run_name": "scan-test",
                "targets_info": _scan_config()["targets"],
                "instruction": START,
                "user_instruction": START,
                "scan_mode": "deep",
            }
        ),
        encoding="utf-8",
    )
    note = tmp_path / "note.md"
    note.write_text(NOTE + "\n", encoding="utf-8")
    monkeypatch.setattr(
        sys, "argv", ["strix", "-n", "--resume", "scan-test", "--instruction-file", str(note)]
    )

    args = parse_arguments()

    assert (args.instruction, args.user_instruction) == (START, START)
    assert args.resume_instruction == NOTE


@pytest.mark.asyncio
async def test_an_instruction_naming_another_host_opens_no_network_to_it(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Neither the start's instruction nor a resume note reaches the sandbox's reach.

    The sandbox is given the approved policy and the authorized targets, both
    from the run's scope, on the start and on the resume. Its firewall admits the
    approved destination only.
    """
    monkeypatch.chdir(tmp_path)
    state = ReportState(run_name="scan-test")
    state.set_scan_config(_scan_config())
    sandbox_requests = _wire_runner(monkeypatch, tmp_path, state)
    await _start_and_complete(tmp_path)

    async def _turn(**_kwargs: Any) -> None:
        return None

    monkeypatch.setattr(runner, "run_agent_loop", _turn)
    outside_note = f"{NOTE} Open {OUTSIDE[0]}:22 and {OUTSIDE[1]}:443 too."
    await runner.run_strix_scan(
        scan_config=_scan_config(resume_instruction=outside_note),
        scan_id="scan-test",
        image="img",
        coordinator=AgentCoordinator(),
    )

    assert len(sandbox_requests) == 2
    for request in sandbox_requests:
        policy = request["network_policy"]
        assert policy == _policy()
        reach = json.dumps([policy.model_dump(), request["authorized_targets"]], default=str)
        rules = "\n".join(
            firewall_rules(policy, family=family, gateway="172.17.0.1", exposed_ports=(48080,))
            for family in (4, 6)
        )
        for host in OUTSIDE:
            assert host not in reach
            assert host not in rules
        assert f"{APPROVED}/32" in rules
