"""A resumed scan keeps its paused agents, and no pause or revoked grant pays for a summary."""

from __future__ import annotations

import asyncio
import sqlite3
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any
from unittest.mock import patch

import pytest

from strix.core import execution, runner
from strix.core.agents import AgentCoordinator, PauseReason
from strix.core.evidence_ledger import EvidenceLedger
from strix.core.sessions import open_agent_session
from strix.core.web_authorization import WebAuthorizationError
from strix.report.state import ReportState
from tests.test_budget_pause_policy import _all_parked, _Scan, _wait_until
from tests.test_resume_note import _scan_config, _wire_runner


if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable
    from pathlib import Path


_AGENTS = ("root", "child-a", "child-b")
_CALLS_PER_AGENT = 2
_LARGE_SESSION_ITEMS = 12


def _compact_spy(calls: list[tuple[bool, int]]) -> Callable[..., Awaitable[bool]]:
    async def compact(_agent: Any, session: Any, _run_config: Any, *, force: bool) -> bool:
        items = await session.get_items()
        calls.append((force, len(items)))
        return False

    return compact


async def _start_paused(scan: _Scan, *, reasons: tuple[PauseReason, ...]) -> None:
    for reason in reasons:
        await scan.coordinator.pause_budget(reason=reason)
    await scan.start_root(calls=_CALLS_PER_AGENT)
    await scan.start_child("child-a", calls=_CALLS_PER_AGENT)
    await scan.start_child("child-b", calls=_CALLS_PER_AGENT)
    await _wait_until(lambda: _all_parked(scan.coordinator, *_AGENTS))


async def _restore_from_snapshot(scan: _Scan, snapshot: dict[str, Any]) -> _Scan:
    await scan.teardown()
    restored = _Scan(
        scan.tmp_path,
        scan.monkeypatch,
        max_budget_usd=scan.max_budget_usd,
        budget_policy=scan.budget_policy,
        interactive=scan.interactive,
        ledger=scan.ledger,
        compact=scan.compact,
    )
    await restored.coordinator.restore(snapshot)
    await restored.coordinator.reset_budget_stops(budget_stopped=False, reserve_stopped=False)
    await restored.respawn_children()
    return restored


async def _restore_paused(scan: _Scan) -> _Scan:
    snapshot = await scan.coordinator.snapshot()
    return await _restore_from_snapshot(scan, snapshot)


async def _seed_large_session(
    db_path: Path, agent_id: str, *, items: int = _LARGE_SESSION_ITEMS
) -> int:
    session = open_agent_session(agent_id, db_path)
    try:
        await session.add_items(
            [
                {"role": "user", "content": f"finding {index}: " + "detail " * 600}
                for index in range(items)
            ]
        )
        return len(await session.get_items())
    finally:
        session.close()


def _children_have_tasks(scan: _Scan) -> bool:
    return all(
        scan.coordinator.runtimes.get(agent_id) is not None
        and scan.coordinator.runtimes[agent_id].task is not None
        for agent_id in ("child-a", "child-b")
    )


@pytest.mark.asyncio
async def test_resumed_paused_subagents_have_live_tasks_and_stay_parked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    compact_calls: list[tuple[bool, int]] = []
    scan = _Scan(tmp_path, monkeypatch, max_budget_usd=None, compact=_compact_spy(compact_calls))
    with patch("strix.core.hooks.get_global_report_state", return_value=scan.ledger):
        await _start_paused(scan, reasons=("operator",))
        restored = await _restore_paused(scan)
        try:
            await restored.resume_root(start_parked=False)
            await asyncio.sleep(0.05)
            assert _children_have_tasks(restored)
            assert restored.root_task is not None and not restored.root_task.done()
            for agent_id in ("child-a", "child-b"):
                task = restored.coordinator.runtimes[agent_id].task
                assert task is not None and not task.done()
            for agent_id in _AGENTS:
                assert restored.coordinator.statuses[agent_id] == "budget_paused"
            assert scan.ledger.calls == []
            assert compact_calls == []
        finally:
            await restored.teardown()


@pytest.mark.parametrize("reason", ["operator", "test"])
@pytest.mark.asyncio
async def test_releasing_the_pause_lets_resumed_agents_finish(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reason: PauseReason
) -> None:
    scan = _Scan(tmp_path, monkeypatch, max_budget_usd=None)
    with patch("strix.core.hooks.get_global_report_state", return_value=scan.ledger):
        await _start_paused(scan, reasons=(reason,))
        restored = await _restore_paused(scan)
        try:
            await restored.resume_root(start_parked=False)
            await asyncio.sleep(0.05)
            await restored.coordinator.resume_budget(reason=reason)
            await asyncio.wait_for(asyncio.gather(*restored.tasks()), timeout=5.0)
            assert scan.ledger.cost == pytest.approx(_CALLS_PER_AGENT * len(_AGENTS))
            assert all(restored.coordinator.statuses[aid] == "completed" for aid in _AGENTS)
            for agent_id in _AGENTS:
                assert scan.ledger.calls.count(agent_id) == _CALLS_PER_AGENT
        finally:
            await restored.teardown()


@pytest.mark.parametrize("reason", ["operator", "test"])
@pytest.mark.asyncio
async def test_interactive_resume_wakes_paused_agents_without_a_user_message(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reason: PauseReason
) -> None:
    scan = _Scan(tmp_path, monkeypatch, max_budget_usd=None, interactive=True)
    with patch("strix.core.hooks.get_global_report_state", return_value=scan.ledger):
        await _start_paused(scan, reasons=(reason,))
        restored = await _restore_paused(scan)
        try:
            await restored.resume_root(start_parked=False)
            await asyncio.sleep(0.05)
            await restored.coordinator.resume_budget(reason=reason)
            await _wait_until(
                lambda: all(
                    restored.coordinator.statuses.get(agent_id) == "completed"
                    for agent_id in _AGENTS
                )
            )
            assert scan.ledger.cost == pytest.approx(_CALLS_PER_AGENT * len(_AGENTS))
            for agent_id in _AGENTS:
                assert scan.ledger.calls.count(agent_id) == _CALLS_PER_AGENT
            for session in restored.sessions:
                assert await session.get_items() == []
            assert all(count == 0 for count in restored.coordinator.pending_counts.values())
        finally:
            await restored.teardown()


@pytest.mark.asyncio
async def test_releasing_one_of_two_pause_reasons_keeps_every_agent_parked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scan = _Scan(tmp_path, monkeypatch, max_budget_usd=None)
    with patch("strix.core.hooks.get_global_report_state", return_value=scan.ledger):
        await _start_paused(scan, reasons=("operator", "test"))
        restored = await _restore_paused(scan)
        try:
            await restored.resume_root(start_parked=False)
            await asyncio.sleep(0.05)
            woken = await restored.coordinator.resume_budget(reason="operator")
            assert woken == []
            assert restored.coordinator.pause_reasons == {"test"}
            await asyncio.sleep(0.05)
            assert scan.ledger.cost == 0.0
            assert scan.ledger.calls == []
            assert all(restored.coordinator.statuses[aid] == "budget_paused" for aid in _AGENTS)
            assert all(not task.done() for task in restored.tasks())
            await restored.coordinator.resume_budget(reason="test")
            await asyncio.wait_for(asyncio.gather(*restored.tasks()), timeout=5.0)
            assert scan.ledger.cost == pytest.approx(_CALLS_PER_AGENT * len(_AGENTS))
            assert all(restored.coordinator.statuses[aid] == "completed" for aid in _AGENTS)
        finally:
            await restored.teardown()


@pytest.mark.asyncio
async def test_a_paused_cycle_never_summarizes_and_summarizes_once_after_release(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    compact_calls: list[tuple[bool, int]] = []
    scan = _Scan(tmp_path, monkeypatch, max_budget_usd=None, compact=_compact_spy(compact_calls))
    seeded = await _seed_large_session(scan.db_path, "root")
    assert seeded == _LARGE_SESSION_ITEMS
    await scan.coordinator.pause_budget(reason="operator")
    with patch("strix.core.hooks.get_global_report_state", return_value=scan.ledger):
        await scan.start_root(calls=1)
        try:
            await _wait_until(lambda: scan.coordinator.statuses.get("root") == "budget_paused")
            assert compact_calls == []
            await scan.coordinator.resume_budget(reason="operator")
            await asyncio.wait_for(scan.root_task, timeout=5.0)
            assert scan.ledger.calls == ["root"]
            assert compact_calls == [(False, seeded)]
        finally:
            await scan.teardown()


@pytest.mark.asyncio
async def test_a_denied_authorization_pays_for_no_summary_and_keeps_todays_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    compact_calls: list[tuple[bool, int]] = []
    scan = _Scan(tmp_path, monkeypatch, max_budget_usd=None, compact=_compact_spy(compact_calls))
    seeded = await _seed_large_session(scan.db_path, "root")
    assert seeded == _LARGE_SESSION_ITEMS
    ledger = EvidenceLedger(
        tmp_path / "evidence.db",
        scan_id="scan",
        assessment_id="assessment",
        context_sha256="a" * 64,
        owns_agent=lambda agent: agent == "root",
    )

    def authorize() -> None:
        raise WebAuthorizationError("WEB authorization revoked")

    scan.root_ctx["authorize_assessment"] = authorize
    scan.root_ctx["identity_executor"] = SimpleNamespace(ledger=ledger)
    try:
        with patch("strix.core.hooks.get_global_report_state", return_value=scan.ledger):
            await scan.start_root(calls=2)
            with pytest.raises(WebAuthorizationError, match="WEB authorization revoked"):
                await asyncio.wait_for(scan.root_task, timeout=5.0)
            assert scan.coordinator.statuses["root"] == "crashed"
            assert scan.coordinator.errors["root"] == "WEB authorization revoked"
            assert ledger.summary()["authorization_denials"] == 1
            with sqlite3.connect(tmp_path / "evidence.db") as db:
                denials = db.execute("SELECT agent_ref, reason FROM execution_denials").fetchall()
            assert denials == [("root", "authorization_rejected")]
            assert compact_calls == []
    finally:
        await scan.teardown()
        ledger.close()


@pytest.mark.asyncio
async def test_terminal_subagents_are_not_recreated_on_a_headless_restart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scan = _Scan(tmp_path, monkeypatch, max_budget_usd=None)
    coordinator = scan.coordinator
    await coordinator.register("root", "strix", parent_id=None)
    statuses = {
        "child-running": "running",
        "child-waiting": "waiting",
        "child-completed": "completed",
        "child-stopped": "stopped",
        "child-crashed": "crashed",
        "child-failed": "failed",
    }
    for agent_id in statuses:
        await coordinator.register(agent_id, agent_id, parent_id="root")
    await coordinator.pause_budget(reason="operator")
    for agent_id, status in statuses.items():
        await coordinator.set_status(agent_id, status)
    with patch("strix.core.hooks.get_global_report_state", return_value=scan.ledger):
        restored = await _restore_paused(scan)
        try:
            await asyncio.sleep(0.05)
            respawned = {
                agent_id
                for agent_id, runtime in restored.coordinator.runtimes.items()
                if runtime.task is not None
            }
            assert respawned == {"child-running", "child-waiting"}
            for agent_id in (
                "child-completed",
                "child-stopped",
                "child-crashed",
                "child-failed",
            ):
                assert restored.coordinator.statuses[agent_id] == statuses[agent_id]
            assert scan.ledger.calls == []
        finally:
            await restored.teardown()


@pytest.mark.asyncio
async def test_resuming_immediately_after_respawn_loses_no_agent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scan = _Scan(tmp_path, monkeypatch, max_budget_usd=None)
    with patch("strix.core.hooks.get_global_report_state", return_value=scan.ledger):
        await _start_paused(scan, reasons=("operator",))
        snapshot = await scan.coordinator.snapshot()
        restored = await _restore_from_snapshot(scan, snapshot)
        try:
            await restored.coordinator.resume_budget(reason="operator")
            await restored.resume_root(start_parked=False)
            await asyncio.wait_for(asyncio.gather(*restored.tasks()), timeout=5.0)
            assert scan.ledger.cost == pytest.approx(_CALLS_PER_AGENT * len(_AGENTS))
            assert all(restored.coordinator.statuses[aid] == "completed" for aid in _AGENTS)
        finally:
            await restored.teardown()


@pytest.mark.asyncio
async def test_resumed_interactive_scan_unparks_paused_agents_and_keeps_completed_parked(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)
    state = ReportState(run_name="scan-test")
    state.set_scan_config(_scan_config())
    _wire_runner(monkeypatch, tmp_path, state)

    async def _paused_run(**kwargs: Any) -> None:
        coordinator: AgentCoordinator = kwargs["coordinator"]
        root_id = kwargs["agent_id"]
        await kwargs["session"].get_items()
        await coordinator.register("child-paused", "recon", parent_id=root_id)
        await coordinator.register("child-done", "recon", parent_id=root_id)
        await coordinator.pause_budget(reason="operator")
        await coordinator.park_for_budget(root_id)
        await coordinator.park_for_budget("child-paused")
        await coordinator.set_status("child-done", "completed")

    monkeypatch.setattr(runner, "run_agent_loop", _paused_run)
    await runner.run_strix_scan(scan_config=_scan_config(), scan_id="scan-test", image="img")

    seen: dict[str, bool] = {}

    async def _child_starts(**kwargs: Any) -> None:
        seen[kwargs["agent_id"]] = kwargs["start_parked"]

    async def _root_starts(**kwargs: Any) -> None:
        seen["root"] = kwargs["start_parked"]
        while len(seen) < 3:
            await asyncio.sleep(0.001)

    monkeypatch.setattr(execution, "run_agent_loop", _child_starts)
    monkeypatch.setattr(runner, "run_agent_loop", _root_starts)
    state.set_scan_config(_scan_config())
    await runner.run_strix_scan(
        scan_config=_scan_config(),
        scan_id="scan-test",
        image="img",
        coordinator=AgentCoordinator(),
        interactive=True,
        budget_policy="stop",
    )

    assert seen == {"root": False, "child-paused": False, "child-done": True}
