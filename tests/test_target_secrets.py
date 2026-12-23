"""Target secrets: a test account's login and password for one run, never in clear on disk.

Every value here is invented. Nothing talks to a model, a target or a Docker daemon: the runner
runs for real with its sandbox and agent loop replaced, and the stand-in loop writes through
the real stores (session, coordinator snapshot, notes, findings, final report, logs) exactly
what a leaking tool or model would hand them.
"""

from __future__ import annotations

import base64
import importlib
import json
import logging
import os
import sys
import types
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from urllib.parse import quote

import pytest
from agents import FunctionTool, ModelSettings, RunConfig
from agents.run_config import CallModelData, ModelInputData
from agents.sandbox.capabilities.tools.shell_tool import ExecCommandTool, WriteStdinTool
from agents.sandbox.session.pty_types import truncate_text_by_tokens
from pydantic import BaseModel
from pypdf import PdfReader

import strix.tools.coverage.tools as coverage_tools
import strix.tools.notes.tools as notes_tools
import strix.tools.test_objects.tools as test_objects_tools
import strix.tools.threat_model.tools as threat_model_tools
from strix.agents import factory
from strix.config import loader, target_secrets
from strix.config.settings import ActionApprovalSettings, Settings
from strix.core import execution, runner
from strix.core.action_approvals import ActionApprovalGuard
from strix.core.activity import read_activity
from strix.core.agents import AgentCoordinator
from strix.core.report_export import export_report
from strix.core.sessions import open_agent_session, replace_session_items
from strix.core.test_catalog import TestCatalog
from strix.interface.cli_args import parse_arguments
from strix.interface.pdf_export import run_pdf_export
from strix.report.state import ReportState
from strix.runtime import session_manager
from strix.runtime.network_policy import NetworkPolicy
from strix.telemetry import posthog, scarf
from strix.tools.proxy import tools as proxy_tools
from tests.test_ephemeral_credentials import start


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


cli_main: Any = importlib.import_module("strix.interface.main")

LOGIN = "qa.tester@example.test"
PASSWORD = "MARCADOR-SEGREDO-789!&/x"  # noqa: S105 - invented
SECRETS = {"login": LOGIN, "password": PASSWORD}
BASIC = base64.b64encode(f"{LOGIN}:{PASSWORD}".encode()).decode()
# What a leak looks like on disk: the value, its URL-encoded form, an HTTP Basic credential.
NEEDLES = (PASSWORD.lower(), LOGIN.lower(), quote(PASSWORD, safe="").lower(), BASIC.lower())
APPROVED = "192.0.2.10"


@pytest.fixture(autouse=True)
def _no_secrets_before_or_after() -> Iterator[None]:
    target_secrets.discard()
    yield
    target_secrets.discard()
    os.environ.pop(target_secrets.ENV_NAME, None)


def leaks(data: bytes | str) -> list[str]:
    text = data.decode("utf-8", "replace") if isinstance(data, bytes) else data
    lowered = text.lower()
    return [needle for needle in NEEDLES if needle in lowered]


# --- Input ----------------------------------------------------------------------------------


def test_the_variable_is_not_an_alias_of_any_setting() -> None:
    # persist_current copies every aliased variable into ~/.strix/cli-config.json.
    aliases: set[str] = set()
    for section in Settings.model_fields.values():
        model = section.annotation
        if isinstance(model, type) and issubclass(model, BaseModel):
            for finfo in model.model_fields.values():
                aliases.update(alias.upper() for alias in loader._aliases_for(finfo))
    assert aliases
    assert target_secrets.ENV_NAME.upper() not in aliases


def test_main_takes_the_secrets_out_of_the_environment_before_anything_else(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    seen: dict[str, Any] = {}

    def logging_starts() -> None:
        seen["in_environment"] = target_secrets.ENV_NAME in os.environ
        seen["names"] = target_secrets.names()
        sys.stdout.write(f"console line with {PASSWORD}\n")
        raise SystemExit(0)

    monkeypatch.setattr(cli_main, "setup_console_logging", logging_starts)
    monkeypatch.setattr(sys, "stdout", sys.stdout)
    monkeypatch.setattr(sys, "stderr", sys.stderr)
    monkeypatch.setenv(target_secrets.ENV_NAME, json.dumps(SECRETS))
    with pytest.raises(SystemExit):
        cli_main.main()
    assert seen == {"in_environment": False, "names": ("login", "password")}
    printed = capsys.readouterr().out
    assert "[secret:password]" in printed
    assert not leaks(printed)


@pytest.mark.parametrize(
    "raw",
    [
        "not json",
        "[]",
        "{}",
        json.dumps({"login": "abc"}),
        json.dumps({"Login": LOGIN}),
        json.dumps({"password": "it's-a-pass"}),
        json.dumps({"password": "pa$$word"}),
        json.dumps({"password": " padded "}),
        json.dumps({"password": "tab\tinside"}),
        json.dumps({"password": "ãcentuado"}),
        json.dumps({"password": 12345678}),
        # Ordinary text holds these too, so hiding them would hide that text with them.
        json.dumps({"login": "admin"}),
        json.dumps({"password": "Password"}),
        json.dumps({"password": "1234567"}),
        json.dumps({f"s{i}": "abcdefgh" for i in range(5)}),
        '{"password": "abcdefgh", "password": "ijklmnop"}',
    ],
)
def test_a_malformed_value_refuses_the_run_and_is_never_kept(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], raw: str
) -> None:
    monkeypatch.setenv(target_secrets.ENV_NAME, raw)
    target_secrets.take_target_secrets()
    assert target_secrets.ENV_NAME not in os.environ
    assert target_secrets.names() == ()
    monkeypatch.setattr(sys, "argv", ["strix", "-n", "-t", f"http://{APPROVED}"])
    with pytest.raises(SystemExit) as stopped:
        parse_arguments()
    assert stopped.value.code == 2
    assert target_secrets.ENV_NAME in capsys.readouterr().err


def test_a_value_the_target_itself_contains_refuses_the_run(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(target_secrets.ENV_NAME, json.dumps({"login": "cliente"}))
    target_secrets.take_target_secrets()
    monkeypatch.setattr(sys, "argv", ["strix", "-n", "-t", "https://portal.Cliente.example"])
    with pytest.raises(SystemExit) as stopped:
        parse_arguments()
    assert stopped.value.code == 2
    assert "'login'" in capsys.readouterr().err


def test_inspection_says_the_engine_supports_the_channel(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    start(tmp_path, monkeypatch, None, None, "--inspect-web-authorization")
    with pytest.raises(SystemExit):
        parse_arguments()
    capability = json.loads(capsys.readouterr().out)["target_secrets"]
    assert capability["supported"] is True
    assert capability["variable"] == target_secrets.ENV_NAME
    assert capability["max_secrets"] == target_secrets.MAX_SECRETS


# --- Masking and markers -------------------------------------------------------------------


@pytest.mark.parametrize(
    "leaked",
    [
        f"plain {PASSWORD} and {LOGIN}",
        PASSWORD.upper(),
        quote(PASSWORD, safe=""),
        quote(quote(PASSWORD, safe=""), safe=""),
        json.dumps(json.dumps({"p": PASSWORD})),
        PASSWORD.replace("/", "\\/").replace("&", "\\u0026"),
        json.dumps(PASSWORD.replace("/", "\\/").replace("&", "\\u0026")),
        PASSWORD.replace("&", "&amp;").replace("!", "&#33;"),
        f"Authorization: Basic {BASIC}",
        base64.urlsafe_b64encode(PASSWORD.encode()).decode().rstrip("="),
    ],
)
def test_every_listed_form_of_a_value_is_masked(leaked: str) -> None:
    target_secrets.hold(SECRETS)
    masked = target_secrets.mask_text(leaked)
    assert "[secret:" in masked
    assert PASSWORD.lower() not in masked.lower()
    assert "segredo-789" not in masked.lower()


def _tool(name: str, calls: list[str], answer: Any = None) -> FunctionTool:
    async def invoke(_ctx: Any, raw_input: str) -> Any:
        calls.append(raw_input)
        if isinstance(answer, Exception):
            raise answer
        return answer if answer is not None else f"ran with {raw_input}"

    return FunctionTool(name=name, description="", params_json_schema={}, on_invoke_tool=invoke)


@pytest.mark.asyncio
async def test_only_sandbox_tools_get_the_values_and_every_result_comes_back_masked() -> None:
    target_secrets.hold(SECRETS)
    arguments = json.dumps(
        {"cmd": "curl -u '{{secret:login}}:{{secret:password}}' -d 'p={{secret:password|url}}'"}
    )

    shell_calls: list[str] = []
    shell = factory._with_target_secrets(_tool("exec_command", shell_calls))
    seen_by_model = await shell.on_invoke_tool(None, arguments)  # type: ignore[arg-type]
    assert json.loads(shell_calls[0])["cmd"] == (
        f"curl -u '{LOGIN}:{PASSWORD}' -d 'p={quote(PASSWORD, safe='')}'"
    )
    assert not leaks(seen_by_model)
    assert "[secret:login]:[secret:password]" in seen_by_model

    note_calls: list[str] = []
    note = factory._with_target_secrets(_tool("web_search", note_calls))
    typed = {"query": f"{{{{secret:password}}}} or {PASSWORD}", "details": {LOGIN: {"id": 7}}}
    await note.on_invoke_tool(None, json.dumps(typed))  # type: ignore[arg-type]
    # Outside the sandbox tools a marker stays a marker and a typed value never gets through,
    # not even as the name a model gives to a field.
    assert json.loads(note_calls[0]) == {
        "query": "{{secret:password}} or [secret:password]",
        "details": {"[secret:login]": {"id": 7}},
    }

    unheld_calls: list[str] = []
    unheld = factory._with_target_secrets(_tool("repeat_request", unheld_calls))
    refused = await unheld.on_invoke_tool(None, '{"body": "otp={{secret:otp}}"}')  # type: ignore[arg-type]
    assert unheld_calls == []
    assert "not run" in refused
    assert "{{secret:otp}}" in refused


@pytest.mark.asyncio
async def test_an_error_that_quotes_a_value_reaches_the_model_masked() -> None:
    target_secrets.hold(SECRETS)
    failing = factory._with_target_secrets(
        _tool("exec_command", [], RuntimeError(f"login failed for {LOGIN} with {PASSWORD}"))
    )
    with pytest.raises(RuntimeError) as raised:
        await failing.on_invoke_tool(None, '{"cmd": "true"}')  # type: ignore[arg-type]
    assert not leaks(str(raised.value))


@pytest.mark.asyncio
async def test_a_model_call_never_carries_a_value() -> None:
    target_secrets.hold(SECRETS)
    config = execution._with_secret_mask(RunConfig())
    assert config.call_model_input_filter is not None
    sent = await config.call_model_input_filter(
        CallModelData(
            model_data=ModelInputData(
                input=[{"role": "user", "content": f"the password is {PASSWORD}"}],
                instructions=f"log in as {LOGIN}",
            ),
            agent=None,  # type: ignore[arg-type]
            context=None,
        )
    )
    assert not leaks(json.dumps([sent.input, sent.instructions]))


# --- Structure stays ------------------------------------------------------------------------

# Words that field names, roles and the engine's own answers are made of. ``parse`` refuses them;
# held anyway, they show that a mask leaves the structure alone whatever the value is.
WORDS = {"login": "user", "password": "agent"}


@pytest.mark.asyncio
async def test_a_mask_never_changes_what_a_provider_or_a_reader_looks_up(tmp_path: Path) -> None:
    target_secrets.hold(WORDS)
    sealed = "gAAAAuserAGENTuser"
    image = "data:image/png;base64,iVBORuserAGENT0KGgo="
    items: list[Any] = [
        {"role": "user", "content": "the user is user"},
        {"type": "reasoning", "id": "rs_user", "summary": [], "encrypted_content": sealed},
        {
            "type": "function_call",
            "call_id": "call_agent",
            "name": "create_agent",
            "arguments": json.dumps({"user_id": "user", "agents": [1, 2]}),
        },
        {
            "type": "function_call_output",
            "call_id": "call_agent",
            "output": [{"type": "input_image", "image_url": image}],
        },
    ]
    session = open_agent_session("root", tmp_path / "agents.db")
    await session.add_items(items)
    stored: list[Any] = await session.get_items()
    config = execution._with_secret_mask(RunConfig())
    assert config.call_model_input_filter is not None
    sent = await config.call_model_input_filter(
        CallModelData(
            model_data=ModelInputData(input=items, instructions=None),
            agent=None,  # type: ignore[arg-type]
            context=None,
        )
    )
    session.close()
    assert stored == sent.input
    message, reasoning, call, output = stored
    assert message == {"role": "user", "content": "the [secret:login] is [secret:login]"}
    assert reasoning == items[1]
    assert (call["type"], call["call_id"], call["name"]) == (
        "function_call",
        "call_agent",
        "create_agent",
    )
    assert json.loads(call["arguments"]) == {"user_id": "[secret:login]", "agents": [1, 2]}
    assert output == items[3]

    # A state file is read back by its field names on a resume.
    catalog = TestCatalog()
    catalog.set_snapshot_path(tmp_path / "test_catalog.json")
    catalog.register(agent_id="a1", name="probe the user form")
    reloaded = TestCatalog()
    reloaded.set_snapshot_path(tmp_path / "test_catalog.json")
    reloaded.load()
    unit = reloaded.get("a1")
    assert unit is not None
    assert unit.name == "probe the [secret:login] form"

    # The engine reads its own lifecycle answers, and a masked one would never end the agent.
    done = {"success": True, "agent_completed": True, "note": "user done"}
    finish = factory._with_target_secrets(_tool("agent_finish", [], json.dumps(done)))
    answer = await finish.on_invoke_tool(None, "{}")  # type: ignore[arg-type]
    assert json.loads(answer) == {**done, "note": "[secret:login] done"}
    assert factory._lifecycle_tool_completed("agent_finish", answer)


@pytest.mark.asyncio
async def test_a_rewritten_session_is_masked_too(tmp_path: Path) -> None:
    # Compaction and crash recovery replace the stored items without going through add_items.
    target_secrets.hold(SECRETS)
    session = open_agent_session("root", tmp_path / "agents.db")
    await session.add_items([{"role": "user", "content": "start"}])
    summary = {"role": "user", "content": f"logged in with {PASSWORD}"}
    assert await replace_session_items(session, [summary])
    assert not leaks(json.dumps(await session.get_items()))
    session.close()


@pytest.mark.asyncio
async def test_the_approval_judge_and_its_record_never_get_a_value() -> None:
    target_secrets.hold(SECRETS)
    events: list[dict[str, Any]] = []
    guard = ActionApprovalGuard(
        ActionApprovalSettings(enabled=True, mode="auto"), event_sink=events.append
    )
    judged: list[dict[str, Any]] = []

    async def evaluate(state: dict[str, Any]) -> tuple[bool, str, str | None]:
        judged.append(state)
        return True, "changes_target", "It changes the target."

    guard.judge = types.SimpleNamespace(evaluate=evaluate)  # type: ignore[assignment]
    # The proxy tool asks about the request it built, with the values already in it.
    arguments = {"method": "POST", "url": f"http://{APPROVED}/?u={LOGIN}", "body": PASSWORD}
    blocked = await guard.check({"agent_id": "a1"}, "repeat_request", arguments)
    assert blocked is not None
    assert judged
    assert events
    assert not leaks(json.dumps([judged, events, blocked], default=str))


# --- Cuts -----------------------------------------------------------------------------------


class _Pty:
    """A sandbox session whose processes print what they are told, cut by the SDK's own code."""

    def __init__(self, *chunks: tuple[str, bool]) -> None:
        self._chunks = list(chunks)

    def supports_pty(self) -> bool:
        return True

    def _next(self, limit: int | None) -> Any:
        text, running = self._chunks.pop(0)
        output, original = truncate_text_by_tokens(text, limit)
        return types.SimpleNamespace(
            output=output.encode(),
            exit_code=None if running else 0,
            process_id=7 if running else None,
            original_token_count=original,
        )

    async def pty_exec_start(self, _command: str, **kwargs: Any) -> Any:
        return self._next(kwargs["max_output_tokens"])

    async def pty_write_stdin(self, **kwargs: Any) -> Any:
        return self._next(kwargs["max_output_tokens"])


def _shell(session: _Pty, *, chat_completions: bool) -> Any:
    toolset = types.SimpleNamespace(
        run=ExecCommandTool(session=session),  # type: ignore[arg-type]
        poll=WriteStdinTool(session=session),  # type: ignore[arg-type]
    )
    factory._configure_shell_tools(toolset, chat_completions=chat_completions)
    return toolset


@pytest.mark.parametrize("chat_completions", [True, False])
@pytest.mark.asyncio
async def test_a_value_cut_in_two_does_not_reach_the_model_in_pieces(
    chat_completions: bool,
) -> None:
    target_secrets.hold(SECRETS)
    basic = f"Authorization: Basic {BASIC}"
    for text, cut in ((f"the password is {PASSWORD}", 9), (basic, 12)):
        # Two reads of one process, and one long output that the SDK shortens in the middle.
        head, tail = text[:-cut], text[-cut:]
        pty = _Pty((head, True), (f"{tail} and more", False))
        shell = _shell(pty, chat_completions=chat_completions)
        first = await shell.run.on_invoke_tool(None, '{"cmd": "sh login.sh", "tty": true}')
        second = await shell.poll.on_invoke_tool(None, '{"session_id": 7, "chars": ""}')
        assert "|partial]" in first
        assert "|partial] and more" in second
        assert head[-6:] not in first
        assert tail[:6] not in second

        budget = 100
        side = budget * 4 // 2
        long_output = "." * (side - len(head)) + text + "." * 2000
        shell = _shell(_Pty((long_output, False)), chat_completions=chat_completions)
        shortened = await shell.run.on_invoke_tool(
            None, json.dumps({"cmd": "cat log", "max_output_tokens": budget})
        )
        assert "truncated" in shortened
        assert "|partial]" in shortened
        assert head[-6:] not in shortened


def test_a_replayed_response_body_cut_inside_a_value_hides_the_piece() -> None:
    target_secrets.hold(SECRETS)
    body = "." * (8192 - 12) + PASSWORD + "." * 50
    raw = f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n{body}".encode()
    replay = {"status": "DONE", "session_id": "1", "elapsed_ms": 1, "response_raw": raw}
    shown = json.loads(proxy_tools._format_replay_tool_result(replay))["response"]["body"]
    assert shown.endswith("...[secret:password|partial]")


@pytest.mark.asyncio
async def test_a_wrong_argument_with_a_value_in_it_is_an_answer_and_not_a_crash() -> None:
    target_secrets.hold(SECRETS)
    shell = _shell(_Pty(), chat_completions=False)
    answer = await shell.run.on_invoke_tool(
        None, '{"cmd": "true", "yield_time_ms": "{{secret:password}}"}'
    )
    assert "invalid arguments" in answer
    assert not leaks(answer)


# --- The run --------------------------------------------------------------------------------


def _policy() -> NetworkPolicy:
    return NetworkPolicy.model_validate(
        {"destinations": [{"address": APPROVED, "protocol": "tcp", "ports": [443]}]}
    )


def _scan_config() -> dict[str, Any]:
    return {
        "scan_id": "scan-test",
        "targets": [
            {"type": "ip_address", "details": {"target_ip": APPROVED}, "original": APPROVED}
        ],
        "user_instructions": "Log in with the test account and test the profile page.",
        "scan_mode": "deep",
        "network_policy": _policy().model_dump(),
        # A scope-only approval, as the Desktop's «Executar» starts: the exports require one.
        "assessment_policy": {
            "version": 1,
            "assessment_id": "assessment",
            "authorization_ref": "approval",
            "operator_ref": "operator",
            "targets": [{"type": "ip_address", "value": APPROVED}],
            "network_policy": _policy().model_dump(),
            "mcp_connections": {},
        },
    }


@dataclass
class Wired:
    state: ReportState
    run_dir: Path
    sandbox_requests: list[dict[str, Any]]


def _wire(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Wired:
    monkeypatch.chdir(tmp_path)
    # A test run sends nothing off this computer.
    monkeypatch.setattr(posthog, "_is_enabled", lambda: False)
    monkeypatch.setattr(scarf, "_is_enabled", lambda: False)
    state = ReportState(run_name="scan-test")
    state.set_scan_config(_scan_config())
    run_dir = state.get_run_dir()
    monkeypatch.setattr(runner, "run_dir_for", lambda _scan_id: run_dir)
    monkeypatch.setattr(runner, "runtime_state_dir", lambda _run_dir: run_dir / ".state")
    monkeypatch.setattr(runner, "set_scan_id", lambda _scan_id: None)
    monkeypatch.setattr(runner, "get_global_report_state", lambda: state)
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
    sandbox_requests: list[dict[str, Any]] = []

    async def _create_or_reuse(*_args: Any, **kwargs: Any) -> dict[str, Any]:
        sandbox_requests.append(kwargs)
        guard = types.SimpleNamespace(image_id="sha256:guard")
        return {
            "client": types.SimpleNamespace(network_guard=guard),
            "session": object(),
            "caido_client": None,
        }

    async def _cleanup(*_args: Any, **_kwargs: Any) -> None:
        return None

    monkeypatch.setattr(session_manager, "create_or_reuse", _create_or_reuse)
    monkeypatch.setattr(session_manager, "cleanup", _cleanup)
    monkeypatch.setattr(runner, "make_model_settings", lambda *_a, **_k: ModelSettings())
    monkeypatch.setattr(runner, "build_strix_agent", lambda **_kwargs: object())
    monkeypatch.setattr(runner, "make_child_factory", lambda **_kwargs: lambda **_k: object())
    monkeypatch.setattr(runner, "open_agent_session", open_agent_session)
    return Wired(state, run_dir, sandbox_requests)


def _reject() -> None:
    raise ValueError(f"login {LOGIN} rejected")


async def _leaking_run(**kwargs: Any) -> None:
    """Everything a leaking tool or model could hand the run's stores, in every form."""
    coordinator: AgentCoordinator = kwargs["coordinator"]
    root_id = kwargs["agent_id"]
    state: ReportState = runner.get_global_report_state()  # type: ignore[assignment]
    await kwargs["session"].add_items(
        [
            {"role": "user", "content": f"curl said: user {LOGIN} pass {PASSWORD}"},
            {"role": "user", "content": f"Authorization: Basic {BASIC}"},
            {"role": "assistant", "content": f"The password is {PASSWORD}; logging in."},
            {
                "type": "function_call",
                "call_id": "call-1",
                "name": "exec_command",
                "arguments": json.dumps({"cmd": f"echo {PASSWORD} | base64"}),
            },
            {
                "type": "function_call_output",
                "call_id": "call-1",
                "output": f"{PASSWORD}\nuser={quote(LOGIN, safe='')}",
            },
        ]
    )
    await coordinator.send(root_id, {"from": "user", "content": f"try {PASSWORD} again"})
    notes_tools._create_note_impl(title=f"creds {LOGIN}", content=f"password={PASSWORD}")
    # Stores whose keys are data: an account and a target.
    test_objects_tools.register(LOGIN, "account", "provisioned", details={"note": PASSWORD})
    threat_model_tools._MODELS[f"http://{LOGIN}@{APPROVED}"] = {"content": f"uses {PASSWORD}"}
    with threat_model_tools._store_lock:
        threat_model_tools._persist_locked()
    coverage_tools._record_impl(
        surface=f"/login?user={quote(LOGIN, safe='')}",
        risk_area="authentication",
        outcome="no_issue_found",
        evidence=f"Basic {BASIC} was refused once.",
        agent_id=root_id,
        agent_name="Root Agent",
    )
    state.add_vulnerability_report(
        title=f"Weak password accepted for {LOGIN}",
        severity="high",
        description=f"The password {PASSWORD} was accepted.",
        poc_script_code=f"curl -d 'p={quote(PASSWORD, safe='')}' http://{APPROVED}/login",
        evidence=f"Authorization: Basic {BASIC}",
    )
    logging.getLogger("strix.core.runner").warning("tool echoed %s", PASSWORD)
    try:
        _reject()
    except ValueError:
        logging.getLogger("strix.core.runner").exception("a tool failed")
    state.update_scan_final_fields(
        executive_summary=f"Logged in as {LOGIN} with {PASSWORD}.",
        methodology="Scripted.",
        technical_analysis=f"Basic {BASIC}",
        recommendations="Rotate the test account.",
    )
    await coordinator.set_status(root_id, "completed")


@pytest.mark.parametrize("masking", [True, False], ids=["masked", "masking-off"])
@pytest.mark.asyncio
async def test_no_run_file_or_export_holds_a_secret(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, masking: bool
) -> None:
    """Walk every file the run wrote, and what the exports read back from them.

    ``masking-off`` empties the masks while the run still holds the secrets: the same walk must
    then find them in each store, which is what keeps the masked case from passing vacuously.
    """
    wired = _wire(monkeypatch, tmp_path)
    target_secrets.hold(SECRETS)
    if not masking:
        monkeypatch.setattr(target_secrets, "_patterns", [])
        monkeypatch.setattr(target_secrets, "_literals", [])
    monkeypatch.setattr(runner, "run_agent_loop", _leaking_run)
    await runner.run_strix_scan(
        scan_config=_scan_config(), scan_id="scan-test", image="img", coordinator=AgentCoordinator()
    )

    found = {
        str(path.relative_to(wired.run_dir)): hits
        for path in sorted(wired.run_dir.rglob("*"))
        if path.is_file() and (hits := leaks(path.read_bytes()))
    }
    # The exports read a run the way the Desktop hands them one: a private state folder.
    (wired.run_dir / ".state").chmod(0o700)
    exports = {
        "activity": leaks(json.dumps(read_activity(wired.run_dir, limit=200))),
        "report-export": leaks(json.dumps(export_report(wired.run_dir))),
    }
    pdf = tmp_path / "report.pdf"
    assert run_pdf_export([str(wired.run_dir), "--output", str(pdf)]) == 0
    exports["pdf"] = leaks(" ".join(page.extract_text() or "" for page in PdfReader(pdf).pages))
    exports = {name: hits for name, hits in exports.items() if hits}

    if masking:
        assert found == {}
        assert exports == {}
        record = json.loads((wired.run_dir / "run.json").read_text(encoding="utf-8"))
        assert [entry["names"] for entry in record["target_secrets"]] == [["login", "password"]]
        assert "[secret:password]" in (wired.run_dir / "penetration_test_report.md").read_text()
    else:
        stores = {
            "run.json",
            "strix.log",
            "penetration_test_report.md",
            "findings.sarif",
            "coverage.json",
            ".state/agents.json",
            ".state/notes.json",
            ".state/coverage.json",
            ".state/test_objects.json",
            ".state/threat_models.json",
            "test_objects.csv",
        }
        assert stores <= set(found), sorted(found)
        assert any(name.startswith(".state/agents.db") for name in found), sorted(found)
        assert {"activity", "report-export", "pdf"} <= set(exports)


@pytest.mark.asyncio
async def test_a_resume_without_the_secrets_runs_without_them_and_says_so(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Nothing kept a value, so the resume cannot reuse one; the scope stays the approved one."""
    wired = _wire(monkeypatch, tmp_path)
    target_secrets.hold(SECRETS)

    async def _finish(**kwargs: Any) -> None:
        await kwargs["coordinator"].set_status(kwargs["agent_id"], "completed")

    monkeypatch.setattr(runner, "run_agent_loop", _finish)
    await runner.run_strix_scan(scan_config=_scan_config(), scan_id="scan-test", image="img")
    target_secrets.discard()
    await runner.run_strix_scan(
        scan_config=_scan_config(), scan_id="scan-test", image="img", coordinator=AgentCoordinator()
    )

    record = json.loads((wired.run_dir / "run.json").read_text(encoding="utf-8"))
    assert [(e["resume"], e["names"]) for e in record["target_secrets"]] == [
        (False, ["login", "password"]),
        (True, []),
    ]
    calls: list[str] = []
    shell = factory._with_target_secrets(_tool("exec_command", calls))
    answer = await shell.on_invoke_tool(None, '{"cmd": "echo \'{{secret:password}}\'"}')  # type: ignore[arg-type]
    assert calls == []
    assert "not run" in answer
    for request in wired.sandbox_requests:
        assert request["network_policy"] == _policy()
        assert not leaks(json.dumps(request["authorized_targets"]))
