"""Target secrets: a test account's login and password for one run, never in clear on disk.

Every value here is invented. Nothing talks to a model, a target or a Docker daemon: the runner
runs for real with its sandbox and agent loop replaced, and the stand-in loop writes through
the real stores (session, coordinator snapshot, notes, findings, final report, logs) exactly
what a leaking tool or model would hand them.
"""

from __future__ import annotations

import base64
import copy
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
from agents import FunctionTool, ModelResponse, ModelSettings, Usage
from agents.models.interface import Model, ModelTracing
from agents.sandbox.capabilities.tools.shell_tool import ExecCommandTool, WriteStdinTool
from agents.sandbox.session.pty_types import truncate_text_by_tokens
from agents.tool_context import ToolContext
from pydantic import BaseModel
from pypdf import PdfReader

import strix.tools.coverage.tools as coverage_tools
import strix.tools.notes.tools as notes_tools
import strix.tools.test_objects.tools as test_objects_tools
import strix.tools.threat_model.tools as threat_model_tools
from strix.agents import factory
from strix.config import loader, target_secrets
from strix.config.models import _TurnGuardModel
from strix.config.settings import ActionApprovalSettings, Settings
from strix.core import runner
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
    from collections.abc import AsyncIterator, Iterator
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


def longest_piece(value: str, text: str) -> int:
    """How many characters of ``value`` in a row can still be read in ``text``."""
    lowered = text.lower()
    sizes = range(len(value), 0, -1)
    return next(
        size
        for size in [*sizes, 0]
        if any(value.lower()[at : at + size] in lowered for at in range(len(value) - size + 1))
    )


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
        json.dumps({"login": "financeiro"}),
        json.dumps({"password": "1234567"}),
        json.dumps({"password": "register_test_object"}),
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
    monkeypatch.setenv(target_secrets.ENV_NAME, json.dumps({"login": "cliente01"}))
    target_secrets.take_target_secrets()
    monkeypatch.setattr(sys, "argv", ["strix", "-n", "-t", "https://portal.Cliente01.example"])
    with pytest.raises(SystemExit) as stopped:
        parse_arguments()
    assert stopped.value.code == 2
    assert "'login'" in capsys.readouterr().err


@pytest.mark.parametrize(
    "address", ["http://loja-cliente01.example", "http://portal.example/?loja=cliente01"]
)
def test_a_target_with_the_first_part_of_a_password_stays_readable(
    monkeypatch: pytest.MonkeyPatch, address: str
) -> None:
    account = {"login": "loja-cliente01@mail.example", "password": "cliente01#2026"}
    monkeypatch.setenv(target_secrets.ENV_NAME, json.dumps(account))
    target_secrets.take_target_secrets()
    # In a parameter it is what a URL leaves of the password when the model did not encode it.
    sent = "GET /login?password=cliente01 HTTP/1.1"
    assert target_secrets.mask_text(sent) == sent.replace("cliente01", "[secret:password|partial]")
    # On a target of that name, it is the target's.
    monkeypatch.setattr(sys, "argv", ["strix", "-n", "-t", address])
    assert parse_arguments().targets_info
    for text in (address, f'<a href="{address}/pedidos?loja=cliente01">\n'):
        assert target_secrets.mask_text(text) == text
        assert target_secrets.mask_output(text) == text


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
        f"Cookie: auth={quote(BASIC, safe='')}",
        base64.urlsafe_b64encode(PASSWORD.encode()).decode().rstrip("="),
        # The same password tried on another user, and a credential the encoder broke into lines.
        base64.b64encode(f"root:{PASSWORD}".encode()).decode(),
        base64.encodebytes(f"{'x' * 40}:{PASSWORD}:{LOGIN}".encode()).decode(),
        json.dumps(base64.encodebytes(f"{'x' * 41}:{PASSWORD}:{LOGIN}".encode()).decode()),
        f"data:text/plain;base64,{base64.b64encode(PASSWORD.encode()).decode()}",
    ],
)
def test_every_listed_form_of_a_value_is_masked(leaked: str) -> None:
    target_secrets.hold(SECRETS)
    masked = target_secrets.mask_value(leaked)
    assert "[secret:" in masked
    assert PASSWORD.lower() not in masked.lower()
    assert "segredo-789" not in masked.lower()
    compact = "".join(masked.replace("\\n", "").split())
    for offset in range(3):
        core = target_secrets._b64_core(PASSWORD, offset)
        assert longest_piece(core, compact) < 6


@pytest.mark.parametrize(
    ("value", "shown"),
    [
        ("12345678909", "123.456.789-09"),
        ("123.456.789-09", "12345678909"),
        ("Ab9+xY-3z", "Ab9 xY-3z"),
        ("Ab9-xY%2F3z", "Ab9-xY/3z"),
    ],
)
def test_a_value_the_site_writes_another_way_is_masked(value: str, shown: str) -> None:
    target_secrets.hold({"login": value})
    assert target_secrets.mask_text(f"user {shown}.") == "user [secret:login]."


def test_overlapping_values_leave_nothing_between_them() -> None:
    target_secrets.hold({"login": "cliente01", "password": "cliente01@Banco#2026"})
    text = "a cliente01@Banco#2026 b cliente01 c /?p=cliente01@Banco d"
    assert target_secrets.mask_text(text) == (
        "a [secret:password] b [secret:login] c /?p=[secret:password|partial] d"
    )


@pytest.mark.parametrize("odd", ['"\\ud800x"', "[" * 3000 + "]" * 3000])
def test_odd_arguments_with_a_value_in_them_stay_usable(odd: str) -> None:
    # Half of a surrogate pair cannot be encoded, and deep nesting cannot be walked. Either one
    # ended the run when the value was masked.
    target_secrets.hold(SECRETS)
    masked = target_secrets.mask_arguments(f'{{"odd": {odd}, "note": "{PASSWORD}"}}')
    masked.encode("utf-8")
    assert "[secret:password]" in masked
    assert not leaks(masked)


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


class _Provider(Model):
    """The end of the line: keeps what a request to the provider would carry."""

    def __init__(self) -> None:
        self.requests: list[tuple[Any, Any]] = []

    async def get_response(self, system_instructions: Any, input: Any, *_: Any, **__: Any) -> Any:  # noqa: A002
        self.requests.append((system_instructions, input))
        return ModelResponse(output=[], usage=Usage(), response_id=None)

    async def stream_response(  # type: ignore[override]
        self,
        system_instructions: Any,
        input: Any,  # noqa: A002
        *_: Any,
        **__: Any,
    ) -> AsyncIterator[Any]:
        self.requests.append((system_instructions, input))
        for event in ():
            yield event


async def _sent(items: Any, instructions: str | None = None) -> list[tuple[Any, Any]]:
    """What the wrapper around every model of the engine lets through, both ways of calling."""
    provider = _Provider()
    model = _TurnGuardModel(provider)
    rest: tuple[Any, ...] = (ModelSettings(), [], None, [], ModelTracing.DISABLED)
    ids: dict[str, Any] = {"previous_response_id": None, "conversation_id": None, "prompt": None}
    await model.get_response(instructions, items, *rest, **ids)
    async for _ in model.stream_response(instructions, items, *rest, **ids):
        pass
    return provider.requests


@pytest.mark.asyncio
async def test_a_model_call_never_carries_a_value() -> None:
    target_secrets.hold(SECRETS)
    prompt = f"summarise: the password is {PASSWORD}"
    for items in (prompt, [{"role": "user", "content": prompt}]):
        requests = await _sent(items, f"log in as {LOGIN}")
        assert len(requests) == 2
        assert not leaks(json.dumps(requests))


# --- Structure stays ------------------------------------------------------------------------

# Words that field names, roles and the engine's own answers are made of. ``parse`` refuses them;
# held anyway, they show that a mask leaves the structure alone whatever the value is.
WORDS = {"login": "user", "password": "agent"}  # invented


@pytest.mark.asyncio
async def test_a_mask_never_changes_what_a_provider_or_a_reader_looks_up(tmp_path: Path) -> None:
    target_secrets.hold(WORDS)
    sealed = "gAAAAuserAGENTuser"
    image = f"data:image/png;base64,iVBORuserAGENT{'0KGgo' * 14_000}="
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
    session.close()
    assert [sent for _, sent in await _sent(items)] == [stored, stored]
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

    # A script the command runs is handed over too, up to a size limit that can cut a value.
    script = ("#" * (64 * 1024 - 20) + PASSWORD + "#" * 500).encode()

    class Sandbox:
        async def _validate_path_access(self, path: str) -> str:
            return path

        async def exec(self, *command: Any, **_: Any) -> Any:
            size = command[0] == "stat"
            output = str(len(script)).encode() if size else script[: int(command[2])]
            return types.SimpleNamespace(stdout=output, ok=lambda: True)

    context = {"agent_id": "a1", "sandbox_session": Sandbox()}
    await guard.check(context, "exec_command", {"cmd": "python3 /workspace/login.py"})
    (shown,) = judged[-1]["files"].values()
    assert longest_piece(PASSWORD, shown) <= 3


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


def test_a_line_editor_that_redraws_what_is_typed_shows_no_more_than_three_characters() -> None:
    """The Python prompt prints the line again at every key, one character longer each time.

    The escape sequences and the backslash of a wrapped line are the ones Python 3.14 printed.
    """
    target_secrets.hold(SECRETS)
    for wrap in range(3, len(PASSWORD) - 3):
        head, tail = PASSWORD[:wrap], PASSWORD[wrap:]
        keys = [f"\x1b[9D\x1b[1;35m>>> \x1b[32m'{head[:n]}\x1b[0m" for n in range(1, wrap + 1)]
        keys.append(f"\x1b[9D\x1b[32m'{head}\\\x1b[80D\x1b[1B{tail[:1]}\x1b[0m")
        keys += [f"\x1b[9D\x1b[32m{tail[:n]}\x1b[0m" for n in range(1, len(tail) + 1)]
        keys.append(f"\x1b[9D\x1b[32m{tail}'\x1b[0m\r\n>>> ")
        shown = target_secrets.mask_output("".join(keys), continued=True, running=True)
        assert longest_piece(PASSWORD, shown) <= 3
        assert longest_piece(PASSWORD, target_secrets._BREAK.sub("", shown)) <= 3


def test_a_value_wrapped_or_shortened_by_a_program_is_hidden() -> None:
    target_secrets.hold(SECRETS)
    for cut in range(1, len(PASSWORD)):
        wrapped = f"the password is {PASSWORD[:cut]}\n{PASSWORD[cut:]} and more"
        assert target_secrets.mask_output(wrapped) == "the password is [secret:password] and more"
    # A program that shortens a text itself leaves only the beginning, or only the end. ``İ`` takes
    # two characters in lower case, which must not move what is hidden.
    for size, cut in ((11, ""), (11, "\nnext"), (12, "..."), (12, "  | next column")):
        shown = target_secrets.mask_output(f"İ the password is {PASSWORD[:size]}{cut}")
        assert shown == f"İ the password is [secret:password|partial]{cut}"
    for mark, size in (("", 6), ("0040: ", 9), ("a column | ", 9)):
        shown = target_secrets.mask_output(f"{mark}{PASSWORD[-size:]} and more")
        assert shown == f"{mark}[secret:password|partial] and more"
    # Where the SDK shortened the output the cut is certain, and a shorter piece is hidden.
    cut = "…7002 tokens truncated…"
    shown = target_secrets.mask_output(f"the user is {LOGIN[:5]}{cut}")
    assert shown == f"the user is [secret:login|partial]{cut}"
    # The symbols of a password count too, unlike the one that ends a sentence.
    target_secrets.hold({"password": "Qa12!@#%&*()"})
    for cut in ("Qa12!@#%", "2!@#%&*()"):
        shown = target_secrets.mask_output(f"a column | {cut} | 200\n{cut}\n")
        assert shown == "a column | {0} | 200\n{0}\n".format("[secret:password|partial]")
    assert target_secrets.mask_output("{'body': 'Qa12!@'}\n") == (
        "{'body': '[secret:password|partial]'}\n"
    )
    # A line break and a tab as JSON spells them, and the last column of vim, written twice.
    target_secrets.hold({"password": "Kx7-Lm2!Qp9.Zr4"})
    assert (
        target_secrets.mask_output(r'{"t": "Kx7-Lm2\n!Qp9.Zr4 ok"}')
        == '{"t": "[secret:password] ok"}'
    )
    assert target_secrets.mask_output(r"7\tLm2!Qp9.Zr4\tok") == r"7\t[secret:password|partial]\tok"
    shown = target_secrets.mask_output("senha=Kx7-Lm2!Qp9.ZZ\x1b[2;1Hr4&next")
    assert shown == "senha=[secret:password|partial]Z\x1b[2;1Hr4&next"
    # A word and a number on two lines are a coincidence, a character on each line is not.
    target_secrets.hold({"password": "Marcador2026"})
    assert target_secrets.mask_output("\n".join("Marcador2026")) == "[secret:password]"


@pytest.mark.parametrize(
    ("account", "outputs"),
    [
        (
            # The target's own domain, and a word every wordlist has.
            {"login": "admin@cliente.example", "password": "Teste@2026"},
            (
                "cliente.example has address 192.0.2.10\nwww.cliente.example\ncliente.example\n",
                "\r\x1b[2K\x1b[32madmin\x1b[0m      [Status: 200]\n\r\x1b[2Kadmin\r\n",
                "\x1b[01;34madmin\x1b[0m  \x1b[01;34mteste\x1b[0m\n./admin\x00./teste\x00",
                # The shell loop leaves the carriage return of the header where it was.
                "painel -> /admin\r (redirect)\nold -> /teste\r (redirect)\n",
                "2026-12-23 15:00 INFO up\nTotal in 2026\n2026\nTest",
            ),
        ),
        (
            # A colleague's address ends like the login, and a list prints a name and a number.
            {"login": "maria.souza@cliente.example", "password": "cliente1"},
            ("ana.souza@cliente.example\nsouza@cliente.example\n", "cliente\n1\nusuario\n2\n"),
        ),
        (
            {"login": "joana@cliente.example", "password": "Senha.Forte-2026"},
            ("users:\nana@cliente.example\n", r'{"text": "ana@cliente.example\nSenha.\n"}'),
        ),
        (
            # The other test account, which the scan has to reach by its name.
            {"login": "usuario_teste_01", "password": "Senha.Forte-2026"},
            ("usuario_teste_02 | 1200.00\nusuario_teste_adm\n", "/api/contas/usuario_teste_02\n"),
        ),
        (
            {"login": "cliente01", "password": "Universidade+2026"},
            ("<title>Portal da Universidade\nUniversidade 2026\n", "Bem-vindo, cliente.\n"),
        ),
    ],
)
def test_ordinary_output_is_not_taken_for_a_piece(
    account: dict[str, str], outputs: tuple[str, ...]
) -> None:
    # Hiding these would hide what a scan found, and tell the model how the password begins.
    target_secrets.hold(account)
    for output in outputs:
        assert target_secrets.mask_output(output) == output
        assert target_secrets.mask_output(output, continued=True, running=True) == output


CONTAINED = ("cliente01", "cliente01@Banco#2026")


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
    # The login's length decides where the password starts in the base64 of the pair, and a password
    # that starts with the login could lose its beginning to the login's own mask.
    for login, password in (SECRETS.values(), ("qa.teste@example.test", PASSWORD), CONTAINED):
        target_secrets.hold({"login": login, "password": password})
        pair = base64.b64encode(f"{login}:{password}".encode()).decode()
        for text, secret, cut in (
            (f"the password is {password}", password, 5),
            (f"Authorization: Basic {pair}", pair, 12),
        ):
            # Two reads of one process, and one long output that the SDK shortens in the middle.
            head, tail = text[:-cut], text[-cut:]
            pty = _Pty((head, True), (f"{tail} and more", False))
            shell = _shell(pty, chat_completions=chat_completions)
            first = await shell.run.on_invoke_tool(None, '{"cmd": "sh login.sh", "tty": true}')
            second = await shell.poll.on_invoke_tool(None, '{"session_id": 7, "chars": ""}')
            assert second.endswith(" and more")

            budget = 100
            side = budget * 4 // 2
            long_output = "." * (side - len(head)) + text + "." * 2000
            shell = _shell(_Pty((long_output, False)), chat_completions=chat_completions)
            shortened = await shell.run.on_invoke_tool(
                None, json.dumps({"cmd": "cat log", "max_output_tokens": budget})
            )
            assert "truncated" in shortened
            for shown in (first, second, shortened):
                assert "[secret:" in shown
                assert longest_piece(secret, shown.split("Output:\n", 1)[1]) <= 3


@pytest.mark.asyncio
async def test_a_search_in_a_captured_request_cannot_cut_a_value(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target_secrets.hold(SECRETS)
    raw = f"POST /login HTTP/1.1\r\nAuthorization: Basic {BASIC}\r\n\r\npassword={PASSWORD}"

    async def client(*_: Any) -> Any:
        return object()

    async def captured(*_: Any, **__: Any) -> Any:
        return types.SimpleNamespace(request=types.SimpleNamespace(raw=raw.encode()))

    monkeypatch.setattr(proxy_tools, "_ctx_client", client)
    monkeypatch.setattr(proxy_tools, "_call", captured)
    view = factory._with_target_secrets(copy.copy(proxy_tools.view_request))
    context: Any = ToolContext(None, tool_name="view_request", tool_call_id="c", tool_arguments="")
    for pattern in (r"password=\w+", "word=MARC", "Authorization: Basic .{12}", "password"):
        arguments = json.dumps(
            {"request_id": "1", "part": "request", "search_pattern": pattern, "page": 1}
        )
        found = await view.on_invoke_tool(context, arguments)
        assert json.loads(found)["success"] is True
        assert longest_piece(PASSWORD, found) <= 3
        assert longest_piece(BASIC, found) <= 5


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
    # The prompt asks an agent to register the account it was given, which it knows by its marker.
    assert test_objects_tools.register("{{secret:login}}", "account", "agent")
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
        for masks in ("_forms", "_encoded", "_pieces"):
            monkeypatch.setattr(target_secrets, masks, [])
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
