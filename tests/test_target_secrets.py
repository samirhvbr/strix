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
import os
import sys
from typing import TYPE_CHECKING, Any
from urllib.parse import quote

import pytest
from pydantic import BaseModel

from strix.config import loader, target_secrets
from strix.config.settings import Settings
from strix.interface.cli_args import parse_arguments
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
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, Any] = {}

    def logging_starts() -> None:
        seen["in_environment"] = target_secrets.ENV_NAME in os.environ
        seen["names"] = target_secrets.names()
        raise SystemExit(0)

    monkeypatch.setattr(cli_main, "setup_console_logging", logging_starts)
    monkeypatch.setattr(sys, "stdout", sys.stdout)
    monkeypatch.setattr(sys, "stderr", sys.stderr)
    monkeypatch.setenv(target_secrets.ENV_NAME, json.dumps(SECRETS))
    with pytest.raises(SystemExit):
        cli_main.main()
    assert seen == {"in_environment": False, "names": ("login", "password")}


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
