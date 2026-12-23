"""A WEB-authorized run turns off the 1.8 settings that would spend or wait outside the grant."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from strix.config import loader
from strix.config.settings import Settings
from tests.test_controlled_assessment import approval
from tests.test_inference_source import inspect, lab


if TYPE_CHECKING:
    from pathlib import Path


_TURNED_ON = {
    "STRIX_EFFORT_LLMS": "deepseek/deepseek-v4-flash,deepseek/deepseek-v4-pro",
    "STRIX_ACTION_APPROVALS": "true",
    "STRIX_PAUSE_ON_PROVIDER_QUOTA": "true",
}


@pytest.fixture(autouse=True)
def _turned_on(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(loader, "_cached", None)
    monkeypatch.setattr(loader, "_override", tmp_path / "missing.json")
    monkeypatch.setenv("STRIX_LLM", "deepseek/deepseek-v4-pro")
    for name, value in _TURNED_ON.items():
        monkeypatch.setenv(name, value)


def test_the_pin_turns_all_three_off_for_this_process_only() -> None:
    assert loader.load_settings().llm.effort_models
    assert sorted(loader.pin_web_run_settings()) == sorted(_TURNED_ON)
    settings = loader.load_settings()
    assert settings.llm.effort_models == []
    assert settings.llm.pause_on_provider_quota is False
    assert settings.action_approvals.enabled is False
    # Only this process's view changes; the person's environment is left as it was.
    assert Settings().action_approvals.enabled is True


@pytest.mark.parametrize("approved_model", [None, "deepseek/deepseek-v4-pro"])
def test_a_web_authorization_turns_all_three_off(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    approved_model: str | None,
) -> None:
    body = lab(approval())
    if approved_model is not None:
        body |= {"inference": {"model": approved_model, "source": "local"}}
    inspect(tmp_path, monkeypatch, capsys, body)
    settings = loader.load_settings()
    assert settings.llm.effort_models == []
    assert settings.llm.pause_on_provider_quota is False
    assert settings.action_approvals.enabled is False
