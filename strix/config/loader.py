"""Settings loader, override switch, and disk persistence."""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from types import UnionType
from typing import TYPE_CHECKING, Any, Union, get_args, get_origin

from pydantic import AliasChoices, BaseModel

from strix.config.ephemeral import is_run_api_key
from strix.config.settings import LlmSettings, Settings
from strix.utils.secret_files import write_secret_text


if TYPE_CHECKING:
    from collections.abc import Mapping

    from pydantic.fields import FieldInfo


logger = logging.getLogger(__name__)


_DEFAULT_PATH: Path = Path.home() / ".strix" / "cli-config.json"
_override: Path | None = None
_cached: Settings | None = None

# Model, API key, and API base describe one provider connection. When the shell
# changes any of them, the stored values of the others no longer belong together
# and are dropped rather than mixed with the new value.
_LINKED_LLM_FIELDS = ("model", "api_key", "api_base")


def load_settings() -> Settings:
    """Resolve settings from env + JSON file + defaults. Memoized.

    Precedence: env vars win, then the JSON file, then field defaults.
    """
    global _cached  # noqa: PLW0603
    if _cached is None:
        source_path = _override or _DEFAULT_PATH
        init_kwargs: dict[str, Any] = _read_json_overrides(source_path)
        _cached = Settings(**init_kwargs)
        logger.debug(
            "load_settings: resolved (override=%s, file_used=%s, json_keys=%d)",
            _override is not None,
            source_path.exists(),
            sum(len(v) for v in init_kwargs.values()),
        )
    return _cached


def apply_config_override(path: Path) -> None:
    """Switch the JSON source to ``path`` and invalidate the cache."""
    global _override, _cached  # noqa: PLW0603
    _override = path
    _cached = None
    logger.info("config override applied: %s", path)


def provider_scope(model: str | None) -> str:
    """The credential scope a model name belongs to: its provider prefix.

    Wrapper prefixes route to many upstreams through one gateway, so they keep the
    upstream segment: ``litellm/openai/gpt-x`` and ``litellm/deepseek/y`` are different
    scopes. Two names share a scope only when one stored key could legitimately serve both.
    """
    parts = (model or "").strip().lower().split("/")
    if parts[0] in ("litellm", "any-llm") and len(parts) > 2:
        return "/".join(parts[:2])
    return parts[0]


def pin_run_model(model: str) -> None:
    """Make ``model`` the model of this process only, without borrowing another provider's key.

    The pin lives in the memoized settings object, never in the environment or the config
    file, so ``persist_current`` cannot write it into the operator's defaults. When the
    pinned model belongs to a different provider than the configured one, the stored
    connection (key, base URL, extra headers) is dropped: the generic ``LLM_API_KEY`` was
    issued for the configured provider and must not be sent to another vendor. Credentials
    for the new provider then come only from its own environment variables or its sign-in.
    """
    global _cached  # noqa: PLW0603
    current = load_settings()
    updates: dict[str, Any] = {"model": model.strip()}
    if provider_scope(model) != provider_scope(current.llm.model):
        updates.update(api_key=None, api_base=None, extra_headers=None)
    _cached = current.model_copy(update={"llm": current.llm.model_copy(update=updates)})
    logger.info("run model pinned: %s (provider scope %s)", model.strip(), provider_scope(model))


def pin_run_credentials(api_key: str) -> None:
    """Make ``api_key`` the key of this process only, for exactly the model already pinned.

    Call it after :func:`pin_run_model`. The key lives in the memoized settings, never in the
    environment or the config file, so ``persist_current`` cannot write it. The connection the
    key is paired with is replaced as a whole: the base URL, the extra headers and the extra
    body a person has in the environment or in their stored file belong to their own
    credentials, and an account key must reach the provider's own standard host and nothing
    else. Nothing here logs the key.
    """
    global _cached  # noqa: PLW0603
    current = load_settings()
    updates: dict[str, Any] = {
        "api_key": api_key,
        "api_base": None,
        "extra_headers": None,
        "extra_body": None,
    }
    _cached = current.model_copy(update={"llm": current.llm.model_copy(update=updates)})
    logger.info("run key pinned for model %s", current.llm.model)


def pin_web_run_settings() -> list[str]:
    """Turn off, for this process only, what a WEB-authorized run must not do.

    Three settings arrived with upstream 1.8 that the person may have in the
    environment or in their stored file, both of which the settings read:

    - ``STRIX_EFFORT_LLMS`` puts sub-agents on other models of the same
      provider, with the same key. A WEB grant approves one model.
    - ``STRIX_ACTION_APPROVALS`` asks a judge model, with its own key and base
      URL, before risky actions, and in its default ``ask`` mode waits for a
      person the headless run does not have.
    - ``STRIX_PAUSE_ON_PROVIDER_QUOTA`` parks the scan instead of ending it when
      the provider account is out of quota. The native app reads the run's end
      and its pause reasons and knows neither a parked run nor that reason.

    The pin lives in the memoized settings, like :func:`pin_run_model`, so
    ``persist_current`` cannot write it. Returns the names that were on, for a
    log line that carries no value.
    """
    global _cached  # noqa: PLW0603
    current = load_settings()
    turned_off: list[str] = []
    if current.llm.effort_models:
        turned_off.append("STRIX_EFFORT_LLMS")
    if current.llm.pause_on_provider_quota:
        turned_off.append("STRIX_PAUSE_ON_PROVIDER_QUOTA")
    if current.action_approvals.enabled:
        turned_off.append("STRIX_ACTION_APPROVALS")
    _cached = current.model_copy(
        update={
            "llm": current.llm.model_copy(
                update={"effort_models": [], "pause_on_provider_quota": False}
            ),
            "action_approvals": current.action_approvals.model_copy(update={"enabled": False}),
        }
    )
    if turned_off:
        logger.info("WEB-authorized run: turned off %s", ", ".join(turned_off))
    return turned_off


def persist_current() -> None:
    """Merge currently-set env vars into the active config file (0o600).

    Values already in the file survive when their env var is unset, so a
    run that gets its settings from the file does not erase them. An env
    var set to the empty string clears the field from the file. A change to
    any linked LLM connection var drops the whole stored connection first.

    A variable whose value is the key this run was handed for itself (see
    :mod:`strix.config.ephemeral`) is treated as not set: the key never reaches the file,
    and the stored connection of the person is neither replaced nor dropped because of it.
    That is the case of ``_mirror_api_key_to_provider_env``, which copies the key into
    ``OPENAI_API_KEY``, an alias of ``LLM_API_KEY``, for an OpenAI model.
    """
    s = load_settings()
    target = _override or _DEFAULT_PATH
    target.parent.mkdir(parents=True, exist_ok=True)

    environ = _persistable_environ()
    env_block = _drop_stale_llm_connection(_read_env_block(target), environ)
    for sub_name in type(s).model_fields:
        sub_model = getattr(s, sub_name)
        if not isinstance(sub_model, BaseModel):
            continue
        for finfo in type(sub_model).model_fields.values():
            aliases = [alias.upper() for alias in _aliases_for(finfo)]
            active = next((alias for alias in aliases if alias in environ), None)
            if active is None:
                continue
            for alias in aliases:
                env_block.pop(alias, None)
            if environ[active]:
                env_block[active] = environ[active]

    write_secret_text(target, json.dumps({"env": env_block}, indent=2))


def _persistable_environ() -> dict[str, str]:
    """The environment as the config file may see it: without the run's own key."""
    return {name: value for name, value in os.environ.items() if not is_run_api_key(value)}


def _aliases_for(finfo: FieldInfo) -> list[str]:
    """Collect every env-var name that should populate ``finfo``."""
    aliases: list[str] = []
    if finfo.alias:
        aliases.append(finfo.alias)
    va = finfo.validation_alias
    if isinstance(va, AliasChoices):
        aliases.extend(c for c in va.choices if isinstance(c, str))
    elif isinstance(va, str):
        aliases.append(va)
    return aliases


def _read_json_overrides(path: Path) -> dict[str, dict[str, Any]]:
    """Read ``{"env": {...}}`` from ``path`` and remap to nested kwargs.

    Only includes keys whose env var is NOT already set, so env always
    wins over the persisted file.
    """
    env_block_upper = _drop_stale_llm_connection(_read_env_block(path))
    if not env_block_upper:
        return {}
    env_present = {k.upper() for k in os.environ}

    nested: dict[str, dict[str, Any]] = {}
    for sub_name, sub_finfo in Settings.model_fields.items():
        sub_cls = sub_finfo.annotation
        if not (isinstance(sub_cls, type) and issubclass(sub_cls, BaseModel)):
            continue
        sub_data: dict[str, Any] = {}
        for fname, finfo in sub_cls.model_fields.items():
            aliases = [alias.upper() for alias in _aliases_for(finfo)]
            if any(alias in env_present for alias in aliases):
                continue  # env wins under some alias; skip the JSON file for this field
            for alias in aliases:
                if alias in env_block_upper:
                    sub_data[fname] = _decode_saved_value(finfo, env_block_upper[alias])
                    break
        if sub_data:
            nested[sub_name] = sub_data
    return nested


def _decode_saved_value(finfo: FieldInfo, value: Any) -> Any:
    """Decode a JSON string saved for a dict field, as pydantic does for env vars.

    ``persist_current`` saves env values verbatim, so a dict setting such as
    ``LLM_EXTRA_HEADERS`` lands in the file as JSON text. Values that are
    already objects, or aren't valid JSON, are left for validation to judge.
    """
    if not isinstance(value, str) or not _is_dict_field(finfo):
        return value
    try:
        return json.loads(value)
    except ValueError:
        return value


def _is_dict_field(finfo: FieldInfo) -> bool:
    annotation = finfo.annotation
    candidates = (
        get_args(annotation) if get_origin(annotation) in (Union, UnionType) else (annotation,)
    )
    return any(c is dict or get_origin(c) is dict for c in candidates)


def _first_alias_value(aliases: list[str], source: Mapping[str, Any]) -> Any | None:
    return next((source[alias] for alias in aliases if alias in source), None)


def _drop_stale_llm_connection(
    env_block: dict[str, Any], environ: Mapping[str, str] | None = None
) -> dict[str, Any]:
    """Remove every linked LLM var from ``env_block`` if the shell changed any of them."""
    environ = _persistable_environ() if environ is None else environ
    linked_aliases = [
        [alias.upper() for alias in _aliases_for(LlmSettings.model_fields[name])]
        for name in _LINKED_LLM_FIELDS
    ]
    changed = any(
        (env_value := _first_alias_value(aliases, environ)) is not None
        and env_value != _first_alias_value(aliases, env_block)
        for aliases in linked_aliases
    )
    if not changed:
        return env_block
    stale = {alias for aliases in linked_aliases for alias in aliases}
    # The saved effort models belonged to the old connection; the reverse does not hold.
    stale.update(a.upper() for a in _aliases_for(LlmSettings.model_fields["effort_models"]))
    return {k: v for k, v in env_block.items() if k not in stale}


def _read_env_block(path: Path) -> dict[str, Any]:
    """Return the ``env`` block stored in ``path`` with upper-cased keys, or ``{}``."""
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {}
    env_block = data.get("env", {}) if isinstance(data, dict) else {}
    if not isinstance(env_block, dict):
        return {}
    return {str(k).upper(): v for k, v in env_block.items()}
