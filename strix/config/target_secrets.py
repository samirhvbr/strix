"""Target credentials handed to this one process for one run, masked wherever they could land.

The ShvIA Desktop can give a run the login and password of a test account on the target. They
travel in the child's environment under :data:`ENV_NAME`, a name that is not an alias of any
setting (``persist_current`` copies every aliased variable into ``~/.strix/cli-config.json``),
as a small JSON object of named values. ``main()`` takes the variable as its first statements,
next to the run's model key (``strix.config.ephemeral``): it leaves ``os.environ`` whatever it
holds, a malformed value is refused whole and never repaired, and a good one is kept here, in
memory only. Nothing persists it; a resume gets it again from the Desktop or runs without it.

Two layers use the held values:

* **Masking (level A).** :func:`mask_text` and :func:`mask_value` replace every occurrence of a
  value with a fixed label, ``[secret:<name>]``, before anything is written: the run files, the
  agents' sessions, the logs, the console and the input of every model call. Letters and digits
  match as themselves in any case; every other character also matches in its percent (also
  doubly percent), JSON ``\\u`` and ``\\/`` (at any JSON nesting depth up to four), and HTML
  entity forms, so a URL-encoded or escaped copy is caught too. The base64 of each value and of
  each ``name:name`` pair (an HTTP Basic credential), standard and URL-safe, padded or not, is
  replaced by its own label.
* **Markers (level B).** The model is told the names, never the values, and writes
  ``{{secret:<name>}}`` (or ``{{secret:<name>|url}}``, percent-encoded) in the arguments of the
  tools that act inside the sandbox. :func:`substitute` puts the values in just before such a
  tool runs; what the tool returns is masked before the model sees it.

Everything here is inert when the variable is absent.
"""

from __future__ import annotations

import json
import logging
import os
import re
from typing import Any, Final

from pydantic import SecretStr


logger = logging.getLogger(__name__)

#: The one environment variable the secrets arrive in. It must never become an alias of a
#: setting (``tests/test_target_secrets.py`` asserts that), or ``persist_current`` would write it.
ENV_NAME: Final = "STRIX_RUN_TARGET_SECRETS"

#: Limits of the contract (``docs/PENTEST/target-secrets.md``).
MAX_SECRETS: Final = 4
MAX_ENV_BYTES: Final = 4096
MIN_VALUE_LENGTH: Final = 4
MAX_VALUE_LENGTH: Final = 256

# A name is what the model writes in a marker and what the label shows.
_NAME: Final = re.compile(r"[a-z][a-z0-9_]{0,31}")
# Printable ASCII. The five characters below are refused, not escaped: a value is put verbatim
# into shell commands (inside single quotes), JSON bodies and Python strings the model writes
# around a marker it cannot see through, and each of them would break one of those contexts.
_FORBIDDEN: Final = frozenset("'\"\\`$")
_VALUE: Final = re.compile(r"[\x20-\x7e]+")


class TargetSecretsError(ValueError):
    """The variable held something other than the contract allows. Never carries a value."""


_held: dict[str, SecretStr] | None = None
_supplied = False
_refusal: str | None = None


def parse(raw: str) -> dict[str, str]:
    """Check the variable's text against the contract and return the named values."""
    if len(raw.encode("utf-8")) > MAX_ENV_BYTES:
        raise TargetSecretsError(f"{ENV_NAME} is longer than {MAX_ENV_BYTES} bytes")

    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise TargetSecretsError(f"{ENV_NAME} names a secret twice")
            result[key] = value
        return result

    try:
        data = json.loads(raw, object_pairs_hook=unique)
    except TargetSecretsError:
        raise
    except ValueError:
        raise TargetSecretsError(f"{ENV_NAME} is not a JSON object") from None
    if not isinstance(data, dict) or not data:
        raise TargetSecretsError(f"{ENV_NAME} must be a non-empty JSON object")
    if len(data) > MAX_SECRETS:
        raise TargetSecretsError(f"{ENV_NAME} holds more than {MAX_SECRETS} secrets")
    values: dict[str, str] = {}
    for name, value in data.items():
        if not _NAME.fullmatch(name):
            raise TargetSecretsError(
                f"{ENV_NAME}: a secret name must be lowercase letters, digits and '_', "
                "starting with a letter, at most 32 characters"
            )
        if not isinstance(value, str):
            raise TargetSecretsError(f"{ENV_NAME}: secret '{name}' is not a string")
        if not MIN_VALUE_LENGTH <= len(value) <= MAX_VALUE_LENGTH:
            raise TargetSecretsError(
                f"{ENV_NAME}: secret '{name}' must be {MIN_VALUE_LENGTH} to "
                f"{MAX_VALUE_LENGTH} characters"
            )
        if not _VALUE.fullmatch(value) or _FORBIDDEN.intersection(value):
            raise TargetSecretsError(
                f"{ENV_NAME}: secret '{name}' must be printable ASCII without ' \" \\ ` or $"
            )
        if value != value.strip():
            raise TargetSecretsError(f"{ENV_NAME}: secret '{name}' starts or ends with a space")
        values[name] = value
    return values


def take_target_secrets() -> None:
    """Take the run's target secrets out of the environment, once, whatever they hold.

    The variable is always removed when present, so it reaches no child process. A value that
    breaks the contract is refused whole: nothing is kept, and :func:`refusal` says why (the
    run path turns that into an argument error). Calling this again changes nothing.
    """
    global _supplied, _refusal  # noqa: PLW0603
    raw = os.environ.pop(ENV_NAME, None)
    if raw is None or _supplied:
        return
    _supplied = True
    try:
        hold(parse(raw))
    except TargetSecretsError as exc:
        _refusal = str(exc)


def hold(values: dict[str, str]) -> None:
    """Keep ``values`` (already checked). Used by the taker and by tests."""
    global _held  # noqa: PLW0603
    _held = {name: SecretStr(value) for name, value in values.items()}


def supplied() -> bool:
    return _supplied


def refusal() -> str | None:
    """Why the supplied variable was refused, or ``None``. Never contains a value."""
    return _refusal


def names() -> tuple[str, ...]:
    return tuple(_held) if _held else ()


def active() -> bool:
    return bool(_held)


def discard() -> None:
    """Forget everything. Best effort: Python cannot wipe the strings themselves."""
    global _held, _supplied, _refusal  # noqa: PLW0603
    _held = None
    _supplied = False
    _refusal = None


def capability() -> dict[str, Any]:
    """What ``--inspect-web-authorization`` reports, so a native app can detect the channel."""
    return {
        "supported": True,
        "variable": ENV_NAME,
        "max_secrets": MAX_SECRETS,
        "max_bytes": MAX_ENV_BYTES,
        "value_length": [MIN_VALUE_LENGTH, MAX_VALUE_LENGTH],
        "forbidden_characters": "".join(sorted(_FORBIDDEN)),
    }
