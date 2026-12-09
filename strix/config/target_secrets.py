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

import base64
import contextlib
import json
import logging
import os
import re
import sys
from typing import Any, Final
from urllib.parse import quote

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

MARKER: Final = re.compile(r"\{\{secret:([a-z][a-z0-9_]{0,31})(\|url)?\}\}")

# Tools that act inside the sandbox and are the only ones given the values. Everything else
# (notes, findings, messages, web search, MCP) keeps a marker as the marker.
SUBSTITUTING_TOOLS: Final = frozenset({"exec_command", "write_stdin", "repeat_request"})


class TargetSecretsError(ValueError):
    """The variable held something other than the contract allows. Never carries a value."""


_held: dict[str, SecretStr] | None = None
_supplied = False
_refusal: str | None = None
_literals: list[tuple[str, str]] = []
_patterns: list[tuple[re.Pattern[str], str, str]] = []


def label(name: str) -> str:
    return f"[secret:{name}]"


def marker(name: str) -> str:
    return "{{secret:" + name + "}}"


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
    """Keep ``values`` (already checked) and build the masks. Used by the taker and by tests."""
    global _held, _literals, _patterns  # noqa: PLW0603
    _held = {name: SecretStr(value) for name, value in values.items()}
    _literals, _patterns = _build_masks(values)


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
    global _held, _supplied, _refusal, _literals, _patterns  # noqa: PLW0603
    _held = None
    _supplied = False
    _refusal = None
    _literals = []
    _patterns = []


def _char_forms(char: str) -> str:
    """One character of a value in every textual form masking catches (case-insensitive)."""
    if char.isalnum():
        return re.escape(char)
    code = ord(char)
    forms = [
        re.escape(char),
        f"%{code:02x}",
        f"%25{code:02x}",
        # JSON's \uHHHH, with its backslash doubled by each JSON level it was quoted in.
        rf"(?:\\){{1,8}}u{code:04x}",
        f"&#0*{code};",
        f"&#x0*{code:x};",
    ]
    if char == " ":
        forms.append(r"\+")
    if char == "/":
        forms.append(r"(?:\\){1,8}/")
    named = {"&": "&amp;", "<": "&lt;", ">": "&gt;"}.get(char)
    if named:
        forms.append(re.escape(named))
    return "(?:" + "|".join(forms) + ")"


def _anchor(value: str) -> str:
    """The longest run of letters and digits, which every masked form contains as is."""
    runs = re.findall(r"[A-Za-z0-9]+", value)
    return max(runs, key=len).lower() if runs else ""


def _b64_forms(raw: str) -> set[str]:
    data = raw.encode("ascii")
    forms = set()
    for encoded in (base64.b64encode(data), base64.urlsafe_b64encode(data)):
        text = encoded.decode("ascii")
        forms.add(text)
        forms.add(text.rstrip("="))
    return {form for form in forms if len(form) >= MIN_VALUE_LENGTH}


def _build_masks(
    values: dict[str, str],
) -> tuple[list[tuple[str, str]], list[tuple[re.Pattern[str], str, str]]]:
    literals: dict[str, str] = {}
    for name, value in values.items():
        for form in _b64_forms(value):
            literals.setdefault(form, f"[secret:{name}|base64]")
    for first, first_value in values.items():
        for second, second_value in values.items():
            if first != second:
                for form in _b64_forms(f"{first_value}:{second_value}"):
                    literals[form] = f"[secret:{first}:{second}|base64]"
    ordered_literals = sorted(literals.items(), key=lambda item: -len(item[0]))
    # Longest value first, so a value that contains another is masked whole.
    patterns = [
        (
            re.compile("".join(_char_forms(char) for char in value), re.IGNORECASE),
            _anchor(value),
            label(name),
        )
        for name, value in sorted(values.items(), key=lambda item: -len(item[1]))
    ]
    return ordered_literals, patterns


def mask_text(text: str) -> str:
    """``text`` with every held value replaced by its label. Unchanged when none is held."""
    if not _held or not text:
        return text
    for literal, replacement in _literals:
        if literal in text:
            text = text.replace(literal, replacement)
    lowered: str | None = None
    for pattern, anchor, replacement in _patterns:
        if anchor:
            lowered = text.lower() if lowered is None else lowered
            if anchor not in lowered:
                continue
        masked = pattern.sub(replacement, text)
        if masked != text:
            text = masked
            lowered = None
    return text


def mask_value(value: Any) -> Any:
    """A copy of ``value`` with :func:`mask_text` applied to every string, keys included."""
    if not _held:
        return value
    if isinstance(value, str):
        return mask_text(value)
    if isinstance(value, dict):
        return {mask_value(key): mask_value(item) for key, item in value.items()}
    if isinstance(value, list):
        return [mask_value(item) for item in value]
    if isinstance(value, tuple):
        return tuple(mask_value(item) for item in value)
    return value


def mask_arguments(raw: str) -> str:
    """A tool's JSON arguments with every held value masked, still valid JSON."""
    if not _held:
        return raw
    try:
        parsed = json.loads(raw)
    except ValueError:
        return mask_text(raw)
    masked = mask_value(parsed)
    return raw if masked == parsed else json.dumps(masked, ensure_ascii=False)


def substitute(raw: str) -> tuple[str, list[str]]:
    """Put the held values in place of the markers in ``raw``.

    Returns the text and the names of markers whose secret this attempt does not hold; when
    that list is not empty the caller must not run the tool. A value is inserted as is (its
    characters need no JSON escaping), or percent-encoded for ``|url``.
    """
    missing: list[str] = []

    def put(match: re.Match[str]) -> str:
        name, filter_ = match.group(1), match.group(2)
        secret = (_held or {}).get(name)
        if secret is None:
            missing.append(name)
            return match.group(0)
        value = secret.get_secret_value()
        return quote(value, safe="") if filter_ else value

    if "{{secret:" not in raw:
        return raw, []
    return MARKER.sub(put, raw), missing


class MaskingFilter(logging.Filter):
    """Mask a record's final message, exception and stack text before any handler formats it."""

    def filter(self, record: logging.LogRecord) -> bool:
        if not _held:
            return True
        with contextlib.suppress(Exception):
            message = record.getMessage()
            masked = mask_text(message)
            if masked != message:
                record.msg, record.args = masked, None
            if record.exc_info and not record.exc_text:
                record.exc_text = logging.Formatter().formatException(record.exc_info)
            if record.exc_text:
                record.exc_text = mask_text(record.exc_text)
            if record.stack_info:
                record.stack_info = mask_text(record.stack_info)
        return True


class _MaskingStream:
    """A text stream that masks what is written to it and otherwise behaves as the one it wraps."""

    def __init__(self, inner: Any) -> None:
        self._strix_inner = inner

    def write(self, text: str) -> int:
        self._strix_inner.write(mask_text(text) if isinstance(text, str) else text)
        return len(text)

    def writelines(self, lines: Any) -> None:
        for line in lines:
            self.write(line)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._strix_inner, name)


def install_stream_masking() -> None:
    """Mask ``sys.stdout`` and ``sys.stderr`` for the rest of the process, when secrets are held.

    Call before logging is set up: a stream handler keeps the stream it was created with.
    """
    if not _held:
        return
    for stream_name in ("stdout", "stderr"):
        stream = getattr(sys, stream_name)
        if stream is not None and not isinstance(stream, _MaskingStream):
            setattr(sys, stream_name, _MaskingStream(stream))


def capability() -> dict[str, Any]:
    """What ``--inspect-web-authorization`` reports, so a native app can detect the channel."""
    return {
        "supported": True,
        "variable": ENV_NAME,
        "max_secrets": MAX_SECRETS,
        "max_bytes": MAX_ENV_BYTES,
        "value_length": [MIN_VALUE_LENGTH, MAX_VALUE_LENGTH],
        "forbidden_characters": "".join(sorted(_FORBIDDEN)),
        "markers": sorted(SUBSTITUTING_TOOLS),
    }
