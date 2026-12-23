"""Target credentials handed to this one process for one run, masked wherever they could land.

The ShvIA Desktop can give a run the login and password of a test account on the target. They
travel in the child's environment under :data:`ENV_NAME`, a name that is not an alias of any
setting (``persist_current`` copies every aliased variable into ``~/.strix/cli-config.json``),
as a small JSON object of named values. ``main()`` takes the variable as its first statements,
next to the run's model key (``strix.config.ephemeral``): it leaves ``os.environ`` whatever it
holds, a malformed value is refused whole and never repaired, and a good one is kept here, in
memory only. Nothing persists it; a resume gets it again from the Desktop or runs without it.

Two layers use the held values:

* **Masking (level A).** :func:`mask_text` replaces every occurrence of a value with a fixed
  label, ``[secret:<name>]``, before anything is written: the run files, the agents' sessions,
  the logs, the console and the input of every model call. :func:`mask_json`, :func:`mask_value`
  and :func:`mask_items` do the same inside structured data and leave its structure alone: field
  names, ids and what a provider sealed. Letters and digits
  match as themselves in any case; every other character also matches in its percent (also
  doubly percent), JSON ``\\u`` and ``\\/`` (at any JSON nesting depth up to four), and HTML
  entity forms, so a URL-encoded or escaped copy is caught too. The base64 of each value and of
  each ``name:name`` pair (an HTTP Basic credential), standard and URL-safe, padded or not, is
  replaced by its own label. :func:`mask_cut` hides the piece of a value that a cut left behind.
* **Markers (level B).** The model is told the names, never the values, and writes
  ``{{secret:<name>}}`` (or ``{{secret:<name>|url}}``, percent-encoded) in the arguments of the
  tools that act inside the sandbox. :func:`substitute` puts the values in just before such a
  tool runs; what the tool returns is masked before the model sees it.

A value that ordinary text also contains cannot be hidden without hiding that text with it, so
:func:`parse` refuses it: one that is short, or that the engine's own instructions use.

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
from typing import TYPE_CHECKING, Any, Final
from urllib.parse import quote

from pydantic import SecretStr

from strix.utils.resource_paths import get_strix_resource_path


if TYPE_CHECKING:
    from collections.abc import Iterable


logger = logging.getLogger(__name__)

#: The one environment variable the secrets arrive in. It must never become an alias of a
#: setting (``tests/test_target_secrets.py`` asserts that), or ``persist_current`` would write it.
ENV_NAME: Final = "STRIX_RUN_TARGET_SECRETS"

#: Limits of the contract (``docs/PENTEST/target-secrets.md``).
MAX_SECRETS: Final = 4
MAX_ENV_BYTES: Final = 4096
MIN_VALUE_LENGTH: Final = 6
MAX_VALUE_LENGTH: Final = 256
# Digits alone also turn up by chance, in times, sizes and ids.
MIN_DIGITS_LENGTH: Final = 8
# A shorter piece of a value than this stays where a cut left it (see ``mask_cut``).
MIN_PIECE_LENGTH: Final = 4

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

# Fields of a conversation item that name or link things, or that a provider sealed. None holds
# text, and an item with one of them changed cannot be sent back to the provider.
_ITEM_STRUCTURE: Final = frozenset(
    {
        "type",
        "role",
        "id",
        "call_id",
        "name",
        "status",
        "model",
        "response_id",
        "encrypted_content",
        "signature",
        "thought_signature",
    }
)
# What a field name looks like. An address, an e-mail or a sentence used as a key does not.
_FIELD_NAME: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")
# A whole string of this form is a file's bytes. A match inside it would be chance.
_EMBEDDED_FILE: Final = re.compile(r"data:[\w.+-]+/[\w.+-]+(?:;[\w.+=-]+)*;base64,[\w+/=-]*")


class TargetSecretsError(ValueError):
    """The variable held something other than the contract allows. Never carries a value."""


_held: dict[str, SecretStr] | None = None
_supplied = False
_refusal: str | None = None
_literals: list[tuple[str, str]] = []
_patterns: list[tuple[re.Pattern[str], str, str]] = []
_pieces: list[tuple[str, bool, str]] = []


def label(name: str) -> str:
    return f"[secret:{name}]"


def marker(name: str) -> str:
    return "{{secret:" + name + "}}"


def _own_text(names: Iterable[str]) -> str:
    """What the engine itself writes to the agents, in lower case: its prompt and the markers."""
    prompts = get_strix_resource_path("agents", "prompts")
    parts = [path.read_text(encoding="utf-8") for path in sorted(prompts.glob("*.jinja"))]
    parts += [
        f"{{{{secret:{name}}}}} {{{{secret:{name}|url}}}} "
        f"[secret:{name}] [secret:{name}|base64] [secret:{name}|partial]"
        for name in names
    ]
    return "\n".join(parts).lower()


def _check_value(name: str, value: Any) -> str:
    """The value of the secret ``name``, or the rule it breaks. The message never quotes it."""
    rule = None
    if not isinstance(value, str):
        rule = "is not a string"
    elif not MIN_VALUE_LENGTH <= len(value) <= MAX_VALUE_LENGTH:
        rule = f"must be {MIN_VALUE_LENGTH} to {MAX_VALUE_LENGTH} characters"
    elif not _VALUE.fullmatch(value) or _FORBIDDEN.intersection(value):
        rule = "must be printable ASCII without ' \" \\ ` or $"
    elif value != value.strip():
        rule = "starts or ends with a space"
    elif value.isdigit() and len(value) < MIN_DIGITS_LENGTH:
        rule = f"is only digits, so it needs at least {MIN_DIGITS_LENGTH} of them to be hidden"
    if rule is not None:
        raise TargetSecretsError(f"{ENV_NAME}: secret '{name}' {rule}")
    return str(value)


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
    if not all(_NAME.fullmatch(name) for name in data):
        raise TargetSecretsError(
            f"{ENV_NAME}: a secret name must be lowercase letters, digits and '_', "
            "starting with a letter, at most 32 characters"
        )
    values = {name: _check_value(name, value) for name, value in data.items()}
    own_text = _own_text(values)
    for name, value in values.items():
        if value.lower() in own_text:
            raise TargetSecretsError(
                f"{ENV_NAME}: secret '{name}' is a word the engine's own instructions use, so it "
                "cannot be hidden. A login that is no secret can go in the instructions instead"
            )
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
    global _held, _literals, _patterns, _pieces  # noqa: PLW0603
    _held = {name: SecretStr(value) for name, value in values.items()}
    _literals, _patterns = _build_masks(values)
    _pieces = _build_pieces(values)


def names_in(text: str) -> list[str]:
    """The names of the held secrets whose value ``text`` contains."""
    return [
        name
        for name, secret in (_held or {}).items()
        if secret.get_secret_value().lower() in text.lower()
    ]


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
    global _held, _supplied, _refusal, _literals, _patterns, _pieces  # noqa: PLW0603
    _held = None
    _supplied = False
    _refusal = None
    _literals = []
    _patterns = []
    _pieces = []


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


def _build_pieces(values: dict[str, str]) -> list[tuple[str, bool, str]]:
    """Every form a cut can leave a piece of: its text, whether case matters, and the label."""
    pieces: list[tuple[str, bool, str]] = []
    for name, value in values.items():
        piece_label = f"[secret:{name}|partial]"
        forms = {value.lower(), quote(value, safe="").lower()}
        pieces += [(form, False, piece_label) for form in sorted(forms)]
        pieces += [(form, True, piece_label) for form in sorted(_b64_forms(value))]
        for other, other_value in values.items():
            if other != name:
                pieces += [
                    (form, True, f"[secret:{name}:{other}|partial]")
                    for form in sorted(_b64_forms(f"{value}:{other_value}"))
                ]
    return pieces


def mask_text(text: str, *, words: bool = True) -> str:
    """``text`` with every held value replaced by its label. Unchanged when none is held.

    ``words=False`` leaves out the values that are one plain word.
    """
    if not _held or not text:
        return text
    for literal, replacement in _literals:
        if literal in text:
            text = text.replace(literal, replacement)
    lowered: str | None = None
    for pattern, anchor, replacement in _patterns:
        if not words and pattern.pattern.isalpha():  # a word's pattern is the word itself
            continue
        if anchor:
            lowered = text.lower() if lowered is None else lowered
            if anchor not in lowered:
                continue
        masked = pattern.sub(replacement, text)
        if masked != text:
            text = masked
            lowered = None
    return text


def _mask_key(key: Any) -> Any:
    """A dict's key, masked unless it can be a field name that contains the value by chance.

    Whoever reads the data back looks a field up by its name, and a value that is one plain word
    (``user``) can be part of one (``user_id``). Any other value cannot, and a key that holds it
    is data: a model may well key an object by the account's e-mail.
    """
    if not isinstance(key, str):
        return key
    return mask_text(key, words=not _FIELD_NAME.fullmatch(key))


def mask_value(value: Any) -> Any:
    """A copy of ``value`` with :func:`mask_text` applied to every string in it.

    Field names stay (:func:`_mask_key`). A store whose keys are always data (a target, an
    account) masks those itself. A number that spells a value becomes its label.
    """
    if not _held:
        return value
    masked: Any = value
    if isinstance(value, str):
        if not (value.startswith("data:") and _EMBEDDED_FILE.fullmatch(value)):
            masked = mask_text(value)
    elif isinstance(value, dict):
        masked = {_mask_key(key): mask_value(item) for key, item in value.items()}
    elif isinstance(value, list):
        masked = [mask_value(item) for item in value]
    elif isinstance(value, tuple):
        masked = tuple(mask_value(item) for item in value)
    elif isinstance(value, int | float) and not isinstance(value, bool):
        text = mask_text(str(value))
        masked = value if text == str(value) else text
    return masked


def mask_items(value: Any) -> Any:
    """Conversation items with the text they carry masked, and still items a provider takes."""
    if not _held:
        return value
    if isinstance(value, dict):
        masked: dict[Any, Any] = {}
        for key, item in value.items():
            if key in _ITEM_STRUCTURE:
                masked[key] = item
            elif key == "arguments" and isinstance(item, str):
                masked[key] = mask_arguments(item)
            else:
                masked[key] = mask_items(item)
        return masked
    if isinstance(value, list):
        return [mask_items(item) for item in value]
    return mask_value(value)


def _mask_parsed(text: str, **options: Any) -> str:
    try:
        parsed = json.loads(text)
    except ValueError:
        return mask_text(text)
    if not isinstance(parsed, dict | list):
        return mask_text(text)
    masked = mask_value(parsed)
    return text if masked == parsed else json.dumps(masked, ensure_ascii=False, **options)


def mask_arguments(raw: str) -> str:
    """A tool's JSON arguments with every held value masked, still valid JSON.

    Always parsed: the model may spell a letter of a value as an escape.
    """
    return _mask_parsed(raw) if _held else raw


def mask_json(text: str, **options: Any) -> str:
    """JSON text that this process wrote, with every held value masked in its strings.

    Masked as plain text it could lose a field name that contains a value, and the reader would
    not find the field. It is parsed only when something in it matches, and ``options`` go to
    ``json.dumps`` then. Text that is not JSON is masked as text.
    """
    return text if mask_text(text) == text else _mask_parsed(text, **options)


def _piece_at_end(text: str, form: str) -> int:
    """The length of the longest beginning of ``form`` that ``text`` ends with, or 0."""
    tail = text[-(len(form) - 1) :]
    at = tail.find(form[:MIN_PIECE_LENGTH])
    while at != -1:
        if form.startswith(tail[at:]):
            return len(tail) - at
        at = tail.find(form[:MIN_PIECE_LENGTH], at + 1)
    return 0


def mask_cut(text: str, *, start: bool = False, end: bool = False) -> str:
    """``text`` with the piece of a value hidden that a cut left at its start or its end.

    A long output is shortened in the middle, and a running process hands its output over in
    parts, so a value can end up half in one text and half in the next, where no mask sees it
    whole. A piece shorter than ``MIN_PIECE_LENGTH`` stays.
    """
    if not _pieces or not text:
        return text
    reach = max(len(form) for form, _, _ in _pieces)
    if end:
        edge = text[-reach:]
        folded = edge.lower()
        size, piece_label = max(
            (_piece_at_end(edge if cased else folded, form), piece_label)
            for form, cased, piece_label in _pieces
        )
        if size:
            text = text[:-size] + piece_label
    if start:
        edge = text[:reach][::-1]
        folded = edge.lower()
        size, piece_label = max(
            (_piece_at_end(edge if cased else folded, form[::-1]), piece_label)
            for form, cased, piece_label in _pieces
        )
        if size:
            text = piece_label + text[size:]
    return text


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
        "digits_only_length": MIN_DIGITS_LENGTH,
        "forbidden_characters": "".join(sorted(_FORBIDDEN)),
        "markers": sorted(SUBSTITUTING_TOOLS),
    }
