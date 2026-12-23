"""Target credentials handed to this one process for one run, masked wherever they could land.

The ShvIA Desktop can give a run the login and password of a test account on the target. They
travel in the child's environment under :data:`ENV_NAME`, a name that is not an alias of any
setting (``persist_current`` copies every aliased variable into ``~/.strix/cli-config.json``),
as a small JSON object of named values. ``main()`` takes the variable as its first statements,
next to the run's model key (``strix.config.ephemeral``): it leaves ``os.environ`` whatever it
holds, a malformed value is refused whole and never repaired, and a good one is kept here, in
memory only. Nothing persists it; a resume gets it again from the Desktop or runs without it.

Two layers use the held values:

* **Masking (level A).** Every occurrence of a value is replaced with a fixed label,
  ``[secret:<name>]``, before anything is written or sent to a model: :func:`mask_text` for plain
  text, :func:`mask_json`, :func:`mask_value` and :func:`mask_items` for structured data, whose
  field names, ids and sealed content they leave alone, and :func:`mask_output` for what a shell
  printed. The occurrences are all found first, in the text as it came, and then hidden together,
  so one value that contains another, or overlaps it, leaves nothing behind.
* **Markers (level B).** The model is told the names, never the values, and writes
  ``{{secret:<name>}}`` (or ``{{secret:<name>|url}}``, percent-encoded) in the arguments of the
  tools that act inside the sandbox. :func:`substitute` puts the values in just before such a
  tool runs; what the tool returns is masked before the model sees it.

What counts as an occurrence: letters and digits in any case; every other character also in its
percent (also doubly percent), JSON ``\\u`` and ``\\/`` (at any JSON nesting depth up to four) and
HTML entity forms; and the base64 of a value, wherever it starts inside a longer encoded text and
even when line breaks cut it.

A value that ordinary text also contains cannot be hidden without hiding that text with it, so
:func:`parse` refuses it.

Everything here is inert when the variable is absent.
"""

from __future__ import annotations

import base64
import contextlib
import html
import json
import logging
import os
import re
import string
import sys
from bisect import bisect_left, bisect_right
from dataclasses import dataclass, replace
from itertools import pairwise
from typing import TYPE_CHECKING, Any, Final
from urllib.parse import quote, unquote_plus

from pydantic import SecretStr

from strix.utils.resource_paths import get_strix_resource_path


if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator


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

# A name is what the model writes in a marker and what the label shows.
_NAME: Final = re.compile(r"[a-z][a-z0-9_]{0,31}")
# Printable ASCII. The five characters below are refused, not escaped: a value is put verbatim
# into shell commands (inside single quotes), JSON bodies and Python strings the model writes
# around a marker it cannot see through, and each of them would break one of those contexts.
_FORBIDDEN: Final = frozenset("'\"\\`$")
_VALUE: Final = re.compile(r"[\x20-\x7e]+")

MARKER: Final = re.compile(r"\{\{secret:([a-z][a-z0-9_]{0,31})(\|url)?\}\}")
_STAND_IN: Final = re.compile(r"\{\{secret:[a-z]|\[secret:[a-z]")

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
# A whole long string of this form is a file's bytes. A short value turns up in one by chance, so
# only the base64 of a value, which keeps the case, is looked for in it.
_FILE_SIZE: Final = 65_536
_EMBEDDED_FILE: Final = re.compile(r"data:[\w.+-]+/[\w.+-]+(?:;[\w.+=-]+)*;base64,[\w+/=-]*")

# A line break an encoder put inside base64, as it is or escaped in JSON.
_LINE_BREAK: Final = r"(?:\r?\n|(?:\\{1,8}r)?\\{1,8}n)?"
# What breaks the text a shell printed. The name of the group is the kind of break:
#   move   an escape sequence or a control character. A line editor redraws what is typed with them;
#   line   the end of a line, also as JSON and ``repr`` spell it, a backslash and an n;
#   cut    the notice the SDK leaves where it shortened the output.
_BREAK: Final = re.compile(
    r"(?P<move>\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[ -/]*[0-~]?"
    r"|\r(?!\n)|[\x00-\x08\x0b\x0c\x0e-\x1a\x1c-\x1f\x7f])"
    r"|(?P<line>\r?\n|(?:\\{1,8}r)?\\{1,8}n)"
    r"|(?P<cut>…\d+ (?:tokens|chars) truncated…)"
)
# What can stand between a value and the end of a line that cut it: the quote and the brackets of
# ``repr(text[:350])``, the padding of a column, the backslash of a line editor.
_CLOSING: Final = " \t\"'`)]}>,;\\"
_LOWER: Final = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)
# The domain of an e-mail address is public, and most often the target's own.
_EMAIL: Final = re.compile(r"[^@\s]+(@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,})")
# What a document or phone number is punctuated with. Every site does it its own way.
_PUNCTUATED: Final = re.compile(r"[ ./()+-]")
_BETWEEN_DIGITS: Final = r"(?:[ ./()-]|\\/|%2[089Ff]){0,3}"


class TargetSecretsError(ValueError):
    """The variable held something other than the contract allows. Never carries a value."""


@dataclass(frozen=True)
class _Form:
    """One way to write a value: how to find it whole, and what it is hidden with."""

    pattern: re.Pattern[str]
    # The text holds at least one of these wherever the pattern matches; empty when unknown.
    hints: tuple[str, ...]
    cased: bool
    name: str
    label: str
    # The part of the value it finds, in lower case, when it is not the whole.
    part: str = ""


@dataclass(frozen=True)
class _Piece:
    """The text of a form, for finding a part of it where an output was cut."""

    text: str
    label: str
    # Base64: the case counts, and no ordinary text looks like a part of it.
    encoded: bool = False
    # The length of the domain, with its @, when the value is an e-mail address.
    domain: int = 0


@dataclass(frozen=True)
class _Found:
    """A piece of a value in a text: where, which part of the value, and beside which break."""

    start: int
    end: int
    piece: _Piece
    part: str  # "head", "middle" or "tail"
    beside: str  # the kind of break, or "nothing"


_held: dict[str, SecretStr] | None = None
_supplied = False
_refusal: str | None = None
_forms: list[_Form] = []
_encoded: list[_Form] = []
_pieces: list[_Piece] = []
_shortest = 0
# The run's own targets and paths, in lower case: a mere piece of a value that is also here stays.
_public = ""


def label(name: str) -> str:
    return f"[secret:{name}]"


def marker(name: str) -> str:
    return "{{secret:" + name + "}}"


def stands_in(text: str) -> bool:
    """Whether ``text`` refers to a secret, by a marker or by a label."""
    return _STAND_IN.search(text) is not None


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


def _ordinary(value: str) -> str | None:
    """Why ordinary text can hold ``value`` too, or ``None``."""
    if len(value) < MIN_VALUE_LENGTH:
        return f"is shorter than {MIN_VALUE_LENGTH} characters"
    if value.isalpha():
        return "is one plain word"
    if value.isdigit() and len(value) < MIN_DIGITS_LENGTH:
        return f"is only digits, and fewer than {MIN_DIGITS_LENGTH}"
    return None


def _check_value(name: str, value: Any, own_text: str) -> str:
    """The value of the secret ``name``, or the rule it breaks. The message never quotes it."""
    rule = None
    if not isinstance(value, str):
        rule = "is not a string"
    elif len(value) > MAX_VALUE_LENGTH:
        rule = f"is longer than {MAX_VALUE_LENGTH} characters"
    elif not _VALUE.fullmatch(value) or _FORBIDDEN.intersection(value):
        rule = "must be printable ASCII without ' \" \\ ` or $"
    elif value != value.strip():
        rule = "starts or ends with a space"
    elif ordinary := _ordinary(value) or (
        "is a word the engine's own instructions use" if value.lower() in own_text else None
    ):
        rule = (
            f"{ordinary}, so it cannot be hidden: ordinary text holds it too. A login that is no "
            f"secret can go in the instructions; a password needs {MIN_VALUE_LENGTH} characters "
            "or more, one of them a digit or a symbol"
        )
    if rule is not None:
        raise TargetSecretsError(f"{ENV_NAME}: secret '{name}' {rule}")
    return str(value)


def parse(raw: str) -> dict[str, str]:
    """Check the variable's text against the contract and return the named values."""
    if len(raw.encode("utf-8", errors="replace")) > MAX_ENV_BYTES:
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
    except (ValueError, RecursionError):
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
    own_text = _own_text(data)
    return {name: _check_value(name, value, own_text) for name, value in data.items()}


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
    global _held, _forms, _encoded, _pieces, _shortest  # noqa: PLW0603
    _held = {name: SecretStr(value) for name, value in values.items()}
    _encoded = _encoded_forms(values)
    _forms = [*_plain_forms(values), *_encoded]
    _pieces = _build_pieces(values)
    # No form of a value is shorter than the value, or than its shortest fragment.
    _shortest = min([MIN_VALUE_LENGTH, *(len(value) for value in values.values())])


def names_in(text: str) -> list[str]:
    """The names of the held secrets that ``text`` has whole, in any form."""
    whole = (form for form in _forms if not form.part)
    return list(dict.fromkeys(form.name for form in whole if form.pattern.search(text)))


def keep_visible(text: str) -> None:
    """Do not hide a mere piece of a value that ``text``, the run's targets and paths, has too."""
    global _public, _forms  # noqa: PLW0603
    _public = f"{_public}\n{text.lower()}"
    _forms = [form for form in _forms if not form.part or form.part not in _public]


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
    global _held, _supplied, _refusal, _forms, _encoded, _pieces, _shortest, _public  # noqa: PLW0603
    _held = None
    _supplied = False
    _refusal = None
    _forms = []
    _encoded = []
    _pieces = []
    _shortest = 0
    _public = ""


def _char_forms(char: str) -> str:
    """One character of a value in every textual form masking catches (case-insensitive)."""
    if char.isalnum():
        return re.escape(char)
    code = ord(char)
    forms = [
        # As it is, or after a backslash: JSON's \/, a shell's \&, a regular expression's \-.
        rf"\\{{0,8}}{re.escape(char)}",
        f"%{code:02x}",
        f"%25{code:02x}",
        # JSON's \uHHHH, with its backslash doubled by each JSON level it was quoted in.
        rf"(?:\\){{1,8}}u{code:04x}",
        f"&#0*{code};",
        f"&#x0*{code:x};",
    ]
    if char == " ":
        forms.append(r"\+")
    named = {"&": "&amp;", "<": "&lt;", ">": "&gt;"}.get(char)
    if named:
        forms.append(re.escape(named))
    return "(?:" + "|".join(forms) + ")"


def _plain_form(value: str, name: str) -> _Form:
    digits = _PUNCTUATED.sub("", value)
    if digits.isdigit() and len(digits) >= 10:
        pattern = re.compile(_BETWEEN_DIGITS.join(digits))
        return _Form(pattern, (), cased=False, name=name, label=label(name))
    runs = re.findall(r"[A-Za-z0-9]+", value)
    return _Form(
        re.compile("".join(_char_forms(char) for char in value), re.IGNORECASE),
        # The longest run of letters and digits, which every one of its forms holds as it is.
        (max(runs, key=len).lower(),) if runs else (),
        cased=False,
        name=name,
        label=label(name),
    )


def _written(value: str) -> list[str]:
    """``value``, and what a form decoder makes of it when it was sent without encoding."""
    decoded = unquote_plus(value)
    words = all(word.isalpha() or word.isdigit() for word in decoded.split())
    return [value] if decoded == value or words or _ordinary(decoded) else [value, decoded]


def _cut_by_url(value: str, name: str) -> Iterator[_Form]:
    """What is left of ``value`` as a parameter that was not encoded: a URL ends it at # or &."""
    for index, char in enumerate(value):
        if char in "#&" and not _ordinary(value[:index]):
            whole = _plain_form(value[:index], name)
            pattern = rf"(?:(?<==)|(?<=%3d))(?:{whole.pattern.pattern})(?![a-z0-9])"
            yield replace(
                whole,
                pattern=re.compile(pattern, re.IGNORECASE),
                label=f"[secret:{name}|partial]",
                part=value[:index].lower(),
            )


def _plain_forms(values: dict[str, str]) -> list[_Form]:
    forms = [_plain_form(text, name) for name, value in values.items() for text in _written(value)]
    for name, value in values.items():
        forms += _cut_by_url(value, name)
    return forms


def _b64_core(value: str, offset: int) -> str:
    """The base64 characters that come from ``value`` alone when it starts ``offset`` bytes into a
    group of three: the ones at its ends also depend on what surrounds it."""
    encoded = base64.b64encode(b"\0" * offset + value.encode("ascii")).decode("ascii")
    return encoded[-(-8 * offset // 6) : 8 * (offset + len(value)) // 6]


def _b64_char(char: str) -> str:
    return {
        "+": r"(?:[+ -]|%(?:25)?2[Bb])",
        "/": r"(?:\\{0,8}/|_|%(?:25)?2[Ff])",
        "=": r"(?:=|%(?:25)?3[Dd])",
    }.get(char, char)


def _b64_form(value: str, offset: int, name: str) -> _Form:
    core = _b64_core(value, offset)
    pattern = _LINE_BREAK.join(_b64_char(char) for char in core)
    if offset == 0:
        # Alone, the value also decides the last character and the padding.
        rest = base64.b64encode(value.encode("ascii")).decode("ascii")[len(core) :].rstrip("=")
        ending = "".join(_LINE_BREAK + _b64_char(char) for char in rest)
        pattern += f"(?:{ending}(?:{_LINE_BREAK}{_b64_char('=')}){{0,2}})?" if rest else ""
    # Two stretches of letters and digits, of which a line break can cut only one.
    size = 6 if len(core) >= 16 else 3
    stretches = [
        run[start : start + size]
        for run in re.findall(r"[A-Za-z0-9]+", core)
        for start in range(0, len(run) - size + 1, size)
    ][:2]
    hints = tuple(stretches) if len(stretches) == 2 else ()
    hidden = f"[secret:{name}|base64]"
    return _Form(re.compile(pattern), hints, cased=True, name=name, label=hidden)


def _encoded_forms(values: dict[str, str]) -> list[_Form]:
    forms = [_b64_form(value, at, name) for name, value in values.items() for at in range(3)]
    # An HTTP Basic credential, under one label.
    for first, first_value in values.items():
        for second, second_value in values.items():
            if first != second:
                forms.append(_b64_form(f"{first_value}:{second_value}", 0, f"{first}:{second}"))
    return forms


def _ways(text: str) -> list[str]:
    """``text`` as it is and as a URL (from Python and from JavaScript), HTML and JSON write it."""
    return [
        text,
        quote(text, safe=""),
        quote(text, safe="!'()*~"),
        html.escape(text, quote=False),
        text.replace("/", "\\/"),
    ]


def _build_pieces(values: dict[str, str]) -> list[_Piece]:
    pieces: list[_Piece] = []
    for name, value in values.items():
        hidden = f"[secret:{name}|partial]"
        email = _EMAIL.fullmatch(value)
        domain = email.group(1) if email else ""
        for text in _written(value):
            for way, public in zip(_ways(text), _ways(domain), strict=True):
                pieces.append(_Piece(way.lower(), hidden, domain=len(public)))
        for offset in range(3):
            core = _b64_core(value, offset)
            pieces.append(_Piece(core, hidden, encoded=True))
            pieces.append(_Piece(core.replace("+", "-").replace("/", "_"), hidden, encoded=True))
    return list(dict.fromkeys(pieces))


_Span = tuple[int, int, str]


def _spans(text: str, forms: list[_Form]) -> Iterator[_Span]:
    """Where ``text`` holds a value whole, in any form, each found on its own."""
    lowered: str | None = None
    for form in forms:
        if form.hints:
            if not form.cased and lowered is None:
                lowered = text.lower()
            searched = text if form.cased or lowered is None else lowered
            if not any(hint in searched for hint in form.hints):
                continue
        for match in form.pattern.finditer(text):
            yield match.start(), match.end(), form.label


def _hide(text: str, spans: Iterable[_Span]) -> str:
    """``text`` with every span replaced by its label; spans that overlap become one."""
    parts: list[str] = []
    position = covered = longest = 0
    for start, end, span_label in sorted(spans):
        if parts and start < covered:
            covered = max(covered, end)
            if end - start > longest:
                longest, parts[-1] = end - start, span_label
            position = covered
            continue
        parts += [text[position:start], span_label]
        position = covered = end
        longest = end - start
    return "".join(parts) + text[position:] if parts else text


def mask_text(text: str) -> str:
    """``text`` with every held value replaced by its label. Unchanged when none is held."""
    if not _held or len(text) < _shortest:
        return text
    return _hide(text, _spans(text, _forms))


def _mask_key(key: Any) -> Any:
    """A dict's key, masked unless it is a field name that merely contains a value.

    Whoever reads the data back looks a field up by its name. A key that is a value, or that no
    field would be called, is data: a model may well key an object by the account's e-mail.
    """
    if not isinstance(key, str):
        return key
    if _FIELD_NAME.fullmatch(key) and not any(
        secret.get_secret_value().lower() == key.lower() for secret in (_held or {}).values()
    ):
        return key
    return mask_text(key)


def mask_value(value: Any) -> Any:
    """A copy of ``value`` with :func:`mask_text` applied to every string in it.

    Field names stay (:func:`_mask_key`). A number that spells a value becomes its label.
    """
    if not _held:
        return value
    masked: Any = value
    if isinstance(value, str):
        if len(value) > _FILE_SIZE and _EMBEDDED_FILE.fullmatch(value):
            masked = _hide(value, _spans(value, _encoded))
        else:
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
        if not isinstance(parsed, dict | list):
            return mask_text(text)
        masked = mask_value(parsed)
        if masked == parsed:
            return text
        written = json.dumps(masked, ensure_ascii=False, **options)
        try:
            written.encode("utf-8")
        except UnicodeEncodeError:  # half of a surrogate pair can only be written as an escape
            written = json.dumps(masked, **options)
    except (ValueError, RecursionError):
        return mask_text(text)
    return written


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


def _folded(text: str) -> str:
    """``text`` in lower case with every character in its place: one letter, the Turkish capital I
    with a dot, becomes two characters in :meth:`str.lower`."""
    lowered = text.lower()
    return lowered if len(lowered) == len(text) else text.translate(_LOWER)


def _beginning_at_end(text: str, form: str) -> int:
    """The length of the longest beginning of ``form`` that ``text`` ends with, or 0."""
    tail = text[-len(form) :]
    at = tail.find(form[:4])
    while at != -1:
        if form.startswith(tail[at:]):
            return len(tail) - at
        at = tail.find(form[:4], at + 1)
    return 0


def _beside_breaks(
    text: str, start: int, end: int, before: str | None, after: str | None
) -> Iterator[_Found]:
    """Pieces of a value in ``text[start:end]``, given the kinds of break around it."""
    start = end - len(text[start:end].lstrip(" "))
    # With and without what closes the text around a value, because a value can end like that too.
    stops = {end, start + len(text[start:end].rstrip(_CLOSING))}
    if after == "move" and text[end - 2 : end - 1] == text[end - 1 : end]:
        stops.add(end - 1)  # vim writes the character of the last column twice
    for stop in stops:
        stretch = text[start:stop]
        if len(stretch) < 4:
            continue
        folded = _folded(stretch)
        for piece in _pieces:
            seen = stretch if piece.encoded else folded
            if after and (size := _beginning_at_end(seen, piece.text)):
                yield _Found(stop - size, stop, piece, "head", after)
            if before and (size := _beginning_at_end(seen[::-1], piece.text[::-1])) > piece.domain:
                yield _Found(start, start + size, piece, "tail", before)
            if before and after and 0 <= piece.text.find(seen) < len(piece.text) - piece.domain:
                weaker = next(kind for kind in ("line", "move", "cut") if kind in (before, after))
                yield _Found(start, stop, piece, "middle", weaker)


def _beside_nothing(text: str) -> Iterator[_Found]:
    """Long beginnings and ends of a value where a program cut it and left no mark: in a column of
    a table, in one side of a comparison, in a row of a dump."""
    folded = _folded(text)
    for piece in _pieces:
        seen = text if piece.encoded else folded
        for part in ("head", "tail"):
            source, form = (seen, piece.text) if part == "head" else (seen[::-1], piece.text[::-1])
            at = source.find(form[:8])
            while at != -1:
                size = len(os.path.commonprefix([source[at : at + len(form)], form]))
                first = at if part == "head" else len(text) - at - size
                # Beside a cut there is a space, a quote or a border. A letter or a digit makes it
                # another name: ``usuario_teste_02``, when the login is ``usuario_teste_01``. The
                # letter of a tab that is spelled ``\\t`` does not.
                beyond = source[at + size : at + size + 2]
                spelled = part == "tail" and beyond == "t\\"
                if piece.encoded or spelled or not beyond[:1].isalnum():
                    yield _Found(first, first + size, piece, part, "nothing")
                at = source.find(form[:8], at + size)


def _says_enough(text: str, found: _Found, *, redrawn: bool) -> bool:
    """Whether a piece is long enough, beside this kind of break, to be hidden.

    Where a value was certainly cut or redrawn, a few characters are. Elsewhere the same characters
    are more often ordinary text: a word, a year, a colleague's address. Hiding those would hide
    what a scan found, and tell the reader how the value begins.
    """
    piece, part = found.piece, text[found.start : found.end]
    size, least = len(part), 4
    if redrawn:
        return size >= least
    if found.beside == "cut":
        least = 6 if piece.encoded or part.isalpha() or part.isdigit() else 4
    elif piece.encoded:
        least = 8
    else:
        core = part.strip(string.punctuation)
        # One symbol beside a word or a number ends a sentence. A row of them does not.
        plain = len(part) - len(core) < 2
        size = 0 if plain and core.isalpha() else len(part)
        least = 10 if plain and _PUNCTUATED.sub("", core).isdigit() else 6
        if piece.domain:
            # Of an e-mail address, only a beginning that goes past the @, and half when unmarked.
            half = len(piece.text) // 2 if found.beside == "nothing" else 0
            if found.part != "head" or len(part) <= max(half, len(piece.text) - piece.domain):
                size = 0
    return size >= least and part.lower() not in _public


def _hidden_pieces(text: str, pieces: Iterable[_Found]) -> Iterator[_Span]:
    """The pieces to hide. An escape sequence alone proves nothing: a color ends with one, and the
    value of a header with a carriage return. A redraw shows the same part growing key by key."""
    pieces = list(pieces)
    sizes: dict[tuple[str, str], set[int]] = {}
    for found in pieces:
        if found.beside == "move":
            sizes.setdefault((found.piece.label, found.part), set()).add(found.end - found.start)
    redrawn = {
        hidden for (hidden, _), seen in sizes.items() if any({n + 1, n + 2} <= seen for n in seen)
    }
    for found in pieces:
        again = found.beside == "move" and found.piece.label in redrawn
        if _says_enough(text, found, redrawn=again):
            yield found.start, found.end, found.piece.label


def mask_cut(text: str, *, start: bool = False, end: bool = False) -> str:
    """``text`` masked, with the piece of a value hidden that a cut left at its start or its end."""
    if not _held or not text:
        return text
    pieces = _beside_breaks(text, 0, len(text), "cut" if start else None, "cut" if end else None)
    return _hide(text, [*_spans(text, _forms), *_hidden_pieces(text, pieces)])


def _met_by_chance(text: str, start: int, end: int, lines: list[int]) -> bool:
    """Whether a value found over the end of one line is two words, each on its own line: a list
    that prints ``cliente`` and then ``1`` does not show the login ``cliente1``."""
    inner = lines[bisect_right(lines, start) : bisect_left(lines, end)]
    if len(inner) != 1:
        return False
    sides = [text[left:right] for left, right in pairwise([start, *inner, end])]
    return any(side.isalpha() for side in sides) and all(
        side.isalpha() or side.isdigit() for side in sides
    )


def mask_output(text: str, *, continued: bool = False, running: bool = False) -> str:
    """What a shell printed, masked, with the pieces of a value hidden where the output is cut.

    Values are looked for in the text without its escape sequences and line breaks, so one that a
    program colored or wrapped is found whole. No mask sees a value whole where the output lost a
    part of it: between two reads of a running process (``continued``, ``running``), where the SDK
    or a program shortened it, and where a line editor printed a typed value once per key, one
    character longer each time. There the piece is hidden, when it says enough.
    """
    if not _held or not text:
        return text
    parts: list[str] = []
    breaks: list[tuple[int, int, str]] = []
    lines: list[int] = []
    # From which character of the joined text on, how much further on it stands in ``text``.
    since, shift = [0], [0]
    position = 0
    for match in _BREAK.finditer(text):
        kind, start, end = str(match.lastgroup), *match.span()
        at = start - shift[-1]
        if kind == "cut":
            breaks.append((at, end - shift[-1], kind))
            continue
        parts.append(text[position:start])
        position = end
        since.append(at)
        shift.append(shift[-1] + end - start)
        breaks.append((at, at, kind))
        if kind == "line":
            lines.append(at)
    joined = "".join([*parts, text[position:]])
    breaks.append((len(joined), len(joined), "cut" if running else "line"))

    pieces = list(_beside_nothing(joined))
    position, before = 0, "cut" if continued else "line"
    for start, end, after in breaks:
        pieces += _beside_breaks(joined, position, start, before, after)
        position, before = end, after

    def original(index: int) -> int:
        return index + shift[bisect_right(since, index) - 1]

    return _hide(
        text,
        (
            (original(start), original(end - 1) + 1, hidden)
            for start, end, hidden in [*_spans(joined, _forms), *_hidden_pieces(joined, pieces)]
            if not _met_by_chance(joined, start, end, lines)
        ),
    )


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
        "plain_word_refused": True,
        "forbidden_characters": "".join(sorted(_FORBIDDEN)),
        "markers": sorted(SUBSTITUTING_TOOLS),
    }
