"""A bootstrap that dies mid-setup must not leave its transport behind.

The bootstrap now runs concurrently with the scan start, so teardown can
cancel it at any await — including inside ``Client.connect()``, where the
client exists but no caller will ever see it to close it.
"""

from __future__ import annotations

import asyncio
import sys
import types
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

import pytest

from strix.runtime import caido_bootstrap
from strix.runtime.caido_bootstrap import _scope_allowlist, bootstrap_caido, start_proxy_fallback


if TYPE_CHECKING:
    from collections.abc import Sequence


class _FakeExecResult:
    stderr = b""
    exit_code = 0

    def __init__(self, stdout: str) -> None:
        self.stdout = stdout

    def ok(self) -> bool:
        return True


class _FakeSession:
    async def exec(self, *_args: Any, **_kwargs: Any) -> _FakeExecResult:
        return _FakeExecResult('{"data":{"loginAsGuest":{"token":{"accessToken":"t"}}}}')


@dataclass
class _FakeProject:
    id: str
    name: str = "sandbox"


class _FakeProjectSDK:
    def __init__(
        self,
        *,
        create_errors: list[BaseException] | None = None,
        select_errors: list[BaseException] | None = None,
        projects: list[_FakeProject] | None = None,
    ) -> None:
        self.create_errors = list(create_errors or [])
        self.select_errors = list(select_errors or [])
        self.projects = projects or []
        self.create_calls = 0
        self.selected_ids: list[str] = []
        self.list_calls = 0

    async def create(self, _options: Any) -> _FakeProject:
        self.create_calls += 1
        if self.create_errors:
            raise self.create_errors.pop(0)
        return _FakeProject("created")

    async def select(self, project_id: str) -> _FakeProject:
        self.selected_ids.append(project_id)
        if self.select_errors:
            raise self.select_errors.pop(0)
        return _FakeProject(project_id)

    async def list(self) -> list[_FakeProject]:
        self.list_calls += 1
        return self.projects


class _FakeClient:
    def __init__(
        self,
        connect_error: BaseException | None = None,
        *,
        project: _FakeProjectSDK | None = None,
    ) -> None:
        self.connect_error = connect_error
        self.project = project or _FakeProjectSDK()
        self.closed = False

    async def connect(self) -> None:
        if self.connect_error is not None:
            raise self.connect_error

    async def aclose(self) -> None:
        self.closed = True


class _FakeClientFactory:
    def __init__(self, clients: list[_FakeClient]) -> None:
        self.clients = iter(clients)
        self.calls: list[tuple[tuple[Any, ...], dict[str, Any]]] = []

    def __call__(self, *args: Any, **kwargs: Any) -> _FakeClient:
        self.calls.append((args, kwargs))
        return next(self.clients)


def _install_sdk(
    monkeypatch: pytest.MonkeyPatch,
    clients: list[_FakeClient],
) -> _FakeClientFactory:
    factory = _FakeClientFactory(clients)
    sdk = types.ModuleType("caido_sdk_client")
    sdk.Client = factory  # type: ignore[attr-defined]
    sdk.TokenAuthOptions = lambda token: token  # type: ignore[attr-defined]
    sdk_types = types.ModuleType("caido_sdk_client.types")
    sdk_types.CreateProjectOptions = lambda **kwargs: kwargs  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "caido_sdk_client", sdk)
    monkeypatch.setitem(sys.modules, "caido_sdk_client.types", sdk_types)
    return factory


def _setup_clients(
    project: _FakeProjectSDK,
    count: int,
    *,
    connect_errors: list[BaseException | None] | None = None,
) -> list[_FakeClient]:
    """One client per setup attempt, all sharing the same server-side project state."""
    errors: list[BaseException | None] = list(connect_errors or [])
    errors += [None] * (count - len(errors))
    return [_FakeClient(errors[i], project=project) for i in range(count)]


async def _bootstrap_expecting(
    monkeypatch: pytest.MonkeyPatch, errors: Sequence[BaseException]
) -> tuple[list[_FakeClient], list[float], BaseException]:
    """Run a bootstrap whose scan-client connections fail."""
    setup_client = _FakeClient()
    scan_clients = [_FakeClient(error) for error in errors]
    _install_sdk(monkeypatch, [setup_client, *scan_clients])
    sleep_calls: list[float] = []

    async def _sleep(delay: float) -> None:
        sleep_calls.append(delay)

    monkeypatch.setattr("strix.runtime.caido_bootstrap.asyncio.sleep", _sleep)

    with pytest.raises(BaseException) as exc_info:
        await bootstrap_caido(
            _FakeSession(),  # type: ignore[arg-type]
            host_url="http://host",
            container_url="http://container",
        )
    assert setup_client.closed
    return [setup_client, *scan_clients], sleep_calls, exc_info.value


async def test_cancellation_during_connect_closes_the_client(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clients, sleep_calls, error = await _bootstrap_expecting(
        monkeypatch,
        [asyncio.CancelledError()],
    )
    assert isinstance(error, asyncio.CancelledError)
    assert len(clients) == 2
    assert all(client.closed for client in clients)
    assert sleep_calls == []


async def test_failed_connect_closes_the_client(monkeypatch: pytest.MonkeyPatch) -> None:
    errors = [
        RuntimeError("first"),
        RuntimeError("second"),
        RuntimeError("last"),
    ]
    clients, sleep_calls, error = await _bootstrap_expecting(monkeypatch, errors)
    assert isinstance(error, RuntimeError)
    assert str(error) == "Caido client connect failed after 3 attempts"
    assert error.__cause__ is errors[-1]
    assert len(clients) == 4
    assert all(client.closed for client in clients)
    assert sleep_calls == [2.0, 4.0]


async def test_select_retries_without_creating_another_project(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    setup_project = _FakeProjectSDK(select_errors=[RuntimeError("not ready")])
    setup_clients = _setup_clients(setup_project, 2)
    returned_client = _FakeClient()
    factory = _install_sdk(monkeypatch, [*setup_clients, returned_client])
    sleep_calls: list[float] = []

    async def _sleep(delay: float) -> None:
        sleep_calls.append(delay)

    monkeypatch.setattr(
        "strix.runtime.caido_bootstrap.asyncio.sleep",
        _sleep,
    )

    result = await bootstrap_caido(
        _FakeSession(),  # type: ignore[arg-type]
        host_url="http://host",
        container_url="http://container",
    )

    assert result is returned_client
    assert setup_project.create_calls == 1
    assert setup_project.selected_ids == ["created", "created"]
    assert all(client.closed for client in setup_clients)
    assert factory.calls[0][1]["timeout_ms"] == 45_000
    assert factory.calls[1][1]["timeout_ms"] == 45_000
    assert factory.calls[2][1].get("timeout_ms") is None
    assert sleep_calls == [2.0]


async def test_create_failure_reuses_the_most_recent_sandbox_project(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    setup_project = _FakeProjectSDK(
        create_errors=[RuntimeError("create timed out")],
        projects=[
            _FakeProject("project-1"),
            _FakeProject("project-2"),
            _FakeProject("other", name="other"),
        ],
    )
    setup_clients = _setup_clients(setup_project, 2)
    returned_client = _FakeClient()
    _install_sdk(monkeypatch, [*setup_clients, returned_client])

    async def _sleep(_delay: float) -> None:
        pass

    monkeypatch.setattr("strix.runtime.caido_bootstrap.asyncio.sleep", _sleep)

    result = await bootstrap_caido(
        _FakeSession(),  # type: ignore[arg-type]
        host_url="http://host",
        container_url="http://container",
    )

    assert result is returned_client
    assert setup_project.create_calls == 1
    assert setup_project.list_calls == 1
    assert setup_project.selected_ids == ["project-2"]
    assert all(client.closed for client in setup_clients)


async def test_project_setup_failure_chains_last_error_and_closes_setup_client(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    errors: list[BaseException] = [
        RuntimeError("first"),
        RuntimeError("second"),
        RuntimeError("last"),
    ]
    setup_project = _FakeProjectSDK(select_errors=errors)
    setup_clients = _setup_clients(setup_project, 3)
    _install_sdk(monkeypatch, setup_clients)

    async def _sleep(_delay: float) -> None:
        pass

    monkeypatch.setattr("strix.runtime.caido_bootstrap.asyncio.sleep", _sleep)

    with pytest.raises(
        RuntimeError,
        match="Caido project setup failed after 3 attempts",
    ) as exc_info:
        await bootstrap_caido(
            _FakeSession(),  # type: ignore[arg-type]
            host_url="http://host",
            container_url="http://container",
        )

    assert exc_info.value.__cause__ is errors[-1]
    assert all(client.closed for client in setup_clients)
    assert setup_project.create_calls == 1
    assert setup_project.selected_ids == ["created", "created", "created"]


async def test_cancelled_project_setup_is_not_retried(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    setup_project = _FakeProjectSDK(select_errors=[asyncio.CancelledError()])
    setup_clients = _setup_clients(setup_project, 1)
    _install_sdk(monkeypatch, setup_clients)
    sleep_calls: list[float] = []

    async def _sleep(delay: float) -> None:
        sleep_calls.append(delay)

    monkeypatch.setattr(
        "strix.runtime.caido_bootstrap.asyncio.sleep",
        _sleep,
    )

    with pytest.raises(asyncio.CancelledError):
        await bootstrap_caido(
            _FakeSession(),  # type: ignore[arg-type]
            host_url="http://host",
            container_url="http://container",
        )

    assert setup_project.create_calls == 1
    assert setup_project.selected_ids == ["created"]
    assert sleep_calls == []
    assert all(client.closed for client in setup_clients)


async def test_setup_connect_failure_is_retried(monkeypatch: pytest.MonkeyPatch) -> None:
    setup_project = _FakeProjectSDK()
    setup_clients = _setup_clients(
        setup_project,
        2,
        connect_errors=[RuntimeError("gateway not ready")],
    )
    returned_client = _FakeClient()
    _install_sdk(monkeypatch, [*setup_clients, returned_client])
    sleep_calls: list[float] = []

    async def _sleep(delay: float) -> None:
        sleep_calls.append(delay)

    monkeypatch.setattr("strix.runtime.caido_bootstrap.asyncio.sleep", _sleep)

    result = await bootstrap_caido(
        _FakeSession(),  # type: ignore[arg-type]
        host_url="http://host",
        container_url="http://container",
    )

    assert result is returned_client
    assert setup_project.create_calls == 1
    assert setup_project.selected_ids == ["created"]
    assert setup_project.list_calls == 0
    assert sleep_calls == [2.0]


# --- _scope_allowlist (ENG-03 fatia 1, .continue/pentest/PENTEST-11 §6.1/§13.1) --------


def test_scope_allowlist_extracts_the_host_from_a_web_application_target() -> None:
    targets = [
        {"type": "web_application", "value": "https://example.com/login", "workspace_path": ""}
    ]
    assert _scope_allowlist(targets) == ["example.com"]


def test_scope_allowlist_passes_an_ip_address_target_through_as_is() -> None:
    targets = [{"type": "ip_address", "value": "10.0.0.5", "workspace_path": ""}]
    assert _scope_allowlist(targets) == ["10.0.0.5"]


def test_scope_allowlist_skips_targets_that_do_not_name_a_host() -> None:
    targets = [
        {
            "type": "repository",
            "value": "git@github.com:org/repo.git",
            "workspace_path": "/workspace/repo",
        },
        {"type": "local_code", "value": "/workspace/app", "workspace_path": "/workspace/app"},
    ]
    assert _scope_allowlist(targets) == []


def test_scope_allowlist_deduplicates_hosts() -> None:
    targets = [
        {"type": "web_application", "value": "https://example.com/a", "workspace_path": ""},
        {"type": "web_application", "value": "https://example.com/b", "workspace_path": ""},
    ]
    assert _scope_allowlist(targets) == ["example.com"]


def test_scope_allowlist_of_no_targets_is_empty() -> None:
    assert _scope_allowlist([]) == []


def test_scope_allowlist_skips_a_target_with_an_empty_value() -> None:
    targets = [{"type": "web_application", "value": "", "workspace_path": ""}]
    assert _scope_allowlist(targets) == []


def test_scope_allowlist_falls_back_to_the_raw_value_for_an_unparseable_url() -> None:
    """A malformed web_application value (no scheme) has no hostname per
    urlsplit -- falling back to the raw value keeps it in the allowlist
    (worse precision, never a silent drop) rather than disappearing."""
    targets = [{"type": "web_application", "value": "not-a-url", "workspace_path": ""}]
    assert _scope_allowlist(targets) == ["not-a-url"]


# --- bootstrap_caido wires _scope_allowlist into a Caido scope (best-effort) -----------


def _install_scope_create(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """Stub strix.tools.proxy.caido_api.scope_create and record its calls.

    bootstrap_caido imports it locally (``from strix.tools.proxy.caido_api
    import scope_create``) at call time, so patching the module attribute
    here is picked up without needing to fake the caido_sdk_client types
    scope_create itself would otherwise touch.
    """
    calls: list[dict[str, Any]] = []

    async def _fake_scope_create(
        client: Any, *, name: str, allowlist: list[str] | None = None, **_kwargs: Any
    ) -> None:
        calls.append({"client": client, "name": name, "allowlist": allowlist})

    monkeypatch.setattr(
        "strix.tools.proxy.caido_api.scope_create",
        _fake_scope_create,
    )
    return calls


async def test_bootstrap_creates_a_scope_from_authorized_targets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    setup_project = _FakeProjectSDK()
    setup_clients = _setup_clients(setup_project, 1)
    returned_client = _FakeClient()
    _install_sdk(monkeypatch, [*setup_clients, returned_client])
    scope_calls = _install_scope_create(monkeypatch)

    result = await bootstrap_caido(
        _FakeSession(),  # type: ignore[arg-type]
        host_url="http://host",
        container_url="http://container",
        scan_id="scan-abc123",
        authorized_targets=[
            {"type": "web_application", "value": "https://example.com/", "workspace_path": ""},
        ],
    )

    assert result is returned_client
    assert len(scope_calls) == 1
    assert scope_calls[0]["client"] is returned_client
    assert scope_calls[0]["name"] == "scan-abc123"
    assert scope_calls[0]["allowlist"] == ["example.com"]


async def test_bootstrap_skips_scope_creation_without_a_network_target(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Whitebox/local-code-only scan: never create a scope with an empty
    allowlist -- see _scope_allowlist's docstring for why."""
    setup_project = _FakeProjectSDK()
    setup_clients = _setup_clients(setup_project, 1)
    returned_client = _FakeClient()
    _install_sdk(monkeypatch, [*setup_clients, returned_client])
    scope_calls = _install_scope_create(monkeypatch)

    result = await bootstrap_caido(
        _FakeSession(),  # type: ignore[arg-type]
        host_url="http://host",
        container_url="http://container",
        scan_id="scan-whitebox",
        authorized_targets=[
            {"type": "local_code", "value": "/workspace/app", "workspace_path": "/workspace/app"},
        ],
    )

    assert result is returned_client
    assert scope_calls == []


async def test_bootstrap_without_authorized_targets_skips_scope_creation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    setup_project = _FakeProjectSDK()
    setup_clients = _setup_clients(setup_project, 1)
    returned_client = _FakeClient()
    _install_sdk(monkeypatch, [*setup_clients, returned_client])
    scope_calls = _install_scope_create(monkeypatch)

    result = await bootstrap_caido(
        _FakeSession(),  # type: ignore[arg-type]
        host_url="http://host",
        container_url="http://container",
    )

    assert result is returned_client
    assert scope_calls == []


async def test_scope_creation_failure_does_not_fail_the_bootstrap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A Caido scope is an audit convenience, not something the scan's
    traffic capture depends on -- see _apply_scope's docstring."""
    setup_project = _FakeProjectSDK()
    setup_clients = _setup_clients(setup_project, 1)
    returned_client = _FakeClient()
    _install_sdk(monkeypatch, [*setup_clients, returned_client])

    async def _raising_scope_create(*_args: Any, **_kwargs: Any) -> None:
        raise RuntimeError("Caido unreachable")

    monkeypatch.setattr(
        "strix.tools.proxy.caido_api.scope_create",
        _raising_scope_create,
    )

    result = await bootstrap_caido(
        _FakeSession(),  # type: ignore[arg-type]
        host_url="http://host",
        container_url="http://container",
        scan_id="scan-abc123",
        authorized_targets=[
            {"type": "ip_address", "value": "10.0.0.5", "workspace_path": ""},
        ],
    )

    assert result is returned_client
    assert all(client.closed for client in setup_clients)


# --- the login readiness probe is bounded by time, not by an attempt count ------------


@dataclass
class _ProbeResult:
    success: bool
    stdout: str = ""
    stderr: bytes = b"connection refused"
    exit_code: int = 7

    def ok(self) -> bool:
        return self.success


class _ProbeSession:
    def __init__(self, results: list[_ProbeResult]) -> None:
        self._results = iter(results)
        self.timeouts: list[float] = []

    async def exec(self, *_args: str, **kwargs: Any) -> _ProbeResult:
        self.timeouts.append(kwargs["timeout"])
        return next(self._results)


class _Clock:
    """Virtual time: ``sleep`` advances ``monotonic``, so a deadline test takes no real time."""

    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.now

    async def sleep(self, delay: float) -> None:
        self.sleeps.append(delay)
        self.now += delay


def _install_clock(monkeypatch: pytest.MonkeyPatch) -> _Clock:
    clock = _Clock()
    monkeypatch.setattr("strix.runtime.caido_bootstrap.time.monotonic", clock.monotonic)
    monkeypatch.setattr("strix.runtime.caido_bootstrap.asyncio.sleep", clock.sleep)
    return clock


@pytest.mark.asyncio
async def test_login_retries_past_the_old_ten_attempt_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A cold start that answers on the 14th try (about 100 s) used to be a permanent failure."""
    clock = _install_clock(monkeypatch)
    ready = '{"data":{"loginAsGuest":{"token":{"accessToken":"tok"}}}}'
    session = _ProbeSession(
        [*[_ProbeResult(success=False)] * 13, _ProbeResult(success=True, stdout=ready)]
    )

    token = await caido_bootstrap._login_as_guest(  # type: ignore[reportPrivateUsage]
        session,  # type: ignore[arg-type]
        container_url="http://container",
        wait_timeout_s=300,
    )

    assert token == "tok"  # noqa: S105 - synthetic token fixture
    assert len(session.timeouts) == 14
    assert clock.now > 70  # the old loop would already have given up


@pytest.mark.asyncio
async def test_login_stops_at_the_deadline_and_names_the_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = _install_clock(monkeypatch)
    session = _ProbeSession([_ProbeResult(success=False), _ProbeResult(success=False)])

    with pytest.raises(
        RuntimeError, match=r"loginAsGuest not ready after 5 seconds \(2 attempts\)"
    ):
        await caido_bootstrap._login_as_guest(  # type: ignore[reportPrivateUsage]
            session,  # type: ignore[arg-type]
            container_url="http://container",
            wait_timeout_s=5,
        )

    # Second delay is capped to what is left of the budget, never past it.
    assert clock.sleeps == [2.0, 3.0]
    assert clock.now == 5.0
    # A late attempt gets only the time that remains, up to the usual 15 s.
    assert session.timeouts == [5, 3]


@pytest.mark.asyncio
async def test_login_always_makes_one_attempt_even_with_a_tiny_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_clock(monkeypatch)
    ready = '{"data":{"loginAsGuest":{"token":{"accessToken":"tok"}}}}'
    session = _ProbeSession([_ProbeResult(success=True, stdout=ready)])

    token = await caido_bootstrap._login_as_guest(  # type: ignore[reportPrivateUsage]
        session,  # type: ignore[arg-type]
        container_url="http://container",
        wait_timeout_s=0.2,
    )

    assert token == "tok"  # noqa: S105 - synthetic token fixture
    assert session.timeouts == [0.2]


class _RecordingSession:
    def __init__(self) -> None:
        self.script = ""

    async def exec(self, *args: Any, **_kwargs: Any) -> _FakeExecResult:
        self.script = args[-1]
        return _FakeExecResult("")


async def test_fallback_goes_direct_without_an_upstream() -> None:
    session = _RecordingSession()
    assert await start_proxy_fallback(session, port=48080)  # type: ignore[arg-type]
    assert "pkill -x caido-cli" in session.script
    assert "mitmdump -q --listen-host 127.0.0.1 -p 48080 --ignore-hosts" in session.script
    assert "ncat -l 127.0.0.1 48080 -k --proxy-type http --allow 127.0.0.1" in session.script


async def test_fallback_only_relays_to_the_upstream() -> None:
    session = _RecordingSession()
    await start_proxy_fallback(session, port=48080, upstream="127.0.0.1:3128")  # type: ignore[arg-type]
    assert "ncat -l 127.0.0.1 48080 -k --sh-exec 'ncat 127.0.0.1 3128'" in session.script
    assert "mitmdump" not in session.script


async def test_fallback_rejects_a_malformed_upstream() -> None:
    session = _RecordingSession()
    with pytest.raises(ValueError, match="upstream"):
        await start_proxy_fallback(session, port=48080, upstream="x; rm -rf /")  # type: ignore[arg-type]
    assert session.script == ""
