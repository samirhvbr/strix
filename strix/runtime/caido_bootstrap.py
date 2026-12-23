"""Caido client bootstrap.

The Caido CLI runs as an in-container sidecar listening on
``127.0.0.1:48080`` *inside* the sandbox. We grab a guest token by
``session.exec()``-ing curl from inside the container, then construct
a host-side :class:`caido_sdk_client.Client` against the runtime's
exposed-port URL for all subsequent SDK calls.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import re
import shlex
import time
from typing import TYPE_CHECKING
from urllib.parse import urlsplit


if TYPE_CHECKING:
    from agents.sandbox.session import BaseSandboxSession
    from caido_sdk_client import Client


logger = logging.getLogger(__name__)


_LOGIN_AS_GUEST_BODY = (
    '{"query":"mutation LoginAsGuest { loginAsGuest { token { accessToken } } }"}'
)
_PROJECT_SETUP_TIMEOUT_MS = 45_000
_BOOTSTRAP_ATTEMPTS = 3
#: Default for ``STRIX_CAIDO_BOOT_WAIT_S``: how long a cold sidecar gets to answer.
_DEFAULT_BOOT_WAIT_S = 300.0

#: Target types build_scope_context (strix/core/inputs.py) can produce whose
#: ``value`` names a network host Caido can scope to. ``api_spec`` targets
#: are already expanded into ``web_application`` entries there, so they need
#: no handling of their own here; ``repository``/``local_code`` name a path,
#: not a host, and are skipped.
_HOST_TARGET_TYPES = frozenset({"web_application", "ip_address"})


def _scope_allowlist(authorized_targets: list[dict[str, str]]) -> list[str]:
    """Hosts the scan is authorized against, Caido allowlist-shaped.

    ENG-03 fatia 1 (.continue/pentest/PENTEST-11 §6.1/§13.1): this is
    deliberately **not** a security boundary. ``scope_id`` is a query filter
    the SDK's ``list_requests``/sitemap calls can take; the dispatch path
    (``caido_api.replay_send_raw``, and ``repeat_request`` which calls it)
    takes no ``scope_id`` and never consults a scope, so this allowlist
    scopes what the agent's request **listings** default to, not what it can
    actually send. A real dispatch-time gate is a later, separate increment.
    """
    hosts: list[str] = []
    for target in authorized_targets:
        ttype = target.get("type")
        if ttype not in _HOST_TARGET_TYPES:
            continue
        value = (target.get("value") or "").strip()
        if not value:
            continue
        host = urlsplit(value).hostname or value if ttype == "web_application" else value
        if host and host not in hosts:
            hosts.append(host)
    return hosts


async def _login_as_guest(
    session: BaseSandboxSession,
    *,
    container_url: str,
    wait_timeout_s: float = _DEFAULT_BOOT_WAIT_S,
) -> str:
    """``session.exec`` curl to fetch a guest token until the deadline.

    Caido's GraphQL listener may not be up the instant the container
    starts. The retry loop also doubles as the Caido readiness probe —
    no separate TCP healthcheck needed. Readiness is bounded by elapsed time,
    not an attempt count: ten attempts gave up after about 70 seconds, which a
    healthy but slow cold start on a loaded host can exceed.
    """
    started_at = time.monotonic()
    deadline = started_at + wait_timeout_s
    last_err: str | None = None
    attempts = 0

    while attempts == 0 or time.monotonic() < deadline:
        attempts += 1
        result = await session.exec(
            "curl",
            "-fsS",
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "-d",
            _LOGIN_AS_GUEST_BODY,
            f"{container_url}/graphql",
            # A late attempt must not run past the deadline.
            timeout=min(15.0, max(deadline - time.monotonic(), 0.1)),
        )
        if result.ok():
            try:
                payload = json.loads(result.stdout)
                token = (
                    payload.get("data", {})
                    .get("loginAsGuest", {})
                    .get("token", {})
                    .get("accessToken")
                )
                if token:
                    return str(token)
                last_err = f"loginAsGuest returned no token: {payload}"
            except json.JSONDecodeError as exc:
                last_err = f"unparseable response: {exc}: {result.stdout!r}"
        else:
            stderr = result.stderr.decode("utf-8", errors="replace")[:200]
            last_err = f"curl exit {result.exit_code}: {stderr}"
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        retry_delay = min(2.0 * attempts, 8.0, remaining)
        logger.debug(
            "loginAsGuest attempt %d failed after %.1fs; retrying in %.1fs: %s",
            attempts,
            time.monotonic() - started_at,
            retry_delay,
            last_err,
        )
        await asyncio.sleep(retry_delay)

    raise RuntimeError(
        f"loginAsGuest not ready after {float(wait_timeout_s):g} seconds "
        f"({attempts} attempts): {last_err}"
    )


async def _find_sandbox_project(client: Client) -> str | None:
    """Look for a project a create that timed out client-side may have left behind."""
    with contextlib.suppress(Exception):
        projects = [item for item in await client.project.list() if item.name == "sandbox"]
        if projects:
            return str(max(projects, key=lambda item: item.id).id)
    return None


async def _setup_project(host_url: str, access_token: str) -> None:
    """Select the sandbox project, retrying the whole connect/create/select sequence.

    Each attempt gets a fresh client with a deadline well past the SDK default:
    these mutations are slow on a cold Caido, while the long-lived client the
    scan uses keeps the short default so a traffic poll cannot stall on it.
    Until a project is selected Caido answers every proxied request with a 500,
    so giving up here costs the whole run, not just the traffic capture.
    """
    from caido_sdk_client import Client, TokenAuthOptions
    from caido_sdk_client.types import CreateProjectOptions

    project_id: str | None = None
    last_exc: Exception | None = None
    for attempt in range(1, _BOOTSTRAP_ATTEMPTS + 1):
        client = Client(
            host_url,
            auth=TokenAuthOptions(token=access_token),
            timeout_ms=_PROJECT_SETUP_TIMEOUT_MS,
        )
        try:
            await client.connect()
            if project_id is None:
                try:
                    created = await client.project.create(
                        CreateProjectOptions(name="sandbox", temporary=True),
                    )
                except Exception:
                    # A create that timed out client-side may still have landed.
                    project_id = await _find_sandbox_project(client)
                    raise
                project_id = created.id
            await client.project.select(project_id)
        except Exception as exc:  # noqa: BLE001
            last_exc = exc
            logger.warning(
                "Caido project setup attempt %d/%d failed: %s",
                attempt,
                _BOOTSTRAP_ATTEMPTS,
                exc,
            )
            if attempt < _BOOTSTRAP_ATTEMPTS:
                await asyncio.sleep(min(2.0 * attempt, 8.0))
        else:
            logger.info("Caido project selected: %s", project_id)
            return
        finally:
            with contextlib.suppress(Exception):
                await client.aclose()
    raise RuntimeError(
        f"Caido project setup failed after {_BOOTSTRAP_ATTEMPTS} attempts"
    ) from last_exc


async def bootstrap_caido(
    session: BaseSandboxSession,
    *,
    host_url: str,
    container_url: str,
    scan_id: str = "",
    authorized_targets: list[dict[str, str]] | None = None,
    wait_timeout_s: float = _DEFAULT_BOOT_WAIT_S,
) -> Client:
    """Connect to the in-container Caido sidecar and select a fresh project.

    ``authorized_targets`` (``core.inputs.build_scope_context``'s shape), when
    it yields at least one host, creates a Caido scope allowlisting those
    hosts -- best-effort and never fatal to the bootstrap; see
    ``_scope_allowlist`` for what this does and, importantly, does not
    guarantee. No scope is created for a target-less or host-less scan
    (whitebox/local-code-only): an allowlist that exists but is empty would
    read, to anyone auditing Caido later, as "nothing is authorized" --
    worse than no scope at all.

    ``wait_timeout_s`` bounds how long the sidecar gets to answer its first
    login (``STRIX_CAIDO_BOOT_WAIT_S``).
    """
    # The Caido SDK (and its generated GraphQL schema) is slow to import and is
    # only needed once a sandbox is actually being bootstrapped, so it is
    # imported here rather than at module scope.
    from caido_sdk_client import Client, TokenAuthOptions

    logger.info("Bootstrapping Caido client (host=%s, container=%s)", host_url, container_url)

    access_token = await _login_as_guest(
        session, container_url=container_url, wait_timeout_s=wait_timeout_s
    )

    await _setup_project(host_url, access_token)

    last_exc: Exception | None = None
    for attempt in range(1, _BOOTSTRAP_ATTEMPTS + 1):
        client = Client(host_url, auth=TokenAuthOptions(token=access_token))
        try:
            # A cancellation while connecting can leave a half-connected
            # transport behind, so close the client before propagating it.
            await client.connect()
        except Exception as exc:  # noqa: BLE001
            with contextlib.suppress(Exception):
                await client.aclose()
            last_exc = exc
            logger.warning(
                "Caido client connect attempt %d/%d failed: %s",
                attempt,
                _BOOTSTRAP_ATTEMPTS,
                exc,
            )
            if attempt < _BOOTSTRAP_ATTEMPTS:
                await asyncio.sleep(min(2.0 * attempt, 8.0))
        except BaseException:
            # Teardown can cancel the bootstrap at any await; do not retry.
            with contextlib.suppress(Exception):
                await client.aclose()
            raise
        else:
            await _apply_scope(client, scan_id=scan_id, authorized_targets=authorized_targets or [])
            return client
    raise RuntimeError(
        f"Caido client connect failed after {_BOOTSTRAP_ATTEMPTS} attempts"
    ) from last_exc


async def _apply_scope(
    client: Client,
    *,
    scan_id: str,
    authorized_targets: list[dict[str, str]],
) -> None:
    """Best-effort: create the Caido scope from ``_scope_allowlist``.

    Never fatal to the bootstrap -- a scope is an audit convenience here
    (see ``_scope_allowlist``'s docstring), not something the scan's
    traffic capture depends on; a failure here must not cost the run.
    """
    allowlist = _scope_allowlist(authorized_targets)
    if not allowlist:
        return
    from strix.tools.proxy.caido_api import scope_create

    try:
        await scope_create(client, name=scan_id or "scan", allowlist=allowlist)
    except Exception:  # noqa: BLE001
        logger.warning("Caido scope creation failed (non-fatal)", exc_info=True)
    else:
        logger.info("Caido scope created for %s: %s", scan_id or "scan", allowlist)


_UPSTREAM_RE = re.compile(r"[A-Za-z0-9.-]+:\d{1,5}")

_FALLBACK_SCRIPT = """
port_open() {{ (exec 3<>/dev/tcp/127.0.0.1/{port}) 2>/dev/null; }}
# The entrypoint exits if Caido dies before it has written the proxy settings.
for _ in $(seq 120); do [ -e /etc/profile.d/proxy.sh ] && break; sleep 0.25; done
sudo pkill -x caido-cli
for _ in $(seq 40); do port_open || break; sleep 0.25; done
{proxy}
setsid nohup "$@" >/dev/null 2>&1 </dev/null &
for _ in $(seq 80); do port_open && exit 0; sleep 0.25; done
exit 1
"""


async def start_proxy_fallback(
    session: BaseSandboxSession,
    *,
    port: int,
    upstream: str | None = None,
) -> bool:
    """Replace a Caido that never got a project with a pass-through proxy.

    Caido rejects every proxied request until a project is selected, so after a
    failed bootstrap the sandbox would have no network. The pass-through listens
    on Caido's port, so running shells keep their proxy settings. With
    ``upstream`` (``host:port``) it only relays to that proxy and never dials a
    destination itself.
    """
    if upstream is None:
        # mitmdump tunnels ignored hosts, so TLS is not intercepted. ncat's own
        # HTTP proxy rejects plain-HTTP methods other than GET, HEAD and POST, and
        # listens on every interface, so it needs --allow.
        proxy = (
            "if command -v mitmdump >/dev/null; then"
            f" set -- mitmdump -q --listen-host 127.0.0.1 -p {port} --ignore-hosts '.*';"
            f" else set -- ncat -l 127.0.0.1 {port} -k --proxy-type http --allow 127.0.0.1; fi"
        )
    elif _UPSTREAM_RE.fullmatch(upstream):
        host, _, upstream_port = upstream.rpartition(":")
        relay = shlex.quote(f"ncat {host} {upstream_port}")
        proxy = f"set -- ncat -l 127.0.0.1 {port} -k --sh-exec {relay}"
    else:
        raise ValueError(f"Invalid proxy upstream: {upstream!r}")

    result = await session.exec(
        "bash", "-c", _FALLBACK_SCRIPT.format(port=port, proxy=proxy), timeout=60
    )
    return bool(result.ok())
