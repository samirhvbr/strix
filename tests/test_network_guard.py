"""Fail-closed creation and lifecycle checks for the Docker namespace owner."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from agents.sandbox.manifest import Manifest
from agents.sandbox.sandboxes.docker import DockerSandboxClient
from docker.errors import APIError, ImageNotFound, NotFound

from strix.runtime import docker_client, network_guard
from strix.runtime.docker_client import StrixDockerSandboxClient
from strix.runtime.network_guard import NetworkGuard
from strix.runtime.network_policy import NetworkPolicy


PUBLISHED_REPOSITORY = "ghcr.io/samirhvbr/strix-network-guard"
PINNED_DIGEST = "sha256:" + "a" * 64
PINNED_REFERENCE = f"{PUBLISHED_REPOSITORY}@{PINNED_DIGEST}"


def _docker() -> Any:
    client = MagicMock()
    container = client.containers.create.return_value
    container.id = "owned-guard"
    container.attrs = {
        "State": {"Running": True, "StartedAt": "first-start"},
        "NetworkSettings": {
            "Networks": {"bridge": {"Gateway": "172.17.0.1"}},
            "Ports": {"48080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "32000"}]},
        },
    }
    container.exec_run.return_value = SimpleNamespace(exit_code=0)
    return client


def _image(image_id: str, *repo_digests: str) -> Any:
    return SimpleNamespace(id=image_id, attrs={"RepoDigests": list(repo_digests)})


def _published_lookup(local: Any) -> Any:
    """Raise for the pinned reference and expose the local tag as a fallback trap."""

    def lookup(reference: str) -> Any:
        if reference == PINNED_REFERENCE:
            raise ImageNotFound("missing")
        if reference == network_guard.GUARD_IMAGE:
            return local
        raise AssertionError(f"unexpected image lookup: {reference}")

    return lookup


def _set_published_image(monkeypatch: pytest.MonkeyPatch, reference: str) -> None:
    monkeypatch.setattr(network_guard, "GUARD_PUBLISHED_IMAGE", reference, raising=False)


@pytest.mark.parametrize("failure", ["create", "start", "ipv4", "ipv6"])
def test_setup_failure_never_leaves_a_usable_guard(failure: str) -> None:
    client = _docker()
    container = client.containers.create.return_value
    if failure == "create":
        client.containers.create.side_effect = RuntimeError("create failed")
    elif failure == "start":
        container.start.side_effect = RuntimeError("start failed")
    else:
        container.exec_run.side_effect = [
            SimpleNamespace(exit_code=1 if failure == "ipv4" else 0),
            SimpleNamespace(exit_code=1),
        ]
    guard = NetworkGuard(client, NetworkPolicy(), (48080,))
    with pytest.raises(RuntimeError):
        guard.start()
    assert guard.container is None
    if failure != "create":
        container.remove.assert_called_once_with(force=True)


def test_missing_image_is_actionable_and_never_pulled(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_published_image(monkeypatch, "")
    client = _docker()
    client.images.get.side_effect = ImageNotFound("missing")
    with pytest.raises(RuntimeError, match=r"docker build -f containers/network-guard\.Dockerfile"):
        NetworkGuard(client, NetworkPolicy(), ()).start()
    client.images.get.assert_called_once_with(network_guard.GUARD_IMAGE)
    client.images.pull.assert_not_called()
    client.containers.create.assert_not_called()


def test_empty_published_image_uses_local_tag_without_pull(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set_published_image(monkeypatch, "")
    client = _docker()
    guard = NetworkGuard(client, NetworkPolicy(), (48080,))
    guard.start()
    client.images.get.assert_called_once_with(network_guard.GUARD_IMAGE)
    client.images.pull.assert_not_called()
    assert client.containers.create.call_args.kwargs["image"] == str(
        client.images.get.return_value.id
    )


def test_published_image_missing_is_pulled_by_digest_and_used_by_id(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set_published_image(monkeypatch, PINNED_REFERENCE)
    client = _docker()
    client.images.get.side_effect = _published_lookup(_image("sha256:" + "d" * 64))
    pulled = _image("sha256:" + "c" * 64, PINNED_REFERENCE)
    client.images.pull.return_value = pulled

    guard = NetworkGuard(client, NetworkPolicy(), (48080,))
    guard.start()

    client.images.get.assert_called_once_with(PINNED_REFERENCE)
    client.images.pull.assert_called_once_with(PUBLISHED_REPOSITORY, tag=PINNED_DIGEST)
    assert client.containers.create.call_args.kwargs["image"] == str(pulled.id)
    assert guard.image_id == str(pulled.id)


def test_published_image_already_local_is_used_without_pull(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set_published_image(monkeypatch, PINNED_REFERENCE)
    client = _docker()
    local = _image("sha256:" + "d" * 64, PINNED_REFERENCE)
    client.images.get.return_value = local

    guard = NetworkGuard(client, NetworkPolicy(), (48080,))
    guard.start()

    client.images.get.assert_called_once_with(PINNED_REFERENCE)
    client.images.pull.assert_not_called()
    assert client.containers.create.call_args.kwargs["image"] == str(local.id)


@pytest.mark.parametrize(
    "pull_error",
    [
        pytest.param(APIError("registry unavailable"), id="api-error"),
        pytest.param(ConnectionError("registry unreachable"), id="connection-error"),
    ],
)
def test_published_image_pull_failure_creates_no_container(
    pull_error: Exception, monkeypatch: pytest.MonkeyPatch
) -> None:
    _set_published_image(monkeypatch, PINNED_REFERENCE)
    client = _docker()
    client.images.get.side_effect = _published_lookup(_image("sha256:" + "d" * 64))
    client.images.pull.side_effect = pull_error

    with pytest.raises(RuntimeError, match="Could not pull the network guard image") as caught:
        NetworkGuard(client, NetworkPolicy(), ()).start()

    message = str(caught.value)
    assert PINNED_REFERENCE in message
    assert "not started without network protection" in message
    client.images.get.assert_called_once_with(PINNED_REFERENCE)
    client.images.pull.assert_called_once_with(PUBLISHED_REPOSITORY, tag=PINNED_DIGEST)
    client.containers.create.assert_not_called()


@pytest.mark.parametrize(
    "repo_digests",
    [
        pytest.param([f"{PUBLISHED_REPOSITORY}@sha256:{'b' * 64}"], id="different-digest"),
        pytest.param([], id="no-repo-digest"),
        pytest.param(
            [f"ghcr.io/samirhvbr/strix-other@sha256:{'a' * 64}"],
            id="different-repository",
        ),
    ],
)
def test_published_image_digest_mismatch_creates_no_container(
    repo_digests: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _set_published_image(monkeypatch, PINNED_REFERENCE)
    client = _docker()
    client.images.get.side_effect = _published_lookup(_image("sha256:" + "d" * 64))
    client.images.pull.return_value = _image("sha256:" + "c" * 64, *repo_digests)

    with pytest.raises(RuntimeError, match="does not match the pinned digest") as caught:
        NetworkGuard(client, NetworkPolicy(), ()).start()

    message = str(caught.value)
    assert PINNED_REFERENCE in message
    assert "No container was created" in message
    client.images.get.assert_called_once_with(PINNED_REFERENCE)
    client.images.pull.assert_called_once_with(PUBLISHED_REPOSITORY, tag=PINNED_DIGEST)
    client.containers.create.assert_not_called()


@pytest.mark.parametrize(
    "reference",
    [
        pytest.param("shvia-strix-network-guard:1", id="local-tag-no-digest"),
        pytest.param(PUBLISHED_REPOSITORY, id="no-digest"),
        pytest.param(f"{PUBLISHED_REPOSITORY}@sha256:{'a' * 63}", id="short-digest"),
        pytest.param(f"{PUBLISHED_REPOSITORY}@sha256:{'g' * 64}", id="non-hex-digest"),
        pytest.param(f"{PUBLISHED_REPOSITORY}@sha512:{'a' * 64}", id="wrong-algorithm"),
        pytest.param(f"{PUBLISHED_REPOSITORY}@sha256:{'A' * 64}", id="uppercase-digest"),
    ],
)
def test_invalid_published_image_reference_is_rejected_before_any_docker_call(
    reference: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    _set_published_image(monkeypatch, reference)
    client = _docker()
    with pytest.raises(RuntimeError, match="Network guard image reference is invalid") as caught:
        NetworkGuard(client, NetworkPolicy(), ()).start()
    message = str(caught.value)
    assert "@sha256:" in message
    assert "64 lowercase hex characters" in message
    assert "publish workflow" in message
    client.images.get.assert_not_called()
    client.images.pull.assert_not_called()
    client.containers.create.assert_not_called()


def test_guard_uses_immutable_image_and_private_authority() -> None:
    client = _docker()
    guard = NetworkGuard(client, NetworkPolicy(), (48080,))
    guard.start()
    kwargs = client.containers.create.call_args.kwargs
    assert kwargs["image"] == str(client.images.get.return_value.id)
    assert kwargs["cap_drop"] == ["ALL"] and kwargs["cap_add"] == ["NET_ADMIN"]
    assert kwargs["read_only"] is True
    assert kwargs["security_opt"] == ["no-new-privileges:true"]
    assert kwargs["ports"] == {"48080/tcp": ("127.0.0.1", None)}
    assert "pid_mode" not in kwargs and "mounts" not in kwargs
    assert guard.endpoint(48080).port == 32000
    with pytest.raises(RuntimeError, match="not published"):
        guard.endpoint(48081)
    guard.container.attrs["NetworkSettings"]["Ports"]["48080/tcp"][0]["HostIp"] = "0.0.0.0"
    with pytest.raises(RuntimeError, match="only on loopback"):
        guard.endpoint(48080)
    guard.container.attrs["State"]["StartedAt"] = "second-start"
    with pytest.raises(RuntimeError, match="stopped or restarted"):
        guard.verify()


def test_close_is_idempotent_when_container_was_removed() -> None:
    client = _docker()
    guard = NetworkGuard(client, NetworkPolicy(), ())
    guard.start()
    client.containers.create.return_value.remove.side_effect = NotFound("gone")
    guard.close()
    guard.close()
    assert guard.container is None


@pytest.mark.asyncio
async def test_guard_failure_prevents_sandbox_creation() -> None:
    client = StrixDockerSandboxClient.__new__(StrixDockerSandboxClient)
    client.docker_client = _docker()
    client.strix_network_policy = NetworkPolicy()
    with (
        patch.object(client, "image_exists", return_value=True),
        patch.object(NetworkGuard, "start", side_effect=RuntimeError("cannot install")),
        pytest.raises(RuntimeError, match="cannot install"),
    ):
        await client._create_container("fixture")
    client.docker_client.containers.create.assert_not_called()


@pytest.mark.asyncio
async def test_published_guard_pull_failure_prevents_guard_and_sandbox_creation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set_published_image(monkeypatch, PINNED_REFERENCE)
    client = StrixDockerSandboxClient.__new__(StrixDockerSandboxClient)
    fake_docker = _docker()
    fake_docker.images.get.side_effect = _published_lookup(_image("sha256:" + "d" * 64))
    fake_docker.images.pull.side_effect = APIError("registry unavailable")
    client.docker_client = fake_docker
    client.strix_network_policy = NetworkPolicy()

    with (
        patch.object(client, "image_exists", return_value=True),
        pytest.raises(RuntimeError, match="Could not pull the network guard image"),
    ):
        await client._create_container("fixture")

    fake_docker.images.get.assert_called_once_with(PINNED_REFERENCE)
    fake_docker.images.pull.assert_called_once_with(PUBLISHED_REPOSITORY, tag=PINNED_DIGEST)
    fake_docker.containers.create.assert_not_called()


@pytest.mark.asyncio
async def test_creation_cleanup_attempts_both_containers_and_keeps_original_error() -> None:
    client = StrixDockerSandboxClient.__new__(StrixDockerSandboxClient)
    client._guarded_container = MagicMock()
    client._guarded_container.remove.side_effect = RuntimeError("remove failed")
    client.network_guard = MagicMock()
    with (
        patch.object(
            DockerSandboxClient, "create", new=AsyncMock(side_effect=ValueError("original"))
        ),
        pytest.raises(ValueError, match="original"),
    ):
        await client.create()
    client.network_guard.close.assert_called_once()


@pytest.mark.asyncio
async def test_delete_still_removes_guard_when_sdk_delete_fails() -> None:
    client = StrixDockerSandboxClient.__new__(StrixDockerSandboxClient)
    client.network_guard = MagicMock()
    session = SimpleNamespace(_inner=SimpleNamespace(state=SimpleNamespace(container_id=None)))
    with (
        patch.object(
            DockerSandboxClient, "delete", new=AsyncMock(side_effect=RuntimeError("failed"))
        ),
        pytest.raises(RuntimeError, match="failed"),
    ):
        await client.delete(session)
    client.network_guard.close.assert_called_once()


@pytest.mark.asyncio
async def test_guarded_sdk_resume_is_rejected() -> None:
    client = StrixDockerSandboxClient.__new__(StrixDockerSandboxClient)
    client.strix_network_policy = NetworkPolicy()
    with pytest.raises(ValueError, match="cannot be resumed"):
        await client.resume({})


def test_guarded_manifest_rejects_custom_network_and_sys_admin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = StrixDockerSandboxClient.__new__(StrixDockerSandboxClient)
    client.strix_network_policy = NetworkPolicy()
    monkeypatch.setenv("STRIX_DOCKER_SANDBOX_NETWORK", "custom")
    with pytest.raises(ValueError, match="STRIX_DOCKER_SANDBOX_NETWORK"):
        client._validate_guarded_manifest(None)
    monkeypatch.delenv("STRIX_DOCKER_SANDBOX_NETWORK")
    monkeypatch.setattr(docker_client, "_manifest_requires_sys_admin", lambda _manifest: True)
    with pytest.raises(ValueError, match="SYS_ADMIN"):
        client._validate_guarded_manifest(Manifest())
