"""StrixDockerSandboxClient — preserves the image's ENTRYPOINT and adds
NET_ADMIN/NET_RAW capabilities + host-gateway.

The SDK's ``DockerSandboxClient._create_container`` does not expose a hook for
extending ``create_kwargs`` before ``containers.create`` is called. We subclass
and reimplement the method body verbatim from the SDK source, with three
deltas:

1. Drop the SDK's ``entrypoint=["tail"]`` override; supply ``["tail", "-f",
   "/dev/null"]`` as ``command`` instead. This lets our image's
   ``docker-entrypoint.sh`` actually run — without it, ``caido-cli`` never
   starts inside the container and ``bootstrap_caido`` retries against a
   dead port.
2. Append NET_ADMIN/NET_RAW to ``cap_add`` (required by ``nmap -sS`` and
   other raw-socket tools).
3. Add ``host.docker.internal`` → host-gateway to ``extra_hosts`` so the
   agent can reach host-served apps.

Pinned to ``openai-agents==0.14.6``. Bumping the SDK requires
re-merging the parent body. Track upstream for an injection hook.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import uuid
from pathlib import Path
from typing import Any, cast

from agents.sandbox.errors import ExposedPortUnavailableError
from agents.sandbox.manifest import Manifest
from agents.sandbox.sandboxes.docker import (
    DockerSandboxClient,
    DockerSandboxSession,
    DockerSandboxSessionState,
    _build_docker_volume_mounts,
    _docker_port_key,
    _manifest_requires_fuse,
    _manifest_requires_sys_admin,
)
from agents.sandbox.session.sandbox_session import SandboxSession
from agents.sandbox.types import ExposedPortEndpoint
from docker import errors as docker_errors  # type: ignore[import-untyped, unused-ignore]
from docker.models.containers import Container  # type: ignore[import-untyped, unused-ignore]
from docker.types import LogConfig  # type: ignore[import-untyped, unused-ignore]
from docker.types import Mount as DockerSDKMount  # type: ignore[import-untyped, unused-ignore]
from pydantic import ValidationError
from requests.exceptions import RequestException

from strix.core.paths import strix_home


logger = logging.getLogger(__name__)


_SANDBOX_NETWORK_ENV = "STRIX_DOCKER_SANDBOX_NETWORK"


def _sandbox_network() -> str | None:
    value = os.environ.get(_SANDBOX_NETWORK_ENV, "").strip()
    return value or None


def _apply_block_hosts(create_kwargs: dict[str, Any]) -> None:
    """Null-route hosts listed in STRIX_BLOCK_HOSTS (comma-separated).

    Each host resolves to 0.0.0.0 inside the container, making it
    unreachable regardless of what the agent does. Use this to enforce
    per-program out-of-scope domain lists.
    """
    raw = os.environ.get("STRIX_BLOCK_HOSTS", "").strip()
    if not raw:
        return
    extra_hosts = create_kwargs.setdefault("extra_hosts", {})
    for host in raw.split(","):
        stripped = host.strip()
        if stripped:
            extra_hosts[stripped] = "0.0.0.0"


def _apply_sandbox_network(create_kwargs: dict[str, Any]) -> None:
    network = _sandbox_network()
    if network:
        create_kwargs["network"] = network
        create_kwargs.pop("ports", None)
        if network == "host":
            create_kwargs.pop("extra_hosts", None)


_SANDBOX_DEVICES_ENV = "STRIX_DOCKER_SANDBOX_DEVICES"


def _sandbox_devices() -> list[str]:
    raw = os.environ.get(_SANDBOX_DEVICES_ENV, "")
    return [item.strip() for item in raw.split(",") if item.strip()]


def _apply_sandbox_devices(create_kwargs: dict[str, Any]) -> None:
    """Pass the host devices listed in ``STRIX_DOCKER_SANDBOX_DEVICES`` through.

    Comma-separated device paths, each mapped to the same path in the container
    with ``rwm`` access. A tunnel brought up inside the sandbox (OpenVPN,
    Tailscale) needs ``/dev/net/tun``: Docker's default device cgroup denies it
    even with ``NET_ADMIN``. Unset means no extra devices.
    """
    devices = _sandbox_devices()
    if not devices:
        return
    existing = [str(item) for item in (create_kwargs.get("devices") or [])]
    for path in devices:
        spec = f"{path}:{path}:rwm"
        if spec not in existing and path not in existing:
            existing.append(spec)
    create_kwargs["devices"] = existing


def _apply_resource_limits(create_kwargs: dict[str, Any]) -> None:
    """Apply optional cgroup resource caps from the environment. Unset/blank
    values leave docker's default (unbounded), so this is opt-in per host."""
    mem_limit = os.environ.get("STRIX_SANDBOX_MEM_LIMIT", "").strip()
    if mem_limit:
        create_kwargs["mem_limit"] = mem_limit

    shm_size = os.environ.get("STRIX_SANDBOX_SHM_SIZE", "").strip()
    if shm_size:
        create_kwargs["shm_size"] = shm_size

    cpus = os.environ.get("STRIX_SANDBOX_CPUS", "").strip()
    if cpus:
        try:
            nano_cpus = int(float(cpus) * 1_000_000_000)
        except (ValueError, OverflowError):
            nano_cpus = 0
        if 0 < nano_cpus <= 2**63 - 1:
            create_kwargs["nano_cpus"] = nano_cpus

    pids_limit = os.environ.get("STRIX_SANDBOX_PIDS_LIMIT", "").strip()
    if pids_limit:
        try:
            parsed_pids = int(pids_limit)
        except ValueError:
            parsed_pids = 0
        if parsed_pids > 0:
            create_kwargs["pids_limit"] = parsed_pids


def _apply_log_limits(create_kwargs: dict[str, Any]) -> None:
    """Bound the container's json-file log so a runaway process in the sandbox
    (e.g. a tool that busy-loops writing to stdout) cannot fill the host disk
    and take the Docker daemon down with it.

    Unlike the cgroup caps above, this defaults **on** — docker's own default
    is an unbounded json-file, which is unsafe for an autonomous agent that
    executes arbitrary commands. ``max-file`` rotation means the on-disk cap is
    ``max-size * max-file``. Set ``STRIX_SANDBOX_LOG_MAX_SIZE`` to ``0``/``off``
    to opt back out to docker's default."""
    max_size = os.environ.get("STRIX_SANDBOX_LOG_MAX_SIZE", "50m").strip()
    if max_size.lower() in ("0", "off", "none", "unlimited"):
        return
    max_file = os.environ.get("STRIX_SANDBOX_LOG_MAX_FILE", "3").strip() or "3"
    create_kwargs["log_config"] = LogConfig(
        type=LogConfig.types.JSON,
        config={"max-size": max_size, "max-file": max_file},
    )


def _apply_nuclei_templates_mount(create_kwargs: dict[str, Any]) -> None:
    """Mount host nuclei-templates directory into the container read-only.

    Set STRIX_NUCLEI_TEMPLATES_HOST_PATH to the host directory that contains
    the cloned projectdiscovery/nuclei-templates repo. If the path does not
    exist the mount is silently skipped so runs still work without it."""
    host_path = os.environ.get("STRIX_NUCLEI_TEMPLATES_HOST_PATH", "").strip()
    if not host_path or not Path(host_path).is_dir():
        return
    mounts = create_kwargs.setdefault("mounts", [])
    mounts.append(
        DockerSDKMount(
            target="/home/pentester/nuclei-templates",
            source=host_path,
            type="bind",
            read_only=True,
        )
    )


def _apply_run_labels(create_kwargs: dict[str, Any]) -> None:
    # The session-key label must not be gated on STRIX_RUN_ID: wowbagger's
    # engage sets only STRIX_SESSION_KEY, and teardown / the TTL reaper find
    # containers by the strix-session-key label. Gating it on RUN_ID silently
    # leaked every sandbox container (none were ever labeled, so none were
    # ever found and removed).
    run_id = os.getenv("STRIX_RUN_ID")
    session_key = os.getenv("STRIX_SESSION_KEY", "").strip()
    if not run_id and not session_key:
        return
    labels = create_kwargs.setdefault("labels", {})
    if not isinstance(labels, dict):
        return
    if run_id:
        labels["strix-run-id"] = run_id
    run_type = os.getenv("STRIX_RUN_TYPE")
    if run_type:
        labels["strix-run-type"] = run_type
    if session_key:
        labels["strix-session-key"] = session_key


# ---------------------------------------------------------------------------
# Persistent sandbox sessions (STRIX_SESSION_KEY)
#
# An orchestration runner (e.g. wowbagger's engage) sets STRIX_SESSION_KEY to a
# stable value for every run of a chain. The session state (container id,
# image, manifest, exposed ports) is persisted under STRIX_HOME so a later
# process can ADOPT the still-running container instead of paying a fresh
# create + entrypoint + Caido bootstrap: the SDK's resume() flow wraps the
# existing container with preserved start state, so start() only re-probes the
# workspace root and reapplies ephemeral manifest state.
# ---------------------------------------------------------------------------

_SANDBOX_SESSIONS_DIRNAME = "sandbox-sessions"


def _sandbox_sessions_dir() -> Path:
    return strix_home() / _SANDBOX_SESSIONS_DIRNAME


def _persist_sandbox_state(session_key: str, state: DockerSandboxSessionState) -> None:
    """Persist session state so a later process can adopt the container."""
    try:
        payload = state.model_dump(mode="json")
    except (TypeError, ValueError):
        logger.debug("Could not serialize sandbox session state", exc_info=True)
        return
    path = _sandbox_sessions_dir() / f"{session_key}.json"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        tmp.replace(path)
    except OSError:
        logger.warning("Could not persist sandbox session state to %s", path, exc_info=True)


def _load_sandbox_state(session_key: str) -> DockerSandboxSessionState | None:
    path = _sandbox_sessions_dir() / f"{session_key}.json"
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError:
        return None
    try:
        return DockerSandboxSessionState.model_validate(json.loads(raw))
    except (ValidationError, json.JSONDecodeError):
        logger.debug("Stored sandbox session state invalid: %s", path, exc_info=True)
        return None


def _forget_sandbox_state(session_key: str) -> None:
    """Drop the persisted state (used when the owning chain tears the container down)."""
    with contextlib.suppress(OSError):
        (_sandbox_sessions_dir() / f"{session_key}.json").unlink()


class StrixDockerSandboxSession(DockerSandboxSession):
    sandbox_network: str = ""

    async def _resolve_exposed_port(self, port: int) -> ExposedPortEndpoint:
        # network_mode=host containers share the host's network namespace
        # directly, so there is no per-container IP to resolve — the port
        # the service binds to inside the container *is* the host port.
        # The generic lookup below expects NetworkSettings.Networks["host"]
        # to carry an IPAddress, which Docker never populates for host-mode
        # containers, so it always raised container_not_on_network here.
        if self.sandbox_network == "host":
            return ExposedPortEndpoint(host="127.0.0.1", port=port, tls=False)

        try:
            self._container.reload()
        except docker_errors.APIError as e:
            raise ExposedPortUnavailableError(
                port=port,
                exposed_ports=self.state.exposed_ports,
                reason="backend_unavailable",
                context={
                    "backend": "docker",
                    "detail": "container_reload_failed",
                    "network": self.sandbox_network,
                },
                cause=e,
            ) from e

        attrs = getattr(self._container, "attrs", {}) or {}
        networks = attrs.get("NetworkSettings", {}).get("Networks", {})
        endpoint = networks.get(self.sandbox_network) or {}
        ip = endpoint.get("IPAddress") or endpoint.get("GlobalIPv6Address")
        if not isinstance(ip, str) or not ip:
            raise ExposedPortUnavailableError(
                port=port,
                exposed_ports=self.state.exposed_ports,
                reason="backend_unavailable",
                context={
                    "backend": "docker",
                    "detail": "container_not_on_network",
                    "network": self.sandbox_network,
                },
            )
        host = f"[{ip}]" if ":" in ip else ip
        return ExposedPortEndpoint(host=host, port=port, tls=False)


class StrixDockerSandboxClient(DockerSandboxClient):
    # Host directories to bind-mount into the container, set by the docker
    # backend before ``create()``. Each item is ``{source, target, read_only}``.
    strix_bind_mounts: list[dict[str, Any]] | None = None

    async def _create_container(
        self,
        image: str,
        *,
        manifest: Manifest | None = None,
        exposed_ports: tuple[int, ...] = (),
        session_id: uuid.UUID | None = None,
    ) -> Container:
        # ----- BEGIN VERBATIM COPY of DockerSandboxClient._create_container -----
        # SDK ref: src/agents/sandbox/sandboxes/docker.py:1434-1477 (v0.14.6).
        if not self.image_exists(image):
            raise RuntimeError(
                f"Local sandbox image not found: {image}. "
                "Build it with ./scripts/docker.sh or set STRIX_IMAGE to an existing local image."
            )

        assert self.image_exists(image)
        environment: dict[str, str] | None = None
        if manifest:
            environment = await manifest.environment.resolve()
        # Strix delta from the SDK body: drop ``entrypoint`` override and
        # supply ``tail -f /dev/null`` as ``command`` so the image's
        # ENTRYPOINT (``docker-entrypoint.sh``) runs setup, then ``exec
        # "$@"`` becomes ``exec tail -f /dev/null`` for the keep-alive.
        # Without this, caido-cli + the in-container CA trust never get
        # initialized.
        create_kwargs: dict[str, Any] = {
            "image": image,
            "detach": True,
            "command": ["tail", "-f", "/dev/null"],
            "environment": environment,
        }
        if manifest is not None:
            docker_mounts = _build_docker_volume_mounts(
                manifest,
                session_id=session_id,
            )
            if docker_mounts:
                create_kwargs["mounts"] = docker_mounts
            if _manifest_requires_fuse(manifest):
                create_kwargs.update(
                    devices=["/dev/fuse"],
                    cap_add=["SYS_ADMIN"],
                    security_opt=["apparmor:unconfined"],
                )
            elif _manifest_requires_sys_admin(manifest):
                create_kwargs.update(
                    cap_add=["SYS_ADMIN"],
                    security_opt=["apparmor:unconfined"],
                )
        if exposed_ports:
            create_kwargs["ports"] = {
                _docker_port_key(port): ("127.0.0.1", None) for port in exposed_ports
            }
        # ----- END VERBATIM COPY -----

        # Strix injections — append, don't overwrite, so FUSE/SYS_ADMIN survives.
        cap_add = create_kwargs.setdefault("cap_add", [])
        if not isinstance(cap_add, list):
            cap_add = list(cap_add)
            create_kwargs["cap_add"] = cap_add
        for cap in ("NET_ADMIN", "NET_RAW", "SYS_PTRACE"):
            if cap not in cap_add:
                cap_add.append(cap)

        # SYS_PTRACE alone is insufficient; Docker's default seccomp profile
        # also blocks the ptrace syscall. Append seccomp:unconfined so
        # strace/ltrace/gdb can actually attach inside the sandbox.
        security_opt = create_kwargs.setdefault("security_opt", [])
        if not isinstance(security_opt, list):
            security_opt = list(security_opt)
            create_kwargs["security_opt"] = security_opt
        if "seccomp:unconfined" not in security_opt:
            security_opt.append("seccomp:unconfined")

        extra_hosts = create_kwargs.setdefault("extra_hosts", {})
        extra_hosts["host.docker.internal"] = "host-gateway"
        _apply_block_hosts(create_kwargs)

        _apply_sandbox_network(create_kwargs)
        _apply_sandbox_devices(create_kwargs)
        _apply_resource_limits(create_kwargs)
        _apply_log_limits(create_kwargs)
        _apply_run_labels(create_kwargs)
        _apply_nuclei_templates_mount(create_kwargs)

        # Strix injection: local source trees, sorted shallowest-first so a
        # nested spec lands on top of the tree it covers.
        bind_mounts = self.strix_bind_mounts or ()
        if bind_mounts:
            mounts = create_kwargs.setdefault("mounts", [])
            for spec in sorted(bind_mounts, key=lambda s: str(s["target"]).count("/")):
                mounts.append(
                    DockerSDKMount(
                        target=spec["target"],
                        source=spec["source"],
                        type="bind",
                        read_only=spec.get("read_only", False),
                    )
                )

        logger.debug(
            "Creating sandbox container: image=%s caps=%s exposed_ports=%s",
            image,
            cap_add,
            list(exposed_ports),
        )
        container = self.docker_client.containers.create(**create_kwargs)
        logger.info(
            "Sandbox container created: id=%s image=%s",
            container.short_id if hasattr(container, "short_id") else "?",
            image,
        )
        return container

    def _adoption_blocker(
        self,
        state: DockerSandboxSessionState,
        kwargs: dict[str, Any],
    ) -> tuple[str | None, Container | None]:
        """Decide whether a stored session can be adopted.

        Returns ``(reason, None)`` when adoption is blocked (the reason is for
        logging) or ``(None, container)`` when the stored container is usable.
        """
        options = kwargs.get("options")
        requested_image = getattr(options, "image", None)
        if requested_image and state.image != requested_image:
            return f"image changed ({state.image} -> {requested_image})", None
        requested_ports = tuple(getattr(options, "exposed_ports", ()) or ())
        if requested_ports and not set(requested_ports) <= set(state.exposed_ports):
            return "exposed ports changed", None
        try:
            container = self.docker_client.containers.get(state.container_id)
        except (docker_errors.NotFound, RequestException):
            return "stored container gone or docker daemon unreachable", None
        if container.status != "running":
            return f"stored container not running ({container.status})", None
        requested_network = _sandbox_network()
        if requested_network:
            actual_network = (container.attrs.get("HostConfig", {}) or {}).get("NetworkMode", "")
            if actual_network != requested_network:
                return f"network changed ({actual_network} -> {requested_network})", None
        return None, container

    def _try_adopt_existing(
        self,
        session_key: str,
        kwargs: dict[str, Any],
    ) -> SandboxSession | None:
        """Adopt a still-running container persisted under ``session_key``.

        Mirrors the SDK's ``resume()`` flow: wrap the existing container in a
        fresh session with preserved start state, so the caller's ``start()``
        only re-probes the workspace root instead of recreating the container
        (and re-running the image entrypoint / Caido bootstrap). Returns
        ``None`` when no usable stored session exists, so the caller falls
        through to a fresh create.
        """
        state = _load_sandbox_state(session_key)
        if state is None:
            return None
        blocker, container = self._adoption_blocker(state, kwargs)
        if blocker is not None:
            logger.info("Session %s: %s; creating fresh container", session_key, blocker)
            return None
        if container is None:
            return None

        inner = DockerSandboxSession(
            container=container, docker_client=self.docker_client, state=state
        )
        inner._resume_workspace_probe_pending = True
        inner._set_start_state_preserved(workspace=True)
        session = self._wrap_session(inner, instrumentation=self._instrumentation)
        wrapped_inner = session._inner
        requested_network = _sandbox_network()
        if requested_network and isinstance(wrapped_inner, DockerSandboxSession):
            wrapped_inner.__class__ = StrixDockerSandboxSession
            cast("StrixDockerSandboxSession", wrapped_inner).sandbox_network = requested_network
        logger.info(
            "Adopted existing sandbox container %s for session %s",
            getattr(container, "short_id", "?"),
            session_key,
        )
        return session

    async def create(self, **kwargs: Any) -> SandboxSession:
        session_key = os.environ.get("STRIX_SESSION_KEY", "").strip()
        if session_key:
            adopted = self._try_adopt_existing(session_key, kwargs)
            if adopted is not None:
                return adopted
        session = await super().create(**kwargs)
        network = _sandbox_network()
        inner = session._inner
        if network and isinstance(inner, DockerSandboxSession):
            inner.__class__ = StrixDockerSandboxSession
            cast("StrixDockerSandboxSession", inner).sandbox_network = network
        if session_key and isinstance(inner, DockerSandboxSession):
            _persist_sandbox_state(session_key, inner.state)
        return session

    async def delete(self, session: SandboxSession) -> SandboxSession:
        session_key = os.environ.get("STRIX_SESSION_KEY", "").strip()
        if session_key:
            # Persistent sandbox: the container is intentionally left running so
            # the next run of this session can adopt it. The orchestrator tears
            # it down at chain end (or the TTL reaper collects it if the chain
            # dies), so skip both the kill and the SDK's remove.
            logger.info(
                "Leaving sandbox container %s running for session %s",
                getattr(getattr(session._inner, "state", None), "container_id", "?"),
                session_key,
            )
            return session
        container_id = getattr(getattr(session._inner, "state", None), "container_id", None)
        if container_id:
            # Best-effort kill: NotFound/APIError cover a gone or unhappy
            # container. RequestException covers a torn-down daemon socket —
            # containers.get() -> inspect_container raises requests'
            # ConnectionError, which is a sibling of docker.errors.APIError
            # under requests.RequestException (not a subclass), so it escapes
            # an APIError-only suppress and surfaces a full traceback even
            # though this teardown is meant to be best-effort.
            with contextlib.suppress(
                docker_errors.NotFound, docker_errors.APIError, RequestException
            ):
                self.docker_client.containers.get(container_id).kill()
        return await super().delete(session)
