"""An SSH tunnel opened only for the time a source needs it (ADR-061).

The Wazuh indexer is reachable only through SSH. A permanent tunnel (autossh) is one more process
to run and keeps the connection up all day; instead the Wazuh source opens
``ssh -N -L 127.0.0.1:<port>:<remote> <host>`` for its few seconds of work and closes it.

* ``host`` is a Host from ``~/.ssh/config``: user, key, jump hosts and options live there.
* Batch mode: no password or passphrase prompt (a key without a passphrase, or one in the macOS
  keychain with ``UseKeychain yes``). A failed login is an error, never a hanging prompt.
* If the local port already answers (a tunnel opened by hand), that one is used and left alone.
* Fixed arguments, no shell; the host is checked to be a plain name, never an option.
* ``WALDO_SSH_CONFIG`` names another ssh config file (``ssh -F``), for a container where your
  ``~/.ssh`` is not mounted (ADR-082). ssh checks the owner of ``~/.ssh/config`` but not of a file
  given with ``-F``, so a bind-mounted file owned by your own user works.
"""

from __future__ import annotations

import os
import re
import socket
import subprocess
import time
from collections.abc import Iterator
from contextlib import AbstractContextManager, contextmanager, nullcontext
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from waldo.logs import get_logger

if TYPE_CHECKING:
    from waldo.config.schema import Source

log = get_logger(__name__)

HOST_RE = re.compile(r"^[A-Za-z0-9_.@][A-Za-z0-9_.@-]*$")
REMOTE_RE = re.compile(r"^[A-Za-z0-9_.-]+:\d{1,5}$")
READY_S = 20.0
SSH_CONFIG_ENV = "WALDO_SSH_CONFIG"


def port_open(port: int, host: str = "127.0.0.1") -> bool:
    try:
        with socket.create_connection((host, port), timeout=0.5):
            return True
    except OSError:
        return False


def ssh_command(host: str, local_port: int, remote: str) -> list[str]:
    if not HOST_RE.match(host):
        raise ValueError(f"tunnel.ssh_host must be a Host name from ~/.ssh/config, not {host!r}")
    if not REMOTE_RE.match(remote):
        raise ValueError(f"tunnel.remote must be host:port, not {remote!r}")
    config = os.environ.get(SSH_CONFIG_ENV)
    return [
        "ssh", *(["-F", config] if config else []), "-N", "-T",
        "-o", "BatchMode=yes", "-o", "ExitOnForwardFailure=yes", "-o", "ConnectTimeout=10",
        "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=2",
        "-L", f"127.0.0.1:{local_port}:{remote}",
        host,
    ]  # fmt: skip


@contextmanager
def ssh_tunnel(host: str, local_port: int, remote: str, ready_s: float = READY_S) -> Iterator[bool]:
    """Yields True when Waldo opened the tunnel, False when one was already there."""
    from waldo.sources.http import FetchError  # here: waldo.sources imports this module

    if port_open(local_port):
        yield False
        return
    command = ssh_command(host, local_port, remote)
    proc = subprocess.Popen(  # noqa: S603 – fixed arguments, checked host
        command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True
    )
    try:
        deadline = time.monotonic() + ready_s
        while not port_open(local_port):
            if proc.poll() is not None:
                err = " ".join((proc.stderr.read() if proc.stderr else "").split())[-200:]
                raise FetchError(
                    [f"ssh tunnel to {host} failed (exit {proc.returncode}): {err or 'no output'}"]
                )
            if time.monotonic() > deadline:
                raise FetchError([f"ssh tunnel to {host}: port {local_port} not ready after {ready_s:.0f} s"])
            time.sleep(0.2)
        log.info("ssh tunnel open", host=host, port=local_port)
        yield True
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
            log.info("ssh tunnel closed", host=host)


def for_source(source: Source) -> AbstractContextManager[bool | None]:
    """The source's tunnel, or nothing when it has none."""
    if source.tunnel is None:
        return nullcontext(None)
    port = urlsplit(str(source.urls[0])).port
    assert port is not None  # checked by the schema
    return ssh_tunnel(source.tunnel.ssh_host, port, source.tunnel.remote or f"127.0.0.1:{port}")
