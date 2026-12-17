"""Worker network guard (SEC-05, ST-50) - in-process, always uninstalled afterwards."""

from __future__ import annotations

import socket  # noqa: TID251 - the guard under test patches this module

import pytest

from malscope.worker import netguard


def test_guard_blocks_and_restores():
    original = socket.socket
    with netguard.guarded():
        assert netguard.is_installed()
        with pytest.raises(netguard.NetworkForbidden):
            socket.socket()
        with pytest.raises(PermissionError):
            socket.create_connection(("192.0.2.1", 80))
        with pytest.raises(netguard.NetworkForbidden):
            socket.getaddrinfo("example.invalid", 80)
        with pytest.raises(netguard.NetworkForbidden):
            socket.gethostbyname("example.invalid")
        netguard.install()  # idempotent
    assert not netguard.is_installed() and socket.socket is original
    s = socket.socket()
    s.close()
