"""Keep the fast suite independent of external services during test execution."""
import socket

import pytest


@pytest.fixture(autouse=True)
def block_fast_network(request, monkeypatch):
    if request.node.get_closest_marker("fast") is None:
        return

    def blocked(*args, **kwargs):
        pytest.fail("fast tests must use in-memory transports, not network I/O")

    for method in ("connect", "connect_ex", "sendto"):
        monkeypatch.setattr(socket.socket, method, blocked)
    monkeypatch.setattr(socket, "getaddrinfo", blocked)
