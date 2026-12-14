"""Loopback test bridges with bounded receive timeouts."""
import select
import socket
import time

from tools.support.node import HOST, LIMIT


def bridge_udp(front, back, stop):
    end = time.monotonic() + 2 * LIMIT
    peer = None
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.connect((HOST, back))
        while time.monotonic() < end and not stop.is_set():
            ready = select.select([front, server], [], [], 0.1)[0]
            for source in ready:
                if source is front:
                    data, sender = front.recvfrom(65536)
                    if peer is None:
                        peer = sender
                    if sender == peer:
                        server.send(data)
                else:
                    assert peer is not None
                    front.sendto(server.recv(65536), peer)
    assert peer is not None


def exact(sock, count):
    buf = bytearray()
    while len(buf) < count:
        block = sock.recv(count - len(buf))
        if not block:
            raise ConnectionError("original TCP connection closed")
        buf.extend(block)
    return bytes(buf)
