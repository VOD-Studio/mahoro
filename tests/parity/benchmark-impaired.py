"""Delay and drop loopback QUIC datagrams without changing host traffic control."""

from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import selectors
import socket
import threading
import time


@contextmanager
def relay(port):
    """Give each client socket a separate upstream mapping. Never relay off loopback."""
    stop = threading.Event()
    with ExitStack() as stack:
        def bind():
            sock = stack.enter_context(socket.socket(socket.AF_INET6, socket.SOCK_DGRAM))
            sock.bind(("::1", 0))
            return sock

        listener = bind()
        poll = stack.enter_context(selectors.DefaultSelector())
        poll.register(listener, selectors.EVENT_READ)

        def forward():
            pending = deque()
            clients = {}
            packets = 0
            while not stop.is_set():
                while pending and pending[0][0] <= time.monotonic():
                    _, sender, destination, packet = pending.popleft()
                    sender.sendto(packet, destination)
                wait = max(0, pending[0][0] - time.monotonic()) if pending else 0.05
                for key, _ in poll.select(wait):
                    packet, address = key.fileobj.recvfrom(65535)
                    if key.fileobj is listener:
                        if address not in clients:
                            upstream = bind()
                            upstream.connect(("::1", port))
                            poll.register(upstream, selectors.EVENT_READ, address)
                            clients[address] = upstream
                        sender, destination = clients[address], ("::1", port)
                    else:
                        sender, destination = listener, key.data
                    packets += 1
                    if packets % 100:
                        pending.append((time.monotonic() + 0.010, sender, destination, packet))
            return packets

        with ThreadPoolExecutor(max_workers=1) as pool:
            worker = pool.submit(forward)
            try:
                yield listener.getsockname()[1]
            finally:
                stop.set()
                packets = worker.result()
            if packets < 100:
                raise RuntimeError(f"impaired QUIC path saw only {packets} packets; no loss exercised")
