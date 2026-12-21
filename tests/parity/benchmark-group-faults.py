#!/usr/bin/env python3
"""Inject deterministic faults in isolated SOCKS exits; score replies observed at HTTP origins."""

import argparse
import asyncio
from collections import Counter
from contextlib import AsyncExitStack
from functools import partial
import json
from pathlib import Path
import runpy
import time
from urllib.parse import urlencode


ctl = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))
IP = ctl["LOOPBACK"]
SITES = ("alpha.test", "bravo.test")
SCENARIOS = ("control", "death", "intermittent", "throttle", "site-reset", "jitter", "drift",
             "pair", "landing", "replace")
CHAIN = {"pair", "landing"}
PROBE = 18090
BODY = b"x" * 4096


def summarize(events):
    """Work in issue order, not completion order. Require three trailing successes per site."""
    phases = {}
    for phase in ("warmup", "fault", "restored"):
        rows = [r for r in events if r["phase"] == phase]
        ok = sorted(r["ms"] for r in rows if r["exit"])
        phases[phase] = {
            "requests": len(rows), "failures": len(rows) - len(ok),
            "errors": dict(Counter(r["error"] for r in rows if not r["exit"])),
            "exits": dict(Counter(r["exit"] for r in rows if r["exit"])),
            **{f"p{p}_ms": ok[round((len(ok) - 1) * p / 100)] if ok else None for p in (50, 95, 99)},
        }
    sites = {}
    for site in SITES:
        rows = [r for r in events if r["site"] == site]
        exits = [r["exit"] for r in rows if r["exit"]]
        observed = [r for r in rows if r["phase"] != "warmup"]
        failures = [i for i, r in enumerate(observed) if not r["exit"]]
        recovery_ms = None
        if not failures:
            status = "no-failure"
        elif len(observed) - failures[-1] <= 3:
            status = "not-recovered"
        else:
            status = "recovered"
            recovery_ms = observed[failures[-1] + 1]["start_ms"]
        sites[site] = {"status": status, "recovery_ms": recovery_ms, "failures": len(failures),
                       "switches": sum(a != b for a, b in zip(exits, exits[1:]))}
    return {"phases": phases, "sites": sites}


async def socks_target(reader, writer):
    if await reader.readexactly(3) != b"\x05\x01\0":
        raise ValueError("unexpected SOCKS authentication")
    writer.write(b"\x05\0")
    version, command, reserved, family = await reader.readexactly(4)
    if (version, command, reserved) != (5, 1, 0):
        raise ValueError("unexpected SOCKS request")
    size = (await reader.readexactly(1))[0] if family == 3 else {1: 4, 4: 16}[family]
    host = await reader.readexactly(size)
    port = int.from_bytes(await reader.readexactly(2))
    writer.write(b"\x05\0\0\x01\x7f\0\0\x01\0\0")
    return host, port


class Network:
    def __init__(self, scenario):
        self.scenario = scenario
        self.phase = "warmup"
        self.ports = {}
        self.probes = Counter()
        self.errors = []
        self.active = set()
        self.injected = 0
        self.affected = "a"
        self.landing = ctl["free_ports"](2)

    async def handle(self, handler, reader, writer):
        task = asyncio.current_task()
        self.active.add(task)
        try:
            async with asyncio.timeout(5):
                await handler(reader, writer)
                await writer.drain()
        except (OSError, asyncio.IncompleteReadError):
            # Client timeout, a cancelled probe, or a deliberate reset.
            pass
        except Exception as exc:
            self.errors.append(exc)
        finally:
            writer.close()
            self.active.remove(task)

    async def close(self):
        tasks = list(self.active)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    async def listen(self, stack, handler):
        server = await asyncio.start_server(partial(self.handle, handler), IP, 0)
        await stack.enter_async_context(server)
        return server.sockets[0].getsockname()[1]

    async def origin(self, node, reader, writer):
        # A different listener per egress. A DIRECT bypass cannot forge a successful observation.
        request = await reader.readuntil(b"\r\n\r\n")
        method, path, _ = request.split(b"\r\n", 1)[0].split()
        if method == b"HEAD":
            writer.write(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
        else:
            data = node.encode() + path + BODY
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(data) + data)

    async def relay(self, node, origin, reader, writer):
        host, port = await socks_target(reader, writer)
        fault = self.scenario if self.phase == "fault" else None
        bad = node == self.affected
        if port in self.landing:
            # The front hop can accept CONNECT but close on the landing server's first write.
            if port == self.landing[0] and (fault == "landing" or (fault == "pair" and bad)):
                await reader.readexactly(3)
                self.injected += 1
                return
            host, port = await socks_target(reader, writer)
        probe = port == PROBE
        if probe:
            self.probes[node] += 1
        elif host.decode() not in SITES or port not in (18080, 18081):
            raise ValueError((host, port))
        delay = {"a": .002, "b": .012, "c": .004}[node]
        if fault == "death" and bad:
            self.injected += 1
            return
        if fault in ("jitter", "drift"):
            self.injected += 1
            delay += (.012 if self.injected % 3 else 0) if fault == "jitter" else .024
        await asyncio.sleep(delay)
        headers = await reader.readuntil(b"\r\n\r\n")
        if not probe and bad:
            seq = int(headers.split(b" ", 2)[1].split(b"/")[-1])
            if (fault == "site-reset" and host == SITES[0].encode()) or (fault == "intermittent" and seq % 3 == 0):
                self.injected += 1
                writer.transport.abort()
                return
        source, upstream = await asyncio.open_connection(IP, origin)
        try:
            upstream.write(headers)
            data = await source.read()
        finally:
            upstream.close()
        if not probe and bad and fault == "throttle":
            self.injected += 1
            for offset in range(0, len(data), 1024):
                writer.write(data[offset:offset + 1024])
                await writer.drain()
                await asyncio.sleep(.02)
        else:
            writer.write(data)

    def provider(self, names):
        return json.dumps({"proxies": [dict(name=n, type="socks5", server=IP, port=self.ports[n])
                                       for n in names]}).encode()

    def config(self, mixed, group, chain_health):
        url = f"http://{IP}:{PROBE}/health"
        policy = {"name": "front", "type": group, "use": ["nodes"], "url": url, "max-failed-times": 2,
                  "interval": 1, "lazy": False, "timeout": 300, "tolerance": 0}
        if chain_health:
            policy["chain-health"] = True
        proxies, rules = [], ["MATCH,front"]
        if self.scenario in CHAIN:
            for i, port in enumerate(self.landing):
                proxies.append({"name": f"end{i}", "type": "socks5", "server": IP, "port": port,
                                "dialer-proxy": "front"})
                rules.insert(0, f"DST-PORT,{18080 + i},end{i}")
        return json.dumps({"mixed-port": mixed, "log-level": "silent", "find-process-mode": "off",
                           "proxies": proxies, "proxy-groups": [policy], "rules": rules,
                           "proxy-providers": {"nodes": {"type": "file", "path": "nodes.yaml",
                                                        "health-check": {"enable": True, "url": url,
                                                                         "interval": 1, "lazy": False}}}})


async def fetch(mixed, phase, site, seq, t0, timeout):
    start = time.monotonic()
    row = {"phase": phase, "site": site, "seq": seq, "start_ms": round((start - t0) * 1000, 3), "exit": None}
    writer = None
    try:
        async with asyncio.timeout(timeout):
            reader, writer = await asyncio.open_connection(IP, mixed)
            writer.write(b"\x05\x01\x00")
            if await reader.readexactly(2) != b"\x05\0":
                raise ValueError("unexpected mixed-port handshake")
            port = 18080 + SITES.index(site)
            writer.write(b"\x05\x01\0\x03" + bytes([len(site)]) + site.encode() + port.to_bytes(2))
            reply = await reader.readexactly(4)
            if reply[1]:
                raise ConnectionRefusedError()
            await reader.readexactly({1: 6, 4: 18}[reply[3]])
            path = f"/{site}/{seq}"
            writer.write(f"GET {path} HTTP/1.1\r\nHost: {site}\r\nConnection: close\r\n\r\n".encode())
            await reader.readuntil(b"\r\n\r\n")
            data = await reader.readexactly(len(BODY) + len(path) + 1)
            if data[:1] not in (b"a", b"b", b"c") or data[1:] != path.encode() + BODY:
                raise ValueError("incorrect origin response")
            row["exit"] = data[:1].decode()
    except (OSError, asyncio.IncompleteReadError) as exc:
        row["error"] = type(exc).__name__
    finally:
        if writer:
            writer.close()
    row["ms"] = round((time.monotonic() - start) * 1000, 3)
    return row


async def run(args, group, scenario):
    net = Network(scenario)
    async with AsyncExitStack() as stack:
        stack.push_async_callback(net.close)
        for node in "abc":
            origin = await net.listen(stack, partial(net.origin, node))
            net.ports[node] = await net.listen(stack, partial(net.relay, node, origin))
        control, mixed = ctl["free_ports"](2)
        config = net.config(mixed, group, args.chain_health)
        home = stack.enter_context(ctl["daemon"](args.build, config, control, mixed,
                                                 {"nodes.yaml": net.provider("ab")}))
        query = urlencode({"url": f"http://{IP}:{PROBE}/health", "timeout": 600})
        status, _, answer = await asyncio.to_thread(ctl["request"], control, "GET", f"/group/front/delay?{query}")
        if status != 200 or set(answer) != {"a", "b"}:
            raise RuntimeError(f"probe failed: {status} {answer}")
        events = []
        interval = .015 if args.quick else 1 / args.rate
        length = 6 if args.quick else args.samples
        for phase, count in (("warmup", 3), ("fault", length), ("restored", max(4, length // 2))):
            net.phase = phase
            start = time.monotonic()
            if phase == "fault":
                if any(not r["exit"] for r in events):
                    raise RuntimeError(f"invalid warmup: {events}")
                net.affected = events[-2]["exit"]
                t0 = start
                for event in events:
                    event["start_ms"] = round(event["start_ms"] + (warmup - t0) * 1000, 3)
            if phase == "warmup":
                t0 = warmup = start
            if scenario == "replace" and phase != "warmup":
                names = "c" if phase == "fault" else "ab"
                (home / "nodes.yaml").write_bytes(net.provider(names))
                endpoint = "/providers/proxies/nodes"
                result = await asyncio.to_thread(ctl["request"], control, "PUT", endpoint)
                if result[0] != 204:
                    raise RuntimeError(result)
                # Membership is the intervention, not the outcome. URLTest may
                # legitimately keep dialing the cached exit after replacement.
                status, _, current = await asyncio.to_thread(ctl["request"], control, "GET", endpoint)
                if status != 200 or [p["name"] for p in current["proxies"]] != list(names):
                    raise RuntimeError(f"provider did not load {names}: {current}")
                net.injected += 1
            jobs = []
            async with asyncio.TaskGroup() as tasks:
                for seq in range(count):
                    await asyncio.sleep(max(0, start + seq * interval - time.monotonic()))
                    for site in SITES:
                        jobs.append(tasks.create_task(fetch(mixed, phase, site, seq, t0, .35 if args.quick else 6)))
            events.extend(job.result() for job in jobs)
        if net.errors:
            raise net.errors[0]
        if scenario != "control" and not net.injected:
            raise RuntimeError(f"{group}: no {scenario} fault reached the selected path")
        summary = summarize(events)
        if scenario == "control" and any(not r["exit"] for r in events):
            raise RuntimeError(f"unhealthy control: {summary}")
        return {"group": group, "scenario": scenario, "affected_node": net.affected, "injections": net.injected,
                "probes": dict(net.probes), "events": events, **summary}


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", default="target/release/mahoro")
    parser.add_argument("--group", choices=("url-test", "fallback", "smart"), action="append")
    parser.add_argument("--scenario", choices=SCENARIOS, action="append")
    parser.add_argument("--chain-health", action="store_true")
    parser.add_argument("--quick", action="store_true")
    parser.add_argument("--rate", type=int, default=10, help="requests per second per origin")
    parser.add_argument("--samples", type=int, default=50, help="requests per origin while impaired")
    parser.add_argument("--json-out", type=Path)
    args = parser.parse_args()
    if not 1 <= args.rate <= 100 or args.samples < 3:
        parser.error("use 1–100 requests/s and at least three samples")
    output = []
    for group in args.group or ("url-test", "fallback"):
        for scenario in args.scenario or SCENARIOS:
            result = await run(args, group, scenario)
            print(json.dumps({k: v for k, v in result.items() if k != "events"}), flush=True)
            output.append(result)
    if args.json_out:
        args.json_out.parent.mkdir(exist_ok=True, parents=True)
        args.json_out.write_text(json.dumps(output, indent=2) + "\n")


if __name__ == "__main__":
    asyncio.run(main())
