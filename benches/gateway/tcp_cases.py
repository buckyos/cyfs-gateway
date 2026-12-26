"""Binary stream oracles for the complete gateway. No DNS or external destinations."""
from concurrent.futures import ThreadPoolExecutor
import contextlib
import hashlib
import json
import socket
import socketserver
import ssl
import struct
import threading
import time

from fixtures import HOST, IP, candidate, check, free_ports, hook


class TaggedEcho(socketserver.BaseRequestHandler):
    """One tag per connection distinguishes a wrong destination from corrupted bytes."""
    def handle(self):
        self.request.settimeout(5)
        self.request.sendall(self.server.tag)
        while data := self.request.recv(16384):
            self.request.sendall(data)


class EchoServer(socketserver.ThreadingTCPServer):
    request_queue_size = 32


@contextlib.contextmanager
def echo(tag):
    with EchoServer((IP, 0), TaggedEcho) as server:
        server.tag = tag
        worker = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        worker.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            worker.join()


def config(ports, first, second):
    a, b = (f'"tcp:///{IP}:{p}"' for p in (first, second))
    http = f"""
        if call http-probe then
            eq $REQ.app_protocol "http" || reject;
            eq $REQ.ext.method "POST" && eq $REQ.dest_host "{HOST}" && eq $REQ.ext.path "/probe?a=1" && forward {a};
        end
        forward {b};
    """
    scripts = {
        "raw": f"forward {a};",
        "dynamic": f"local url={b}; forward $url;",
        "rotate": f"forward round_robin --force-group --tries 2 {a} {b};",
        "head": http,
        "hello": f"""
            if call https-sni-probe then
                eq $REQ.app_protocol "https" && eq $REQ.dest_host "{HOST}" && forward {a};
            end
            forward {b};
        """,
    }
    for version in ("v1", "v2"):
        scripts[version] = f"""
            proxy-protocol-probe || forward {b};
            eq $REQ.ext.proxy_protocol "{version}" || reject;
            eq $REQ.ext.proxy_source_addr "192.0.2.1:4010" || reject;
            eq $REQ.ext.proxy_dest_addr "192.0.2.2:443" || reject;
            {http}
        """
    stacks = {"__control_server__": {"bind": f"{IP}:{ports['control']}"}}
    for key, script in scripts.items():
        stacks[key] = {"protocol": "tcp", "bind": f"{IP}:{ports[key]}",
                       "hook_point": hook(script)}
    return {"stacks": stacks}


def hello(host):
    # Use one real ClientHello for both releases, including the same random bytes.
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols([f"test-{i}-" + "x" * 200 for i in range(24)])
    outgoing = ssl.MemoryBIO()
    tls = ctx.wrap_bio(ssl.MemoryBIO(), outgoing, server_hostname=host)
    with contextlib.suppress(ssl.SSLWantReadError):
        tls.do_handshake()
    result = outgoing.read()
    check(4096 < len(result) <= 16389 and result.startswith(b"\x16\x03"), "bad ClientHello")
    return result


def vectors():
    binary = bytes(range(256)) * 257
    body = binary[:513]
    header = (f"POST /probe?a=1 HTTP/1.1\r\nX-Pad: {'p' * 6000}\r\n"
              f"Host: {HOST}\r\nContent-Length: {len(body)}\r\n\r\n").encode()
    request = header + body
    v1 = b"PROXY TCP4 192.0.2.1 192.0.2.2 4010 443\r\n"
    v2 = b"\r\n\r\n\x00\r\nQUIT\n" + struct.pack(
        "!BBH4s4sHH", 0x21, 0x11, 12, socket.inet_aton("192.0.2.1"),
        socket.inet_aton("192.0.2.2"), 4010, 443)
    for key, tag in [("raw", b"A"), ("dynamic", b"B")]:
        for n in [1, 4095, 4096, 4097, 65537]:
            yield key, tag, binary[:n], (), 0
    for i in range(8):
        yield "rotate", b"B" if i % 2 else b"A", binary[i:i+257], (), 0
    for cuts in [(), (1,), (10, 1448), (4095, 4096), (len(header) - 1,)]:
        yield "head", b"A", request, cuts, 0
    yield "head", b"B", request.replace(HOST.encode(), b"other.example"), (4096,), 0
    yield "head", b"B", binary, (2,), 0
    # An exact fit must succeed. At one byte over, the fallback must see the full input.
    for size, tag in [(16388, b"A"), (16389, b"A"), (16390, b"B")]:
        large = header.replace(b"p" * 6000, b"x" * (size - len(header) + 6000))
        yield "head", tag, large + body, (16384,), 0
    client_hello = hello(HOST)
    for cuts in [(), (1, 4, 5), (1448,), (4096, len(client_hello) - 1)]:
        yield "hello", b"A", client_hello, cuts, 0
    yield "hello", b"B", hello("other.example"), (3,), 0
    yield "hello", b"B", request, (1,), 0
    for key, prefix in [("v1", v1), ("v2", v2)]:
        for cuts in [(), (1,), (12, 15), (len(prefix) - 1,), (len(prefix), len(prefix) + 2)]:
            yield key, b"A", prefix + request, cuts, len(prefix)
        yield key, b"B", binary, (1,), 0


def exchange(port, tag, data, cuts, consumed):
    with socket.create_connection((IP, port), timeout=5) as sock:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        start = 0
        for end in cuts:
            check(start < end < len(data), "invalid split")
            sock.sendall(data[start:end])
            start = end
            time.sleep(.005)
        sock.sendall(data[start:])
        expected = tag + data[consumed:]
        received = bytearray()
        while len(received) < len(expected):
            chunk = sock.recv(16384)
            check(chunk, f"truncated at byte {len(received)} of {len(expected)}")
            received.extend(chunk)
        check(received == expected, f"wrong route or bytes: {received[:32]!r} vs {expected[:32]!r}")
        sock.shutdown(socket.SHUT_WR)
        check(not sock.recv(1), "extra bytes after the expected reply")
        return hashlib.sha256(received).hexdigest()


def verify_tcp(args, root):
    root.mkdir()
    ports = free_ports(["control", "raw", "dynamic", "head", "hello", "rotate", "v1", "v2"])
    cases = list(vectors())
    with echo(b"A") as first, echo(b"B") as second:
        (root / "config.yaml").write_text(json.dumps(config(ports, first, second)))
        reference = None
        for name in ("base", "new"):
            # Connecting to the round-robin listener would consume one selection.
            with candidate(args, root, ports, name, 0, ready=("head", "hello")):
                def run(case):
                    key, tag, data, cuts, consumed = case
                    try:
                        digest = exchange(ports[key], tag, data, cuts, consumed)
                    except Exception as exc:
                        raise RuntimeError(f"{name} {key} {len(data)} bytes cuts={cuts}: {exc}") from exc
                    return [key, tag.decode(), len(data), cuts, consumed, digest]

                results = list(map(run, cases))
                # Same listening ports and linked scripts, independent simultaneous requests.
                mixed = [c for c in cases if c[0] in ("head", "hello", "v1", "v2")]
                with ThreadPoolExecutor(max_workers=6) as workers:
                    results.extend(workers.map(run, mixed))
                (args.out / f"{name}-tcp.json").write_text(json.dumps(results, indent=2))
                check(reference is None or results == reference, "TCP replay mismatch")
                reference = results
                print(name, len(results), "TCP checks passed", flush=True)
