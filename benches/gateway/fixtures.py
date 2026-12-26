"""Local fixtures for comparing two built gateways with nginx (Linux, no containers)."""
import contextlib
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import threading
import time

IP = "127.0.0.1"
HOST = "app-dev.example.com"


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def static_file(name, length):
    # Same bytes as beta2.2_perf's write_static_files.
    seed = f"cyfs performance static file: {name}\n".encode()
    return (seed * (length // len(seed) + 1))[:length]


INDEX = static_file("index.html", 1024)
BINARY = static_file("payload.bin", 4096)


def free_ports(names):
    with contextlib.ExitStack() as stack:
        ports = {}
        for name in names:
            sock = stack.enter_context(socket.socket())
            sock.bind((IP, 0))
            ports[name] = sock.getsockname()[1]
        return ports


def hook(script):
    return {"main": {"priority": 1, "blocks": {
        "entry": {"priority": 1, "block": script}
    }}}


def gateway_config(root, ports):
    def listener(name, command, tls=False):
        stack = {"bind": f"{IP}:{ports[name]}", "protocol": "tcp", "hook_point": hook(command)}
        if tls:
            stack.update(protocol="tls", alpn_protocols=["h2" if name.endswith("_h2") else "http/1.1"], hosts=[{
                "host": HOST, "cert_path": str(root / "tls.crt"), "key_path": str(root / "tls.key")
            }])
        return stack

    def http(name):
        return f'http-probe && return "server {name}"; reject;'

    # Keep the original static/proxy route separate from the script-heavy cases.
    service = ('starts-with ${REQ.path} "/proxy/" && forward http://127.0.0.1:%d;\n'
               'call-server files;' % ports["origin"])
    rules = r"""
        eq ${REQ.path} "/fixed" && return "redirect https://example.com/fixed";
        eq ${REQ.path} "/dynamic" && return "redirect https://${REQ_host}/dynamic";
        if starts-with ${REQ.path} "/rewrite/" then
            rewrite ${REQ.path} "/rewrite/*" "/changed/*";
            map-add REQ x-marker "gateway";
            forward http://127.0.0.1:%d;
        end
        eq $REQ.method "GET" || return "redirect https://example.com/method";
        match-host --capture-named h $REQ.host "{service}-{env}.example.com" || return "redirect https://example.com/host";
        match-path --capture-named p $REQ.path "/api/{node}/{plane}/**" || return "redirect https://example.com/miss";
        local result="redirect https://${h.service}.example.com/${h.env}/${p.node}/${p.plane}";
        return --from lib $result;
    """ % ports["echo"]
    return {
        "stacks": {
            "__control_server__": {"bind": f"{IP}:{ports['control']}"},
            "web": listener("web", http("site")),
            "secure": listener("secure", 'return "server site";', tls=True),
            "web_h2": listener("web_h2", 'return "server site_h2";', tls=True),
            "stream": listener("stream", f'return "forward tcp:///{IP}:{ports["origin"]}";'),
            "rules": listener("rules", http("router")),
            "rules_h2": listener("rules_h2", 'return "server router_h2";', tls=True),
            "rules_tls": listener("rules_tls", 'return "server router";', tls=True),
        },
        "servers": {
            "site_h2": {"type": "http", "version": "HTTP/2", "hook_point": hook(service)},
            "router_h2": {"type": "http", "version": "HTTP/2", "hook_point": hook(rules),
                          "post_hook_point": hook('map-add RESP x-stage "post";')},
            "site": {"type": "http", "hook_point": hook(service)},
            "files": {"type": "dir", "root_path": str(root / "static"),
                      "index_file": "index.html", "autoindex": False, "etag": True},
            "router": {"type": "http", "hook_point": hook(rules),
                       "post_hook_point": hook('map-add RESP x-stage "post";')},
        },
    }


def nginx_config(root, ports, workers, stream_module, origin):
    # The origin closes one upstream HTTP connection per proxied request.
    # Stream and static requests have no such restriction.
    if origin:
        server = f"""
        listen {IP}:{ports['origin']};
        location /proxy/ {{ keepalive_timeout 0; }}
        """
        extra = ""
    else:
        server = f"""
        listen {IP}:{ports['web']};
        listen {IP}:{ports['secure']} ssl;
        listen {IP}:{ports['web_h2']} ssl;
        http2 on;
        ssl_certificate "{root}/tls.crt";
        ssl_certificate_key "{root}/tls.key";
        location /proxy/ {{
            proxy_http_version 1.1;
            proxy_set_header Connection close;
            proxy_pass http://{IP}:{ports['origin']};
        }}
        """
        extra = f"""
        stream {{ server {{
            listen {IP}:{ports['stream']};
            proxy_pass {IP}:{ports['origin']};
        }} }}
        """
    module = f'load_module "{stream_module}";' if not origin and stream_module else ""
    return f"""{module}
daemon off;
worker_processes {workers};
pid nginx.pid;
error_log error.log warn;
events {{ worker_connections 4096; }}
http {{
    access_log off;
    client_body_temp_path body;
    proxy_temp_path proxy;
    fastcgi_temp_path fastcgi;
    uwsgi_temp_path uwsgi;
    scgi_temp_path scgi;
    keepalive_requests 1000000;
    keepalive_timeout 60s;
    server {{
        server_name {HOST};
        root "{root}/static";
        {server}
    }}
}}
{extra}
"""


class Echo(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(200)
        self.send_header("X-Upstream-Path", self.path)
        self.send_header("X-Upstream-Marker", self.headers.get("X-Marker", "missing"))
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@contextlib.contextmanager
def process(command, directory, cpus, env, ports):
    directory.mkdir(exist_ok=True)
    log = directory / "process.log"
    with log.open("wb") as out:
        child = subprocess.Popen(["taskset", "-c", cpus, *command], cwd=directory, env=env,
                                 stdout=out, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 20
            for port in ports:
                while child.poll() is None and time.monotonic() < deadline:
                    try:
                        with socket.create_connection((IP, port), timeout=0.2):
                            break
                    except OSError:
                        time.sleep(0.04)
                else:
                    raise RuntimeError(f"startup failed on {port}: " + log.read_text(errors="replace")[-1600:])
            yield child
            check(child.poll() is None, "candidate exited during measurement")
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()


def nginx(args, root, ports, directory, origin):
    directory.mkdir(exist_ok=True)
    cpus = args.origin_cpus if origin else args.server_cpus
    workers = len(cpus.split(","))
    path = directory / "nginx.conf"
    path.write_text(nginx_config(root, ports, workers, args.stream_module, origin))
    listeners = ["origin"] if origin else ["web", "secure", "stream"]
    return process([args.nginx, "-e", "stderr", "-p", str(directory) + "/", "-c", str(path)],
                   directory, cpus, os.environ.copy(), [ports[key] for key in listeners])


@contextlib.contextmanager
def lab(args, root):
    static = root / "static"
    (static / "proxy").mkdir(parents=True)
    (static / "index.html").write_bytes(INDEX)
    (static / "payload.bin").write_bytes(BINARY)
    (static / "proxy" / "payload").write_bytes(INDEX)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=" + HOST, "-addext", "subjectAltName=DNS:" + HOST,
                    "-keyout", "tls.key", "-out", "tls.crt"], cwd=root,
                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=True)
    ports = free_ports(["origin", "echo", "web", "secure", "stream", "rules", "rules_tls", "control", "web_h2", "rules_h2"])
    config = gateway_config(root, ports)
    (root / "config.yaml").write_text(json.dumps(config, indent=2))
    with http.server.ThreadingHTTPServer((IP, ports["echo"]), Echo) as echo:
        worker = threading.Thread(target=echo.serve_forever, daemon=True)
        worker.start()
        try:
            with nginx(args, root, ports, root / "origin", True) as origin:
                yield ports, origin.pid
        finally:
            echo.shutdown()
            worker.join()


def candidate(args, root, ports, name, iteration, ready=("web", "rules")):
    directory = root / f"{iteration}-{name}"
    if name == "nginx":
        return nginx(args, root, ports, directory, False)
    env = dict(os.environ, BUCKYOS_ROOT=str(directory), BUCKY_LOG="off", RUST_LOG="off",
               TOKIO_WORKER_THREADS=str(len(args.server_cpus.split(","))))
    return process([getattr(args, name), "--config_file", str(root / "config.yaml")],
                   directory, args.server_cpus, env, [ports[key] for key in ready])


def query(conn, path, method="GET", host=HOST, headers=None, body=None):
    conn.request(method, path, body, headers={"Host": host, **(headers or {})})
    response = conn.getresponse()
    data = response.read()
    return response.status, dict((k.lower(), v) for k, v in response.getheaders()), data


def connect(root, port, tls=False):
    conn = http.client.HTTPConnection(IP, port, timeout=5)
    conn.connect()
    if tls:
        ctx = ssl.create_default_context(cafile=str(root / "tls.crt"))
        ctx.set_alpn_protocols(["http/1.1"])
        conn.sock = ctx.wrap_socket(conn.sock, server_hostname=HOST)
    return conn


def verify(root, ports, name):
    results = verify_h2(root, ports, name)

    def expect(conn, path, status, expected, *, required=None, **kwargs):
        code, headers, data = query(conn, path, **kwargs)
        check(code == status and (expected is None or expected == data),
              f"{name} {path}: got {code}, {len(data)} bytes, {data[:120]!r}; wanted {status}")
        for key, val in (required or {}).items():
            check(headers.get(key) == val, f"{name} {path}, expected {key}={val}, got {headers}")
        stable = {k: v for k, v in headers.items() if k in {
            "content-type", "content-length", "content-range", "location", "etag",
            "x-stage", "x-upstream-path", "x-upstream-marker"}}
        results.append([path, code, stable, hashlib.sha256(data).hexdigest()])
        return headers

    for endpoint in ["web", "secure", "stream"]:
        with contextlib.closing(connect(root, ports[endpoint], endpoint == "secure")) as conn:
            sock = conn.sock
            head = expect(conn, "/index.html", 200, INDEX)
            expect(conn, "/payload.bin?foo=1", 200, BINARY)
            expect(conn, "/index.html", 200, b"", method="HEAD",
                   required={"content-length": str(len(INDEX))})
            expect(conn, "/payload.bin", 206, BINARY[19:60], headers={"Range": "bytes=19-59"},
                   required={"content-range": "bytes 19-59/4096"})
            expect(conn, "/index.html", 304, b"", headers={"If-None-Match": head["etag"]})
            expect(conn, "/missing", 404, None)
            check(sock is conn.sock, f"{name} lost {endpoint} keepalive")
            if endpoint != "stream":
                expect(conn, "/proxy/payload", 200, INDEX)
    if name == "nginx":
        return results
    results.extend(verify_concurrent(root, ports, name))
    for endpoint in ["rules", "rules_tls"]:
        with contextlib.closing(connect(root, ports[endpoint], endpoint == "rules_tls")) as conn:
            sock = conn.sock
            def redirect(path, location, **kwargs):
                expect(conn, path, 302, b"", required={"location": "https://" + location,
                                                      "x-stage": "post"}, **kwargs)

            redirect("/fixed", "example.com/fixed")
            redirect("/dynamic", HOST + "/dynamic")
            redirect("/api/foo/bar/ok", "example.com/method", method="POST", body=b"")
            redirect("/api/foo/bar/ok", "example.com/host", host="invalid.example.com")
            redirect("/api/foo", "example.com/miss")
            for i in range(32):
                host = f"app{i}-dev.example.com"
                redirect(f"/api/n{i}/p{i}/more?q={i}", f"app{i}.example.com/dev/n{i}/p{i}", host=host)
                redirect("/dynamic", host + "/dynamic", host=host)
            check(sock is conn.sock, f"{name} lost rule keepalive")
            expect(conn, "/rewrite/data?id=7", 200, BINARY, method="POST", body=BINARY,
                   headers={"X-Marker": "input"}, required={"x-upstream-path": "/changed/data?id=7",
                   "x-upstream-marker": "gateway", "x-stage": "post"})
    return results


def verify_h2(root, ports, name):
    """Send interleaved requests on one connection. Check per-stream results, not just totals."""
    from h2.config import H2Configuration
    from h2.connection import H2Connection
    from h2.events import (ConnectionTerminated, DataReceived, ResponseReceived,
                           StreamEnded, StreamReset)

    rows = []
    for endpoint in (["web_h2"] if name == "nginx" else ["web_h2", "rules_h2"]):
        ctx = ssl.create_default_context(cafile=str(root / "tls.crt"))
        ctx.set_alpn_protocols(["h2"])
        with socket.create_connection((IP, ports[endpoint]), timeout=5) as raw, \
                ctx.wrap_socket(raw, server_hostname=HOST) as sock:
            check(sock.selected_alpn_protocol() == "h2", "HTTP/2 was not selected")
            h2 = H2Connection(H2Configuration(client_side=True, header_encoding="utf-8"))
            h2.initiate_connection()
            expected, headers, bodies = {}, {}, {}
            for i in range(16):
                stream = h2.get_next_available_stream_id()
                host = f"app{i}-prod.example.com"
                if endpoint == "web_h2":
                    host = HOST
                    path, body = ("/index.html", INDEX) if i % 2 else ("/payload.bin", BINARY)
                    location = None
                else:
                    path = "/dynamic" if i % 2 else f"/api/n{i}/p{i}/data"
                    body = b""
                    location = (f"https://{host}/dynamic" if i % 2 else
                                f"https://app{i}.example.com/prod/n{i}/p{i}")
                expected[stream] = (path, body, location)
                bodies[stream] = bytearray()
                h2.send_headers(stream, [(":method", "GET"), (":scheme", "https"),
                                         (":authority", host), (":path", path)], end_stream=True)
            sock.sendall(h2.data_to_send())
            done = set()
            while len(done) < len(expected):
                chunk = sock.recv(65536)
                check(chunk, f"{name} closed {endpoint} prematurely")
                for event in h2.receive_data(chunk):
                    if isinstance(event, ResponseReceived):
                        headers[event.stream_id] = dict(event.headers)
                    elif isinstance(event, DataReceived):
                        bodies[event.stream_id].extend(event.data)
                        h2.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                    elif isinstance(event, StreamEnded):
                        done.add(event.stream_id)
                    elif isinstance(event, (StreamReset, ConnectionTerminated)):
                        raise RuntimeError(f"{name} {event!r}")
                sock.sendall(h2.data_to_send())
            for stream, (path, body, location) in expected.items():
                response = headers[stream]
                check(response[":status"] == ("302" if location else "200") and bodies[stream] == body,
                      f"{name} {endpoint} stream {stream}: {response}")
                check(response.get("location") == location, f"{name} {path} expected {location}: {response}")
                if location:
                    check(response.get("x-stage") == "post", f"{name} missing post hook on {path}")
                rows.append(["h2", stream, path, response[":status"], location,
                             hashlib.sha256(bodies[stream]).hexdigest()])
    return rows


def verify_concurrent(root, ports, name):
    """Repeat interleaved match, miss, dynamic and fixed routes on independent keepalive clients."""
    from concurrent.futures import ThreadPoolExecutor

    start = threading.Barrier(8, timeout=10)

    def session(client):
        rows = []
        with contextlib.closing(connect(root, ports["rules"])) as conn:
            sock = conn.sock
            start.wait()
            for seq in range(32):
                token = f"{client}x{seq}"
                host = f"svc{token}-qa.example.com"
                path, target = [
                    (f"/api/x{token}/node/file?q={seq}", f"svc{token}.example.com/qa/x{token}/node"),
                    (f"/miss/{token}", "example.com/miss"),
                    ("/dynamic", f"{host}/dynamic"),
                    ("/fixed", "example.com/fixed"),
                ][(client + seq) % 4]
                status, hdr, body = query(conn, path, host=host)
                check(status == 302 and not body and hdr.get("x-stage") == "post"
                      and hdr.get("location") == "https://" + target and conn.sock is sock,
                      f"{name} {client}/{seq}: wrong response for {host} {path}: {status} {hdr}")
                rows.append(["concurrent", client, seq, path, status, hdr["location"]])
        return rows

    with ThreadPoolExecutor(max_workers=8) as clients:
        return [row for group in clients.map(session, range(8)) for row in group]
