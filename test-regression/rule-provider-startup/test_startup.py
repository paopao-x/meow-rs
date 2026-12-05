"""Run an isolated cold start of a packaged meow binary on macOS."""
import argparse
import http.client
import json
import os
import secrets
import socket
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


class FixtureHandler(BaseHTTPRequestHandler):
    def do_CONNECT(self):
        if self.path != 'proxy.invalid:80':
            self.send_error(403)
            return
        self.send_response(200, 'Connection established')
        self.end_headers()
        while self.rfile.readline() not in (b'\r\n', b'\n', b''):
            pass
        self.wfile.write(b'HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nproxied')

    def do_GET(self):
        payload = self.server.payload
        self.send_response(200)
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *_):
        pass


def free_ports(count):
    sockets = [socket.socket() for _ in range(count)]
    try:
        for sock in sockets:
            sock.bind(('127.0.0.1', 0))
        return [sock.getsockname()[1] for sock in sockets]
    finally:
        for sock in sockets:
            sock.close()


def get(port, path, timeout=2):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=timeout)
    try:
        conn.request('GET', path)
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


def startup(binary, origin, upstream, domain_count, seed="", expected_cache=None):
    mixed, api = free_ports(2)
    with tempfile.TemporaryDirectory(prefix='meow-startup-') as temp:
        root = Path(temp)
        rules = root / 'direct.yaml'
        rules.write_text('payload:\n  - 127.0.0.1/32\n')
        cached = root / 'domains.txt'
        with cached.open('w') as payload:
            for number in range(domain_count):
                payload.write(f'domain-{number}{seed}.invalid\n')
        config = root / 'config.yaml'
        config.write_text(json.dumps({
            'mixed-port': mixed, 'bind-address': '127.0.0.1',
            'external-controller': f'127.0.0.1:{api}', 'mode': 'rule',
            'proxies': [{'name': 'fixture', 'type': 'http',
                         'server': '127.0.0.1', 'port': upstream}],
            'rule-providers': {'local': {'type': 'file', 'behavior': 'ipcidr',
                                         'path': str(rules)},
                               'cached': {'type': 'http', 'behavior': 'domain',
                                          'format': 'text', 'background-fetch': True,
                                          'url': f'http://127.0.0.1:{origin}/rules',
                                          'path': str(cached)}},
            'rules': ['DOMAIN,reject.invalid,REJECT', 'DOMAIN,proxy.invalid,fixture',
                      'RULE-SET,cached,REJECT', 'RULE-SET,local,DIRECT', 'MATCH,REJECT'],
        }))
        with (root / 'core.log').open('wb') as log:
            started = time.monotonic()
            process = subprocess.Popen([binary, '-d', temp, '-f', str(config)],
                                       stdout=log, stderr=subprocess.STDOUT,
                                       env={**os.environ, "RUST_LOG": "info,meow_config::compiled_rule_cache=debug"})
            try:
                while time.monotonic() - started < 15:
                    if process.poll() is not None:
                        raise RuntimeError(f'core exited with status {process.returncode}')
                    try:
                        if get(api, '/version', timeout=0.25)[0] == 200:
                            break
                    except (OSError, http.client.HTTPException):
                        pass
                    time.sleep(0.02)
                else:
                    raise RuntimeError('core API did not become ready')
                assert get(mixed, f'http://127.0.0.1:{origin}/') == (200, b'direct')
                ready_ms = round((time.monotonic() - started) * 1000)
                status, body = get(api, '/providers/rules')
                assert status == 200
                assert json.loads(body)['providers']['cached']['ruleCount'] == domain_count
                assert get(mixed, 'http://proxy.invalid/') == (200, b'proxied')
                try:
                    status, _ = get(mixed, 'http://reject.invalid/')
                except (ConnectionError, http.client.RemoteDisconnected):
                    pass
                else:
                    assert 400 <= status < 600, status
                if expected_cache is not None:
                    hits = "compiled rule cache hit" in (root / "core.log").read_text()
                    assert hits == expected_cache, f"Expected cache hit={expected_cache}"
                    if not hits:
                        time.sleep(0.3)  # Allow the background writer to finish.
            except Exception:
                print((root / 'core.log').read_text(errors='replace'))
                raise
            finally:
                if process.poll() is None:
                    process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                    raise
        return ready_ms


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('binaries', nargs='+')
    parser.add_argument('--rounds', type=int, default=3)
    parser.add_argument('--domains', type=int, default=100_000)
    parser.add_argument('--cache-check', action='store_true')
    args = parser.parse_args()
    with ThreadingHTTPServer(('127.0.0.1', 0), FixtureHandler) as origin, \
            ThreadingHTTPServer(('127.0.0.1', 0), FixtureHandler) as upstream:
        origin.payload, upstream.payload = b'direct', b'proxied'
        for server in (origin, upstream):
            threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            for binary in args.binaries:
                if args.cache_check:
                    seed = secrets.token_hex(8)
                    cold = startup(binary, origin.server_port, upstream.server_port, args.domains, seed, False)
                    hits = [startup(binary, origin.server_port, upstream.server_port, args.domains, seed, True)
                            for _ in range(args.rounds)]
                    changed = startup(binary, origin.server_port, upstream.server_port, args.domains, seed + 'changed', False)
                    print(f'{binary}: initial {cold} ms, cache hits {hits} ms, changed payload {changed} ms')
                    continue
                times = [startup(binary, origin.server_port, upstream.server_port, args.domains)
                         for _ in range(args.rounds)]
                print(f'{binary}: {times} ms, direct/proxy/reject passed')
        finally:
            origin.shutdown()
            upstream.shutdown()


if __name__ == '__main__':
    main()
