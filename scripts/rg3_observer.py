from __future__ import annotations

import argparse
import json
import time

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

from rg3_health import running
from rg3_metrics import metrics


def serve(root: Path, interface: str, bind: str, port: int) -> None:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == '/health':
                active = running(root, interface)
                status = 200 if active else 503
                payload = b'UP\n' if active else b'DOWN\n'
            elif self.path == '/metrics':
                try:
                    payload = metrics(root, interface).encode()
                    status = 200
                except (OSError, ValueError):
                    payload = b'Observer unavailable\n'
                    status = 503
            else:
                payload = b'Not found\n'
                status = 404
            self.send_response(status)
            self.send_header('Content-Type', 'text/plain; charset=utf-8')
            self.send_header('Content-Length', str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *_args) -> None:
            pass

    def heartbeat() -> None:
        while True:
            print(
                json.dumps({'event': 'rg3_capture_health', 'capture_running': int(running(root, interface))}),
                flush=True,
            )
            time.sleep(15)

    with ThreadingHTTPServer((bind, port), Handler) as server:
        Thread(target=heartbeat, daemon=True).start()
        server.serve_forever()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=Path)
    parser.add_argument('interface')
    parser.add_argument('--bind', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=9836)
    args = parser.parse_args()
    serve(args.root, args.interface, args.bind, args.port)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
