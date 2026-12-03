"""Exercise the Entware provisioning download retry policy against a local server."""

import http.server
import os
import pathlib
import subprocess
import tempfile
import threading
import unittest

SCRIPT = pathlib.Path(__file__).with_name('download.sh')


class Handler(http.server.BaseHTTPRequestHandler):
    """Serves /flaky as 503 once, then 200; every other path is 200."""

    requests: dict[str, int] = {}

    def do_GET(self) -> None:
        count = self.requests.get(self.path, 0) + 1
        self.requests[self.path] = count
        status = 503 if self.path == '/flaky' and count == 1 else 200
        body = b'payload\n'
        self.send_response(status)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args) -> None:
        pass


class DownloadTest(unittest.TestCase):
    def setUp(self) -> None:
        Handler.requests = {}
        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.base = f'http://127.0.0.1:{server.server_address[1]}'
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = pathlib.Path(tmp.name)

    def download(self, path: str, target: pathlib.Path) -> subprocess.CompletedProcess:
        env = {k: v for k, v in os.environ.items() if not k.lower().endswith('_proxy')}
        return subprocess.run(['sh', '-c', '. "$1"; download "$2" "$3"', 'sh', str(SCRIPT),
                               self.base + path, str(target)],
                              env=env, capture_output=True, text=True, timeout=60)

    def test_transient_server_error_recovers(self) -> None:
        target = self.dir / 'flaky'
        result = self.download('/flaky', target)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(Handler.requests['/flaky'], 2)
        self.assertEqual(target.read_text(), 'payload\n')

    def test_local_write_failure_is_fatal_at_once(self) -> None:
        # A regular file as the parent directory fails the write even for root.
        (self.dir / 'file').write_text('')
        result = self.download('/ok', self.dir / 'file' / 'out')
        self.assertEqual(result.returncode, 23, result.stderr)
        self.assertEqual(Handler.requests['/ok'], 1)


if __name__ == '__main__':
    unittest.main()
