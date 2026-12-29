"""Exercise the actual Docker CLI against an isolated, read-only Unix socket fixture."""
import json
import os
from pathlib import Path
import socketserver
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlparse

ENGINE = Path(__file__).resolve().parents[1] / 'target/release/eclipse'
CID = 'a' * 64
requests = []


class Fixture(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        path = urlparse(self.path).path
        requests.append(path)
        if path.endswith('/_ping'):
            result = b'OK'
        elif path.endswith('/containers/json'):
            result = json.dumps([dict(Id=CID, Names=['/sample'], Image='test:local',
                                      State='running', Status='Up 1 minute')]).encode()
        elif path.endswith('/' + CID + '/top'):
            result = json.dumps(dict(Titles=['PID', 'COMMAND'], Processes=[['123', 'demo']])).encode()
        elif path.endswith('/' + CID + '/json'):
            result = json.dumps(dict(Id=CID, State=dict(Status='running',Running=True),
                                     NetworkSettings=dict(Ports={'80/tcp':None}))).encode()
        elif path.endswith('/' + CID + '/stats'):
            result = json.dumps(dict(id=CID, name='sample', read='2026-01-01T10:00:00Z',
                                     memory_stats=dict(usage=8192,limit=16384))).encode()
        elif path.endswith('/info'):
            result = b'{"OSType":"linux"}'
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header('API-Version','1.47')
        self.send_header('OSType','linux')
        self.send_header('Content-Type','application/json')
        self.send_header('Content-Length',str(len(result)))
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(result)


with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
    socket = Path(tmp)/'.docker/run/docker.sock'
    socket.parent.mkdir(parents=True)
    env = dict(HOME=tmp, USER='demo', PATH='/usr/bin:/bin', DOCKER_HOST='tcp://invalid.invalid:1')

    def request(op, cid=''):
        data = subprocess.check_output([ENGINE, '--inspect','docker','','',op,cid,''],
                                       env=env,timeout=18)
        return json.loads(data)

    with socketserver.UnixStreamServer(str(socket), Fixture) as server:
        threading.Thread(target=server.serve_forever,daemon=True).start()
        try:
            rows = request('list')
            assert rows['items'][0]['revision']==CID and rows['items'][0]['title']=='sample',rows
            assert 'demo' in request('top', CID)['text']
            stats = request('stats',CID)
            assert '80/tcp' in stats['text'] and 'CPU' in stats['text'],stats
            count = len(requests)
            assert 'error' in request('stop', CID)
            assert 'error' in request('top', 'incorrect')
            assert len(requests)==count
            print('Docker CLI · list, top, stats and rejected actions OK')
        finally:
            server.shutdown()
            print(requests)
