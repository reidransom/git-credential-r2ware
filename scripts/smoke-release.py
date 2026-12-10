"""Install from a loopback GitHub release, then exercise Git and the native keyring."""

from contextlib import ExitStack
import filecmp
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlsplit

TOOL = 'git-credential-r2ware'
REPO = 'reidransom/' + TOOL
RELEASES = '/repos/' + REPO + '/releases'


class Fixture(BaseHTTPRequestHandler):
    def reply(self, data):
        body = json.dumps(data).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == RELEASES:
            self.reply([self.server.release])
        elif path in (RELEASES + '/latest', RELEASES + '/tags/v1.0.0'):
            self.reply(self.server.release)
        elif path in self.server.assets:
            asset = self.server.assets[path]
            self.send_response(200)
            self.send_header('Content-Type', 'application/octet-stream')
            self.send_header('Content-Length', str(asset.stat().st_size))
            self.end_headers()
            with asset.open('rb') as src:
                shutil.copyfileobj(src, self.wfile)
        else:
            self.send_error(404)

    def do_POST(self):
        self.rfile.read(int(self.headers['Content-Length']))
        if self.path == '/auth/git/device':
            self.reply({'device_code': 'gitd_device123', 'user_code': 'ABCD-EFGH'})
        elif self.path == '/auth/git/token':
            self.server.sessions += 1
            self.reply({'session_id': 'sess_test', 'refresh_token': 'gitr_test',
                        'access_token': f'gitat_test{self.server.sessions}',
                        'expires_at': int(time.time()) + 600})
        else:
            self.send_error(404)


def smoke(dist, temp, env):
    host = platform.system().lower()
    cpu = {'x86_64': 'amd64', 'amd64': 'amd64', 'aarch64': 'arm64', 'arm64': 'arm64'}[platform.machine().lower()]
    suffix = '.exe' if host == 'windows' else ''
    baseline = dist / f'{TOOL}-{host}-{cpu}{suffix}'

    def run(*args, **kwargs):
        return subprocess.run(args, cwd=temp, env=env, check=True, timeout=90, text=True, **kwargs)

    with ExitStack() as cleanup:
        if host == 'linux':
            # Start a bus for this temporary home; never unlock the user's keyring.
            env.update(HOME=str(temp), XDG_RUNTIME_DIR=str(temp), XDG_DATA_HOME=str(temp / 'share'),
                       XDG_CONFIG_HOME=str(temp / 'config'))
            bus = cleanup.enter_context(subprocess.Popen(
                ['dbus-daemon', '--session', '--nofork', '--print-address=1'], env=env,
                stdout=subprocess.PIPE, text=True))
            cleanup.callback(bus.terminate)
            env['DBUS_SESSION_BUS_ADDRESS'] = bus.stdout.readline().strip()
            if not env['DBUS_SESSION_BUS_ADDRESS']:
                raise RuntimeError('private session bus did not start')
            run('gnome-keyring-daemon', '--unlock', '--components=secrets', input='disposable')
            run('gdbus', 'wait', '--session', '--timeout=5', 'org.freedesktop.secrets')
        elif host == 'darwin':
            keychain = str(temp / 'smoke.keychain-db')
            run('security', 'create-keychain', '-p', 'disposable', keychain)
            cleanup.callback(run, 'security', 'delete-keychain', keychain)
            run('security', 'unlock-keychain', '-p', 'disposable', keychain)
            env['R2WARE_GIT_KEYCHAIN'] = keychain

        server = cleanup.enter_context(ThreadingHTTPServer(('127.0.0.1', 0), Fixture))
        origin = f'http://127.0.0.1:{server.server_port}'
        # Optimized assets come first so a first-match picker fails the test.
        server.assets = {'/assets/' + p.name: p for p in sorted(dist.iterdir(), reverse=True)}
        server.release = dict(tag_name='v1.0.0', draft=False, prerelease=False,
                              created_at='2020-01-01T00:00:00Z', assets=[
                                  dict(name=p.name, url=origin + path, browser_download_url=origin + path)
                                  for path, p in server.assets.items()])
        server.sessions = 0
        threading.Thread(target=server.serve_forever, daemon=True).start()
        cleanup.callback(server.shutdown)

        # Redirect only the API. No matching/rename options: test real defaults.
        run('mise', 'use', '-g', f'github:{REPO}[api_url={origin}]')
        exe = Path(run('mise', 'which', TOOL, stdout=subprocess.PIPE).stdout.strip()).resolve()
        if exe.name != TOOL + suffix or not exe.is_relative_to(temp) or not filecmp.cmp(exe, baseline, shallow=False):
            raise RuntimeError(f'mise did not install {baseline.name} as {TOOL}{suffix}')
        env.update(PATH=str(exe.parent) + os.pathsep + env['PATH'], R2WARE_GIT_ORIGIN=origin,
                   R2WARE_GIT_NO_BROWSER='1', GIT_TERMINAL_PROMPT='0', GIT_CONFIG_NOSYSTEM='1',
                   GIT_CONFIG_GLOBAL=str(temp / 'gitconfig'))
        run('git', 'config', '--global', f'credential.{origin}.helper', 'r2ware')
        request = f'url={origin}\n\n'

        def fill(n):
            result = run('git', 'credential', 'fill', input=request, stdout=subprocess.PIPE).stdout
            if f'password=gitat_test{n}' not in result.splitlines() or server.sessions != n:
                raise RuntimeError('unexpected Git credential or number of device logins')
            return result

        fill(1)
        cleanup.callback(run, exe, 'sign-out', origin)
        cached = fill(1)  # separate helper process must read the native store
        run('git', 'credential', 'reject', input=cached)
        fill(2)  # reject removed the entry


if __name__ == '__main__':
    dist = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory() as directory:
        temp = Path(directory).resolve()
        env = {k: v for k, v in os.environ.items()
               if not k.startswith(('MISE_', 'GIT_', 'R2WARE_GIT_', 'GNOME_KEYRING_', 'DBUS_'))
               and k not in ('DISPLAY', 'GH_TOKEN', 'GITHUB_TOKEN')}
        for key in ('CACHE', 'CONFIG', 'DATA', 'STATE'):
            env['MISE_' + key + '_DIR'] = str(temp / key.lower())
        env['MISE_GLOBAL_CONFIG_FILE'] = str(temp / 'config' / 'config.toml')
        smoke(dist, temp, env)
