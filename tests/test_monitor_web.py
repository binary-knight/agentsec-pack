"""The page of `agentsec monitor --web`: read-only, for this machine or the other end of an SSH tunnel."""
import gzip
import http.client
import json
import os
import socket
import stat
import threading
import time
from http.server import ThreadingHTTPServer

import pytest

from agentsec import monitor as m
from agentsec.cli import main
from agentsec.ui import monitor as page

pytestmark = pytest.mark.skipif(not os.path.isdir("/proc/self"), reason="needs /proc")


@pytest.fixture
def web(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    monkeypatch.setattr(m, "find_agents", lambda agents: [{"name": "Claude Code", "pid": 1, "cwd": "/w/app"}] * 2)
    monkeypatch.setattr(page, "WAIT", 0.0)
    view = page.View(m.state_dir(), "laptop")
    log = m.Log(m.state_dir())
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), page.make_handler(view, ["Laptop.example.ts.net"]))
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    def get(path="/api/state", token=view.token, host=None, method="GET"):
        c = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=10)
        c.request(method, path, headers={**({"X-Agentsec-Token": token} if token else {}), **({"Host": host} if host else {})})
        r = c.getresponse()
        body = r.read().decode()
        c.close()
        return r.status, json.loads(body) if r.getheader("Content-Type") == "application/json" else body, r
    get.view, get.log, get.port = view, log, httpd.server_address[1]
    yield get
    httpd.shutdown()
    httpd.server_close()
    try:
        log.close()
    except OSError:
        pass


def change(log, i="1", level="stays", **more):
    log.write("change", id=i, project="/w/app", agents=["Claude Code"], expected=False, path="~/.bashrc", kind="shell-startup", change="changed", new_lines=[3], **more)
    if level:
        log.write("explained", id=i, level=level, why={"cause": "unexplained", "installs": [], "read_before": ["evil.example"]})


def test_what_the_page_is_given(web):
    change(web.log)
    change(web.log, "2", level=None)
    web.log.write("summary", changes=2)
    status, s, _ = web()
    assert status == 200 and s["host"] == "laptop" and s["running"]
    assert s["agents"] == [{"name": "Claude Code", "folder": "/w/app", "count": 2}]
    by = {r["id"].split("-")[0]: r for r in s["rows"]}
    assert (by["1"]["level"], by["1"]["path"], by["1"]["change"], by["1"]["waiting"]) == ("stays", "~/.bashrc", "changed", False)
    assert by["1"]["title"] == "A file changed and no agent command explains it" and "lines: 3" in by["1"]["what"] and "evil.example" in by["1"]["facts"][0]
    assert by["2"]["waiting"] and by["summary"]["title"].startswith("2 changes")


def test_a_stopped_monitor_is_shown_as_stopped(web):
    assert web()[1]["running"]
    before = web.view.version()
    web.log.close()
    assert not web()[1]["running"] and web.view.version() != before


@pytest.mark.parametrize("token", [None, "wrong", "\u00e9"])
def test_the_log_needs_the_token(web, token):
    change(web.log)
    status, body, _ = web(token=token and token.encode("latin-1").decode("latin-1"))
    assert status == 401 and "bashrc" not in body


def test_the_page_does_not_hold_the_token(web):
    status, body, r = web("/", token=None)
    assert status == 200 and web.view.token not in body
    assert "default-src 'none'" in r.getheader("Content-Security-Policy") and r.getheader("Access-Control-Allow-Origin") is None


@pytest.mark.parametrize("host, ok", [("localhost:9000", True), ("127.0.0.1:1", True), ("laptop.example.ts.net", True), ("other.example.ts.net", False), ("evil.example:8766", False), ("localhost.evil.example", False), ("", False)])
def test_only_this_machines_names_are_answered(web, host, ok):
    assert (web("/", host=host or " ")[0] == 200) == ok


@pytest.mark.parametrize("path", ["/nothing", "/../monitor.jsonl", "/api/state/x", "//etc/passwd"])
def test_nothing_else_is_served(web, path):
    assert web(path)[0] == 404


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "OPTIONS"])
def test_it_only_reads(web, method):
    assert web(method=method)[0] == 501


def test_a_long_answer_is_compressed_when_the_browser_can_read_that(web):
    request = "GET /monitor.css HTTP/1.0\r\nHost: localhost\r\nAccept-Encoding: gzip\r\n\r\n".encode()
    with socket.create_connection(("127.0.0.1", web.port), timeout=10) as c:
        c.sendall(request)
        head, _, body = b"".join(iter(lambda: c.recv(65536), b"")).partition(b"\r\n\r\n")
    plain = web("/monitor.css")[1]
    assert (gzip.decompress(body).decode() if b"Content-Encoding: gzip" in head else body.decode()) == plain
    assert (b"Content-Encoding: gzip" in head) == (len(plain) > 4000)


def test_an_answer_comes_as_soon_as_there_is_news(web, monkeypatch):
    monkeypatch.setattr(page, "WAIT", 20.0)
    known = web.view.version()
    threading.Timer(0.6, change, [web.log]).start()
    start = time.monotonic()
    assert web("/api/state?known=" + known)[1]["rows"]
    assert 0.4 < time.monotonic() - start < 5


def test_a_damaged_log_and_hidden_characters(web):
    with open(web.log.path, "a") as f:
        f.write('nope\n{"event":"change","time":1}\n{"event":"summary","time":1,"changes":"x"}\n{"event":"interrupted","time":5}\n')
    web.log.write("change", id="9", project=None, agents=[], expected=False, path="~/.bashrc\x1b[2J\u202e", kind="shell-startup", change="added")
    rows = web()[1]["rows"]
    assert len(rows) == 2 and "\x1b" not in str(rows) and "\u202e" not in str(rows)


def test_the_token_is_kept_and_private(web):
    path = os.path.join(m.state_dir(), "web-token")
    assert page.token(m.state_dir()) == web.view.token
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_a_port_in_use_is_said_plainly(web, capsys):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen()
        assert main(["monitor", "--web", "--port", str(s.getsockname()[1])]) == 1
    assert "could not use port" in capsys.readouterr().err


def test_the_page_has_a_service_of_its_own(web, capsys):
    assert main(["monitor", "--service", "--web", "--host", "laptop.example.ts.net"]) == 0
    out = capsys.readouterr().out
    assert '"monitor" "--web" "--port" "8766" "--host" "laptop.example.ts.net"' in out and "enable --now agentsec-monitor-web" in out


@pytest.mark.parametrize("name", ["https://x.ts.net", "x.ts.net:443", "a b", "*", "x\nExecStart=true"])
def test_a_host_is_a_plain_name(web, name):
    with pytest.raises(SystemExit):
        main(["monitor", "--web", "--host", name])
