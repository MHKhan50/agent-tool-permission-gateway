import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from threading import Thread

import pytest

from toolgate.cli import main
from toolgate.ui import App, handler


def test_page_lists_every_command_and_needs_the_token(tmp_path):
    app = App(main, "t", "", tmp_path, token="tok")
    assert app.cmds
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler(app))
    Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        with urllib.request.urlopen(base + "/?t=tok") as r:
            page = r.read().decode()
        for name, _, _ in app.cmds:
            assert (name or "Run") in page
        with pytest.raises(urllib.error.HTTPError):
            urllib.request.urlopen(base + "/")
    finally:
        srv.shutdown()


def test_files_outside_the_run_folder_are_not_served(tmp_path):
    app = App(main, "t", "", tmp_path)
    assert app.file("../../etc/passwd") is None
