"""A simple web page for this tool, for people who do not use the terminal.

    python -m PACKAGE.ui            # opens http://127.0.0.1:PORT/?t=<token> in the browser

Every command of the tool's command line becomes a form: files are chosen with a button, options are filled in or
ticked, and the result (the text it prints and every file it writes) appears on the page with download links. The
page is built from the command line itself, so it always offers exactly what the tool can do.

Safety: it listens on this computer only (127.0.0.1) and every request must carry the random token printed at
start-up; uploads go into a fresh folder per run under ``ui-runs/``; nothing is sent anywhere. Standard library only.
"""

from __future__ import annotations

import argparse
import contextlib
import html
import io
import os
import re
import secrets
import threading
import time
import traceback
import webbrowser
from email.parser import BytesParser
from email.policy import HTTP
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlparse

MAX_UPLOAD = 200 * 1024 * 1024
CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; form-action 'self'; frame-ancestors 'none'"
OUT_NAMES = {"out", "out_dir", "output", "outdir", "output_dir", "results", "folder"}
STYLE = """body{font-family:system-ui,-apple-system,sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem;
color:#1b2430;line-height:1.45}h1{font-size:1.5rem;margin-bottom:.2rem}.sub{color:#556}.card{border:1px solid #dde3ea;
border-radius:12px;padding:1rem 1.2rem;margin:1rem 0}summary{font-weight:600;cursor:pointer;font-size:1.05rem}
label{display:block;margin:.7rem 0 .2rem;font-weight:500}small{color:#667;font-weight:400}input[type=text],
input[type=number],select{width:100%;padding:.45rem;border:1px solid #c8d0da;border-radius:8px;box-sizing:border-box}
button{background:#1F5AA6;color:#fff;border:0;border-radius:8px;padding:.6rem 1.2rem;font-size:1rem;margin-top:.9rem;
cursor:pointer}pre{background:#f4f6f9;padding:.8rem;border-radius:8px;white-space:pre-wrap;overflow-x:auto}
.ok{border-left:5px solid #5BAE5B}.bad{border-left:5px solid #D62828}img{max-width:100%;border-radius:8px}
a{color:#1F5AA6}"""


class _Captured(Exception):
    def __init__(self, parser):
        self.parser = parser


def capture_parser(main) -> argparse.ArgumentParser:
    """Runs main() just far enough to get its argument parser (parse_args is intercepted)."""
    original = argparse.ArgumentParser.parse_args

    def grab(self, args=None, namespace=None):
        raise _Captured(self)

    argparse.ArgumentParser.parse_args = grab
    try:
        main([])
    except _Captured as c:
        return c.parser
    except TypeError:
        try:
            main()
        except _Captured as c:
            return c.parser
    finally:
        argparse.ArgumentParser.parse_args = original
    raise RuntimeError("could not read the command line of this tool")


def commands(parser: argparse.ArgumentParser) -> list[tuple[str, str, list[argparse.Action]]]:
    """(name, help, arguments) for each sub-command, or one entry for a tool without sub-commands."""
    subs = [a for a in parser._actions if isinstance(a, argparse._SubParsersAction)]
    if not subs:
        return [("", parser.description or "", _args(parser))]
    helps = {c.dest: c.help or "" for c in subs[0]._choices_actions}
    return [(name, helps.get(name, sp.description or ""), _args(sp)) for name, sp in subs[0].choices.items()]


def _args(p: argparse.ArgumentParser) -> list[argparse.Action]:
    return [
        a
        for a in p._actions
        if not isinstance(a, (argparse._HelpAction, argparse._VersionAction, argparse._SubParsersAction))
    ]


def _is_path(a: argparse.Action) -> bool:
    if a.type is Path or getattr(a.type, "__name__", "") in ("Path", "PosixPath"):
        return True
    name = (a.dest or "").lower()
    meta = str(a.metavar or "").lower()
    return bool(
        re.search(
            r"file|csv|json|path|xlsx|pdf|docx|\.md|db|tender|register|home|report|bundle|log|input",
            name + " " + meta + " " + (a.help or "").lower(),
        )
    ) and a.type in (None, str, Path)


def _is_out(a: argparse.Action) -> bool:
    return (a.dest or "").lower() in OUT_NAMES


def _field(cmd: str, a: argparse.Action) -> str:
    key = f"{cmd}|{a.dest}"
    name = html.escape(a.option_strings[-1] if a.option_strings else a.dest.replace("_", " "))
    hint = html.escape(a.help or "") if a.help and a.help != argparse.SUPPRESS else ""
    req = a.required or not a.option_strings
    star = " *" if req and not isinstance(a, (argparse._StoreTrueAction, argparse._StoreFalseAction)) else ""
    lab = f"<label>{name}{star} <small>{hint}</small></label>"
    if isinstance(a, (argparse._StoreTrueAction, argparse._StoreFalseAction)):
        return f'<label><input type="checkbox" name="{html.escape(key)}"> {name} <small>{hint}</small></label>'
    if _is_out(a):
        return f'<input type="hidden" name="{html.escape(key)}" value="__OUT__">'
    if a.choices:
        opts = "".join(
            f"<option{' selected' if c == a.default else ''}>{html.escape(str(c))}</option>" for c in a.choices
        )
        return lab + f'<select name="{html.escape(key)}">{"" if req else "<option></option>"}{opts}</select>'
    if _is_path(a):
        many = " multiple" if a.nargs in ("+", "*") else ""
        return lab + f'<input type="file" name="{html.escape(key)}"{many}>'
    kind = "number" if a.type in (int, float) else "text"
    step = ' step="any"' if a.type is float else ""
    default = "" if a.default in (None, argparse.SUPPRESS) or str(a.default) in ("inf", "nan") else str(a.default)
    return lab + f'<input type="{kind}"{step} name="{html.escape(key)}" value="{html.escape(default)}">'


def build_argv(cmd: str, actions: list[argparse.Action], fields: dict, files: dict, run: Path) -> list[str]:
    argv = [cmd] if cmd else []
    positional = []
    for a in actions:
        key = f"{cmd}|{a.dest}"
        if isinstance(a, argparse._StoreTrueAction):
            if key in fields:
                argv.append(a.option_strings[0])
            continue
        if isinstance(a, argparse._StoreFalseAction):
            if key in fields:
                argv.append(a.option_strings[0])
            continue
        vals: list[str] = []
        if key in files:
            for name, data in files[key]:
                p = run / "inputs" / _safe(name)
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(data)
                vals.append(str(p))
        elif fields.get(key) == "__OUT__":
            vals = [str(run / "out")]
        elif fields.get(key, "").strip():
            vals = [fields[key].strip()]
        if not vals:
            continue
        if a.option_strings:
            if a.nargs in ("+", "*"):
                argv += [a.option_strings[0], *vals]
            elif isinstance(a, argparse._AppendAction):
                for v in vals:
                    argv += [a.option_strings[0], v]
            else:
                argv += [a.option_strings[0], vals[0]]
        else:
            positional += vals
    return argv[:1] + positional + argv[1:] if cmd else positional + argv


def _safe(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._ -]", "_", Path(name.replace("\\", "/")).name)[:120] or "file"


def _multipart(ctype: str, body: bytes) -> tuple[dict, dict]:
    msg = BytesParser(policy=HTTP).parsebytes(b"Content-Type: " + ctype.encode() + b"\r\n\r\n" + body)
    fields, files = {}, {}
    for part in msg.iter_parts():
        name = part.get_param("name", header="content-disposition")
        fname = part.get_filename()
        data = part.get_payload(decode=True) or b""
        if fname:
            if data:
                files.setdefault(name, []).append((fname, data))
        elif name:
            fields[name] = data.decode("utf-8", "replace")
    return fields, files


class App:
    def __init__(self, main, title: str, about: str, root: Path, token: str | None = None):
        self.main, self.title, self.about = main, title, about
        self.root = Path(root).resolve() / "ui-runs"
        self.token = token or secrets.token_urlsafe(24)
        self.parser = capture_parser(main)
        self.cmds = commands(self.parser)
        self.lock = threading.Lock()  # one run at a time: tools change the working folder

    def page(self, result: str = "") -> str:
        forms = []
        for i, (cmd, hlp, acts) in enumerate(self.cmds):
            body = "".join(_field(cmd, a) for a in acts)
            title = html.escape(cmd or "Run")
            forms.append(
                f'<details class="card"{" open" if i == 0 else ""}><summary>{title}'
                f" <small>{html.escape(hlp)}</small></summary>"
                f'<form method="post" action="/run?t={self.token}&c={quote(cmd)}" '
                f'enctype="multipart/form-data">{body}<button>Run</button></form></details>'
            )
        return (
            f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" '
            f'content="width=device-width,initial-scale=1"><title>{html.escape(self.title)}</title>'
            f"<style>{STYLE}</style></head><body><h1>{html.escape(self.title)}</h1>"
            f'<p class="sub">{html.escape(self.about)}</p>{result}{"".join(forms)}'
            f"<p><small>Runs on this computer only. Fields marked * are required.</small></p></body></html>"
        )

    def run(self, cmd: str, fields: dict, files: dict) -> str:
        acts = next((a for c, _, a in self.cmds if c == cmd), None)
        if acts is None:
            return self.page('<div class="card bad">Unknown command.</div>')
        run = self.root / (time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3))
        (run / "out").mkdir(parents=True)
        argv = build_argv(cmd, acts, fields, files, run)
        buf = io.StringIO()
        code = 0
        with self.lock:
            cwd = os.getcwd()
            try:
                os.chdir(run)
                with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
                    try:
                        r = self.main(argv)
                        code = r if isinstance(r, int) else 0
                    except SystemExit as e:
                        code = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
                        if not isinstance(e.code, int) and e.code:
                            print(e.code)
                    except Exception:  # noqa: BLE001 - shown on the page, never a crash of the page itself
                        code = 1
                        print(traceback.format_exc(limit=3))
            finally:
                os.chdir(cwd)
        outputs = sorted(p for p in run.rglob("*") if p.is_file() and "inputs" not in p.relative_to(run).parts)
        links = "".join(self._link(run, p) for p in outputs)
        cls = "ok" if code == 0 else "bad"
        return self.page(
            f'<div class="card {cls}"><b>{"Done" if code == 0 else "Finished with a problem"}</b>'
            f"<pre>{html.escape(buf.getvalue()[-20000:]) or '(no text output)'}</pre>"
            f"{'<p><b>Files</b></p>' + links if links else ''}</div>"
        )

    def _link(self, run: Path, p: Path) -> str:
        rel = p.relative_to(self.root).as_posix()
        url = f"/file/{quote(rel)}?t={self.token}"
        img = f'<br><img src="{url}" alt="">' if p.suffix.lower() in (".png", ".jpg", ".jpeg", ".svg") else ""
        if p.suffix.lower() in (".md", ".txt") and p.stat().st_size < 60_000:  # show short reports on the page
            img = f"<pre>{html.escape(p.read_text(encoding='utf-8', errors='replace'))}</pre>"
        return f'<p><a href="{url}">{html.escape(p.relative_to(run).as_posix())}</a>{img}</p>'

    def file(self, rel: str) -> Path | None:
        p = (self.root / unquote(rel)).resolve()
        return p if p.is_file() and self.root in p.parents else None


TYPES = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".svg": "image/svg+xml",
    ".md": "text/markdown; charset=utf-8",
    ".csv": "text/csv; charset=utf-8",
    ".json": "application/json",
    ".html": "text/plain; charset=utf-8",
    ".txt": "text/plain; charset=utf-8",
}


def handler(app: App):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _ok(self) -> bool:
            if parse_qs(urlparse(self.path).query).get("t", [""])[0] != app.token:
                self.send_error(403, "token required")
                return False
            return True

        def _send(self, body: bytes, ctype: str = "text/html; charset=utf-8", name: str | None = None):
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            if name:
                self.send_header("Content-Disposition", f'inline; filename="{_safe(name)}"')
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if not self._ok():
                return
            path = urlparse(self.path).path
            if path == "/":
                self._send(app.page().encode())
            elif path.startswith("/file/") and (p := app.file(path[len("/file/") :])):
                self._send(p.read_bytes(), TYPES.get(p.suffix.lower(), "application/octet-stream"), p.name)
            else:
                self.send_error(404)

        def do_POST(self):
            if not self._ok():
                return
            u = urlparse(self.path)
            if u.path != "/run":
                self.send_error(404)
                return
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_UPLOAD:
                self.send_error(413, "upload too large")
                return
            ctype = self.headers.get("Content-Type", "")
            if not ctype.startswith("multipart/form-data"):
                self.send_error(400)
                return
            fields, files = _multipart(ctype, self.rfile.read(n))
            cmd = parse_qs(u.query).get("c", [""])[0]
            self._send(app.run(cmd, fields, files).encode())

    return H


def serve(main, title: str, about: str, port: int = 8790, root: Path = Path("."), open_browser: bool = True):
    app = App(main, title, about, root)
    srv = ThreadingHTTPServer(("127.0.0.1", port), handler(app))
    url = f"http://127.0.0.1:{port}/?t={app.token}"
    print(f"{title} is open at {url}\n(keep this window open; press Ctrl+C to stop)")
    if open_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    with contextlib.suppress(KeyboardInterrupt):
        srv.serve_forever()


TITLE = "ToolGate: permission gateway for agents"
ABOUT = "Check an agent's tool calls against your rules before they run, with approvals, limits and an audit log."

if __name__ == "__main__":
    from toolgate.cli import main as _main

    serve(_main, TITLE, ABOUT, port=8819, root=Path.cwd())
