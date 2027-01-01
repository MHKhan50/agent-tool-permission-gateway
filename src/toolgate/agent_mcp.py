"""This agent as an MCP server (Model Context Protocol, stdio transport), with no extra dependencies.

MCP is the open standard that AI applications and agents use to find and call each other's tools. Starting
`python -m <package>.mcp_server` lets any MCP client (MUAVİN, Claude Desktop, VS Code, other agents, later the
robot's brain) list this agent's tools and call them. Each tool runs one of the agent's own commands in a fresh
output folder and returns its printed result and the text files it wrote.

Safety: only the tools listed in the agent's mcp_server.py exist; arguments are passed as a list (never through a
shell); tools that would send, publish, pay or delete are not offered, so a person still approves those steps.
"""

from __future__ import annotations

import argparse
import importlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional

VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
HELD_BACK = re.compile(r"^(serve|send|publish|post|delete|approve|login|ui|push|portal|install|watch|daemon|app|web|"
                       r"server|chat|repl|talk|browse|schedule)$")
RUNNER = ("import sys,importlib;m,f=sys.argv[1].split(':');sys.argv=[m]+sys.argv[2:];"
          "r=getattr(importlib.import_module(m),f)();sys.exit(r if isinstance(r,int) else 0)")


class _Captured(Exception):
    def __init__(self, parser):
        self.parser = parser


def _param(a: argparse.Action) -> Optional[Dict]:
    if isinstance(a, (argparse._HelpAction, argparse._VersionAction, argparse._SubParsersAction)):
        return None
    p: Dict = {"description": (a.help or "").replace("%(default)s", str(a.default))[:300]}
    if isinstance(a, (argparse._StoreTrueAction, argparse._StoreFalseAction)):
        p["type"] = "boolean"
    elif isinstance(a, argparse._AppendAction) or a.nargs in ("+", "*") or isinstance(a.nargs, int) and a.nargs > 1:
        p["type"] = "array"
    elif a.type is int:
        p["type"] = "integer"
    elif a.type is float:
        p["type"] = "number"
    else:
        p["type"] = "string"
    if a.choices and p["type"] in ("string", "integer"):
        p["enum"] = [str(c) for c in a.choices if not HELD_BACK.match(str(c))]
    if a.option_strings:
        p["flag"] = max(a.option_strings, key=len)
        p["required"] = bool(a.required)
    else:
        p["required"] = a.nargs not in ("?", "*")
    return p


def _tool(name: str, parser: argparse.ArgumentParser, command: List[str]) -> Dict:
    t: Dict = {"name": re.sub(r"[^a-zA-Z0-9_-]", "_", name)[:64] or "run",
               "description": (parser.description or parser.format_usage()).strip()[:500], "command": command,
               "params": {}}
    for a in parser._actions:
        p = _param(a)
        if p is None:
            continue
        if a.option_strings and a.dest in ("out", "output", "out_dir", "outdir", "output_dir"):
            t["out_flag"] = p["flag"]
            d = str(a.default or "")
            t["out_name"] = Path(d).name if Path(d).suffix else ""
            continue
        t["params"][a.dest] = p
    return t


def tools_for(entries: List[str], skip: tuple = ()) -> List[Dict]:
    """Tools from one or more command entry points; tools of the second and later entries get its module's last
    name as a prefix so names stay unique."""
    out: List[Dict] = []
    for i, e in enumerate(entries):
        for t in auto_tools(e, skip):
            t["entry"] = e
            if i:
                t["name"] = (e.split(":")[0].split(".")[-1].replace("_cli", "") + "_" + t["name"])[:64]
            out.append(t)
    return out


def auto_tools(entry: str, skip: tuple = ()) -> List[Dict]:
    """Tools read from the agent's own command-line parser (entry like "pkg.cli:main"): one tool per subcommand,
    arguments and their types from the parser. Commands that serve, send, publish or delete are held back."""
    mod, fn = entry.split(":")
    orig = argparse.ArgumentParser.parse_args

    def capture(self, *a, **k):
        raise _Captured(self)

    argparse.ArgumentParser.parse_args = capture
    old_argv = sys.argv
    sys.argv = [mod]
    try:
        getattr(importlib.import_module(mod), fn)()
        return []
    except _Captured as c:
        parser = c.parser
    finally:
        argparse.ArgumentParser.parse_args = orig
        sys.argv = old_argv
    subs = [a for a in parser._actions if isinstance(a, argparse._SubParsersAction)]
    if not subs:
        return [_tool(mod.split(".")[0], parser, [])]
    tools = []
    for name, sp in subs[0].choices.items():
        if HELD_BACK.match(name) or name in skip:
            continue
        help_ = next((c.help for c in subs[0]._choices_actions if c.dest == name), "") or ""
        t = _tool(name, sp, [name])
        if help_:
            t["description"] = help_[:500]
        tools.append(t)
    return tools
MAX_TEXT = 20000


def schema(params: Dict[str, Dict]) -> Dict:
    props, req = {}, []
    for name, p in params.items():
        props[name] = {"type": p.get("type", "string"), "description": p.get("description", "")}
        if "enum" in p:
            props[name]["enum"] = p["enum"]
        if p.get("required"):
            req.append(name)
    return {"type": "object", "properties": props, "required": req}


def argv_for(tool: Dict, args: Dict, out: Optional[Path]) -> List[str]:
    for v in args.values():
        if isinstance(v, str) and HELD_BACK.match(v.strip()):
            raise ValueError(f"'{v}' is not available over MCP: a person runs that step")
    argv = list(tool["command"])
    for name, p in tool.get("params", {}).items():
        if name not in args or args[name] in (None, "", False):
            if p.get("required"):
                raise ValueError(f"missing required argument: {name}")
            continue
        v = args[name]
        flag = p.get("flag")
        if p.get("type") == "boolean":
            if v:
                argv.append(flag)
        elif p.get("type") == "array":
            for item in v:
                argv += ([flag] if flag else []) + [str(item)]
        elif flag:
            argv += [flag, str(v)]
        else:
            argv.append(str(v))
    if out is not None and tool.get("out_flag"):
        out.mkdir(parents=True, exist_ok=True)
        argv += [tool["out_flag"], str(out / tool["out_name"]) if tool.get("out_name") else str(out)]
    return argv


def run_tool(entry: str, tool: Dict, args: Dict, timeout: int = 900) -> Dict:
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "out"
        try:
            argv = argv_for(tool, args, out)
        except ValueError as e:
            return {"content": [{"type": "text", "text": str(e)}], "isError": True}
        try:
            cmd = [sys.executable, "-m", entry, *argv] if ":" not in entry else [sys.executable, "-c", RUNNER, entry, *argv]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            return {"content": [{"type": "text", "text": f"timed out after {timeout} s"}], "isError": True}
        parts = [(r.stdout or "").strip()[-MAX_TEXT:]]
        if r.returncode not in (0, 3):
            parts.append((r.stderr or "").strip()[-4000:])
        if out.exists():
            for f in sorted(out.rglob("*")):
                if f.is_file() and f.suffix in (".md", ".json", ".csv", ".txt") and f.stat().st_size < MAX_TEXT:
                    parts.append(f"--- {f.relative_to(out)} ---\n{f.read_text(encoding='utf-8', errors='replace')}")
                elif f.is_file():
                    parts.append(f"--- {f.relative_to(out)} ({f.stat().st_size} bytes, not shown) ---")
        text = "\n\n".join(p for p in parts if p) or "(no output)"
        return {"content": [{"type": "text", "text": text[:MAX_TEXT * 2]}], "isError": r.returncode not in (0, 3)}


def handle(msg: Dict, name: str, version: str, entry: str, tools: List[Dict]) -> Optional[Dict]:
    mid, method = msg.get("id"), msg.get("method", "")
    if mid is None:                      # notifications (initialized, cancelled) need no answer
        return None
    if method == "initialize":
        asked = (msg.get("params") or {}).get("protocolVersion", VERSIONS[0])
        result = {"protocolVersion": asked if asked in VERSIONS else VERSIONS[0],
                  "capabilities": {"tools": {"listChanged": False}},
                  "serverInfo": {"name": name, "version": version}}
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": [{"name": t["name"], "description": t["description"], "inputSchema": schema(t.get("params", {})),
                             "annotations": {"readOnlyHint": t.get("read_only", True), "destructiveHint": False,
                                             "openWorldHint": t.get("network", False)}} for t in tools]}
    elif method == "tools/call":
        p = msg.get("params") or {}
        tool = next((t for t in tools if t["name"] == p.get("name")), None)
        if tool is None:
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": f"unknown tool {p.get('name')}"}}
        result = run_tool(tool.get("entry", entry), tool, p.get("arguments") or {}, tool.get("timeout", 900))
    else:
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"method not found: {method}"}}
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def serve(name: str, version: str, entry: str, tools: List[Dict], stdin=None, stdout=None) -> None:
    """Answer MCP requests on stdin/stdout until the client closes the connection."""
    stdin, stdout = stdin or sys.stdin, stdout or sys.stdout
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}) + "\n")
            stdout.flush()
            continue
        reply = handle(msg, name, version, entry, tools)
        if reply is not None:
            stdout.write(json.dumps(reply, ensure_ascii=False) + "\n")
            stdout.flush()
