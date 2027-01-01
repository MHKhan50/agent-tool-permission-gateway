"""The MCP server answers the standard handshake and lists this agent's tools."""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_mcp_handshake_and_tools():
    msgs = [{"jsonrpc": "2.0", "id": 1, "method": "initialize",
              "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}]
    env = {"PYTHONPATH": f"{ROOT / 'src'}:{ROOT}"}
    import os
    env = {**os.environ, **env}
    r = subprocess.run([sys.executable, "-m", "toolgate.mcp_server"], input="\n".join(json.dumps(m) for m in msgs) + "\n",
                       capture_output=True, text=True, timeout=120, env=env, cwd=ROOT)
    replies = [json.loads(x) for x in r.stdout.splitlines() if x.strip()]
    assert replies[0]["result"]["serverInfo"]["name"] == "agent-tool-permission-gateway"
    tools = replies[1]["result"]["tools"]
    assert tools and all(t["inputSchema"]["type"] == "object" for t in tools)
    assert not any(t["name"] in ("serve", "send", "publish", "delete") for t in tools)
