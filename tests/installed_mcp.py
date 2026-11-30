"""Read a known journal record through the installed Mapless stdio launcher."""

import asyncio
import json
import os
import signal
import subprocess
import sys


async def verify_installed_mcp(install, workspace_id, other_workspace_id, run, check_locked):
    assert workspace_id != other_workspace_id
    config = subprocess.run(
        [sys.executable, str(install / "vardrsec.py"), "mcp-config"],
        check=True, capture_output=True, timeout=10,
    )
    server = json.loads(config.stdout)["mcpServers"]["vardrrunner-local"]
    process = await asyncio.create_subprocess_exec(
        server["command"], *server["args"], cwd=install.parent,
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
        start_new_session=os.name == "posix",
    )

    async def send(message):
        process.stdin.write(json.dumps({"jsonrpc": "2.0", **message}).encode() + b"\n")
        await process.stdin.drain()

    async def request(request_id, method, params):
        await send({"id": request_id, "method": method, "params": params})
        while line := await process.stdout.readline():
            reply = json.loads(line)
            assert reply["jsonrpc"] == "2.0", f"Invalid MCP message during {method}"
            if "id" not in reply and "method" in reply:
                continue  # Servers may send notifications between responses.
            assert reply.get("id") == request_id and "result" in reply, f"MCP {method} failed"
            return reply["result"]
        raise AssertionError(f"Installed MCP launcher closed stdout during {method}")

    async def review():
        protocol = "2025-11-25"
        hello = await request(1, "initialize", {
            "protocolVersion": protocol, "capabilities": {},
            "clientInfo": {"name": "vardrsec-installation-check", "version": "1"},
        })
        assert hello["protocolVersion"] == protocol
        assert hello["serverInfo"]["name"] == "vardrrunner-local"
        await send({"method": "notifications/initialized"})
        surface = await request(2, "tools/list", {})
        assert {tool["name"] for tool in surface["tools"]} == {"list_local_workspaces", "get_local_run"}
        listed = await request(3, "tools/call", {"name": "list_local_workspaces", "arguments": {}})
        assert not listed.get("isError")
        ids = {row["workspace_id"] for row in listed["structuredContent"]["workspaces"]}
        assert {workspace_id, other_workspace_id} <= ids, "MCP cannot see both installed workspaces"

        def lookup(workspace):
            return {"name": "get_local_run", "arguments": {"workspace_id": workspace, "run_id": run["run_id"]}}

        owned = await request(4, "tools/call", lookup(workspace_id))
        fields = ("run_id", "job_type", "phase", "target_count", "artifact_sha256", "artifact_size")
        expected = {key: run[key] for key in fields}
        assert not owned.get("isError")
        assert owned["structuredContent"] == {"workspace_id": workspace_id, **expected}
        denied = await request(5, "tools/call", lookup(other_workspace_id))
        assert denied.get("isError") is True and not denied.get("structuredContent")
        assert "unavailable in this workspace" in " ".join(item.get("text", "") for item in denied["content"])
        check_locked()

    try:
        await asyncio.wait_for(review(), timeout=90)
    finally:
        process.stdin.close()
        try:
            await asyncio.wait_for(process.wait(), timeout=30)
        except asyncio.TimeoutError:
            # Compose can retain the stdio pipe after the Python launcher exits.
            if os.name == "posix":
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            elif process.returncode is None:
                subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
            await asyncio.wait_for(process.wait(), timeout=5)
            raise AssertionError("Installed MCP launcher did not exit after stdin closed") from None
    assert process.returncode == 0, f"Installed MCP launcher exited with {process.returncode}"
