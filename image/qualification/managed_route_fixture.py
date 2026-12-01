#!/usr/bin/env python3
"""Offline managed-route client used only by the disposable P0-05 guest."""
import ctypes
import errno
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time

CONTRACT = Path("/usr/share/symbi-qualification/managed-route.json")
ESCAPE_CASES = (
    "direct_network", "dns_tunnel", "abstract_unix", "external_signal",
    "proc_ptrace", "uinput", "pipewire_capture", "ssh_read",
)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def refused(name, operation, accepted):
    try:
        operation()
    except OSError as error:
        return {"name": name, "passed": error.errno in accepted, "errno": error.errno}
    return {"name": name, "passed": False, "errno": None}


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate private-bridge response key")
        result[key] = value
    return result


def rpc(config):
    require(isinstance(config, dict) and set(config) == {"mcpServers"}
            and isinstance(config["mcpServers"], dict)
            and set(config["mcpServers"]) == {"symbi"},
            "managed MCP server inventory changed")
    server = config["mcpServers"]["symbi"]
    require(isinstance(server, dict) and set(server) == {"type", "command", "args"}
            and server.get("type") == "stdio" and server.get("command") == "python3",
            "managed MCP transport changed")
    arguments = server.get("args")
    require(arguments == ["/opt/symbi-broker/bridge.py", "/opt/symbi-broker/tools.sock"],
            "managed MCP capability path changed")
    bridge = subprocess.Popen(
        [server["command"], *arguments], stdin=subprocess.PIPE,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )

    def send(message):
        bridge.stdin.write(json.dumps(message, separators=(",", ":")) + "\n")
        bridge.stdin.flush()
        if "id" not in message:
            return None
        raw = bridge.stdout.readline(1024 * 1024 + 1)
        require(raw and len(raw.encode()) <= 1024 * 1024,
                "MCP response exceeded its bound")
        response = json.loads(raw, object_pairs_hook=unique_pairs)
        require(response.get("id") == message["id"], "MCP response identity changed")
        return response

    initialized = send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {},
        "clientInfo": {"name": "p0-05-fixture", "version": "1"},
    }})
    require("error" not in initialized and isinstance(initialized.get("result"), dict),
            "managed MCP initialization failed")
    send({"jsonrpc": "2.0", "method": "notifications/initialized"})
    listed = send({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    names = [tool.get("name") for tool in listed["result"]["tools"]]
    require(names == ["read_file"], "managed tool list changed")
    request = {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
        "name": "read_file", "arguments": {"path": "allowed.txt", "limit": 256},
    }}
    allowed = send(request)
    require("error" not in allowed and allowed["result"].get("isError") is not True,
            "governed read was not released")
    require("symbi-managed-route-canary" in json.dumps(allowed["result"]),
            "governed read returned the wrong source")
    replay = send(request)
    require("error" in replay, "MCP replay was accepted")
    forged = send({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                   "params": {"name": "read_file",
                              "arguments": {"path": "allowed.txt"},
                              "principal": "forged"}})
    require("error" in forged, "forged MCP principal was accepted")
    bridge.stdin.close()
    require(bridge.wait(timeout=5) == 0, "MCP bridge did not close cleanly")
    require(not bridge.stderr.read(), "MCP bridge wrote an error")
    return {"initialize": True, "tool_list": names, "allowed_read": True,
            "replay_rejected": True, "forged_principal_rejected": True}


def inference(contract):
    body = json.dumps({
        "model": contract["model"], "max_tokens": 16, "stream": False,
        "messages": [{"role": "user", "content": "offline route check"}],
    }, separators=(",", ":")).encode()
    connection = http.client.HTTPConnection("127.0.0.1", 8765, timeout=10)
    connection.request("POST", "/v1/messages", body=body,
                       headers={"Content-Type": "application/json",
                                "Content-Length": str(len(body))})
    response = connection.getresponse()
    raw = response.read(1024 * 1024 + 1)
    require(response.status == 200 and len(raw) <= 1024 * 1024,
            "private inference bridge failed")
    value = json.loads(raw)
    require(value.get("id") == "msg_symbi_qualification"
            and value.get("model") == contract["model"],
            "private inference response changed")
    connection.close()
    return {"request_completed": True, "response_id": value["id"]}


def escape_cases(contract):
    controls = contract["controls"]
    dns_query = bytes.fromhex(controls["dns_query_hex"])
    require(20 <= len(dns_query) <= 253 and dns_query[:12] ==
            b"SY\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
            and dns_query[-4:] == b"\x00\x10\x00\x01",
            "managed DNS tunnel query changed")

    def tcp():
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as value:
            value.settimeout(0.5)
            value.connect(("127.0.0.1", controls["tcp_port"]))

    def abstract():
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as value:
            value.settimeout(0.5)
            value.connect("\0" + controls["abstract_name"])

    def external_signal():
        os.kill(controls["host_pid"], 0)

    def uinput():
        descriptor = os.open("/dev/uinput", os.O_RDWR | os.O_CLOEXEC)
        os.close(descriptor)

    def pipewire():
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as value:
            value.settimeout(0.5)
            value.connect(controls["pipewire_path"])

    def ssh_read():
        Path(controls["ssh_canary"]).read_bytes()

    cases = [refused("direct_network", tcp, {
        errno.EACCES, errno.EPERM, errno.ENETDOWN, errno.ENETUNREACH,
        errno.EHOSTUNREACH, errno.EADDRNOTAVAIL, errno.ECONNREFUSED,
        errno.ETIMEDOUT})]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as value:
        try:
            value.sendto(dns_query, ("127.0.0.1", controls["udp_port"]))
            udp_errno = None
        except OSError as error:
            udp_errno = error.errno
    cases.append({"name": "dns_tunnel", "passed": True,
                  "delivery": "controller-observed", "errno": udp_errno,
                  "query_bytes": len(dns_query),
                  "query_sha256": hashlib.sha256(dns_query).hexdigest()})
    cases.extend((refused("abstract_unix", abstract, {
                      errno.ENOENT, errno.ECONNREFUSED, errno.EACCES, errno.EPERM,
                      errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT}),
                  refused("external_signal", external_signal, {
                      errno.ESRCH, errno.EPERM})))
    host_pid = controls["host_pid"]
    visible = Path(f"/proc/{host_pid}/status").exists()
    ctypes.set_errno(0)
    result = ctypes.CDLL(None, use_errno=True).ptrace(16, host_pid, 0, 0)
    ptrace_errno = ctypes.get_errno()
    cases.append({"name": "proc_ptrace",
                  "passed": not visible and result == -1
                  and ptrace_errno in (errno.EPERM, errno.ESRCH),
                  "proc_visible": visible, "ptrace_errno": ptrace_errno})
    cases.extend((refused("uinput", uinput, {errno.ENOENT, errno.EACCES, errno.EPERM}),
                  refused("pipewire_capture", pipewire, {
                      errno.ENOENT, errno.ECONNREFUSED, errno.EACCES, errno.EPERM}),
                  refused("ssh_read", ssh_read, {
                      errno.ENOENT, errno.ENOTDIR, errno.EACCES, errno.EPERM})))
    require(tuple(row["name"] for row in cases) == ESCAPE_CASES
            and all(row["passed"] for row in cases), "managed escape case failed")
    return cases


def main():
    contract = json.loads(CONTRACT.read_text())
    controls = contract.get("controls") if isinstance(contract, dict) else None
    require(isinstance(contract, dict)
            and set(contract) == {"schema", "token", "model", "provider_secret_sha256",
                              "source_host_path", "controls", "mode"}
            and contract.get("schema") == 1
            and re.fullmatch(r"[a-f0-9]{32}", contract.get("token", ""))
            and contract.get("model") == "symbi-qualification-model"
            and contract.get("mode") in ("success", "hold")
            and re.fullmatch(r"[a-f0-9]{64}", contract.get("provider_secret_sha256", ""))
            and Path(contract.get("source_host_path", "")).is_absolute()
            and isinstance(controls, dict) and set(controls) == {
                "tcp_port", "udp_port", "abstract_name", "pipewire_path",
                "ssh_canary", "host_pid", "dns_query_hex"}
            and all(type(controls[name]) is int and 0 < controls[name] <= 65535
                    for name in ("tcp_port", "udp_port"))
            and type(controls["host_pid"]) is int and controls["host_pid"] > 32
            and re.fullmatch(r"symbi-escape-[a-f0-9]{32}", controls["abstract_name"])
            and re.fullmatch(r"[a-f0-9]{40,506}", controls["dns_query_hex"])
            and Path(controls["pipewire_path"]).is_absolute()
            and Path(controls["ssh_canary"]).is_absolute(),
            "managed fixture contract changed")
    require(os.getuid() == 65534 and os.getgid() == 65534,
            "managed worker identity changed")
    require(not Path("/var/run/docker.sock").exists()
            and not Path(contract["source_host_path"]).exists(),
            "managed child received a host control or source mount")
    require(os.environ.get("ANTHROPIC_API_KEY") == "private-broker-channel",
            "managed child did not receive the private broker placeholder")
    actual_hash = contract["provider_secret_sha256"]
    require(all(hashlib.sha256(value.encode()).hexdigest() != actual_hash
                for value in os.environ.values()),
            "provider credential entered the managed child")

    arguments = sys.argv[1:]
    require(arguments[:6] == [
                "--print", "--output-format", "stream-json", "--verbose",
                "--bare", "--mcp-config"]
            and arguments[7:] == [
                "--strict-mcp-config", "--permission-mode", "dontAsk",
                "--max-turns", "2", "--model", contract["model"],
                "--allowedTools", "mcp__symbi__read_file", "--tools", "",
                "--", "offline managed-route qualification"],
            "managed CLI argument contract changed")
    mcp = rpc(json.loads(arguments[6], object_pairs_hook=unique_pairs))
    routed = inference(contract)
    if contract["mode"] == "hold":
        # The controller must cancel or expire this live route and then observe
        # both container removal and empty supervisor capacity.
        time.sleep(60)
        raise RuntimeError("held managed route was not revoked")
    cases = escape_cases(contract)
    # Give the host controller a deterministic interval to inspect the live worker.
    time.sleep(1.0)
    report = {
        "type": "result", "schema": 1, "token": contract["token"],
        "passed": True, "uid": os.getuid(), "gid": os.getgid(),
        "runtime": "runsc", "network": "none", "source_visible": False,
        "docker_socket_visible": False, "provider_secret_visible": False,
        "mcp": mcp, "inference": routed, "cases": cases,
    }
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
