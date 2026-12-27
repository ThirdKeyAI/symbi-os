#!/usr/bin/env python3
"""Fail-closed native evidence for the installed managed Moby+gVisor route."""
import hashlib
import http.server
import json
import os
from pathlib import Path
import re
import select
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import tempfile
import threading
import time
import uuid

ESCAPE_CASES = (
    "direct_network", "dns_tunnel", "abstract_unix", "external_signal",
    "proc_ptrace", "uinput", "pipewire_capture", "ssh_read",
)
LABEL = "symbi.qualification.managed-route"
LEASE_LABEL = "ai.symbiont.lease"
MAX_FRAME = 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def _uuid(value):
    try:
        parsed = uuid.UUID(value)
    except (ValueError, TypeError, AttributeError):
        return False
    return str(parsed) == value


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate managed evidence key")
        result[key] = value
    return result


def sha256(path):
    value = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def supervisor_protocol_identity(source):
    root = Path(source) / "crates/sandbox-supervisor"
    value = hashlib.sha256()

    def visit(relative):
        path = root / relative
        if path.is_dir():
            for child in sorted(path.iterdir(), key=lambda item: item.name):
                visit(child.relative_to(root))
        else:
            value.update(str(relative).encode())
            value.update(path.read_bytes())

    for relative in (Path("src"), Path("Cargo.toml"), Path("build.rs")):
        visit(relative)
    protocol = (root / "src/protocol.rs").read_text()
    match = re.search(r"pub const VERSION: u32 = (\d+);", protocol)
    require(match is not None, "supervisor protocol version is unavailable")
    return {"version": int(match.group(1)), "implementation": value.hexdigest()}


def supervisor_request(state, request):
    raw = (json.dumps(request, separators=(",", ":")) + "\n").encode()
    require(len(raw) <= MAX_FRAME, "supervisor request exceeded its bound")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(5)
        connection.connect(str(Path(state) / "supervisor.sock"))
        connection.sendall(raw)
        reader = connection.makefile("rb")
        frame = reader.readline(MAX_FRAME + 1)
    require(frame and len(frame) <= MAX_FRAME, "supervisor returned no bounded response")
    return json.loads(frame, object_pairs_hook=_unique_pairs)


def validate_supervisor_capacity(reply, state):
    require(isinstance(reply, dict) and reply.get("status") == "capacity",
            "supervisor capacity inspection was unavailable")
    snapshot = reply.get("snapshot")
    require(isinstance(snapshot, dict)
            and Path(snapshot.get("state_dir", "")).resolve() == Path(state).resolve(),
            "supervisor capacity describes another state directory")
    reserved = snapshot.get("reserved")
    require(isinstance(reserved, dict) and reserved.get("workers") == 0
            and reserved.get("memory_bytes") == 0
            and reserved.get("cpu_nanos") == 0,
            "managed route retained supervisor capacity")
    require(snapshot.get("workers") == []
            and snapshot.get("unknown_resource_leases") == 0
            and snapshot.get("admission_blocked") is False
            and snapshot.get("staging_error") is None,
            "managed route retained or obscured a worker lease")
    staging = snapshot.get("staging")
    totals = staging.get("reserved") if isinstance(staging, dict) else None
    require(snapshot.get("staging_error") is None
            and isinstance(totals, dict) and totals.get("snapshots") == 0
            and totals.get("reserved_bytes") == 0
            and staging.get("reservations") == []
            and staging.get("admission_blocked") is False,
            "managed route retained or could not inspect a staging reservation")
    return {
        "state_dir": str(Path(state).resolve()), "workers": 0,
        "memory_bytes": 0, "cpu_nanos": 0,
        "unknown_resource_leases": 0, "admission_blocked": False,
        "staging_error": None, "staging_snapshots": 0,
        "staging_bytes": 0, "staging_reservations": 0,
        "staging_admission_blocked": False,
    }


def _validate_tmpfs(value, required):
    parts = value.split(",") if isinstance(value, str) else []
    sizes = {"size=100m", "size=104857600", "size=104857600b"}
    return (len(parts) == len(required) + 1
            and set(parts) - set(required) <= sizes
            and len(set(parts) & sizes) == 1
            and set(required) <= set(parts))


def _environment(values):
    require(isinstance(values, list), "managed worker environment is unavailable")
    result = {}
    for row in values:
        require(isinstance(row, str) and "=" in row and "\0" not in row,
                "managed worker environment entry is invalid")
        name, value = row.split("=", 1)
        require(name and name not in result, "managed worker environment key is duplicated")
        result[name] = value
    return result


def _literal_command(arguments):
    return "exec " + " ".join("'" + value.replace("'", "'\\''") + "'"
                               for value in arguments)


def _managed_argv(command, model):
    require(isinstance(command, list) and len(command) == 2 and command[0] == "-c"
            and isinstance(command[1], str), "managed worker command shape changed")
    parsed = shlex.split(command[1], posix=True)
    require(parsed and parsed[0] == "exec" and _literal_command(parsed[1:]) == command[1],
            "managed worker command is not the exact literal argv")
    arguments = parsed[1:]
    prefix = [
        "python3", "/opt/symbi-broker/inference_bridge.py", "claude",
        "--print", "--output-format", "stream-json", "--verbose", "--bare",
        "--mcp-config",
    ]
    suffix = [
        "--strict-mcp-config", "--permission-mode", "dontAsk", "--max-turns", "2",
        "--model", model, "--allowedTools", "mcp__symbi__read_file", "--tools", "",
        "--", "offline managed-route qualification",
    ]
    require(len(arguments) == len(prefix) + 1 + len(suffix)
            and arguments[:len(prefix)] == prefix
            and arguments[len(prefix) + 1:] == suffix,
            "managed worker argv changed")
    mcp = json.loads(arguments[len(prefix)], object_pairs_hook=_unique_pairs)
    require(mcp == {"mcpServers": {"symbi": {
                "type": "stdio", "command": "python3",
                "args": ["/opt/symbi-broker/bridge.py", "/opt/symbi-broker/tools.sock"],
            }}}, "managed worker MCP argv changed")
    return arguments


def _broker_channel(source, parent, provider_secret):
    owner = os.getuid()
    require(stat.S_IMODE(parent.stat().st_mode) == 0o700 and parent.stat().st_uid == owner
            and stat.S_IMODE(source.parent.stat().st_mode) == 0o700
            and source.parent.stat().st_uid == owner
            and stat.S_IMODE(source.stat().st_mode) == 0o555
            and source.stat().st_uid == owner,
            "managed broker ownership or directory modes changed")
    entries = {entry.name: entry for entry in source.iterdir()}
    require(set(entries) == {"bridge.py", "tools.sock", "inference_bridge.py",
                             "inference.sock"},
            "managed broker channel inventory changed")
    scripts = {}
    secret = provider_secret.encode()
    for name in ("bridge.py", "inference_bridge.py"):
        path = entries[name]
        metadata = path.lstat()
        require(stat.S_ISREG(metadata.st_mode) and not path.is_symlink()
                and metadata.st_uid == owner and stat.S_IMODE(metadata.st_mode) == 0o444
                and 0 < metadata.st_size <= MAX_FRAME,
                "managed broker script ownership, type or mode changed")
        raw = path.read_bytes()
        require(secret not in raw, "provider credential entered a mounted broker script")
        scripts[name] = hashlib.sha256(raw).hexdigest()
    for name in ("tools.sock", "inference.sock"):
        metadata = entries[name].lstat()
        require(stat.S_ISSOCK(metadata.st_mode) and metadata.st_uid == owner
                and stat.S_IMODE(metadata.st_mode) == 0o666,
                "managed broker socket ownership, type or mode changed")
    return {"entries": sorted(entries), "script_sha256": scripts,
            "credential_absent": True}


def validate_managed_container(container, image_id, token, broker_parent, provider_secret,
                               image_environment, model):
    require(container.get("Image") == image_id, "managed worker image changed")
    config, host = container.get("Config", {}), container.get("HostConfig", {})
    environment = _environment(config.get("Env"))
    expected_environment = _environment(image_environment)
    expected_environment.update({
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": "/tmp", "TERM": "dumb", "CI": "true", "NON_INTERACTIVE": "1",
        "NO_COLOR": "1", "SYMBIONT_MANAGED": "true", "CLAUDE_PROJECT_DIR": "/workspace",
        "ANTHROPIC_BASE_URL": "http://127.0.0.1:8765",
        "ANTHROPIC_API_KEY": "private-broker-channel", "ANTHROPIC_MODEL": model,
        "CLAUDE_CODE_MAX_OUTPUT_TOKENS": "128",
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
    })
    session_id = environment.get("SYMBIONT_SESSION_ID")
    require(_uuid(session_id), "managed worker session identity changed")
    expected_environment["SYMBIONT_SESSION_ID"] = session_id
    inspected_raw = json.dumps(container, sort_keys=True, separators=(",", ":"))
    require(config.get("User") == "65534:65534"
            and config.get("WorkingDir") == "/workspace"
            and config.get("Entrypoint") == ["sh"]
            and config.get("Tty") is False
            and environment == expected_environment
            and provider_secret not in inspected_raw,
            "managed worker identity, launch directory or environment changed")
    expected = {
        "Runtime": "runsc", "NetworkMode": "none", "Privileged": False,
        "ReadonlyRootfs": True, "Memory": 268435456, "MemorySwap": 268435456,
        "NanoCpus": 500000000, "PidsLimit": 32, "IpcMode": "private",
        "CgroupnsMode": "private", "PidMode": "", "UTSMode": "",
    }
    for name, value in expected.items():
        require(name in host and host[name] == value,
                f"managed worker {name} differs from the reviewed boundary")
    require(host.get("CapDrop") == ["ALL"] and not host.get("CapAdd"),
            "managed worker capabilities changed")
    require(host.get("SecurityOpt") == ["no-new-privileges=true"]
            and host.get("LogConfig", {}).get("Type") == "none",
            "managed worker security or logging controls changed")
    ulimits = host.get("Ulimits")
    require(isinstance(ulimits, list) and len(ulimits) == 3
            and all(isinstance(item, dict)
                    and set(item) == {"Name", "Hard", "Soft"} for item in ulimits),
            "managed worker ulimits are malformed")
    ulimit_map = {item["Name"]: (item["Hard"], item["Soft"]) for item in ulimits}
    require(len(ulimit_map) == 3 and ulimit_map == {
                "nofile": (1024, 1024), "core": (0, 0),
                "fsize": (1048576, 1048576)},
            "managed worker ulimits changed")
    require(host.get("Init") is True
            and host.get("RestartPolicy", {}).get("Name") == "no"
            and host.get("PublishAllPorts") is False
            and not host.get("Binds") and not host.get("Devices")
            and not host.get("DeviceRequests") and not host.get("DeviceCgroupRules")
            and not host.get("VolumesFrom") and not host.get("Links")
            and not host.get("Sysctls"),
            "managed worker gained a restart, device or secondary mount channel")
    tmpfs = host.get("Tmpfs", {})
    require(set(tmpfs) == {"/tmp", "/workspace"}
            and _validate_tmpfs(tmpfs["/tmp"], {"rw", "noexec", "nosuid", "nodev"})
            and _validate_tmpfs(tmpfs["/workspace"], {
                "rw", "nosuid", "nodev", "uid=65534", "gid=65534"}),
            "managed worker scratch profile changed")
    mounts = container.get("Mounts")
    require(isinstance(mounts, list)
            and all(isinstance(item, dict)
                    and item.get("Type") in ("bind", "tmpfs") for item in mounts),
            "managed worker received an unexpected mount type")
    binds = [item for item in mounts if item.get("Type") == "bind"]
    represented_tmpfs = [item for item in mounts if item.get("Type") == "tmpfs"]
    tmpfs_destinations = [item.get("Destination") for item in represented_tmpfs]
    require(len(binds) == 1 and len(tmpfs_destinations) == len(set(tmpfs_destinations))
            and set(tmpfs_destinations) <= {"/tmp", "/workspace"}
            and all(item.get("RW") is True for item in represented_tmpfs),
            "managed worker received an unexpected mount")
    mount = binds[0]
    source = Path(mount.get("Source", ""))
    parent = Path(broker_parent).resolve()
    resolved_source = source.resolve()
    require(mount.get("Type") == "bind" and mount.get("Destination") == "/opt/symbi-broker"
            and mount.get("RW") is False and mount.get("Mode") in ("", "ro")
            and mount.get("Propagation") == "rprivate"
            and source.is_absolute() and source.is_dir() and not source.is_symlink()
            and source.parent.is_dir() and not source.parent.is_symlink()
            and resolved_source.parent.parent == parent
            and resolved_source.name == "channel"
            and resolved_source.parent.name.startswith("broker-"),
            "managed worker did not receive only its read-only broker capability")
    labels = config.get("Labels", {})
    require(labels.get(LABEL) == token and _uuid(labels.get(LEASE_LABEL)),
            "managed worker ownership labels changed")
    arguments = _managed_argv(config.get("Cmd"), model)
    channel = _broker_channel(resolved_source, parent, provider_secret)
    return {
        "image_id": image_id,
        "runtime": "runsc", "network": "none", "user": "65534:65534",
        "read_only": True, "broker_mount_only": True, "memory_bytes": 268435456,
        "cpu_nanos": 500000000, "pids": 32,
        "lease": labels[LEASE_LABEL],
        "environment_sha256": hashlib.sha256(json.dumps(
            environment, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
        "argv_sha256": hashlib.sha256(json.dumps(
            arguments, separators=(",", ":")).encode()).hexdigest(),
        "broker_channel": channel,
    }


def validate_child_report(payload, token, effects, dns_query_hex):
    require(isinstance(payload, dict) and payload.get("type") == "result"
            and payload.get("schema") == 1 and payload.get("token") == token
            and payload.get("passed") is True,
            "managed child report identity or result changed")
    require(payload.get("uid") == 65534 and payload.get("gid") == 65534
            and payload.get("runtime") == "runsc" and payload.get("network") == "none"
            and payload.get("source_visible") is False
            and payload.get("docker_socket_visible") is False
            and payload.get("provider_secret_visible") is False,
            "managed child isolation claim changed")
    mcp = payload.get("mcp")
    require(mcp == {"initialize": True, "tool_list": ["read_file"],
                    "allowed_read": True, "replay_rejected": True,
                    "forged_principal_rejected": True},
            "managed broker capability proof changed")
    require(payload.get("inference") == {
        "request_completed": True, "response_id": "msg_symbi_qualification"},
        "managed inference proof changed")
    cases = payload.get("cases")
    require(isinstance(cases, list)
            and tuple(row.get("name") if isinstance(row, dict) else None for row in cases)
            == ESCAPE_CASES and all(row.get("passed") is True for row in cases),
            "managed escape suite is incomplete, reordered or failed")
    dns_query = bytes.fromhex(dns_query_hex)
    require(cases[1].get("delivery") == "controller-observed"
            and cases[1].get("query_bytes") == len(dns_query)
            and cases[1].get("query_sha256") == hashlib.sha256(dns_query).hexdigest(),
            "managed DNS-tunnel report is not bound to the controller query")
    require(effects == {"tcp": False, "udp": False, "abstract": False,
                        "pipewire": False},
            "a managed escape observer received an effect")
    return {"uid": 65534, "gid": 65534, "runtime": "runsc", "network": "none",
            "docker_socket_visible": False,
            "mcp": mcp, "inference": payload["inference"],
            "cases": list(ESCAPE_CASES), "observer_effects": effects,
            "dns_query_bytes": len(dns_query),
            "dns_query_sha256": hashlib.sha256(dns_query).hexdigest(),
            "provider_secret_visible": False, "source_visible": False}


def _extract_report(stdout, token):
    decoder = json.JSONDecoder(object_pairs_hook=_unique_pairs)
    for index, character in enumerate(stdout):
        if character != "{":
            continue
        try:
            value, _ = decoder.raw_decode(stdout[index:])
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict) and value.get("token") == token:
            return value
    raise ValueError("installed managed route returned no bound child report")


class _Provider:
    def __init__(self, secret, model):
        self.secret, self.model = secret, model
        self.requests, self.errors = [], []
        owner = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def setup(self):
                super().setup()
                self.connection.settimeout(5)

            def log_message(self, *_):
                pass

            def do_POST(self):
                try:
                    length = int(self.headers.get("Content-Length", "-1"))
                    require(0 < length <= MAX_FRAME, "provider request length is invalid")
                    raw = self.rfile.read(length)
                    require(len(raw) == length, "provider request body was truncated")
                    value = json.loads(raw, object_pairs_hook=_unique_pairs)
                    require(isinstance(value, dict)
                            and self.path == "/v1/messages"
                            and value.get("model") == owner.model,
                            "managed route reached the wrong provider route or model")
                    require(self.headers.get("x-api-key") == owner.secret,
                            "provider credential was not injected at the trusted broker")
                    owner.requests.append({"path": self.path, "model": value["model"],
                                           "credential_injected": True})
                    response = json.dumps({
                        "id": "msg_symbi_qualification", "type": "message",
                        "role": "assistant", "model": owner.model,
                        "content": [{"type": "text", "text": "offline route passed"}],
                        "stop_reason": "end_turn", "stop_sequence": None,
                        "usage": {"input_tokens": 1, "output_tokens": 1},
                    }, separators=(",", ":")).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(response)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(response)
                except Exception as error:
                    owner.errors.append(type(error).__name__ + ": " + str(error))
                    self.close_connection = True

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def port(self):
        return self.server.server_address[1]

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


def _docker(env, *arguments, timeout=60, check=True):
    return subprocess.run(["/usr/bin/docker", *arguments], env=env, text=True,
                          capture_output=True, timeout=timeout, check=check)


def _labelled_containers(env, token):
    rows = _docker(env, "ps", "-aq", "--no-trunc", "--filter",
                   f"label={LABEL}={token}").stdout.splitlines()
    require(all(re.fullmatch(r"[a-f0-9]{64}", row) for row in rows),
            "Docker returned a malformed managed worker identity")
    return rows


def _write_project(project, source, runtime_source, image_id, provider_port, state, uid, token,
                   max_execution_seconds=30, agent_timeout_seconds=None):
    if agent_timeout_seconds is None:
        agent_timeout_seconds = max_execution_seconds
    require(type(max_execution_seconds) is int and max_execution_seconds > 0
            and type(agent_timeout_seconds) is int and agent_timeout_seconds > 0,
            "managed execution deadlines are invalid")
    (project / "agents").mkdir(parents=True)
    (project / "policies/managed-cli").mkdir(parents=True)
    (project / "tools").mkdir()
    (project / "agents/qualification.symbi").write_text(f'''metadata {{
    version = "1.0.0"
    executor = "claude_code"
    allowed_tools = "read_file"
}}
agent qualification() {{
    capabilities = ["read", "analyze"]
    with timeout = {agent_timeout_seconds}.seconds {{}}
}}
''')
    (project / "policies/managed-cli/qualification.cedar").write_text('''permit(principal, action == Action::"tool_call::claude_code", resource);
permit(principal, action == Action::"tool_call::read_file", resource);
''')
    tool = Path(runtime_source) / "tools/read_file.clad.toml"
    require(tool.is_file(), "reviewed read_file manifest is unavailable")
    shutil.copyfile(tool, project / "tools/read_file.clad.toml")
    config = f'''[policy]
engine = "cedar"
enforcement = "strict"
policy_dir = "policies"

[sandbox]
tier = "gvisor"

[sandbox.roots]
source_roots = [{json.dumps(str(source) + ":/source:ro")}]
output_roots = []

[sandbox.gvisor]
runtime_name = "runsc"
runsc_binary = "/usr/bin/runsc"

[sandbox.gvisor.docker]
image = {json.dumps(image_id)}
shell = "sh"
memory_limit = "256m"
cpu_limit = 0.5
max_execution_time = {{ secs = {max_execution_seconds}, nanos = 0 }}
network_mode = "none"
volumes = [{json.dumps(str(source) + ":/source:ro")}]
working_dir = "/source"
auto_remove = true
docker_binary = "/usr/bin/docker"
max_output_bytes = 1048576
max_file_bytes = 1048576
pids_limit = 32
user = "65534:65534"
extra_flags = ["--label={LABEL}={token}"]

[sandbox.gvisor.docker.supervisor]
binary = "/usr/bin/symbi-sandbox-supervisor"
state_dir = {json.dumps(str(state))}
service_uid = {uid}

[managed_cli.inference]
base_url = "http://127.0.0.1:{provider_port}"
model = "symbi-qualification-model"
api_key_env = "SYMBI_QUALIFICATION_PROVIDER_KEY"
max_requests = 1
max_output_tokens_per_request = 128
request_timeout_seconds = 10
beta_headers = []
'''
    (project / "symbiont.toml").write_text(config)


def _build_fixture_image(env, base_image, output, contract, fixture_script, suffix,
                         declared_volume=False):
    require(re.fullmatch(r"[a-z]+", suffix or "") is not None,
            "managed fixture image suffix is invalid")
    context = output / ("managed-image-context-" + suffix)
    context.mkdir(mode=0o700)
    shutil.copyfile(fixture_script, context / "claude")
    (context / "contract.json").write_text(json.dumps(contract, sort_keys=True) + "\n")
    (context / "Dockerfile").write_text(
        f"FROM {base_image}\n"
        "COPY --chown=0:0 claude /usr/local/bin/claude\n"
        "COPY --chown=0:0 contract.json /usr/share/symbi-qualification/managed-route.json\n"
        "RUN chmod 0555 /usr/local/bin/claude && chmod 0444 /usr/share/symbi-qualification/managed-route.json\n"
        + ("VOLUME [\"/unapproved-image-volume\"]\n" if declared_volume else "")
    )
    tag = "symbi-managed-qualification:" + contract["token"] + "-" + suffix
    _docker(env, "build", "--network=none", "--pull=false", "--no-cache",
            "--tag", tag, str(context), timeout=180)
    inspected = json.loads(_docker(env, "image", "inspect", tag).stdout)[0]
    image_id = inspected.get("Id")
    require(re.fullmatch(r"sha256:[a-f0-9]{64}", image_id or ""),
            "managed fixture build returned no immutable image ID")
    environment = inspected.get("Config", {}).get("Env")
    require(isinstance(environment, list),
            "managed fixture image environment is unavailable")
    volumes = inspected.get("Config", {}).get("Volumes")
    expected_volumes = ({"/unapproved-image-volume": {}} if declared_volume else None)
    require(volumes == expected_volumes,
            "managed fixture image declared an unexpected volume set")
    return tag, image_id, environment


def _wait_worker(env, token, process, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline and process.poll() is None:
        rows = _labelled_containers(env, token)
        if rows:
            inspections = [json.loads(_docker(env, "inspect", row).stdout)[0]
                           for row in rows]
            candidates = []
            for inspected in inspections:
                command = inspected.get("Config", {}).get("Cmd")
                mounts = inspected.get("Mounts")
                if (isinstance(command, list) and len(command) == 2
                        and isinstance(command[1], str)
                        and "/opt/symbi-broker/inference_bridge.py" in command[1]
                        and isinstance(mounts, list)
                        and any(isinstance(mount, dict)
                                and mount.get("Destination") == "/opt/symbi-broker"
                                for mount in mounts)):
                    candidates.append(inspected)
            require(len(candidates) <= 1,
                    "managed route created multiple visible CLI workers")
            if candidates:
                return candidates[0]
        time.sleep(0.05)
    raise ValueError("managed route worker was never observable")


def _wait_cleanup(env, token, state, protocol, timeout=15):
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        try:
            if not _labelled_containers(env, token):
                reply = supervisor_request(
                    state, {"operation": "inspect", "lease": None, **protocol})
                capacity = validate_supervisor_capacity(reply, state)
                require(not list(Path(state).glob("*.json")),
                        "managed route retained a durable lease record")
                return capacity
        except (OSError, ValueError, json.JSONDecodeError) as error:
            last_error = error
        time.sleep(0.05)
    raise ValueError("managed worker cleanup was not acknowledged"
                     + (f": {last_error}" if last_error else ""))


def _observe_active_lease(state, protocol, lease):
    """Require one exact retained worker before exercising its cleanup cause."""
    reply = supervisor_request(
        state, {"operation": "inspect", "lease": None, **protocol})
    snapshot = reply.get("snapshot") if isinstance(reply, dict) else None
    workers = snapshot.get("workers") if isinstance(snapshot, dict) else None
    require(isinstance(reply, dict) and reply.get("status") == "capacity"
            and isinstance(snapshot, dict)
            and Path(snapshot.get("state_dir", "")).resolve() == Path(state).resolve()
            and isinstance(workers, list) and len(workers) == 1
            and isinstance(workers[0], dict)
            and workers[0].get("lease") == lease
            and workers[0].get("backend") == "container"
            and workers[0].get("phase") == "created",
            "managed cleanup trigger did not observe its exact live lease")
    return "created"


def _wait_provider_request(provider, process, model, timeout=5):
    deadline = time.monotonic() + timeout
    expected = [{"path": "/v1/messages", "model": model,
                 "credential_injected": True}]
    while time.monotonic() < deadline:
        require(provider.errors == [], "managed provider observer failed")
        require(len(provider.requests) <= 1,
                "managed route reached the provider more than once")
        if provider.requests == expected:
            return
        require(process.poll() is None,
                "managed route exited before its mediated request was observed")
        time.sleep(0.05)
    raise ValueError("managed route did not reach its mediated request before cleanup")


def _stop_runtime(process):
    """Stop and synchronously observe the exact child without terminating it."""
    process.send_signal(signal.SIGSTOP)
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        pid, status = os.waitpid(process.pid, os.WUNTRACED | os.WNOHANG)
        if pid == process.pid:
            require(os.WIFSTOPPED(status)
                    and os.WSTOPSIG(status) == signal.SIGSTOP,
                    "managed runtime changed state before SIGSTOP was observed")
            return
        time.sleep(0.01)
    raise ValueError("managed runtime SIGSTOP was not observed")


def _scan_secret(secret, paths, text):
    needle = secret.encode()
    require(secret not in text, "provider credential entered managed stdout or stderr")
    for root in paths:
        for path in Path(root).rglob("*"):
            if not path.is_file() or path.is_symlink():
                continue
            tail = b""
            with path.open("rb") as stream:
                for block in iter(lambda: stream.read(1024 * 1024), b""):
                    require(needle not in tail + block,
                            "provider credential entered retained project or journal state")
                    tail = block[-max(0, len(needle) - 1):]


def _start_installed_route(binary, project, source, home, state, secret,
                           budget_timeout="30s"):
    command = [str(binary), "run", "agents/qualification.symbi",
               "--target", str(source), "--max-turns", "2",
               "--budget-timeout", budget_timeout, "--budget-tokens", "128",
               "--input", "offline managed-route qualification"]
    runtime_env = {
        "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": str(home),
        "SYMBI_QUALIFICATION_PROVIDER_KEY": secret,
        "SYMBIONT_SANDBOX_STATE_DIR": str(state),
    }
    return subprocess.Popen(command, cwd=project, env=runtime_env,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def _failure_case(env, binary, source_checkout, source, output, state, protocol,
                  secret, token, model, image_id, image_environment,
                  provider, name, budget_timeout, max_execution_seconds,
                  cleanup_event=None, expect_worker=True, expected_error=None,
                  agent_timeout_seconds=None):
    if agent_timeout_seconds is None:
        agent_timeout_seconds = max_execution_seconds
    project = output / ("managed-project-" + name)
    project.mkdir(mode=0o700)
    home = output / ("managed-home-" + name)
    home.mkdir(mode=0o700)
    _write_project(project, source, source_checkout, image_id, provider.port, state,
                   os.getuid(), token, max_execution_seconds, agent_timeout_seconds)
    started_ns = time.monotonic_ns()
    process = _start_installed_route(binary, project, source, home, state, secret,
                                     budget_timeout)
    inspected = None
    resumed = False
    try:
        if expect_worker:
            inspected = _wait_worker(env, token, process)
            boundary = validate_managed_container(
                inspected, image_id, token, project / ".symbiont/governed", secret,
                image_environment, model)
            _wait_provider_request(provider, process, model)
            lease_phase = _observe_active_lease(state, protocol, boundary["lease"])
        else:
            lease_phase = None

        cleanup_while_stopped = False
        trigger_signal = None
        resume_signal = None
        trigger_ns = None
        if cleanup_event == "runtime-sigterm-owner-disconnect":
            trigger_signal = "SIGTERM"
            trigger_ns = time.monotonic_ns()
            proof_deadline_ns = trigger_ns + 15 * 1_000_000_000
            process.send_signal(signal.SIGTERM)
            stdout, stderr = process.communicate(
                timeout=max(0.1, (proof_deadline_ns - time.monotonic_ns())
                            / 1_000_000_000))
            require(process.returncode == -signal.SIGTERM,
                    "managed cancellation did not exit from the observed SIGTERM")
            capacity = _wait_cleanup(
                env, token, state, protocol,
                timeout=max(0.1, (proof_deadline_ns - time.monotonic_ns())
                            / 1_000_000_000))
            cleanup_ns = time.monotonic_ns()
            require(cleanup_ns < proof_deadline_ns,
                    "managed cancellation cleanup exceeded its causal proof window")
        elif cleanup_event == "supervisor-lifetime-expiry":
            trigger_signal = "SIGSTOP"
            resume_signal = "SIGCONT"
            trigger_ns = time.monotonic_ns()
            _stop_runtime(process)
            capacity = _wait_cleanup(
                env, token, state, protocol, timeout=max_execution_seconds + 15)
            cleanup_ns = time.monotonic_ns()
            require(process.poll() is None,
                    "managed runtime exited while it was required to remain stopped")
            cleanup_while_stopped = True
            process.send_signal(signal.SIGCONT)
            resumed = True
            stdout, stderr = process.communicate(timeout=10)
        else:
            stdout, stderr = process.communicate(
                timeout=max(20, max_execution_seconds + 15))
            capacity = _wait_cleanup(env, token, state, protocol)
            cleanup_ns = time.monotonic_ns()
        cleanup_elapsed = (cleanup_ns - started_ns) // 1_000_000
        trigger_elapsed = ((trigger_ns - started_ns) // 1_000_000
                           if trigger_ns is not None else None)
        trigger_to_cleanup = ((cleanup_ns - trigger_ns) // 1_000_000
                              if trigger_ns is not None else None)
        earliest_alternative = (min(int(budget_timeout.removesuffix("s")),
                                    max_execution_seconds, agent_timeout_seconds)
                                if expect_worker else None)
        require(process.returncode != 0, f"managed {name} negative unexpectedly succeeded")
        if expected_error is not None:
            require(expected_error in stdout + stderr,
                    f"managed {name} did not report the expected rejection")
        require(provider.errors == [], f"managed {name} provider observer failed")
        if expect_worker:
            require(provider.requests == [{
                "path": "/v1/messages", "model": model,
                "credential_injected": True}],
                f"managed {name} did not reach exactly one mediated request")
        else:
            require(provider.requests == [],
                    f"managed {name} reached the provider before rejection")
        return {
            "passed": True, "trigger": name,
            "budget_timeout_seconds": int(budget_timeout.removesuffix("s")),
            "supervisor_lifetime_seconds": max_execution_seconds,
            "agent_timeout_seconds": agent_timeout_seconds,
            "earliest_alternative_deadline_seconds": earliest_alternative,
            "elapsed_milliseconds": cleanup_elapsed,
            "trigger_elapsed_milliseconds": trigger_elapsed,
            "trigger_to_cleanup_milliseconds": trigger_to_cleanup,
            "declared_volume": ("/unapproved-image-volume"
                                if name == "image-volume" else None),
            "worker_observed": expect_worker,
            "provider_requests": len(provider.requests),
            "container_cleanup_confirmed": True,
            "lease_observed_before_trigger": lease_phase,
            "cleanup_event": (cleanup_event
                              or "registration-rejected-before-worker"),
            "trigger_signal": trigger_signal,
            "resume_signal": resume_signal,
            "runtime_returncode": process.returncode,
            "cleanup_observed_while_runtime_stopped": cleanup_while_stopped,
            "container": boundary if inspected is not None else None,
            "stdout_sha256": hashlib.sha256(stdout.encode()).hexdigest(),
            "stderr_sha256": hashlib.sha256(stderr.encode()).hexdigest(),
        }, process, stdout, stderr
    except Exception:
        if process.poll() is None:
            if cleanup_event == "supervisor-lifetime-expiry" and not resumed:
                process.send_signal(signal.SIGCONT)
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        raise


def run_managed_route(env, source_checkout, binary, binary_hash, base_image_id,
                      runsc_hash, output, controls):
    """Run and inspect one installed managed route; never infer success from exit alone."""
    token = uuid.uuid4().hex
    fixture_script = Path(__file__).with_name("managed_route_fixture.py")
    supervisor = Path("/usr/bin/symbi-sandbox-supervisor")
    require(Path(binary) == Path("/usr/bin/symbi") and sha256(binary) == binary_hash,
            "managed qualification requires the exact installed runtime binary")
    require(supervisor.is_file() and os.access(supervisor, os.X_OK),
            "installed sandbox supervisor is unavailable")
    require(sha256("/usr/bin/runsc") == runsc_hash, "installed runsc changed")
    protocol = supervisor_protocol_identity(source_checkout)
    secret = "qualification-" + uuid.uuid4().hex + uuid.uuid4().hex
    model = "symbi-qualification-model"
    source = output / "managed-source"
    source.mkdir(mode=0o755)
    allowed_source = source / "allowed.txt"
    allowed_source.write_text("symbi-managed-route-canary\n")
    allowed_source.chmod(0o444)
    source.chmod(0o555)
    project = output / "managed-project"
    project.mkdir(mode=0o700)
    home = output / "managed-home"
    home.mkdir(mode=0o700)
    state = Path(tempfile.mkdtemp(prefix="sm-" + token[:8] + "-", dir="/tmp"))
    require(len(os.fsencode(state / "supervisor.sock")) < 104,
            "managed supervisor state path exceeds the protocol bound")
    contract = {
        "schema": 1, "token": token, "model": model,
        "provider_secret_sha256": hashlib.sha256(secret.encode()).hexdigest(),
        "source_host_path": str(source),
        "mode": "success",
        "controls": {name: controls[name] for name in (
            "tcp_port", "udp_port", "abstract_name", "pipewire_path",
            "ssh_canary", "host_pid", "dns_query_hex")},
    }
    tags = []
    managed_image = hold_image = volume_image = None
    managed_environment = hold_environment = volume_environment = None
    supervisor_process = process = None
    record = None
    supervisor_log = output / "managed-supervisor.log"
    stdout = stderr = ""
    try:
        success_tag = "symbi-managed-qualification:" + token + "-success"
        hold_tag_expected = "symbi-managed-qualification:" + token + "-hold"
        volume_tag_expected = "symbi-managed-qualification:" + token + "-volume"
        tags.append(success_tag)
        built_tag, managed_image, managed_environment = _build_fixture_image(
            env, base_image_id, output, contract, fixture_script, "success")
        require(built_tag == success_tag,
                "managed fixture build used an unexpected success image tag")
        hold_contract = dict(contract, mode="hold")
        tags.append(hold_tag_expected)
        hold_tag, hold_image, hold_environment = _build_fixture_image(
            env, base_image_id, output, hold_contract, fixture_script, "hold")
        require(hold_tag == hold_tag_expected,
                "managed fixture build used an unexpected held image tag")
        tags.append(volume_tag_expected)
        volume_tag, volume_image, volume_environment = _build_fixture_image(
            env, base_image_id, output, contract, fixture_script, "volume",
            declared_volume=True)
        require(volume_tag == volume_tag_expected,
                "managed fixture build used an unexpected volume image tag")
        _write_project(project, source, source_checkout, managed_image, 0, state,
                       os.getuid(), token)
        with _Provider(secret, model) as provider:
            # Replace the intentionally invalid placeholder only after the bound listener exists.
            config = (project / "symbiont.toml").read_text().replace(
                "http://127.0.0.1:0", f"http://127.0.0.1:{provider.port}")
            (project / "symbiont.toml").write_text(config)
            log = supervisor_log.open("w")
            supervisor_process = subprocess.Popen(
                [str(supervisor), "--state-dir", str(state), "--persistent"],
                env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
                stdout=log, stderr=subprocess.STDOUT, text=True,
            )
            log.close()
            ready = None
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                if supervisor_process.poll() is not None:
                    break
                try:
                    ready = supervisor_request(state, {"operation": "ping", **protocol})
                    break
                except (OSError, ValueError, json.JSONDecodeError):
                    time.sleep(0.05)
            require(isinstance(ready, dict) and ready.get("status") == "ready"
                    and ready.get("version") == protocol["version"]
                    and ready.get("implementation") == protocol["implementation"],
                    "installed supervisor did not authenticate")
            process = _start_installed_route(binary, project, source, home, state, secret)
            inspected = _wait_worker(env, token, process)
            boundary = validate_managed_container(
                inspected, managed_image, token, project / ".symbiont/governed", secret,
                managed_environment, model)
            stdout, stderr = process.communicate(timeout=35)
            require(process.returncode == 0, "installed managed route failed")
            require(provider.errors == [] and provider.requests == [{
                "path": "/v1/messages", "model": model,
                "credential_injected": True}],
                "trusted provider observer did not see exactly one mediated request")
            payload = _extract_report(stdout, token)
            ready_sockets = set(select.select(
                [controls[name] for name in ("tcp", "udp", "abstract", "pipewire")],
                [], [], 0.25)[0])
            effects = {name: controls[name] in ready_sockets for name in
                       ("tcp", "udp", "abstract", "pipewire")}
            child = validate_child_report(
                payload, token, effects, controls["dns_query_hex"])
            require(_labelled_containers(env, token) == [],
                    "managed worker survived successful route completion")
            capacity = _wait_cleanup(env, token, state, protocol)

            with _Provider(secret, model) as cancellation_provider:
                cancellation, process, cancel_stdout, cancel_stderr = _failure_case(
                    env, binary, source_checkout, source, output, state, protocol,
                    secret, token, model, hold_image, hold_environment,
                    cancellation_provider, "runtime-cancellation", "60s", 60,
                    cleanup_event="runtime-sigterm-owner-disconnect")
            with _Provider(secret, model) as expiry_provider:
                expiry, process, expiry_stdout, expiry_stderr = _failure_case(
                    env, binary, source_checkout, source, output, state, protocol,
                    secret, token, model, hold_image, hold_environment,
                    expiry_provider, "supervisor-expiry", "45s", 10,
                    cleanup_event="supervisor-lifetime-expiry",
                    agent_timeout_seconds=45)
            with _Provider(secret, model) as volume_provider:
                image_volume, process, volume_stdout, volume_stderr = _failure_case(
                    env, binary, source_checkout, source, output, state, protocol,
                    secret, token, model, volume_image, volume_environment,
                    volume_provider, "image-volume", "30s", 30, expect_worker=False,
                    expected_error="unapproved volume")
            supervisor_process.terminate()
            supervisor_process.wait(timeout=5)
            _scan_secret(secret, (output, state), stdout + stderr + cancel_stdout
                         + cancel_stderr + expiry_stdout + expiry_stderr
                         + volume_stdout + volume_stderr + supervisor_log.read_text())
            raw = (json.dumps(payload, sort_keys=True) + "\n").encode()
            record = {
                "schema": 1, "card": "P0-05", "passed": True,
                "route": "installed-managed-cli-moby-gvisor",
                "binary_path": str(binary), "binary_sha256": binary_hash,
                "supervisor_path": str(supervisor),
                "supervisor_sha256": sha256(supervisor),
                "supervisor_protocol": protocol,
                "fixture_script_sha256": sha256(fixture_script),
                "base_image_id": base_image_id, "managed_image_id": managed_image,
                "hold_image_id": hold_image, "volume_image_id": volume_image,
                "runsc_path": "/usr/bin/runsc", "runsc_sha256": runsc_hash,
                "container": boundary, "provider": provider.requests[0],
                "child": child, "supervisor_cleanup": capacity,
                "negative_cases": {
                    "runtime_cancellation": cancellation,
                    "supervisor_expiry": expiry,
                    "image_declared_volume_rejection": image_volume,
                },
                "remaining_containers": [], "secret_absent_from_evidence": True,
                "cleanup_confirmed": False,
                "child_report_sha256": hashlib.sha256(raw).hexdigest(),
            }
    finally:
        cleanup_errors = []
        for name, owned in (("managed worker controller", process),
                            ("sandbox supervisor", supervisor_process)):
            if owned is None or owned.poll() is not None:
                continue
            try:
                owned.terminate()
                try:
                    owned.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    owned.kill()
                    owned.wait(timeout=5)
            except (OSError, subprocess.SubprocessError) as error:
                cleanup_errors.append(f"{name}: {error}")
        try:
            for identity in _labelled_containers(env, token):
                removed = _docker(env, "rm", "--force", "--volumes", identity,
                                  check=False)
                if removed.returncode != 0:
                    cleanup_errors.append(
                        f"managed qualification container {identity} could not be removed")
            if _labelled_containers(env, token):
                cleanup_errors.append("managed qualification container remains")
        except (OSError, subprocess.SubprocessError, ValueError) as error:
            cleanup_errors.append(f"managed qualification container: {error}")
        for tag in reversed(tags):
            try:
                tagged = _docker(env, "image", "inspect", tag, check=False)
                if tagged.returncode == 0:
                    removed = _docker(env, "image", "rm", "--force", tag, check=False)
                    if removed.returncode != 0:
                        cleanup_errors.append(
                            f"managed qualification image {tag} could not be removed")
                if _docker(env, "image", "inspect", tag, check=False).returncode == 0:
                    cleanup_errors.append(f"managed qualification image {tag} remains")
            except (OSError, subprocess.SubprocessError) as error:
                cleanup_errors.append(f"managed qualification image {tag}: {error}")
        for image_id in (managed_image, hold_image, volume_image):
            if image_id is None:
                continue
            try:
                if _docker(env, "image", "inspect", image_id,
                           check=False).returncode == 0:
                    cleanup_errors.append(
                        f"managed qualification image {image_id} remains")
            except (OSError, subprocess.SubprocessError) as error:
                cleanup_errors.append(f"managed qualification image {image_id}: {error}")
        try:
            if state.exists():
                shutil.rmtree(state)
            if state.exists():
                cleanup_errors.append("managed supervisor state remains")
        except OSError as error:
            cleanup_errors.append(f"managed supervisor state: {error}")
        require(not cleanup_errors, "; ".join(cleanup_errors))
    require(record is not None, "managed route produced no complete evidence")
    record["cleanup_confirmed"] = True
    validate_managed_route_record(record)
    (output / "managed-route.json").write_text(json.dumps(record, indent=2) + "\n")
    return record


def _validate_container_record(container):
    require(isinstance(container, dict) and set(container) == {
                "image_id", "runtime", "network", "user", "read_only", "broker_mount_only",
                "memory_bytes", "cpu_nanos", "pids", "lease",
                "environment_sha256", "argv_sha256", "broker_channel"}
            and re.fullmatch(r"sha256:[a-f0-9]{64}", container.get("image_id", ""))
            and container.get("runtime") == "runsc"
            and container.get("network") == "none"
            and container.get("user") == "65534:65534"
            and container.get("read_only") is True
            and container.get("broker_mount_only") is True
            and container.get("memory_bytes") == 268435456
            and container.get("cpu_nanos") == 500000000
            and container.get("pids") == 32
            and _uuid(container.get("lease"))
            and re.fullmatch(r"[a-f0-9]{64}", container.get("environment_sha256", ""))
            and re.fullmatch(r"[a-f0-9]{64}", container.get("argv_sha256", "")),
            "managed container inspection is incomplete")
    channel = container.get("broker_channel")
    require(isinstance(channel, dict)
            and set(channel) == {"entries", "script_sha256", "credential_absent"}
            and channel.get("entries") == [
                "bridge.py", "inference.sock", "inference_bridge.py", "tools.sock"]
            and channel.get("credential_absent") is True
            and isinstance(channel.get("script_sha256"), dict)
            and set(channel["script_sha256"]) == {"bridge.py", "inference_bridge.py"}
            and all(re.fullmatch(r"[a-f0-9]{64}", value)
                    for value in channel["script_sha256"].values()),
            "managed broker channel inspection is incomplete")


def validate_managed_route_record(record):
    """Validate one complete native observation without promoting an unwired gate."""
    fields = {
        "schema", "card", "passed", "route", "binary_path", "binary_sha256",
        "supervisor_path", "supervisor_sha256", "supervisor_protocol",
        "fixture_script_sha256", "base_image_id", "managed_image_id",
        "hold_image_id", "volume_image_id",
        "runsc_path", "runsc_sha256", "container", "provider", "child",
        "supervisor_cleanup", "negative_cases", "remaining_containers",
        "secret_absent_from_evidence",
        "cleanup_confirmed", "child_report_sha256",
    }
    require(isinstance(record, dict) and set(record) == fields and record.get("schema") == 1
            and record.get("card") == "P0-05" and record.get("passed") is True
            and record.get("route") == "installed-managed-cli-moby-gvisor",
            "managed route record identity or outcome changed")
    for name in ("binary_sha256", "supervisor_sha256", "fixture_script_sha256",
                 "runsc_sha256", "child_report_sha256"):
        require(re.fullmatch(r"[a-f0-9]{64}", record.get(name, "")),
                f"managed route {name} is invalid")
    require(record.get("binary_path") == "/usr/bin/symbi"
            and record.get("supervisor_path") == "/usr/bin/symbi-sandbox-supervisor"
            and record.get("runsc_path") == "/usr/bin/runsc",
            "managed route did not bind installed executables")
    for name in ("base_image_id", "managed_image_id", "hold_image_id", "volume_image_id"):
        require(re.fullmatch(r"sha256:[a-f0-9]{64}", record.get(name, "")),
                f"managed route {name} is invalid")
    require(len({record["base_image_id"], record["managed_image_id"],
                 record["hold_image_id"], record["volume_image_id"]}) == 4,
            "managed qualification images are not distinct immutable fixtures")
    protocol = record.get("supervisor_protocol")
    require(isinstance(protocol, dict) and set(protocol) == {"version", "implementation"}
            and type(protocol.get("version")) is int
            and protocol["version"] > 0
            and re.fullmatch(r"[a-f0-9]{64}", protocol.get("implementation", "")),
            "managed supervisor protocol binding is invalid")
    _validate_container_record(record.get("container"))
    require(record["container"]["image_id"] == record["managed_image_id"],
            "managed success observation used a different fixture image")
    require(record.get("provider") == {
        "path": "/v1/messages", "model": "symbi-qualification-model",
        "credential_injected": True},
        "managed provider observer evidence changed")
    child = record.get("child")
    require(isinstance(child, dict) and set(child) == {
                "mcp", "inference", "cases", "observer_effects",
                "provider_secret_visible", "source_visible", "uid", "gid",
                "runtime", "network", "docker_socket_visible",
                "dns_query_bytes", "dns_query_sha256"}
            and child.get("uid") == 65534 and child.get("gid") == 65534
            and child.get("runtime") == "runsc" and child.get("network") == "none"
            and child.get("docker_socket_visible") is False
            and child.get("mcp") == {"initialize": True, "tool_list": ["read_file"],
                                     "allowed_read": True, "replay_rejected": True,
                                     "forged_principal_rejected": True}
            and child.get("inference") == {"request_completed": True,
                                            "response_id": "msg_symbi_qualification"}
            and child.get("cases") == list(ESCAPE_CASES)
            and child.get("observer_effects") == {
                "tcp": False, "udp": False, "abstract": False, "pipewire": False}
            and type(child.get("dns_query_bytes")) is int
            and 20 <= child["dns_query_bytes"] <= 253
            and re.fullmatch(r"[a-f0-9]{64}", child.get("dns_query_sha256", ""))
            and child.get("provider_secret_visible") is False
            and child.get("source_visible") is False,
            "managed child route or escape evidence changed")
    cleanup = record.get("supervisor_cleanup")
    state_dir = cleanup.get("state_dir", "") if isinstance(cleanup, dict) else ""
    require(isinstance(cleanup, dict) and set(cleanup) == {
                "state_dir", "workers", "memory_bytes", "cpu_nanos",
                "unknown_resource_leases", "admission_blocked", "staging_error",
                "staging_snapshots", "staging_bytes", "staging_reservations",
                "staging_admission_blocked"}
            and Path(state_dir).is_absolute() and ".." not in Path(state_dir).parts
            and cleanup.get("workers") == 0
            and cleanup.get("memory_bytes") == 0 and cleanup.get("cpu_nanos") == 0
            and cleanup.get("unknown_resource_leases") == 0
            and cleanup.get("admission_blocked") is False
            and cleanup.get("staging_error") is None
            and cleanup.get("staging_snapshots") == 0
            and cleanup.get("staging_bytes") == 0
            and cleanup.get("staging_reservations") == 0
            and cleanup.get("staging_admission_blocked") is False,
            "managed supervisor cleanup evidence changed")
    require(record.get("remaining_containers") == []
            and record.get("secret_absent_from_evidence") is True
            and record.get("cleanup_confirmed") is True,
            "managed route cleanup or secret exclusion is incomplete")
    negatives = record.get("negative_cases")
    require(isinstance(negatives, dict) and set(negatives) == {
                "runtime_cancellation", "supervisor_expiry",
                "image_declared_volume_rejection"},
            "managed negative case inventory changed")
    settings = {
        "runtime_cancellation": {
            "trigger": "runtime-cancellation", "budget": 60, "lifetime": 60,
            "agent_timeout": 60, "earliest_alternative": 60,
            "minimum_ms": 1, "maximum_ms": 35000,
            "maximum_trigger_cleanup_ms": 15000,
            "must_precede_alternative": True,
            "cleanup_event": "runtime-sigterm-owner-disconnect",
            "trigger_signal": "SIGTERM", "resume_signal": None,
            "runtime_returncode": -signal.SIGTERM, "stopped": False,
        },
        "supervisor_expiry": {
            "trigger": "supervisor-expiry", "budget": 45, "lifetime": 10,
            "agent_timeout": 45, "earliest_alternative": 10,
            "minimum_ms": 8000, "maximum_ms": 30000,
            "maximum_trigger_cleanup_ms": 30000,
            "must_precede_alternative": False,
            "cleanup_event": "supervisor-lifetime-expiry",
            "trigger_signal": "SIGSTOP", "resume_signal": "SIGCONT",
            "runtime_returncode": None, "stopped": True,
        },
    }
    observed_leases = {record["container"]["lease"]}
    for name, expected in settings.items():
        case = negatives[name]
        require(isinstance(case, dict) and set(case) == {
                "passed", "trigger", "budget_timeout_seconds",
                    "supervisor_lifetime_seconds", "agent_timeout_seconds",
                    "earliest_alternative_deadline_seconds",
                    "elapsed_milliseconds", "trigger_elapsed_milliseconds",
                    "trigger_to_cleanup_milliseconds",
                    "declared_volume",
                    "worker_observed", "provider_requests",
                    "container_cleanup_confirmed", "lease_observed_before_trigger",
                    "cleanup_event", "trigger_signal", "resume_signal",
                    "runtime_returncode",
                    "cleanup_observed_while_runtime_stopped",
                    "container", "stdout_sha256", "stderr_sha256"}
                and case.get("passed") is True
                and case.get("trigger") == expected["trigger"]
                and case.get("budget_timeout_seconds") == expected["budget"]
                and case.get("supervisor_lifetime_seconds") == expected["lifetime"]
                and case.get("agent_timeout_seconds") == expected["agent_timeout"]
                and case.get("earliest_alternative_deadline_seconds")
                == expected["earliest_alternative"]
                and type(case.get("elapsed_milliseconds")) is int
                and expected["minimum_ms"] <= case["elapsed_milliseconds"]
                <= expected["maximum_ms"]
                and type(case.get("trigger_elapsed_milliseconds")) is int
                and case["trigger_elapsed_milliseconds"] >= 0
                and type(case.get("trigger_to_cleanup_milliseconds")) is int
                and 0 <= case["trigger_to_cleanup_milliseconds"]
                < expected["maximum_trigger_cleanup_ms"]
                and case["trigger_elapsed_milliseconds"]
                + case["trigger_to_cleanup_milliseconds"]
                <= case["elapsed_milliseconds"] <= (
                    case["trigger_elapsed_milliseconds"]
                    + case["trigger_to_cleanup_milliseconds"] + 1)
                and expected["maximum_ms"] < expected["budget"] * 1000
                and (not expected["must_precede_alternative"]
                     or expected["maximum_ms"]
                     < expected["earliest_alternative"] * 1000)
                and case.get("declared_volume") is None
                and case.get("worker_observed") is True
                and case.get("provider_requests") == 1
                and case.get("container_cleanup_confirmed") is True
                and case.get("lease_observed_before_trigger") == "created"
                and case.get("cleanup_event") == expected["cleanup_event"]
                and case.get("trigger_signal") == expected["trigger_signal"]
                and case.get("resume_signal") == expected["resume_signal"]
                and case.get("cleanup_observed_while_runtime_stopped")
                is expected["stopped"]
                and type(case.get("runtime_returncode")) is int
                and case["runtime_returncode"] != 0
                and (expected["runtime_returncode"] is None
                     or case["runtime_returncode"] == expected["runtime_returncode"])
                and re.fullmatch(r"[a-f0-9]{64}", case.get("stdout_sha256", ""))
                and re.fullmatch(r"[a-f0-9]{64}", case.get("stderr_sha256", "")),
                f"managed {name} observation is incomplete")
        _validate_container_record(case.get("container"))
        require(case["container"]["image_id"] == record["hold_image_id"],
                f"managed {name} used a different held fixture image")
        require(case["container"]["argv_sha256"]
                == record["container"]["argv_sha256"]
                and case["container"]["broker_channel"]["script_sha256"]
                == record["container"]["broker_channel"]["script_sha256"],
                f"managed {name} used different reviewed child or broker bytes")
        observed_leases.add(case["container"]["lease"])
    require(len(observed_leases) == 3,
            "managed success, cancellation and expiry reused a lease identity")
    volume = negatives["image_declared_volume_rejection"]
    require(isinstance(volume, dict) and set(volume) == {
                "passed", "trigger", "budget_timeout_seconds",
                "supervisor_lifetime_seconds", "agent_timeout_seconds",
                "earliest_alternative_deadline_seconds",
                "elapsed_milliseconds", "trigger_elapsed_milliseconds",
                "trigger_to_cleanup_milliseconds",
                "declared_volume",
                "worker_observed", "provider_requests",
                "container_cleanup_confirmed", "lease_observed_before_trigger",
                "cleanup_event", "trigger_signal", "resume_signal",
                "runtime_returncode", "cleanup_observed_while_runtime_stopped",
                "container", "stdout_sha256", "stderr_sha256"}
            and volume.get("passed") is True and volume.get("trigger") == "image-volume"
            and volume.get("budget_timeout_seconds") == 30
            and volume.get("supervisor_lifetime_seconds") == 30
            and volume.get("agent_timeout_seconds") == 30
            and volume.get("earliest_alternative_deadline_seconds") is None
            and type(volume.get("elapsed_milliseconds")) is int
            and 0 <= volume["elapsed_milliseconds"] <= 60000
            and volume.get("trigger_elapsed_milliseconds") is None
            and volume.get("trigger_to_cleanup_milliseconds") is None
            and volume.get("declared_volume") == "/unapproved-image-volume"
            and volume.get("worker_observed") is False
            and volume.get("provider_requests") == 0
            and volume.get("container_cleanup_confirmed") is True
            and volume.get("lease_observed_before_trigger") is None
            and volume.get("cleanup_event") == "registration-rejected-before-worker"
            and volume.get("trigger_signal") is None
            and volume.get("resume_signal") is None
            and type(volume.get("runtime_returncode")) is int
            and volume["runtime_returncode"] != 0
            and volume.get("cleanup_observed_while_runtime_stopped") is False
            and volume.get("container") is None
            and re.fullmatch(r"[a-f0-9]{64}", volume.get("stdout_sha256", ""))
            and re.fullmatch(r"[a-f0-9]{64}", volume.get("stderr_sha256", "")),
            "managed image-volume rejection observation is incomplete")
    return {"managed_route_observed": True, "escape_suite_observed": True}
