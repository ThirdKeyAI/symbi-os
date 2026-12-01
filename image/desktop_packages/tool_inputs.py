"""Validate one retained desktop discovery artifact and stage its exact tool subset."""
import hashlib
import json
from pathlib import Path
import re
import shutil
import stat
import tempfile
import zipfile


FEDORA_FINGERPRINT = "4F50A6114CD5C6976A7F1179655A4B02F577861E"
FUSION_FINGERPRINT = "E9A491A3DE247814E7E067EAE06F8ECDD651FF2E"

SELECTED_ROOT_NAMES = frozenset({
    "bat", "btop", "eza", "fastfetch", "fd-find", "lazygit", "neovim",
    "pamixer", "ripgrep", "tmux", "zoxide",
})
SELECTED_NAMES = frozenset({
    *SELECTED_ROOT_NAMES,
    "compat-lua-libs", "jemalloc", "libgit2_1.9", "libluv", "libtree-sitter",
    "libutempter", "libvterm", "llhttp", "lua5.1-lpeg", "luajit",
    "luajit2.1-luv", "unibilium", "yyjson",
})
EXCLUDED_NAMES = frozenset({
    "kitty", "kitty-kitten", "kitty-shell-integration", "kitty-terminfo",
    "aalib-libs", "libXpresent", "libusb-compat-0.1", "lirc-libs", "mplayer",
    "mplayer-common", "mpv", "mujs", "sdl12-compat", "uchardet",
    "vapoursynth-libs",
})
BASE_PRESENT_NAMES = frozenset({
    "bash-completion", "brightnessctl", "ffmpegthumbnailer", "fzf", "grim",
    "imv", "jq", "playerctl", "slurp", "wl-clipboard",
})
BASE_PRESENT_ROWS = frozenset({
    "bash-completion\t1\t2.18\t1.fc45\tnoarch",
    "brightnessctl\t0\t0.5.1\t17.fc45\tx86_64",
    "ffmpegthumbnailer\t0\t2.3.0\t4.fc45\tx86_64",
    "fzf\t0\t0.75.0\t2.fc45\tx86_64",
    "grim\t0\t1.5.0\t4.fc45\tx86_64",
    "imv\t0\t5.0.1\t4.fc45\tx86_64",
    "jq\t0\t1.8.2\t5.fc45\tx86_64",
    "playerctl\t0\t2.4.1\t13.fc45\tx86_64",
    "slurp\t0\t1.5.0\t7.fc45\tx86_64",
    "wl-clipboard\t0\t2.3.0\t2.fc45\tx86_64",
})
REQUESTED_NAMES = frozenset({
    *BASE_PRESENT_NAMES, *SELECTED_ROOT_NAMES, "kitty", "mplayer", "mpv",
})
MANIFEST_FIELDS = (
    "schema", "passed", "os_qualified", "packages_selected", "security_qualified",
    "requirements", "trust", "negative_controls", "scope",
    "installed_packages_unchanged", "installed_inventory_sha256",
)
PACKAGE_FIELDS = {
    "name", "epoch", "version", "release", "arch", "nevra", "vendor", "license",
    "source_rpm", "filename", "bytes", "sha256", "signature_verified",
    "key_fingerprint",
}


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def unique_json(raw):
    def pairs(values):
        result = {}
        for key, value in values:
            if key in result:
                raise ValueError("Duplicate JSON key in desktop tool manifest")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs)


def manifest_projection(result):
    if not isinstance(result, dict) or any(name not in result for name in MANIFEST_FIELDS):
        raise ValueError("Incomplete desktop discovery manifest")
    return {name: result[name] for name in MANIFEST_FIELDS}


def _require_package(row):
    if not isinstance(row, dict) or set(row) != PACKAGE_FIELDS:
        raise ValueError("Desktop package row fields changed")
    strings = ("name", "epoch", "version", "release", "arch", "nevra", "vendor",
               "license", "source_rpm", "filename", "sha256", "key_fingerprint")
    if any(not isinstance(row[name], str) or not row[name] for name in strings):
        raise ValueError("Desktop package identity is incomplete")
    if (Path(row["filename"]).name != row["filename"]
            or not row["filename"].endswith(".rpm")
            or type(row["bytes"]) is not int or not 0 < row["bytes"] <= 32 * 1024**2
            or not re.fullmatch(r"[0-9a-f]{64}", row["sha256"])
            or row["signature_verified"] is not True
            or row["key_fingerprint"] not in {FEDORA_FINGERPRINT, FUSION_FINGERPRINT}
            or row["arch"] not in {"x86_64", "noarch"}):
        raise ValueError("Invalid signed desktop package row")


def require_tool_lock(lock):
    if (not isinstance(lock, dict) or lock.get("schema") != 1
            or lock.get("development_image_included") is not True
            or any(lock.get(flag) is not False for flag in (
                "packages_selected", "security_qualified", "os_qualified", "release_qualified"))):
        raise ValueError("Desktop tools remain experimental and unqualified")

    producer = lock.get("producer")
    if (not isinstance(producer, dict)
            or producer.get("repository") != "ThirdKeyAI/symbi-os"
            or type(producer.get("workflow_id")) is not int or producer["workflow_id"] <= 0
            or producer.get("workflow_path") != ".github/workflows/desktop-packages.yml"
            or not re.fullmatch(r"[0-9a-f]{64}", producer.get("workflow_sha256", ""))
            or type(producer.get("run_id")) is not int or producer["run_id"] <= 0
            or type(producer.get("run_attempt")) is not int or producer["run_attempt"] <= 0
            or not re.fullmatch(r"[0-9a-f]{40}", producer.get("head_sha", ""))
            or not re.fullmatch(r"[0-9a-f]{40}", producer.get("head_tree", ""))
            or not isinstance(producer.get("head_branch"), str)
            or producer.get("status") != "completed" or producer.get("conclusion") != "success"):
        raise ValueError("Desktop package producer identity changed")

    artifact = lock.get("artifact")
    if (not isinstance(artifact, dict) or artifact.get("name") != "symbiont-desktop-rpm-candidates"
            or type(artifact.get("id")) is not int or artifact["id"] <= 0
            or type(artifact.get("bytes")) is not int or not 0 < artifact["bytes"] <= 256 * 1024**2
            or not re.fullmatch(r"[0-9a-f]{64}", artifact.get("sha256", ""))
            or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]+Z",
                                artifact.get("expires_at", ""))
            or not re.fullmatch(r"[0-9a-f]{64}", lock.get("manifest_sha256", ""))):
        raise ValueError("Desktop package artifact identity changed")

    packages = lock.get("packages")
    if not isinstance(packages, list) or len(packages) != 39:
        raise ValueError("Expected the exact 39-row discovery closure")
    for row in packages:
        _require_package(row)
    if (len({row["name"] for row in packages}) != 39
            or len({row["filename"] for row in packages}) != 39
            or {row["name"] for row in packages} != SELECTED_NAMES | EXCLUDED_NAMES):
        raise ValueError("Desktop discovery package closure changed")

    selected = [row for row in packages if row["name"] in SELECTED_NAMES]
    excluded = [row for row in packages if row["name"] in EXCLUDED_NAMES]
    if (lock.get("selected_packages") != selected or len(selected) != 24
            or lock.get("excluded_packages") != excluded or len(excluded) != 15
            or any(row["vendor"] != "Fedora Project"
                   or row["key_fingerprint"] != FEDORA_FINGERPRINT for row in selected)):
        raise ValueError("Exact Fedora-only desktop tool selection changed")
    if lock.get("selected_roots") != sorted(SELECTED_ROOT_NAMES):
        raise ValueError("Desktop tool roots changed")

    manifest = lock.get("manifest")
    if (not isinstance(manifest, dict) or set(manifest) != set(MANIFEST_FIELDS)
            or manifest.get("schema") != 1 or manifest.get("passed") is not True
            or manifest.get("installed_packages_unchanged") is not True
            or any(manifest.get(flag) is not False for flag in (
                "os_qualified", "packages_selected", "security_qualified"))
            or not re.fullmatch(r"[0-9a-f]{64}", manifest.get("installed_inventory_sha256", ""))):
        raise ValueError("Desktop discovery evidence claims changed")
    requirements = manifest.get("requirements")
    if (not isinstance(requirements, dict) or requirements.get("schema") != 1
            or requirements.get("packages_selected") is not False
            or not isinstance(requirements.get("packages"), list)
            or len(requirements["packages"]) != len(REQUESTED_NAMES)
            or set(requirements["packages"]) != REQUESTED_NAMES):
        raise ValueError("Desktop discovery requirements changed")
    trust = manifest.get("trust")
    if (not isinstance(trust, dict) or trust.get("release") != "45"
            or trust.get("architecture") != "x86_64"
            or not isinstance(trust.get("base"), str)
            or not isinstance(trust.get("keys"), list)
            or {row.get("fingerprint") for row in trust["keys"]}
               != {FEDORA_FINGERPRINT, FUSION_FINGERPRINT}):
        raise ValueError("Desktop discovery trust changed")
    negative = manifest.get("negative_controls")
    expected_controls = {"missing_key_rejected": True, "wrong_key_rejected": True,
                         "tampered_package_rejected": True}
    if negative != {FEDORA_FINGERPRINT: expected_controls, FUSION_FINGERPRINT: expected_controls}:
        raise ValueError("Desktop discovery negative controls changed")

    base = lock.get("base_inventory")
    if (not isinstance(base, dict) or base.get("variant") != "generic"
            or base.get("base") != trust["base"]
            or not re.fullmatch(r"[0-9a-f]{64}", base.get("sha256", ""))
            or not isinstance(base.get("present_roots"), list)
            or len(base["present_roots"]) != 10):
        raise ValueError("Selected generic base inventory binding changed")
    names = []
    for row in base["present_roots"]:
        fields = row.split("\t") if isinstance(row, str) else []
        if len(fields) != 5 or not all(fields):
            raise ValueError("Malformed selected-base package row")
        names.append(fields[0])
    if (len(set(names)) != 10 or set(names) != BASE_PRESENT_NAMES
            or set(base["present_roots"]) != BASE_PRESENT_ROWS):
        raise ValueError("Exact selected-base roots changed")
    return selected


def unpack_selected_tool_rpms(archive, lock, destination):
    """Verify every member of the mixed artifact, then stage only 24 selected RPMs."""
    selected = require_tool_lock(lock)
    if (archive.is_symlink() or not archive.is_file() or archive.resolve() != archive
            or archive.stat().st_size != lock["artifact"]["bytes"]
            or digest(archive) != lock["artifact"]["sha256"]):
        raise ValueError("Desktop package artifact bytes changed")
    if destination.exists() or destination.is_symlink():
        raise ValueError("Desktop tool destination must not exist")
    parent = destination.parent
    if not parent.is_dir() or parent.is_symlink() or parent.resolve() != parent:
        raise ValueError("Desktop tool destination parent must be a regular resolved directory")

    expected = {"evidence/result.json", *["rpms/" + row["filename"] for row in lock["packages"]]}
    with zipfile.ZipFile(archive) as bundle:
        members = bundle.infolist()
        if len({row.filename for row in members}) != len(members):
            raise ValueError("Duplicate desktop package artifact member")
        regular = []
        for member in members:
            mode = member.external_attr >> 16
            if member.is_dir():
                if member.filename not in {"rpms/", "evidence/"} or member.file_size != 0:
                    raise ValueError("Unexpected desktop package artifact directory")
                continue
            if (stat.S_IFMT(mode) not in (0, stat.S_IFREG) or member.flag_bits & 1
                    or member.file_size > 32 * 1024**2):
                raise ValueError("Special, encrypted or oversized desktop package member")
            regular.append(member)
        if {row.filename for row in regular} != expected:
            raise ValueError("Unexpected or missing desktop package artifact member")
        if sum(row.file_size for row in regular) > 256 * 1024**2:
            raise ValueError("Desktop package artifact expands beyond its bound")
        manifest_member = bundle.getinfo("evidence/result.json")
        if manifest_member.file_size > 1024**2:
            raise ValueError("Oversized desktop package manifest")
        raw = bundle.read(manifest_member)
        if hashlib.sha256(raw).hexdigest() != lock["manifest_sha256"]:
            raise ValueError("Desktop discovery manifest bytes changed")
        result = unique_json(raw)
        if manifest_projection(result) != lock["manifest"] or result.get("packages") != lock["packages"]:
            raise ValueError("Desktop discovery manifest differs from the reviewed lock")
        for row in lock["packages"]:
            member = bundle.getinfo("rpms/" + row["filename"])
            if member.file_size != row["bytes"]:
                raise ValueError("Desktop RPM length differs from the reviewed lock")
            with bundle.open(member) as stream:
                observed = hashlib.file_digest(stream, "sha256").hexdigest()
            if observed != row["sha256"]:
                raise ValueError("Desktop RPM digest differs from the reviewed lock")

        temporary = Path(tempfile.mkdtemp(prefix=".symbi-tools-", dir=parent))
        try:
            rpm_dir = temporary / "rpms"
            rpm_dir.mkdir(mode=0o700)
            for row in selected:
                target = rpm_dir / row["filename"]
                with bundle.open("rpms/" + row["filename"]) as source, target.open("xb") as output:
                    shutil.copyfileobj(source, output, 1024**2)
                target.chmod(0o600)
            temporary.rename(destination)
        except Exception:
            shutil.rmtree(temporary, ignore_errors=True)
            raise
    return {"manifest": lock["manifest"], "selected_packages": selected,
            "excluded_packages": lock["excluded_packages"]}
