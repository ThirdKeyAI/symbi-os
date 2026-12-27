"""Verify retained application provenance with the pinned Sigstore verifier.

No signature algorithm is implemented here. Cosign verifies the certificate,
transparency evidence and DSSE signature; this module checks their exact subject
and reviewed build-input bindings. An intake attestation is not a release claim.
"""
import base64
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import zipfile

REPOSITORY = "ThirdKeyAI/symbi-os"
WORKFLOW = ".github/workflows/desktop-source-intake.yml"
ISSUER = "https://token.actions.githubusercontent.com"
BUILD_TYPE = "https://github.com/ThirdKeyAI/symbi-os/retained-application-intake/v1"
MAX_ARCHIVE = 768 * 1024**2
MAX_FILE = 256 * 1024**2


def digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read_json(path, maximum=2 * 1024**2):
    def unique(pairs):
        out = {}
        for key, value in pairs:
            if key in out:
                raise ValueError("Duplicate application evidence key")
            out[key] = value
        return out
    path = Path(path)
    if path.is_symlink() or path.resolve() != path or not 0 < path.stat().st_size <= maximum:
        raise ValueError("Application evidence must be a bounded regular file")
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def regular(path, expected, maximum=MAX_ARCHIVE):
    path = Path(path)
    info = path.lstat()
    if (path.resolve() != path or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or not 0 < info.st_size <= maximum or info.st_size != expected["bytes"]
            or digest(path) != expected["sha256"]):
        raise ValueError("Retained application bytes differ from their reviewed selection")


def inspect_zip(path):
    with zipfile.ZipFile(path) as z:
        rows = z.infolist()
        names = {r.filename for r in rows}
        if len(rows) > 2048 or len(names) != len(rows) or sum(r.file_size for r in rows) > MAX_ARCHIVE:
            raise ValueError("Application ZIP inventory exceeds its bound or repeats a path")
        files = set()
        for row in rows:
            name = row.filename.removesuffix("/") if row.is_dir() else row.filename
            parts = PurePosixPath(name).parts
            mode = row.external_attr >> 16
            if (not parts or name != "/".join(parts) or name.startswith("/")
                    or ".." in parts or "\\" in name
                    or any(ord(c) < 32 or ord(c) == 127 for c in name)
                    or row.flag_bits & 1 or mode & 0o7000
                    or stat.S_IFMT(mode) not in (0, stat.S_IFREG, stat.S_IFDIR)
                    or row.file_size < 0 or row.file_size > MAX_FILE
                    or (row.is_dir() and row.file_size != 0)):
                raise ValueError("Unsafe application ZIP member")
            if not row.is_dir(): files.add(name)
        for name in files:
            if any(str(parent) in files for parent in PurePosixPath(name).parents):
                raise ValueError("Application ZIP file is also a parent directory")
        return files


def predicate(selected, signer_commit, signer_run):
    return {
        "buildDefinition": {
            "buildType": BUILD_TYPE,
            "externalParameters": selected,
            "internalParameters": {},
            "resolvedDependencies": [{
                "uri": "https://github.com/" + REPOSITORY + "/actions/runs/" + str(selected["run_id"]),
                "digest": {"sha256": selected["artifact"]["sha256"]},
            }],
        },
        "runDetails": {
            "builder": {"id": "https://github.com/" + REPOSITORY + "/" + WORKFLOW + "@" + signer_commit},
            "metadata": {"invocationId": "https://github.com/" + REPOSITORY + "/actions/runs/" + str(signer_run)},
        },
    }


def require_statement(bundle, selected, signer_commit, signer_run):
    try:
        envelope = bundle["dsseEnvelope"]
        if envelope["payloadType"] != "application/vnd.in-toto+json":
            raise ValueError("Unexpected application attestation content type")
        statement = json.loads(base64.b64decode(envelope["payload"], validate=True))
        subjects = statement["subject"]
        # The pinned Cosign 3.1.5 emits a v0.1 statement wrapper even for
        # the SLSA provenance v1 predicate. Require that exact emitted format.
        if (statement["_type"] != "https://in-toto.io/Statement/v0.1"
                or statement["predicateType"] != "https://slsa.dev/provenance/v1"
                or len(subjects) != 1
                or subjects[0]["digest"] != {"sha256": selected["artifact"]["sha256"]}
                or statement["predicate"] != predicate(selected, signer_commit, signer_run)):
            raise ValueError("Application attestation subject or build bindings changed")
    except (KeyError, TypeError, json.JSONDecodeError) as error:
        raise ValueError("Malformed application attestation") from error
    return statement


def verification_command(cosign, bundle, trusted_root, sha256, ref, commit):
    if (re.fullmatch(r"[0-9a-f]{64}", sha256) is None
            or re.fullmatch(r"[0-9a-f]{40}", commit) is None
            or not ref.startswith("refs/heads/") or any(c.isspace() for c in ref)):
        raise ValueError("Malformed application signing identity")
    return [str(cosign), "verify-blob-attestation", "--bundle", str(bundle),
            "--trusted-root", str(trusted_root), "--type", "slsaprovenance1",
            "--digest", sha256, "--digestAlg", "sha256", "--check-claims=true",
            "--certificate-identity", "https://github.com/" + REPOSITORY + "/" + WORKFLOW + "@" + ref,
            "--certificate-oidc-issuer", ISSUER,
            "--certificate-github-workflow-repository", REPOSITORY,
            "--certificate-github-workflow-ref", ref,
            "--certificate-github-workflow-sha", commit,
            "--certificate-github-workflow-trigger", "workflow_dispatch", "--max-workers", "1"]


def verify(archive, bundle, trusted_root, selected, signer, cosign, tool_pin, output):
    """Called before extraction, with root and verifier pins from the OS tree."""
    regular(cosign, tool_pin, 256 * 1024**2)
    regular(archive, selected["artifact"])
    regular(bundle, signer["bundle"], 2 * 1024**2)
    regular(trusted_root, signer["trusted_root"], 2 * 1024**2)
    command = verification_command(cosign, bundle, trusted_root, selected["artifact"]["sha256"],
                                   signer["ref"], signer["source_commit"])
    # No shell and no escape flags; fail before reading or extracting candidates.
    with Path(output).open("xb") as log:
        subprocess.run(command, stdout=log, stderr=log, check=True, timeout=90)
    require_statement(read_json(bundle), selected, signer["source_commit"], signer["run_id"])
    return inspect_zip(archive)
