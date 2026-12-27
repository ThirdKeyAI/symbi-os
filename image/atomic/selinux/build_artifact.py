"""Compare candidate payload bytes without claiming that builds ran."""
import hashlib
from pathlib import Path

from . import artifact
from .policy import validate_sesearch_evidence


POLICY_COMMAND = artifact.POLICY_COMMAND
NORMALIZE_COMMANDS = artifact.NORMALIZE_COMMANDS
STAGE_COMMANDS = artifact.STAGE_COMMANDS
INTERPRETER_COMMAND = artifact.INTERPRETER_COMMAND
compile_command = artifact.compile_command


def compare_candidate_payloads(pass_a, pass_b):
    first_path = Path(pass_a)
    second_path = Path(pass_b)
    first_stat = first_path.stat()
    second_stat = second_path.stat()
    if ((first_stat.st_dev, first_stat.st_ino) ==
            (second_stat.st_dev, second_stat.st_ino)):
        raise ValueError("candidate payload directories are not distinct")
    first = artifact.artifact_identities(pass_a)
    second = artifact.artifact_identities(pass_b)
    if first != second:
        raise ValueError("SELinux candidate payload bytes differ")
    return first


def make_candidate_manifest(pass_a, pass_b, selection, expected_policy, *, root):
    """Describe matching bytes; this does not observe or attest a build."""
    checked = artifact.validate_selection(selection, root=root)
    policy_contract = validate_sesearch_evidence(expected_policy)
    manifest = {
        "schema": 1,
        "profile": artifact.MANIFEST_PROFILE,
        "selection_sha256": hashlib.sha256(
            artifact.canonical_bytes(checked)).hexdigest(),
        "selection": checked,
        "artifacts": compare_candidate_payloads(pass_a, pass_b),
        "byte_comparison": {
            "directories": 2,
            "byte_identical": True,
            "independent_builds_verified": False,
        },
        "expected_policy_contract": policy_contract,
        "status": "candidate-bytes-only",
        "consumable": False,
        "os_qualified": False,
        "scope": artifact.SCOPE,
    }
    return artifact.validate_manifest(manifest, root=root, selection=checked)
