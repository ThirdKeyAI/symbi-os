"""Authenticate reviewed build candidates in a clean hosted job, without execution."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import zipfile

from image.default_apps.provenance import (
    REPOSITORY, digest, inspect_zip, predicate, read_json, regular,
    require_statement, verification_command,
)
from image.toolchain.bootstrap_cosign import bootstrap

PRODUCERS = {
    "terminal": (".github/workflows/desktop-source-intake.yml", "default-app-source-build-candidates"),
    "tolaria": (".github/workflows/tolaria-packages.yml", "tolaria-managed-build-candidate"),
}


def require_selection(value, root):
    if (set(value) != {"schema", "selected_for_release", "security_qualified", "applications"}
            or value["schema"] != 1 or value["selected_for_release"] is not False
            or value["security_qualified"] is not False
            or set(value["applications"]) not in ({"terminal"}, {"terminal", "tolaria"})):
        raise ValueError("Unexpected reviewed application selection")
    for name, row in value["applications"].items():
        artifact = row["artifact"]
        if (set(row) != {"run_id", "source_commit", "workflow", "artifact", "manifest_sha256", "input_hashes"}
                or type(row["run_id"]) is not int or row["run_id"] <= 0
                or re.fullmatch(r"[0-9a-f]{40}", row["source_commit"]) is None
                or row["workflow"] != PRODUCERS[name][0]
                or set(artifact) != {"id", "name", "bytes", "sha256"}
                or type(artifact["id"]) is not int or artifact["id"] <= 0
                or artifact["name"] != PRODUCERS[name][1]
                or type(artifact["bytes"]) is not int or not 0 < artifact["bytes"] <= 768 * 1024**2
                or re.fullmatch(r"[0-9a-f]{64}", artifact["sha256"]) is None
                or re.fullmatch(r"[0-9a-f]{64}", row["manifest_sha256"]) is None
                or not row["input_hashes"]):
            raise ValueError("Invalid application producer binding")
        for path, expected in row["input_hashes"].items():
            if (not path.startswith(("image/", "scripts/")) or ".." in Path(path).parts
                    or (root / path).resolve() != root / path or digest(root / path) != expected):
                raise ValueError("Current application build inputs differ from selection")


def require_producer(run, artifact, selected):
    if (run["status"] != "completed" or run["conclusion"] != "success"
            or run["id"] != selected["run_id"] or run["head_sha"] != selected["source_commit"]
            or run["path"] != selected["workflow"] or run["event"] != "workflow_dispatch"
            or run["head_repository"]["full_name"] != REPOSITORY
            or artifact["expired"] is not False
            or artifact["id"] != selected["artifact"]["id"]
            or artifact["name"] != selected["artifact"]["name"]
            or artifact["size_in_bytes"] != selected["artifact"]["bytes"]
            or artifact["digest"] != "sha256:" + selected["artifact"]["sha256"]
            or artifact["workflow_run"]["id"] != selected["run_id"]
            or artifact["workflow_run"]["head_sha"] != selected["source_commit"]):
        raise ValueError("Application artifact is not the successful reviewed producer output")


def main():
    if (os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"
            or os.environ.get("GITHUB_REPOSITORY") != REPOSITORY
            or os.environ.get("GITHUB_EVENT_NAME") != "workflow_dispatch"):
        raise SystemExit("Application intake signing requires a clean hosted manual job")
    root = Path.cwd().resolve()
    selected = read_json(root / "image/default_apps/build-selection.json")
    require_selection(selected, root)
    work = root / ".cache/application-provenance"
    work.mkdir(mode=0o700, parents=True)
    evidence, output = work / "evidence", work / "output"
    evidence.mkdir(); output.mkdir()
    signer_commit, signer_run = os.environ["GITHUB_SHA"], int(os.environ["GITHUB_RUN_ID"])
    ref = os.environ["GITHUB_REF"]
    record = {"schema": 1, "passed": False, "source_commit": signer_commit, "run_id": signer_run,
              "ref": ref, "selected_for_release": False, "security_qualified": False,
              "os_qualified": False, "applications": {}}

    def api(path):
        result = subprocess.run(["gh", "api", "repos/" + REPOSITORY + "/" + path],
                                capture_output=True, check=True, timeout=45)
        if len(result.stdout) > 2 * 1024**2:
            raise ValueError("Application API response exceeds its bound")
        return json.loads(result.stdout)

    def run(name, command):
        with (evidence / (name + ".log")).open("xb") as log:
            subprocess.run([str(item) for item in command], stdout=log, stderr=log,
                           check=True, timeout=300)

    try:
        cosign = bootstrap(root, evidence, scope="Reviewed development application intake; no OS release key")
        run("sigstore-tuf-initialize", [cosign, "initialize"])
        # The isolated HOME starts empty. Only Cosign has written trust metadata.
        # Retain the target authenticated from its embedded TUF trust anchor.
        home = Path(os.environ["HOME"])
        roots = [p for p in home.rglob("*trusted_root.json") if p.is_file() and not p.is_symlink()]
        if len(roots) != 1 or not 0 < roots[0].stat().st_size <= 1024**2:
            raise ValueError("Expected one TUF-authenticated Sigstore trusted root")
        trust = output / "trusted-root.json"
        shutil.copyfile(roots[0], trust)
        record["trusted_root"] = {"bytes": trust.stat().st_size, "sha256": digest(trust)}
        for name, row in selected["applications"].items():
            producer = api("actions/runs/" + str(row["run_id"]))
            artifact = api("actions/artifacts/" + str(row["artifact"]["id"]))
            require_producer(producer, artifact, row)
            archive = work / (name + ".zip")
            with archive.open("xb") as target:
                subprocess.run(["gh", "api", "repos/" + REPOSITORY + "/actions/artifacts/"
                                + str(artifact["id"]) + "/zip"], stdout=target, check=True, timeout=300)
            regular(archive, row["artifact"])
            names = inspect_zip(archive)
            if "manifest.json" not in names:
                raise ValueError("Application build has no manifest")
            manifest = evidence / (name + "-manifest.json")
            with zipfile.ZipFile(archive) as z:
                if z.getinfo("manifest.json").file_size > 2 * 1024**2:
                    raise ValueError("Application manifest exceeds its bound")
                manifest.write_bytes(z.read("manifest.json"))
            if digest(manifest) != row["manifest_sha256"]:
                raise ValueError("Application manifest differs from the reviewed build")
            pred = output / (name + "-predicate.json")
            pred.write_text(json.dumps(predicate(row, signer_commit, signer_run), indent=2) + "\n")
            bundle = output / (name + ".sigstore.json")
            run(name + "-attest", [cosign, "attest-blob", "--yes", "--type", "slsaprovenance1",
                                   "--predicate", pred, "--bundle", bundle, archive])
            command = verification_command(cosign, bundle, trust, row["artifact"]["sha256"], ref, signer_commit)
            # A private network namespace demonstrates that retained bundles
            # suffice; no transparency, timestamp or certificate checks skipped.
            run(name + "-offline-verification", ["sudo", "unshare", "--net", "--", *command])
            require_statement(read_json(bundle), row, signer_commit, signer_run)
            # Each required verifier failure uses the actual signed bundle.
            for fault, option, bad in (("digest", "--digest", "0" * 64),
                                       ("commit", "--certificate-github-workflow-sha", "0" * 40),
                                       ("identity", "--certificate-identity", "https://example.invalid/other")):
                changed = list(command); changed[changed.index(option) + 1] = bad
                with (evidence / (name + "-reject-" + fault + ".log")).open("xb") as log:
                    result = subprocess.run(["sudo", "unshare", "--net", "--", *changed],
                                            stdout=log, stderr=log, timeout=90)
                if result.returncode == 0:
                    raise ValueError("Application verifier accepted the " + fault + " negative control")
            record["applications"][name] = {"selection": row, "bundle": {
                "bytes": bundle.stat().st_size, "sha256": digest(bundle)},
                "offline_verified": True, "negative_controls_passed": True}
            archive.unlink()
        record["passed"] = True
    finally:
        (output / "result.json").write_text(json.dumps(record, indent=2) + "\n")


if __name__ == "__main__":
    main()
