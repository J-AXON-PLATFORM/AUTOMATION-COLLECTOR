#!/usr/bin/env python3
"""Build, manifest, verify, and smoke-test the two Linux onedir bundles."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DIST = REPOSITORY_ROOT / "dist"
DEFAULT_WORK = REPOSITORY_ROOT / "build" / "pyinstaller"
MANIFEST_VERSION = "1.0"
PYINSTALLER_VERSION = "6.22.3"
PYTHON_VERSION = "3.14.8"
PLATFORM = "linux"
ARCHITECTURE = "x86_64"


class PackagingError(Exception):
    """Raised when a bundle cannot be built or verified safely."""


@dataclass(frozen=True)
class BundleDefinition:
    component: str
    directory: str
    executable: str
    spec: str
    contracts: tuple[str, ...]
    resource_prefix: str
    forbidden_prefix: str
    module: str
    forbidden_module: str
    expected_stdout: str

    @property
    def manifest_name(self) -> str:
        return f"{self.directory}.manifest.json"


BUNDLES = (
    BundleDefinition(
        component="agent",
        directory="jaxon-agent",
        executable="jaxon-agent",
        spec="jaxon-agent.spec",
        contracts=("agent/1.0",),
        resource_prefix="_internal/jaxon_agent/contracts/agent/1.0/",
        forbidden_prefix="_internal/jaxon_discovery_executor/",
        module="jaxon_agent",
        forbidden_module="jaxon_discovery_executor",
        expected_stdout="J-AXON Agent 0.1.0\n",
    ),
    BundleDefinition(
        component="discovery-executor",
        directory="jaxon-discovery-executor",
        executable="jaxon-discovery-executor",
        spec="jaxon-discovery-executor.spec",
        contracts=("discovery/1.0",),
        resource_prefix="_internal/jaxon_discovery_executor/contracts/discovery/1.0/",
        forbidden_prefix="_internal/jaxon_agent/",
        module="jaxon_discovery_executor",
        forbidden_module="jaxon_agent",
        expected_stdout="J-AXON Discovery Executor 0.1.0\n",
    ),
)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def safe_relative_path(value: str) -> PurePosixPath:
    if not isinstance(value, str):
        raise PackagingError("Manifest contains an unsafe path")
    relative = PurePosixPath(value)
    if (
        not value
        or value != relative.as_posix()
        or relative.is_absolute()
        or any(part in {"", ".", ".."} for part in relative.parts)
    ):
        raise PackagingError("Manifest contains an unsafe path")
    return relative


def bundle_entries(root: Path) -> list[dict[str, Any]]:
    if not root.is_dir() or root.is_symlink():
        raise PackagingError("Bundle root is missing or unsafe")
    entries: list[dict[str, Any]] = []
    for path in sorted(root.rglob("*"), key=lambda item: item.relative_to(root).as_posix()):
        relative = path.relative_to(root).as_posix()
        if path.is_symlink():
            target = os.readlink(path)
            try:
                resolved = path.resolve(strict=True)
            except (OSError, RuntimeError) as error:
                raise PackagingError("Bundle contains an invalid symbolic link") from error
            try:
                resolved.relative_to(root.resolve())
            except ValueError as error:
                raise PackagingError("Bundle contains an escaping symbolic link") from error
            entries.append({"path": relative, "target": target, "type": "symlink"})
        elif path.is_file():
            mode = stat.S_IMODE(path.stat(follow_symlinks=False).st_mode)
            entries.append(
                {
                    "mode": f"{mode:04o}",
                    "path": relative,
                    "sha256": sha256_file(path),
                    "size": path.stat(follow_symlinks=False).st_size,
                    "type": "file",
                }
            )
        elif not path.is_dir():
            raise PackagingError("Bundle contains an unsupported filesystem entry")
    if not entries:
        raise PackagingError("Bundle is empty")
    return entries


def entries_sha256(entries: list[dict[str, Any]]) -> str:
    canonical = json.dumps(entries, ensure_ascii=True, separators=(",", ":"), sort_keys=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def create_manifest(definition: BundleDefinition, bundle_root: Path) -> dict[str, Any]:
    entries = bundle_entries(bundle_root)
    executable = bundle_root / definition.executable
    if not executable.is_file() or executable.is_symlink() or not os.access(executable, os.X_OK):
        raise PackagingError("Bundle executable is missing, linked, or not executable")
    return {
        "architecture": ARCHITECTURE,
        "bundleSha256": entries_sha256(entries),
        "component": definition.component,
        "contracts": list(definition.contracts),
        "executable": definition.executable,
        "files": entries,
        "format": "onedir",
        "manifestVersion": MANIFEST_VERSION,
        "operatingSystem": PLATFORM,
        "pyinstallerVersion": PYINSTALLER_VERSION,
        "pythonVersion": PYTHON_VERSION,
    }


def write_manifest(definition: BundleDefinition, dist: Path) -> Path:
    manifest_path = dist / definition.manifest_name
    manifest = create_manifest(definition, dist / definition.directory)
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=True, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return manifest_path


def verify_manifest(definition: BundleDefinition, dist: Path) -> str:
    manifest_path = dist / definition.manifest_name
    bundle_root = dist / definition.directory
    if not manifest_path.is_file() or manifest_path.is_symlink():
        raise PackagingError("Bundle manifest is missing or unsafe")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise PackagingError("Bundle manifest is not valid UTF-8 JSON") from error
    expected_keys = {
        "architecture",
        "bundleSha256",
        "component",
        "contracts",
        "executable",
        "files",
        "format",
        "manifestVersion",
        "operatingSystem",
        "pyinstallerVersion",
        "pythonVersion",
    }
    if not isinstance(manifest, dict) or set(manifest) != expected_keys:
        raise PackagingError("Bundle manifest fields are not closed")
    expected_metadata = {
        "architecture": ARCHITECTURE,
        "component": definition.component,
        "contracts": list(definition.contracts),
        "executable": definition.executable,
        "format": "onedir",
        "manifestVersion": MANIFEST_VERSION,
        "operatingSystem": PLATFORM,
        "pyinstallerVersion": PYINSTALLER_VERSION,
        "pythonVersion": PYTHON_VERSION,
    }
    if any(manifest.get(key) != value for key, value in expected_metadata.items()):
        raise PackagingError("Bundle manifest metadata is not approved")
    files = manifest.get("files")
    if not isinstance(files, list) or not files:
        raise PackagingError("Bundle manifest file list is empty")
    paths: list[str] = []
    for entry in files:
        if not isinstance(entry, dict) or entry.get("type") not in {"file", "symlink"}:
            raise PackagingError("Bundle manifest contains an invalid entry")
        expected_entry_keys = (
            {"mode", "path", "sha256", "size", "type"}
            if entry["type"] == "file"
            else {"path", "target", "type"}
        )
        if set(entry) != expected_entry_keys:
            raise PackagingError("Bundle manifest entry fields are not closed")
        relative = safe_relative_path(entry.get("path"))
        paths.append(relative.as_posix())
        if entry["type"] == "file":
            if (
                not isinstance(entry.get("size"), int)
                or entry["size"] < 0
                or not isinstance(entry.get("mode"), str)
                or len(entry["mode"]) != 4
                or any(character not in "01234567" for character in entry["mode"])
                or not isinstance(entry.get("sha256"), str)
                or len(entry["sha256"]) != 64
                or any(character not in "0123456789abcdef" for character in entry["sha256"])
            ):
                raise PackagingError("Bundle manifest file metadata is invalid")
        elif not isinstance(entry.get("target"), str) or not entry["target"]:
            raise PackagingError("Bundle manifest symbolic link target is invalid")
    if paths != sorted(paths) or len(paths) != len(set(paths)):
        raise PackagingError("Bundle manifest paths are not unique and sorted")
    if not any(path.startswith(definition.resource_prefix) for path in paths):
        raise PackagingError("Bundle does not contain its approved contract resources")
    if any(path.startswith(definition.forbidden_prefix) for path in paths):
        raise PackagingError("Bundle contains resources from the other program")
    actual_entries = bundle_entries(bundle_root)
    if files != actual_entries:
        raise PackagingError("Bundle contents differ from the manifest")
    actual_hash = entries_sha256(actual_entries)
    if manifest.get("bundleSha256") != actual_hash:
        raise PackagingError("Bundle checksum mismatch")
    executable = bundle_root / definition.executable
    if not executable.is_file() or executable.is_symlink() or not os.access(executable, os.X_OK):
        raise PackagingError("Bundle executable is missing, linked, or not executable")
    return actual_hash


def verify_archive_segregation(definition: BundleDefinition, dist: Path) -> None:
    executable = dist / definition.directory / definition.executable
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "PyInstaller.utils.cliutils.archive_viewer",
            "--recursive",
            "--brief",
            str(executable),
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    modules = {line.strip() for line in result.stdout.splitlines()}
    if (
        result.returncode != 0
        or result.stderr
        or definition.module not in modules
        or definition.forbidden_module in modules
    ):
        raise PackagingError("Bundle Python archive is not segregated")


def require_build_platform() -> None:
    if (
        sys.platform != PLATFORM
        or platform.machine().lower() not in {"x86_64", "amd64"}
        or platform.python_version() != PYTHON_VERSION
    ):
        raise PackagingError("Bundles require Linux x86_64 and the approved Python 3.14.8 runtime")


def require_safe_build_output(path: Path) -> None:
    try:
        relative = path.relative_to(REPOSITORY_ROOT)
    except ValueError as error:
        raise PackagingError("Build output must stay inside the repository") from error
    if not relative.parts:
        raise PackagingError("Repository root cannot be used as build output")


def build_bundles(dist: Path, work: Path) -> None:
    require_build_platform()
    require_safe_build_output(dist)
    require_safe_build_output(work)
    shutil.rmtree(dist, ignore_errors=True)
    shutil.rmtree(work, ignore_errors=True)
    dist.mkdir(parents=True)
    work.mkdir(parents=True)
    for definition in BUNDLES:
        command = [
            sys.executable,
            "-m",
            "PyInstaller",
            "--clean",
            "--noconfirm",
            "--distpath",
            str(dist),
            "--workpath",
            str(work / definition.directory),
            str(REPOSITORY_ROOT / "bundle" / definition.spec),
        ]
        subprocess.run(command, cwd=REPOSITORY_ROOT, check=True)
        write_manifest(definition, dist)
        verify_manifest(definition, dist)
        verify_archive_segregation(definition, dist)


def verify_bundles(dist: Path) -> None:
    expected_names = {
        item for definition in BUNDLES for item in (definition.directory, definition.manifest_name)
    }
    if not dist.is_dir() or {item.name for item in dist.iterdir()} != expected_names:
        raise PackagingError("Distribution file set is not closed")
    for definition in BUNDLES:
        verify_manifest(definition, dist)
        verify_archive_segregation(definition, dist)


def smoke_bundles(dist: Path) -> None:
    verify_bundles(dist)
    smoke_parent = Path(os.environ.get("RUNNER_TEMP", "/tmp/opencode"))
    smoke_parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="jaxon-bundle-smoke-", dir=smoke_parent) as temporary:
        target = Path(temporary) / "dist"
        shutil.copytree(dist, target, symlinks=True)
        verify_bundles(target)
        environment = {
            key: value
            for key, value in os.environ.items()
            if key not in {"PYTHONHOME", "PYTHONPATH", "VIRTUAL_ENV"}
        }
        environment["PATH"] = "/usr/bin:/bin"
        environment["JAXON_PACKAGING_SMOKE"] = "1"
        for definition in BUNDLES:
            executable = target / definition.directory / definition.executable
            result = subprocess.run(
                [str(executable)],
                cwd=target,
                env=environment,
                check=True,
                capture_output=True,
                text=True,
                timeout=30,
            )
            if result.stdout != definition.expected_stdout or result.stderr:
                raise PackagingError("Bundle smoke output differs from the approved identity")
            identity_id = (
                "0c504dfb-15d6-431d-b1f4-f64354a44b21"
                if definition.component == "agent"
                else "33482f80-4772-45a5-adc9-72c96bf46185"
            )
            id_option = "--agent-id" if definition.component == "agent" else "--executor-id"
            id_field = "agentId" if definition.component == "agent" else "executorId"
            state_dir = target / "state" / definition.component
            initialized = subprocess.run(
                [
                    str(executable),
                    "initialize",
                    id_option,
                    identity_id,
                    "--state-dir",
                    str(state_dir),
                ],
                cwd=target,
                env=environment,
                check=True,
                capture_output=True,
                text=True,
                timeout=30,
            )
            try:
                identity = json.loads(initialized.stdout)
            except json.JSONDecodeError as error:
                raise PackagingError("Bundle initialize smoke did not return JSON") from error
            if (
                initialized.stderr
                or identity.get(id_field) != identity_id
                or not identity.get("publicKey", "").startswith("ssh-ed25519 ")
                or not identity.get("publicKeyFingerprint", "").startswith("SHA256:")
            ):
                raise PackagingError("Bundle initialize smoke returned an invalid identity")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("build", "verify", "smoke"))
    parser.add_argument("--dist", type=Path, default=DEFAULT_DIST)
    parser.add_argument("--work", type=Path, default=DEFAULT_WORK)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    try:
        if args.command == "build":
            build_bundles(args.dist.resolve(), args.work.resolve())
        elif args.command == "verify":
            verify_bundles(args.dist.resolve())
        else:
            smoke_bundles(args.dist.resolve())
    except (OSError, PackagingError, subprocess.SubprocessError) as error:
        print(f"Packaging failed: {error}", file=sys.stderr)
        return 2
    print(f"Packaging {args.command} completed for {len(BUNDLES)} bundles")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
