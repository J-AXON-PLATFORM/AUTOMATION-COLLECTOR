#!/usr/bin/env python3
"""Prepare and verify the immutable Development release assets."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import posixpath
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any, BinaryIO

if __package__:
    from .package_bundles import BUNDLES, DEFAULT_DIST, PackagingError, sha256_file
else:
    from package_bundles import BUNDLES, DEFAULT_DIST, PackagingError, sha256_file

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT = REPOSITORY_ROOT / "release"
RELEASE_SCHEMA_VERSION = "1.0"
REPOSITORY = "J-AXON-PLATFORM/AUTOMATION-COLLECTOR"
PROMOTION_POLICY = "same-bytes-sha256-no-rebuild"
SHA_PATTERN = re.compile(r"^[0-9a-f]{40}$")
HASH_PATTERN = re.compile(r"^[0-9a-f]{64}$")


def asset_stem(directory: str) -> str:
    return f"{directory}-linux-x86_64"


def component_asset_names(directory: str) -> tuple[str, str, str]:
    stem = asset_stem(directory)
    return (f"{stem}.tar.gz", f"{stem}.manifest.json", f"{stem}.cdx.json")


EXPECTED_ASSET_NAMES = frozenset(
    {
        *(name for definition in BUNDLES for name in component_asset_names(definition.directory)),
        "release-manifest.json",
        "SHA256SUMS",
    }
)


def source_date(epoch: int) -> str:
    if epoch < 0:
        raise PackagingError("Source date epoch must not be negative")
    return (
        datetime.fromtimestamp(epoch, tz=UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
    )


def validate_identity(commit_sha: str, repository: str) -> str:
    if not SHA_PATTERN.fullmatch(commit_sha):
        raise PackagingError("Release commit must be a full lowercase Git SHA")
    if repository != REPOSITORY:
        raise PackagingError("Release repository is not approved")
    return f"automation-collector-dev-{commit_sha}"


def archive_paths(root: Path) -> list[Path]:
    return [root, *sorted(root.rglob("*"), key=lambda item: item.relative_to(root).as_posix())]


def tar_info(path: Path, root: Path, epoch: int) -> tarfile.TarInfo:
    relative = path.relative_to(root)
    name = root.name if not relative.parts else f"{root.name}/{relative.as_posix()}"
    metadata = path.lstat()
    info = tarfile.TarInfo(name)
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    info.mtime = epoch
    info.mode = stat.S_IMODE(metadata.st_mode)
    info.pax_headers = {}
    if stat.S_ISDIR(metadata.st_mode):
        info.type = tarfile.DIRTYPE
        info.size = 0
    elif stat.S_ISREG(metadata.st_mode):
        info.type = tarfile.REGTYPE
        info.size = metadata.st_size
    elif stat.S_ISLNK(metadata.st_mode):
        info.type = tarfile.SYMTYPE
        info.linkname = os.readlink(path)
        info.size = 0
    else:
        raise PackagingError("Bundle contains an unsupported archive entry")
    return info


def create_archive(bundle_root: Path, destination: Path, epoch: int) -> None:
    if not bundle_root.is_dir() or bundle_root.is_symlink():
        raise PackagingError("Bundle root is missing or unsafe")
    with (
        destination.open("wb") as raw,
        gzip.GzipFile(fileobj=raw, mode="wb", filename="", mtime=epoch) as compressed,
        tarfile.open(
            fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT, dereference=False
        ) as archive,
    ):
        for path in archive_paths(bundle_root):
            info = tar_info(path, bundle_root, epoch)
            source: BinaryIO | None = path.open("rb") if info.isreg() else None
            try:
                archive.addfile(info, source)
            finally:
                if source is not None:
                    source.close()


def load_json(path: Path, description: str) -> Any:
    if not path.is_file() or path.is_symlink():
        raise PackagingError(f"{description} is missing or unsafe")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise PackagingError(f"{description} is not valid UTF-8 JSON") from error


def write_json(path: Path, value: Any) -> None:
    path.write_text(
        json.dumps(value, ensure_ascii=True, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def create_sbom(definition: Any, destination: Path, epoch: int, requirements: Path) -> None:
    environment = {**os.environ, "SOURCE_DATE_EPOCH": str(epoch)}
    subprocess.run(
        [
            "cyclonedx-py",
            "requirements",
            str(requirements),
            "--pyproject",
            str(REPOSITORY_ROOT / "pyproject.toml"),
            "--mc-type",
            "application",
            "--spec-version",
            "1.6",
            "--output-reproducible",
            "--output-format",
            "JSON",
            "--output-file",
            str(destination),
            "--validate",
        ],
        cwd=REPOSITORY_ROOT,
        env=environment,
        check=True,
    )
    sbom = load_json(destination, "Generated SBOM")
    if not isinstance(sbom, dict) or not isinstance(sbom.get("metadata"), dict):
        raise PackagingError("Generated SBOM structure is invalid")
    root_reference = f"pkg:generic/j-axon/{definition.directory}@0.1.0?arch=x86_64&os=linux"
    sbom["metadata"]["timestamp"] = source_date(epoch)
    sbom["metadata"]["component"] = {
        "bom-ref": root_reference,
        "name": definition.directory,
        "properties": [
            {"name": "j-axon:architecture", "value": "x86_64"},
            {"name": "j-axon:bundle-format", "value": "onedir"},
            {"name": "j-axon:operating-system", "value": "linux"},
        ],
        "type": "application",
        "version": "0.1.0",
    }
    direct_names = {"cryptography", "jsonschema", "paramiko", "referencing"}
    direct_references = sorted(
        item["bom-ref"]
        for item in sbom.get("components", [])
        if isinstance(item, dict)
        and item.get("name") in direct_names
        and isinstance(item.get("bom-ref"), str)
    )
    dependencies = sbom.get("dependencies")
    if not isinstance(dependencies, list) or len(direct_references) != len(direct_names):
        raise PackagingError("Generated SBOM dependency graph is incomplete")
    dependencies.append({"ref": root_reference, "dependsOn": direct_references})
    dependencies.sort(key=lambda item: item.get("ref", "") if isinstance(item, dict) else "")
    write_json(destination, sbom)


def release_asset_record(component: str, kind: str, path: Path) -> dict[str, Any]:
    return {
        "component": component,
        "name": path.name,
        "sha256": sha256_file(path),
        "size": path.stat().st_size,
        "type": kind,
    }


def prepare_release(
    dist: Path,
    output: Path,
    commit_sha: str,
    epoch: int,
    repository: str = REPOSITORY,
) -> None:
    release_id = validate_identity(commit_sha, repository)
    if output.exists() and output.is_symlink():
        raise PackagingError("Release output cannot be a symbolic link")
    shutil.rmtree(output, ignore_errors=True)
    output.mkdir(parents=True)
    records: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="jaxon-release-", dir=output.parent) as temporary:
        requirements = Path(temporary) / "requirements.txt"
        subprocess.run(
            [
                "uv",
                "export",
                "--frozen",
                "--no-dev",
                "--no-emit-project",
                "--no-hashes",
                "--output-file",
                str(requirements),
            ],
            cwd=REPOSITORY_ROOT,
            check=True,
        )
        for definition in BUNDLES:
            archive_name, manifest_name, sbom_name = component_asset_names(definition.directory)
            archive = output / archive_name
            manifest = output / manifest_name
            sbom = output / sbom_name
            create_archive(dist / definition.directory, archive, epoch)
            shutil.copyfile(dist / definition.manifest_name, manifest)
            create_sbom(definition, sbom, epoch, requirements)
            records.extend(
                (
                    release_asset_record(definition.component, "archive", archive),
                    release_asset_record(definition.component, "bundle-manifest", manifest),
                    release_asset_record(definition.component, "sbom", sbom),
                )
            )
    records.sort(key=lambda item: item["name"])
    manifest = {
        "assets": records,
        "commitSha": commit_sha,
        "environment": "Development",
        "promotionPolicy": PROMOTION_POLICY,
        "releaseId": release_id,
        "repository": repository,
        "schemaVersion": RELEASE_SCHEMA_VERSION,
        "sourceDate": source_date(epoch),
    }
    release_manifest = output / "release-manifest.json"
    write_json(release_manifest, manifest)
    checksummed = sorted(
        (*records, release_asset_record("release", "release-manifest", release_manifest)),
        key=lambda item: item["name"],
    )
    (output / "SHA256SUMS").write_text(
        "".join(f"{item['sha256']}  {item['name']}\n" for item in checksummed),
        encoding="ascii",
    )
    verify_release(output, commit_sha, repository)


def manifest_file_entries(manifest: dict[str, Any]) -> dict[str, dict[str, Any]]:
    files = manifest.get("files")
    if not isinstance(files, list) or not files:
        raise PackagingError("Bundle manifest file list is invalid")
    result: dict[str, dict[str, Any]] = {}
    for entry in files:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            raise PackagingError("Bundle manifest entry is invalid")
        path = PurePosixPath(entry["path"])
        if path.is_absolute() or ".." in path.parts or path.as_posix() != entry["path"]:
            raise PackagingError("Bundle manifest contains an unsafe path")
        if entry["path"] in result:
            raise PackagingError("Bundle manifest contains duplicate paths")
        result[entry["path"]] = entry
    return result


def verify_archive(
    archive_path: Path, manifest: dict[str, Any], directory: str, expected_epoch: int
) -> None:
    expected = manifest_file_entries(manifest)
    actual: dict[str, dict[str, Any]] = {}
    raw_header = archive_path.read_bytes()[:8]
    if len(raw_header) != 8 or int.from_bytes(raw_header[4:8], "little") != expected_epoch:
        raise PackagingError("Archive gzip timestamp differs from the release source date")
    try:
        with tarfile.open(archive_path, mode="r:gz") as archive:
            members = archive.getmembers()
            if not members or members[0].name != directory or not members[0].isdir():
                raise PackagingError("Archive root is invalid")
            member_names = [member.name for member in members]
            if member_names != [directory, *sorted(member_names[1:])] or len(member_names) != len(
                set(member_names)
            ):
                raise PackagingError("Archive entries are not unique and sorted")
            symlinks: set[str] = set()
            for member in members[1:]:
                prefix = f"{directory}/"
                if not member.name.startswith(prefix):
                    raise PackagingError("Archive contains an entry outside its root")
                relative = member.name.removeprefix(prefix)
                safe = PurePosixPath(relative)
                if (
                    not relative
                    or safe.is_absolute()
                    or ".." in safe.parts
                    or safe.as_posix() != relative
                ):
                    raise PackagingError("Archive contains an unsafe path")
                if (
                    member.uid != 0
                    or member.gid != 0
                    or member.uname
                    or member.gname
                    or member.mtime != expected_epoch
                    or any(
                        "/".join(safe.parts[:index]) in symlinks
                        for index in range(1, len(safe.parts))
                    )
                ):
                    raise PackagingError("Archive metadata is not deterministic or safe")
                if member.isdir():
                    continue
                if relative in actual:
                    raise PackagingError("Archive contains duplicate entries")
                if member.isreg():
                    stream = archive.extractfile(member)
                    if stream is None:
                        raise PackagingError("Archive file cannot be read")
                    digest = hashlib.sha256()
                    size = 0
                    while chunk := stream.read(1024 * 1024):
                        digest.update(chunk)
                        size += len(chunk)
                    actual[relative] = {
                        "mode": f"{member.mode:04o}",
                        "path": relative,
                        "sha256": digest.hexdigest(),
                        "size": size,
                        "type": "file",
                    }
                elif member.issym():
                    normalized_target = posixpath.normpath(
                        posixpath.join(posixpath.dirname(relative), member.linkname)
                    )
                    if (
                        not member.linkname
                        or PurePosixPath(member.linkname).is_absolute()
                        or normalized_target == ".."
                        or normalized_target.startswith("../")
                    ):
                        raise PackagingError("Archive contains an escaping symbolic link")
                    actual[relative] = {
                        "path": relative,
                        "target": member.linkname,
                        "type": "symlink",
                    }
                    symlinks.add(relative)
                else:
                    raise PackagingError("Archive contains an unsupported entry type")
    except (OSError, tarfile.TarError) as error:
        raise PackagingError("Archive is invalid") from error
    if actual != expected:
        raise PackagingError("Archive contents differ from the bundle manifest")


def verify_sbom(path: Path, component: str, expected_date: str) -> None:
    sbom = load_json(path, "SBOM")
    expected_top_level = {
        "$schema",
        "bomFormat",
        "components",
        "dependencies",
        "metadata",
        "specVersion",
        "version",
    }
    if not isinstance(sbom, dict) or set(sbom) != expected_top_level:
        raise PackagingError("SBOM top-level fields are not closed")
    metadata = sbom.get("metadata")
    root = metadata.get("component") if isinstance(metadata, dict) else None
    expected_root = {
        "bom-ref": f"pkg:generic/j-axon/{component}@0.1.0?arch=x86_64&os=linux",
        "name": component,
        "properties": [
            {"name": "j-axon:architecture", "value": "x86_64"},
            {"name": "j-axon:bundle-format", "value": "onedir"},
            {"name": "j-axon:operating-system", "value": "linux"},
        ],
        "type": "application",
        "version": "0.1.0",
    }
    component_names = {
        item.get("name") for item in sbom.get("components", []) if isinstance(item, dict)
    }
    if (
        sbom.get("bomFormat") != "CycloneDX"
        or sbom.get("specVersion") != "1.6"
        or root != expected_root
        or metadata.get("timestamp") != expected_date
        or not isinstance(sbom.get("components"), list)
        or not sbom["components"]
        or not {"cryptography", "jsonschema", "paramiko", "referencing"}.issubset(component_names)
        or component_names & {"cyclonedx-bom", "pip-audit", "pyinstaller", "pytest", "ruff"}
    ):
        raise PackagingError("SBOM metadata is not approved")


def parse_checksums(path: Path) -> dict[str, str]:
    if not path.is_file() or path.is_symlink():
        raise PackagingError("SHA256SUMS is missing or unsafe")
    result: dict[str, str] = {}
    try:
        lines = path.read_text(encoding="ascii").splitlines()
    except (OSError, UnicodeError) as error:
        raise PackagingError("SHA256SUMS is not valid ASCII") from error
    for line in lines:
        parts = line.split("  ", 1)
        if len(parts) != 2 or not HASH_PATTERN.fullmatch(parts[0]):
            raise PackagingError("SHA256SUMS contains an invalid line")
        name = PurePosixPath(parts[1])
        if len(name.parts) != 1 or name.name in result:
            raise PackagingError("SHA256SUMS contains an unsafe or duplicate name")
        result[name.name] = parts[0]
    return result


def verify_release(
    output: Path, commit_sha: str | None = None, repository: str = REPOSITORY
) -> None:
    if not output.is_dir() or output.is_symlink():
        raise PackagingError("Release directory is missing or unsafe")
    names = {path.name for path in output.iterdir()}
    if names != EXPECTED_ASSET_NAMES or any(not path.is_file() for path in output.iterdir()):
        raise PackagingError("Release asset set is not closed")
    manifest = load_json(output / "release-manifest.json", "Release manifest")
    expected_keys = {
        "assets",
        "commitSha",
        "environment",
        "promotionPolicy",
        "releaseId",
        "repository",
        "schemaVersion",
        "sourceDate",
    }
    if not isinstance(manifest, dict) or set(manifest) != expected_keys:
        raise PackagingError("Release manifest fields are not closed")
    manifest_sha = manifest.get("commitSha")
    if commit_sha is not None and manifest_sha != commit_sha:
        raise PackagingError("Release manifest commit does not match")
    release_id = validate_identity(manifest_sha, repository)
    if (
        manifest.get("releaseId") != release_id
        or manifest.get("repository") != repository
        or manifest.get("schemaVersion") != RELEASE_SCHEMA_VERSION
        or manifest.get("environment") != "Development"
        or manifest.get("promotionPolicy") != PROMOTION_POLICY
    ):
        raise PackagingError("Release manifest metadata is not approved")
    try:
        expected_date = source_date(
            int(datetime.fromisoformat(manifest["sourceDate"].replace("Z", "+00:00")).timestamp())
        )
    except (KeyError, TypeError, ValueError, OverflowError) as error:
        raise PackagingError("Release source date is invalid") from error
    if manifest["sourceDate"] != expected_date:
        raise PackagingError("Release source date is not canonical UTC")
    records = manifest.get("assets")
    expected_component_names = EXPECTED_ASSET_NAMES - {"release-manifest.json", "SHA256SUMS"}
    if not isinstance(records, list) or len(records) != len(expected_component_names):
        raise PackagingError("Release manifest asset inventory is not closed")
    if any(not isinstance(item, dict) for item in records):
        raise PackagingError("Release manifest asset inventory is invalid")
    if {item.get("name") for item in records} != expected_component_names:
        raise PackagingError("Release manifest asset inventory is not closed")
    for item in records:
        if set(item) != {"component", "name", "sha256", "size", "type"}:
            raise PackagingError("Release manifest asset fields are not closed")
        path = output / item["name"]
        if (
            not HASH_PATTERN.fullmatch(item["sha256"])
            or item["sha256"] != sha256_file(path)
            or item["size"] != path.stat().st_size
        ):
            raise PackagingError("Release manifest asset metadata differs from disk")
    checksums = parse_checksums(output / "SHA256SUMS")
    expected_checksummed_names = EXPECTED_ASSET_NAMES - {"SHA256SUMS"}
    if set(checksums) != expected_checksummed_names:
        raise PackagingError("SHA256SUMS inventory is not closed")
    for name, digest in checksums.items():
        if sha256_file(output / name) != digest:
            raise PackagingError("Release asset checksum mismatch")
    for definition in BUNDLES:
        archive_name, manifest_name, sbom_name = component_asset_names(definition.directory)
        bundle_manifest = load_json(output / manifest_name, "Bundle manifest")
        expected_epoch = int(
            datetime.fromisoformat(manifest["sourceDate"].replace("Z", "+00:00")).timestamp()
        )
        verify_archive(output / archive_name, bundle_manifest, definition.directory, expected_epoch)
        verify_sbom(output / sbom_name, definition.directory, manifest["sourceDate"])


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)
    prepare = subparsers.add_parser("prepare")
    prepare.add_argument("--dist", type=Path, default=DEFAULT_DIST)
    prepare.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    prepare.add_argument("--commit-sha", required=True)
    prepare.add_argument("--source-date-epoch", type=int, required=True)
    prepare.add_argument("--repository", default=REPOSITORY)
    verify = subparsers.add_parser("verify")
    verify.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    verify.add_argument("--commit-sha")
    verify.add_argument("--repository", default=REPOSITORY)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    try:
        if args.command == "prepare":
            prepare_release(
                args.dist.resolve(),
                args.output.resolve(),
                args.commit_sha,
                args.source_date_epoch,
                args.repository,
            )
        else:
            verify_release(args.output.resolve(), args.commit_sha, args.repository)
    except (OSError, PackagingError, subprocess.SubprocessError) as error:
        print(f"Release preparation failed: {error}", file=os.sys.stderr)
        return 2
    print(f"Release {args.command} completed for {len(EXPECTED_ASSET_NAMES)} assets")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
