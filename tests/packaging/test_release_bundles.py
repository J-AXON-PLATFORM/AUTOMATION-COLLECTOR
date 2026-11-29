import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts.package_bundles import BUNDLES, PackagingError, create_manifest
from scripts.release_bundles import (
    EXPECTED_ASSET_NAMES,
    component_asset_names,
    prepare_release,
    source_date,
    verify_release,
)

COMMIT_SHA = "a" * 40
SOURCE_EPOCH = 1_795_960_000


def make_distribution(dist: Path) -> None:
    for definition in BUNDLES:
        bundle = dist / definition.directory
        bundle.mkdir(parents=True)
        executable = bundle / definition.executable
        executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        executable.chmod(0o755)
        resource = bundle / definition.resource_prefix / "schema.json"
        resource.parent.mkdir(parents=True)
        resource.write_text('{"type":"object"}\n', encoding="utf-8")
        os.symlink("schema.json", resource.parent / "schema-link.json")
        manifest = create_manifest(definition, bundle)
        (dist / definition.manifest_name).write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )


def fake_sbom() -> dict:
    names = ("cryptography", "jsonschema", "paramiko", "referencing")
    components = [
        {
            "bom-ref": f"pkg:pypi/{name}@1.0.0",
            "name": name,
            "type": "library",
            "version": "1.0.0",
        }
        for name in names
    ]
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "components": components,
        "dependencies": [
            {"dependsOn": [], "ref": component["bom-ref"]} for component in components
        ],
        "metadata": {"timestamp": "will-be-normalized"},
        "specVersion": "1.6",
        "version": 1,
    }


def fake_release_tools(command: list[str], **_: object) -> SimpleNamespace:
    if command[0] == "uv":
        destination = Path(command[command.index("--output-file") + 1])
        destination.write_text("cryptography==1.0.0\n", encoding="utf-8")
    elif command[0] == "cyclonedx-py":
        destination = Path(command[command.index("--output-file") + 1])
        destination.write_text(json.dumps(fake_sbom()), encoding="utf-8")
    else:
        raise AssertionError(f"Unexpected command: {command}")
    return SimpleNamespace(returncode=0)


def prepare_test_release(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str = "release"
) -> Path:
    dist = tmp_path / f"{name}-dist"
    output = tmp_path / name
    make_distribution(dist)
    monkeypatch.setattr("scripts.release_bundles.subprocess.run", fake_release_tools)
    prepare_release(dist, output, COMMIT_SHA, SOURCE_EPOCH)
    return output


def test_release_is_closed_deterministic_and_self_verifying(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first = prepare_test_release(tmp_path, monkeypatch, "first")
    second = prepare_test_release(tmp_path, monkeypatch, "second")

    assert {path.name for path in first.iterdir()} == EXPECTED_ASSET_NAMES
    assert {
        path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in first.iterdir()
    } == {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in second.iterdir()}
    verify_release(first, COMMIT_SHA)

    release_manifest = json.loads((first / "release-manifest.json").read_text(encoding="utf-8"))
    assert release_manifest["sourceDate"] == source_date(SOURCE_EPOCH)
    assert release_manifest["releaseId"] == f"automation-collector-dev-{COMMIT_SHA}"
    assert len(release_manifest["assets"]) == 6


@pytest.mark.parametrize(
    "asset",
    [
        component_asset_names(BUNDLES[0].directory)[0],
        component_asset_names(BUNDLES[0].directory)[1],
        component_asset_names(BUNDLES[0].directory)[2],
        "release-manifest.json",
        "SHA256SUMS",
    ],
)
def test_release_rejects_tampered_or_missing_assets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, asset: str
) -> None:
    output = prepare_test_release(tmp_path, monkeypatch)
    path = output / asset
    if asset == "SHA256SUMS":
        path.write_text(path.read_text(encoding="ascii") + f"{'0' * 64}  extra\n")
    else:
        path.write_bytes(path.read_bytes() + b"tampered")

    with pytest.raises(PackagingError):
        verify_release(output, COMMIT_SHA)


def test_release_rejects_wrong_commit_and_open_inventory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    output = prepare_test_release(tmp_path, monkeypatch)

    with pytest.raises(PackagingError):
        verify_release(output, "b" * 40)

    (output / "unexpected").write_text("unexpected", encoding="utf-8")
    with pytest.raises(PackagingError):
        verify_release(output, COMMIT_SHA)
