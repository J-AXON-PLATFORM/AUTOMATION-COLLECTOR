import json
import os
from pathlib import Path

import pytest

from scripts.package_bundles import (
    BUNDLES,
    PackagingError,
    create_manifest,
    require_safe_build_output,
    verify_bundles,
    verify_manifest,
)


def make_bundle(dist: Path, index: int = 0) -> tuple[Path, Path]:
    definition = BUNDLES[index]
    bundle = dist / definition.directory
    bundle.mkdir(parents=True, exist_ok=True)
    executable = bundle / definition.executable
    executable.write_text("#!/bin/sh\n", encoding="utf-8")
    executable.chmod(0o755)
    resource = bundle / definition.resource_prefix / "schema.json"
    resource.parent.mkdir(parents=True, exist_ok=True)
    resource.write_text('{"type":"object"}\n', encoding="utf-8")
    manifest = dist / definition.manifest_name
    manifest.write_text(
        json.dumps(create_manifest(definition, bundle), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return bundle, manifest


def test_manifest_verifies_closed_bundle(tmp_path: Path) -> None:
    _, manifest = make_bundle(tmp_path)

    expected_hash = json.loads(manifest.read_text(encoding="utf-8"))["bundleSha256"]

    assert verify_manifest(BUNDLES[0], tmp_path) == expected_hash


@pytest.mark.parametrize("change", ["content", "extra", "missing", "mode"])
def test_manifest_rejects_bundle_changes(tmp_path: Path, change: str) -> None:
    bundle, _ = make_bundle(tmp_path)
    resource = bundle / BUNDLES[0].resource_prefix / "schema.json"
    if change == "content":
        resource.write_text("{}\n", encoding="utf-8")
    elif change == "extra":
        (bundle / "unexpected").write_text("unexpected", encoding="utf-8")
    elif change == "missing":
        resource.unlink()
    else:
        resource.chmod(0o600)

    with pytest.raises(PackagingError):
        verify_manifest(BUNDLES[0], tmp_path)


def test_manifest_rejects_open_or_wrong_metadata(tmp_path: Path) -> None:
    _, manifest = make_bundle(tmp_path)
    value = json.loads(manifest.read_text(encoding="utf-8"))
    value["unexpected"] = True
    manifest.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(PackagingError):
        verify_manifest(BUNDLES[0], tmp_path)

    _, manifest = make_bundle(tmp_path)
    value = json.loads(manifest.read_text(encoding="utf-8"))
    value["contracts"] = ["discovery/1.0"]
    manifest.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(PackagingError):
        verify_manifest(BUNDLES[0], tmp_path)


def test_manifest_rejects_escaping_symlink(tmp_path: Path) -> None:
    bundle, _ = make_bundle(tmp_path)
    outside = tmp_path / "outside"
    outside.write_text("outside", encoding="utf-8")
    os.symlink(outside, bundle / "escape")

    with pytest.raises(PackagingError):
        create_manifest(BUNDLES[0], bundle)


def test_manifest_rejects_resources_from_the_other_program(tmp_path: Path) -> None:
    bundle, manifest = make_bundle(tmp_path)
    forbidden = bundle / BUNDLES[0].forbidden_prefix / "contracts" / "unexpected.json"
    forbidden.parent.mkdir(parents=True)
    forbidden.write_text("{}\n", encoding="utf-8")
    manifest.write_text(
        json.dumps(create_manifest(BUNDLES[0], bundle), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    with pytest.raises(PackagingError):
        verify_manifest(BUNDLES[0], tmp_path)


def test_distribution_rejects_an_unexpected_artifact(tmp_path: Path) -> None:
    make_bundle(tmp_path, 0)
    make_bundle(tmp_path, 1)
    (tmp_path / "unexpected.zip").write_text("not published", encoding="utf-8")

    with pytest.raises(PackagingError):
        verify_bundles(tmp_path)


def test_build_output_must_stay_below_the_repository(tmp_path: Path) -> None:
    with pytest.raises(PackagingError):
        require_safe_build_output(tmp_path)


def test_agent_and_executor_definitions_are_segregated() -> None:
    agent, executor = BUNDLES

    assert agent.contracts == ("agent/1.0",)
    assert executor.contracts == ("discovery/1.0",)
    assert agent.executable != executor.executable
    assert agent.directory != executor.directory
    assert agent.spec != executor.spec
    assert agent.resource_prefix != executor.resource_prefix
    assert agent.forbidden_prefix == executor.resource_prefix.split("contracts/")[0]
    assert executor.forbidden_prefix == agent.resource_prefix.split("contracts/")[0]
    assert agent.module == executor.forbidden_module
    assert executor.module == agent.forbidden_module

    root = Path(__file__).resolve().parents[2]
    agent_spec = (root / "bundle" / agent.spec).read_text(encoding="utf-8")
    executor_spec = (root / "bundle" / executor.spec).read_text(encoding="utf-8")
    assert '"jaxon_discovery_executor"' in agent_spec
    assert '"jaxon_agent"' in executor_spec
    assert "contracts/discovery" not in agent_spec
    assert "contracts/agent" not in executor_spec
