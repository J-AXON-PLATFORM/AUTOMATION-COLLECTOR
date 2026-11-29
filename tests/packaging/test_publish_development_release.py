import hashlib
import json
import urllib.parse
from pathlib import Path
from typing import Any

import pytest

from scripts.publish_development_release import GitHubReleasePublisher, PublicationError
from scripts.release_bundles import EXPECTED_ASSET_NAMES

COMMIT_SHA = "b" * 40
TAG = f"automation-collector-dev-{COMMIT_SHA}"


class FakeGitHub:
    def __init__(self) -> None:
        self.release: dict[str, Any] | None = None
        self.uploads = 0
        self.publications = 0
        self.immutable_on_publish = True

    @staticmethod
    def response(status: int, value: Any) -> tuple[int, dict[str, str], bytes]:
        return status, {}, json.dumps(value).encode("utf-8")

    def __call__(
        self, method: str, url: str, body: bytes | None, _: dict[str, str]
    ) -> tuple[int, dict[str, str], bytes]:
        parsed = urllib.parse.urlparse(url)
        path = parsed.path
        if method == "GET" and "/releases/tags/" in path:
            if self.release is None:
                return self.response(404, {"message": "Not Found"})
            return self.response(200, self.release)
        if method == "POST" and path.endswith("/releases"):
            payload = json.loads(body or b"{}")
            self.release = {
                "assets": [],
                "draft": True,
                "id": 7,
                "immutable": False,
                "prerelease": payload["prerelease"],
                "tag_name": payload["tag_name"],
                "target_commitish": payload["target_commitish"],
            }
            return self.response(201, self.release)
        if method == "POST" and "uploads.github.com" in url:
            assert self.release is not None
            name = urllib.parse.parse_qs(parsed.query)["name"][0]
            content = body or b""
            asset = {
                "digest": f"sha256:{hashlib.sha256(content).hexdigest()}",
                "name": name,
                "size": len(content),
                "state": "uploaded",
            }
            self.release["assets"].append(asset)
            self.uploads += 1
            return self.response(201, asset)
        if method == "GET" and path.endswith("/releases/7"):
            return self.response(200, self.release)
        if method == "PATCH" and path.endswith("/releases/7"):
            assert self.release is not None
            self.release["draft"] = False
            self.release["immutable"] = self.immutable_on_publish
            self.publications += 1
            return self.response(200, self.release)
        if method == "GET" and f"/git/ref/tags/{TAG}" in path:
            return self.response(200, {"object": {"sha": COMMIT_SHA, "type": "commit"}})
        raise AssertionError(f"Unexpected request: {method} {url}")


def make_assets(tmp_path: Path) -> Path:
    for name in EXPECTED_ASSET_NAMES:
        (tmp_path / name).write_text(f"{name}\n", encoding="utf-8")
    return tmp_path


def test_publisher_creates_draft_uploads_once_and_is_idempotent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assets = make_assets(tmp_path)
    monkeypatch.setattr(
        "scripts.publish_development_release.verify_release",
        lambda directory, commit, repository: None,
    )
    github = FakeGitHub()
    publisher = GitHubReleasePublisher("J-AXON-PLATFORM/AUTOMATION-COLLECTOR", "token", github)

    assert publisher.publish(assets, COMMIT_SHA) == TAG
    assert github.uploads == 8
    assert github.publications == 1

    assert publisher.publish(assets, COMMIT_SHA) == TAG
    assert github.uploads == 8
    assert github.publications == 1


def test_publisher_fails_closed_without_replacing_remote_asset(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assets = make_assets(tmp_path)
    monkeypatch.setattr(
        "scripts.publish_development_release.verify_release",
        lambda directory, commit, repository: None,
    )
    github = FakeGitHub()
    publisher = GitHubReleasePublisher("J-AXON-PLATFORM/AUTOMATION-COLLECTOR", "token", github)
    release = github.release = {
        "assets": [
            {
                "digest": f"sha256:{'0' * 64}",
                "name": sorted(EXPECTED_ASSET_NAMES)[0],
                "size": 1,
                "state": "uploaded",
            }
        ],
        "draft": True,
        "id": 7,
        "immutable": False,
        "prerelease": True,
        "tag_name": TAG,
        "target_commitish": COMMIT_SHA,
    }

    with pytest.raises(PublicationError):
        publisher.publish(assets, COMMIT_SHA)

    assert github.uploads == 0
    assert release["assets"][0]["digest"] == f"sha256:{'0' * 64}"


def test_publisher_rejects_a_published_release_without_immutability(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assets = make_assets(tmp_path)
    monkeypatch.setattr(
        "scripts.publish_development_release.verify_release",
        lambda directory, commit, repository: None,
    )
    github = FakeGitHub()
    github.immutable_on_publish = False
    publisher = GitHubReleasePublisher("J-AXON-PLATFORM/AUTOMATION-COLLECTOR", "token", github)

    with pytest.raises(PublicationError, match="not immutable"):
        publisher.publish(assets, COMMIT_SHA)
