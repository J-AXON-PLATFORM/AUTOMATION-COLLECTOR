#!/usr/bin/env python3
"""Publish one closed, immutable Development prerelease without replacing assets."""

from __future__ import annotations

import argparse
import json
import mimetypes
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

if __package__:
    from .release_bundles import (
        EXPECTED_ASSET_NAMES,
        REPOSITORY,
        PackagingError,
        sha256_file,
        verify_release,
    )
else:
    from release_bundles import (
        EXPECTED_ASSET_NAMES,
        REPOSITORY,
        PackagingError,
        sha256_file,
        verify_release,
    )

Request = Callable[[str, str, bytes | None, dict[str, str]], tuple[int, dict[str, str], bytes]]


class PublicationError(Exception):
    """Raised when GitHub state is not safe for publication."""


def default_request(
    method: str, url: str, body: bytes | None, headers: dict[str, str]
) -> tuple[int, dict[str, str], bytes]:
    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.status, dict(response.headers.items()), response.read()
    except urllib.error.HTTPError as error:
        return error.code, dict(error.headers.items()), error.read()


class GitHubReleasePublisher:
    def __init__(self, repository: str, token: str, request: Request = default_request):
        if repository != REPOSITORY:
            raise PublicationError("Repository is not approved for Development publication")
        if not token:
            raise PublicationError("GitHub token is required")
        self.repository = repository
        self.token = token
        self.request = request
        self.api = f"https://api.github.com/repos/{repository}"
        self.headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "User-Agent": "j-axon-development-release",
            "X-GitHub-Api-Version": "2022-11-28",
        }

    def call(
        self,
        method: str,
        url: str,
        *,
        payload: dict[str, Any] | None = None,
        body: bytes | None = None,
        content_type: str | None = None,
        expected: set[int] = frozenset({200}),
    ) -> tuple[int, Any]:
        headers = dict(self.headers)
        if payload is not None:
            body = json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
            content_type = "application/json"
        if content_type is not None:
            headers["Content-Type"] = content_type
        status, _, response = self.request(method, url, body, headers)
        if status not in expected:
            message = response.decode("utf-8", errors="replace")
            raise PublicationError(f"GitHub API {method} {url} returned {status}: {message}")
        if not response:
            return status, None
        try:
            return status, json.loads(response)
        except json.JSONDecodeError as error:
            raise PublicationError("GitHub API returned invalid JSON") from error

    def get_release(self, tag: str) -> dict[str, Any] | None:
        encoded = urllib.parse.quote(tag, safe="")
        status, value = self.call("GET", f"{self.api}/releases/tags/{encoded}", expected={200, 404})
        if status == 404:
            return None
        if not isinstance(value, dict):
            raise PublicationError("GitHub release response is invalid")
        return value

    def create_draft(self, tag: str, commit_sha: str) -> dict[str, Any]:
        _, value = self.call(
            "POST",
            f"{self.api}/releases",
            payload={
                "body": (
                    "Immutable Development bundles for automation-collector. "
                    "Promotion must reuse these exact bytes and SHA-256 digests without rebuild."
                ),
                "draft": True,
                "make_latest": "false",
                "name": tag,
                "prerelease": True,
                "tag_name": tag,
                "target_commitish": commit_sha,
            },
            expected={201},
        )
        if not isinstance(value, dict):
            raise PublicationError("Created draft response is invalid")
        return value

    @staticmethod
    def validate_release_identity(
        release: dict[str, Any], tag: str, commit_sha: str, allow_draft: bool
    ) -> None:
        if (
            release.get("tag_name") != tag
            or release.get("target_commitish") != commit_sha
            or release.get("prerelease") is not True
            or not isinstance(release.get("id"), int)
            or (not allow_draft and release.get("draft") is not False)
        ):
            raise PublicationError("Remote release identity differs from the approved release")

    @staticmethod
    def validate_asset(asset: dict[str, Any], path: Path) -> None:
        if (
            asset.get("name") != path.name
            or asset.get("state") != "uploaded"
            or asset.get("size") != path.stat().st_size
            or asset.get("digest") != f"sha256:{sha256_file(path)}"
        ):
            raise PublicationError(f"Remote asset differs from local bytes: {path.name}")

    def upload_missing_assets(self, release: dict[str, Any], assets_dir: Path) -> None:
        release_id = release["id"]
        remote_assets = release.get("assets")
        if not isinstance(remote_assets, list) or any(
            not isinstance(item, dict) for item in remote_assets
        ):
            raise PublicationError("Remote release asset inventory is invalid")
        by_name = {item.get("name"): item for item in remote_assets}
        if len(by_name) != len(remote_assets) or not set(by_name).issubset(EXPECTED_ASSET_NAMES):
            raise PublicationError("Draft contains duplicate or unexpected assets")
        for name in sorted(EXPECTED_ASSET_NAMES):
            path = assets_dir / name
            existing = by_name.get(name)
            if existing is not None:
                self.validate_asset(existing, path)
                continue
            content_type = mimetypes.guess_type(name)[0] or "application/octet-stream"
            query = urllib.parse.urlencode({"name": name})
            _, uploaded = self.call(
                "POST",
                f"https://uploads.github.com/repos/{self.repository}/releases/"
                f"{release_id}/assets?{query}",
                body=path.read_bytes(),
                content_type=content_type,
                expected={201},
            )
            if not isinstance(uploaded, dict):
                raise PublicationError("Uploaded asset response is invalid")
            self.validate_asset(uploaded, path)

    def refresh_by_id(self, release_id: int) -> dict[str, Any]:
        _, value = self.call("GET", f"{self.api}/releases/{release_id}")
        if not isinstance(value, dict):
            raise PublicationError("Remote release response is invalid")
        return value

    def verify_inventory(self, release: dict[str, Any], assets_dir: Path) -> None:
        remote_assets = release.get("assets")
        if not isinstance(remote_assets, list) or len(remote_assets) != len(EXPECTED_ASSET_NAMES):
            raise PublicationError("Remote release does not contain exactly eight assets")
        by_name = {item.get("name"): item for item in remote_assets if isinstance(item, dict)}
        if set(by_name) != EXPECTED_ASSET_NAMES:
            raise PublicationError("Remote release asset inventory is not closed")
        for name, asset in by_name.items():
            self.validate_asset(asset, assets_dir / name)

    def publish_draft(self, release: dict[str, Any]) -> dict[str, Any]:
        _, value = self.call(
            "PATCH",
            f"{self.api}/releases/{release['id']}",
            payload={"draft": False, "make_latest": "false", "prerelease": True},
        )
        if not isinstance(value, dict):
            raise PublicationError("Published release response is invalid")
        return value

    def resolve_tag_commit(self, tag: str) -> str:
        encoded = urllib.parse.quote(f"tags/{tag}", safe="/")
        _, reference = self.call("GET", f"{self.api}/git/ref/{encoded}")
        if not isinstance(reference, dict) or not isinstance(reference.get("object"), dict):
            raise PublicationError("Release tag reference is invalid")
        target = reference["object"]
        seen: set[str] = set()
        while target.get("type") == "tag":
            sha = target.get("sha")
            if not isinstance(sha, str) or sha in seen:
                raise PublicationError("Release tag chain is invalid")
            seen.add(sha)
            _, tag_object = self.call("GET", f"{self.api}/git/tags/{sha}")
            if not isinstance(tag_object, dict) or not isinstance(tag_object.get("object"), dict):
                raise PublicationError("Annotated tag object is invalid")
            target = tag_object["object"]
        if target.get("type") != "commit" or not isinstance(target.get("sha"), str):
            raise PublicationError("Release tag does not resolve to a commit")
        return target["sha"]

    def require_immutability_enabled(self) -> None:
        _, state = self.call("GET", f"{self.api}/immutable-releases")
        if not isinstance(state, dict) or state.get("enabled") is not True:
            raise PublicationError("Repository release immutability is not enabled")

    def publish(self, assets_dir: Path, commit_sha: str) -> str:
        verify_release(assets_dir, commit_sha, self.repository)
        tag = f"automation-collector-dev-{commit_sha}"
        self.require_immutability_enabled()
        release = self.get_release(tag)
        if release is None:
            release = self.create_draft(tag, commit_sha)
        self.validate_release_identity(release, tag, commit_sha, allow_draft=True)
        if release.get("draft") is True:
            self.upload_missing_assets(release, assets_dir)
            release = self.refresh_by_id(release["id"])
            self.verify_inventory(release, assets_dir)
            release = self.publish_draft(release)
        else:
            self.verify_inventory(release, assets_dir)
        final = self.get_release(tag)
        if final is None:
            raise PublicationError("Published release cannot be read by tag")
        self.validate_release_identity(final, tag, commit_sha, allow_draft=False)
        self.verify_inventory(final, assets_dir)
        if final.get("immutable") is not True:
            raise PublicationError("Published release is not immutable")
        if self.resolve_tag_commit(tag) != commit_sha:
            raise PublicationError("Release tag does not resolve to the approved commit")
        return tag


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--assets-dir", type=Path, required=True)
    parser.add_argument("--commit-sha", required=True)
    parser.add_argument("--repository", default=REPOSITORY)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    try:
        tag = GitHubReleasePublisher(args.repository, os.environ.get("GITHUB_TOKEN", "")).publish(
            args.assets_dir.resolve(), args.commit_sha
        )
    except (OSError, PackagingError, PublicationError) as error:
        print(f"Development release publication failed: {error}", file=sys.stderr)
        return 2
    print(f"Published immutable Development prerelease {tag}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
