"""Synchronize repository issue labels from .github/labels.toml."""

import json
import os
import tomllib
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, urlopen

API_URL = "https://api.github.com"
LABEL_FIELDS = ("name", "color", "description")
PAGE_SIZE = 100


class GitHubAPI:
    def __init__(self, repository: str, token: str) -> None:
        self.repository = repository
        self.token = token

    def request(self, method: str, path: str, payload: dict | None = None):
        body = json.dumps(payload).encode() if payload is not None else None
        request = Request(
            f"{API_URL}/repos/{self.repository}/{path}",
            data=body,
            method=method,
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {self.token}",
                "X-GitHub-Api-Version": "2022-11-28",
                "Content-Type": "application/json",
            },
        )
        try:
            with urlopen(request) as response:
                if response.status == 204:
                    return None
                return json.loads(response.read())
        except HTTPError as error:
            detail = error.read().decode(errors="replace")
            raise RuntimeError(
                f"GitHub API {method} {path} failed with "
                f"{error.code}: {detail}"
            ) from error

    def list_labels(self) -> list[dict]:
        labels = []
        page = 1
        while True:
            page_labels = self.request(
                "GET", f"labels?per_page={PAGE_SIZE}&page={page}"
            )
            labels.extend(page_labels)
            if len(page_labels) < PAGE_SIZE:
                return labels
            page += 1

    def create_label(self, label: dict) -> None:
        self.request("POST", "labels", label)

    def update_label(self, name: str, label: dict) -> None:
        self.request("PATCH", f"labels/{quote(name, safe='')}", label)

    def delete_label(self, name: str) -> None:
        self.request("DELETE", f"labels/{quote(name, safe='')}")


def load_labels(path: Path) -> dict[str, dict]:
    with path.open("rb") as labels_file:
        configured = tomllib.load(labels_file)
    return {
        section_name: {
            "name": label["name"],
            "color": label["color"],
            "description": label.get("description", ""),
        }
        for section_name, label in configured.items()
    }


def sync_labels(configured: dict[str, dict], api: GitHubAPI) -> None:
    remote_labels = {label["name"]: label for label in api.list_labels()}
    matched_remote_names = set()
    labels_to_update = []
    labels_to_create = []

    for section_name, label in configured.items():
        remote_name = section_name
        remote_label = remote_labels.get(remote_name)
        if remote_label is None and label["name"] in remote_labels:
            remote_name = label["name"]
            remote_label = remote_labels[remote_name]

        if remote_label is None:
            if section_name != label["name"]:
                raise ValueError(
                    f'No remote label "{section_name}" exists and its section '
                    f'name does not match the configured name "{label["name"]}"'
                )
            labels_to_create.append(label)
            continue

        matched_remote_names.add(remote_name)
        if any(remote_label.get(field) != label[field] for field in LABEL_FIELDS):
            labels_to_update.append((remote_name, label))

    for remote_name in remote_labels.keys() - matched_remote_names:
        api.delete_label(remote_name)
    for remote_name, label in labels_to_update:
        api.update_label(remote_name, label)
    for label in labels_to_create:
        api.create_label(label)


def main() -> None:
    repository = os.environ["GITHUB_REPOSITORY"]
    token = os.environ["GITHUB_TOKEN"]
    labels = load_labels(Path(".github/labels.toml"))
    sync_labels(labels, GitHubAPI(repository, token))


if __name__ == "__main__":
    main()
