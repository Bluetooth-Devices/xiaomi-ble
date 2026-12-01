import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / ".github" / "scripts"))

from sync_labels import sync_labels  # noqa: E402


class FakeGitHubAPI:
    def __init__(self, labels):
        self.labels = labels
        self.calls = []

    def list_labels(self):
        return self.labels

    def create_label(self, label):
        self.calls.append(("create", label))

    def update_label(self, name, label):
        self.calls.append(("update", name, label))

    def delete_label(self, name):
        self.calls.append(("delete", name))


def test_ignores_additional_github_response_fields():
    label = {"name": "bug", "color": "d73a4a", "description": "A bug"}
    api = FakeGitHubAPI([{**label, "archived_at": None}])

    sync_labels({"bug": label}, api)

    assert api.calls == []


def test_syncs_updates_creates_and_deletes():
    api = FakeGitHubAPI(
        [
            {"name": "bug", "color": "000000", "description": "Old description"},
            {"name": "obsolete", "color": "ffffff", "description": ""},
        ]
    )
    configured = {
        "bug": {"name": "bug", "color": "d73a4a", "description": "A bug"},
        "new": {"name": "new", "color": "0366d6", "description": "New label"},
    }

    sync_labels(configured, api)

    assert api.calls == [
        ("delete", "obsolete"),
        ("update", "bug", configured["bug"]),
        ("create", configured["new"]),
    ]
