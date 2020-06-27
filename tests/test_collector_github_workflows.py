import base64
import os

import pytest
import responses

from seclife.collector_github_workflows import (
    _extract_secret_names,
    collect_workflow_signals,
)
from seclife.models import GitHubMetadata, InventoryItem
from seclife.scanner_github import GitHubClient

BASE = "https://api.github.com"


@pytest.fixture
def gh_token():
    os.environ["GITHUB_TOKEN"] = "ghp_test_token_123"
    yield "ghp_test_token_123"
    os.environ.pop("GITHUB_TOKEN", None)


def _make_gh_item(org, secret_name, repo=None):
    if repo:
        location = "github://{}/{}/secrets/{}".format(org, repo, secret_name)
    else:
        location = "github://{}/secrets/{}".format(org, secret_name)
    return InventoryItem(
        name=secret_name,
        location=location,
        provider="github",
        github_metadata=GitHubMetadata(
            org=org,
            repo=repo,
            secret_name=secret_name,
        ),
    )


def _encode_content(text):
    return base64.b64encode(text.encode()).decode()


WORKFLOW_CONTENT = """
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v2
      - name: Deploy
        env:
          API_KEY: ${{ secrets.API_KEY }}
          DB_PASS: ${{ secrets.DB_PASS }}
        run: echo "deploying"
"""

WORKFLOW_NO_SECRETS = """
name: Lint
on: push
jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v2
      - run: echo "linting"
"""


class TestExtractSecretNames:
    def test_extracts_multiple(self):
        names = _extract_secret_names(WORKFLOW_CONTENT)
        assert "API_KEY" in names
        assert "DB_PASS" in names

    def test_no_secrets(self):
        names = _extract_secret_names(WORKFLOW_NO_SECRETS)
        assert names == set()

    def test_deduplicates(self):
        content = "secrets.FOO and secrets.FOO again"
        names = _extract_secret_names(content)
        assert names == {"FOO"}


class TestCollectWorkflowSignals:
    @responses.activate
    def test_marks_referenced_secrets(self, gh_token):
        responses.add(
            responses.GET,
            "{}/repos/acme/webapp/contents/.github/workflows".format(BASE),
            json=[
                {"name": "ci.yml", "path": ".github/workflows/ci.yml"},
            ],
            status=200,
        )
        responses.add(
            responses.GET,
            "{}/repos/acme/webapp/contents/.github/workflows/ci.yml".format(BASE),
            json={
                "content": _encode_content(WORKFLOW_CONTENT),
                "encoding": "base64",
            },
            status=200,
        )

        items = [
            _make_gh_item("acme", "API_KEY", repo="webapp"),
            _make_gh_item("acme", "DB_PASS", repo="webapp"),
            _make_gh_item("acme", "UNUSED_SECRET", repo="webapp"),
        ]

        client = GitHubClient(gh_token)
        result = collect_workflow_signals(client, items, "acme", ["webapp"])

        api_key = next(i for i in result if i.name == "API_KEY")
        assert api_key.referenced_in_workflows is True
        assert "ci.yml" in api_key.workflow_files

        db_pass = next(i for i in result if i.name == "DB_PASS")
        assert db_pass.referenced_in_workflows is True

        unused = next(i for i in result if i.name == "UNUSED_SECRET")
        assert unused.referenced_in_workflows is False
        assert unused.workflow_files == []

    @responses.activate
    def test_org_secret_matched_across_repos(self, gh_token):
        responses.add(
            responses.GET,
            "{}/repos/acme/webapp/contents/.github/workflows".format(BASE),
            json=[
                {"name": "deploy.yml", "path": ".github/workflows/deploy.yml"},
            ],
            status=200,
        )
        responses.add(
            responses.GET,
            "{}/repos/acme/webapp/contents/.github/workflows/deploy.yml".format(BASE),
            json={
                "content": _encode_content("env:\n  KEY: ${{ secrets.ORG_TOKEN }}\n"),
                "encoding": "base64",
            },
            status=200,
        )

        item = _make_gh_item("acme", "ORG_TOKEN", repo=None)
        client = GitHubClient(gh_token)
        result = collect_workflow_signals(client, [item], "acme", ["webapp"])

        assert result[0].referenced_in_workflows is True
        assert len(result[0].workflow_files) >= 1

    @responses.activate
    def test_no_workflows_directory(self, gh_token):
        responses.add(
            responses.GET,
            "{}/repos/acme/empty-repo/contents/.github/workflows".format(BASE),
            json={"message": "Not Found"},
            status=404,
        )

        item = _make_gh_item("acme", "SOME_SECRET", repo="empty-repo")
        client = GitHubClient(gh_token)
        result = collect_workflow_signals(client, [item], "acme", ["empty-repo"])

        assert result[0].referenced_in_workflows is False

    @responses.activate
    def test_multiple_workflow_files(self, gh_token):
        responses.add(
            responses.GET,
            "{}/repos/acme/app/contents/.github/workflows".format(BASE),
            json=[
                {"name": "ci.yml", "path": ".github/workflows/ci.yml"},
                {"name": "cd.yml", "path": ".github/workflows/cd.yml"},
            ],
            status=200,
        )
        responses.add(
            responses.GET,
            "{}/repos/acme/app/contents/.github/workflows/ci.yml".format(BASE),
            json={
                "content": _encode_content("secrets.DEPLOY_KEY"),
                "encoding": "base64",
            },
            status=200,
        )
        responses.add(
            responses.GET,
            "{}/repos/acme/app/contents/.github/workflows/cd.yml".format(BASE),
            json={
                "content": _encode_content("secrets.DEPLOY_KEY"),
                "encoding": "base64",
            },
            status=200,
        )

        item = _make_gh_item("acme", "DEPLOY_KEY", repo="app")
        client = GitHubClient(gh_token)
        result = collect_workflow_signals(client, [item], "acme", ["app"])

        assert result[0].referenced_in_workflows is True
        assert "ci.yml" in result[0].workflow_files
        assert "cd.yml" in result[0].workflow_files

    @responses.activate
    def test_empty_items(self, gh_token):
        client = GitHubClient(gh_token)
        result = collect_workflow_signals(client, [], "acme", ["webapp"])
        assert result == []
