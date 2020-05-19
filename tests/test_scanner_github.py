import json
import os
import time

import pytest
import responses
from click.testing import CliRunner

from seclife.cli import main
from seclife.scanner_github import GitHubClient, _build_item, scan_github

BASE = "https://api.github.com"


@pytest.fixture
def gh_token():
    os.environ["GITHUB_TOKEN"] = "ghp_test_token_123"
    yield "ghp_test_token_123"
    os.environ.pop("GITHUB_TOKEN", None)


def _secrets_response(secrets, total_count=None):
    if total_count is None:
        total_count = len(secrets)
    return {"total_count": total_count, "secrets": secrets}


def _make_secret(name, visibility=None, updated_at=None, selected_count=None):
    s = {"name": name, "created_at": "2020-01-01T00:00:00Z"}
    if visibility:
        s["visibility"] = visibility
    if updated_at:
        s["updated_at"] = updated_at
    if selected_count is not None:
        s["selected_repositories_count"] = selected_count
    return s


class TestGitHubClientPagination:
    @responses.activate
    def test_paginate_single_page(self, gh_token):
        responses.add(
            responses.GET,
            f"{BASE}/orgs/myorg/actions/secrets",
            json=_secrets_response([_make_secret("SECRET_A")]),
            status=200,
        )

        client = GitHubClient(gh_token)
        secrets = client.list_org_secrets("myorg")

        assert len(secrets) == 1
        assert secrets[0]["name"] == "SECRET_A"

    @responses.activate
    def test_paginate_multiple_pages(self, gh_token):
        page1 = [_make_secret(f"SECRET_{i}") for i in range(100)]
        page2 = [_make_secret("SECRET_LAST")]

        responses.add(
            responses.GET,
            f"{BASE}/orgs/myorg/actions/secrets",
            json=_secrets_response(page1, total_count=101),
            status=200,
        )
        responses.add(
            responses.GET,
            f"{BASE}/orgs/myorg/actions/secrets",
            json=_secrets_response(page2, total_count=101),
            status=200,
        )

        client = GitHubClient(gh_token)
        secrets = client.list_org_secrets("myorg")

        assert len(secrets) == 101


class TestOrgSecrets:
    @responses.activate
    def test_list_org_secrets(self, gh_token):
        secrets = [
            _make_secret("ORG_SECRET_1", visibility="all"),
            _make_secret(
                "ORG_SECRET_2",
                visibility="selected",
                selected_count=3,
                updated_at="2020-06-15T10:30:00Z",
            ),
        ]
        responses.add(
            responses.GET,
            f"{BASE}/orgs/acme/actions/secrets",
            json=_secrets_response(secrets),
            status=200,
        )

        client = GitHubClient(gh_token)
        result = client.list_org_secrets("acme")

        assert len(result) == 2
        assert result[0]["name"] == "ORG_SECRET_1"
        assert result[1]["visibility"] == "selected"
        assert result[1]["selected_repositories_count"] == 3


class TestRepoSecrets:
    @responses.activate
    def test_list_repo_secrets(self, gh_token):
        secrets = [
            _make_secret("REPO_TOKEN"),
            _make_secret("DEPLOY_KEY", updated_at="2020-03-01T12:00:00Z"),
        ]
        responses.add(
            responses.GET,
            f"{BASE}/repos/acme/webapp/actions/secrets",
            json=_secrets_response(secrets),
            status=200,
        )

        client = GitHubClient(gh_token)
        result = client.list_repo_secrets("acme", "webapp")

        assert len(result) == 2
        assert result[0]["name"] == "REPO_TOKEN"


class TestEnvironmentSecrets:
    @responses.activate
    def test_list_environment_secrets(self, gh_token):
        responses.add(
            responses.GET,
            f"{BASE}/repos/acme/webapp/environments",
            json={"environments": [{"name": "production"}, {"name": "staging"}]},
            status=200,
        )
        responses.add(
            responses.GET,
            f"{BASE}/repos/acme/webapp/environments/production/secrets",
            json=_secrets_response([_make_secret("PROD_DB_PASS")]),
            status=200,
        )
        responses.add(
            responses.GET,
            f"{BASE}/repos/acme/webapp/environments/staging/secrets",
            json=_secrets_response([_make_secret("STAGING_KEY")]),
            status=200,
        )

        client = GitHubClient(gh_token)
        envs = client.list_environments("acme", "webapp")
        assert len(envs) == 2

        prod_secrets = client.list_environment_secrets("acme", "webapp", "production")
        assert len(prod_secrets) == 1
        assert prod_secrets[0]["name"] == "PROD_DB_PASS"


class TestRateLimit:
    @responses.activate
    def test_rate_limit_retry(self, gh_token, monkeypatch):
        monkeypatch.setattr(time, "sleep", lambda _: None)

        reset_time = str(int(time.time()) + 60)
        responses.add(
            responses.GET,
            f"{BASE}/orgs/acme/actions/secrets",
            json={"message": "API rate limit exceeded"},
            status=403,
            headers={"X-RateLimit-Reset": reset_time},
        )
        responses.add(
            responses.GET,
            f"{BASE}/orgs/acme/actions/secrets",
            json=_secrets_response([_make_secret("AFTER_LIMIT")]),
            status=200,
        )

        client = GitHubClient(gh_token)
        result = client.list_org_secrets("acme")

        assert len(result) == 1
        assert result[0]["name"] == "AFTER_LIMIT"
        assert len(responses.calls) == 2

    @responses.activate
    def test_rate_limit_exhausted(self, gh_token, monkeypatch):
        monkeypatch.setattr(time, "sleep", lambda _: None)

        for _ in range(4):
            responses.add(
                responses.GET,
                f"{BASE}/orgs/acme/actions/secrets",
                json={"message": "API rate limit exceeded"},
                status=403,
            )

        client = GitHubClient(gh_token)
        with pytest.raises(Exception):
            client.list_org_secrets("acme")


class TestBuildItem:
    def test_org_level(self):
        secret = _make_secret("ORG_KEY", visibility="all")
        item = _build_item("acme", secret)

        assert item.name == "ORG_KEY"
        assert item.provider == "github"
        assert item.location == "github://acme/secrets/ORG_KEY"
        assert item.github_metadata is not None
        assert item.github_metadata.org == "acme"
        assert item.github_metadata.repo is None
        assert item.github_metadata.visibility == "all"

    def test_repo_level(self):
        secret = _make_secret("REPO_KEY", updated_at="2020-06-01T00:00:00Z")
        item = _build_item("acme", secret, repo="webapp")

        assert item.location == "github://acme/webapp/secrets/REPO_KEY"
        assert item.github_metadata is not None
        assert item.github_metadata.repo == "webapp"
        assert item.github_metadata.updated_at is not None

    def test_environment_level(self):
        secret = _make_secret("ENV_KEY")
        item = _build_item("acme", secret, repo="webapp", environment="production")

        assert "environments/production" in item.location
        assert item.github_metadata is not None
        assert item.github_metadata.environment == "production"


class TestScanGitHub:
    @responses.activate
    def test_full_scan(self, gh_token):
        responses.add(
            responses.GET,
            f"{BASE}/orgs/acme/actions/secrets",
            json=_secrets_response([_make_secret("ORG_SECRET", visibility="all")]),
            status=200,
        )
        responses.add(
            responses.GET,
            f"{BASE}/orgs/acme/repos",
            json=[{"name": "webapp"}],
            status=200,
        )
        responses.add(
            responses.GET,
            f"{BASE}/repos/acme/webapp/actions/secrets",
            json=_secrets_response([_make_secret("REPO_SECRET")]),
            status=200,
        )
        responses.add(
            responses.GET,
            f"{BASE}/repos/acme/webapp/environments",
            json={"environments": [{"name": "prod"}]},
            status=200,
        )
        responses.add(
            responses.GET,
            f"{BASE}/repos/acme/webapp/environments/prod/secrets",
            json=_secrets_response([_make_secret("ENV_SECRET")]),
            status=200,
        )

        items = scan_github(org="acme")

        assert len(items) == 3
        names = {i.name for i in items}
        assert names == {"ORG_SECRET", "REPO_SECRET", "ENV_SECRET"}

    @responses.activate
    def test_scan_specific_repos(self, gh_token):
        responses.add(
            responses.GET,
            f"{BASE}/orgs/acme/actions/secrets",
            json=_secrets_response([]),
            status=200,
        )
        responses.add(
            responses.GET,
            f"{BASE}/repos/acme/api/actions/secrets",
            json=_secrets_response([_make_secret("API_KEY")]),
            status=200,
        )
        responses.add(
            responses.GET,
            f"{BASE}/repos/acme/api/environments",
            json={"environments": []},
            status=200,
        )

        items = scan_github(org="acme", repos=["api"])

        assert len(items) == 1
        assert items[0].name == "API_KEY"

    def test_missing_token(self):
        os.environ.pop("GITHUB_TOKEN", None)
        with pytest.raises(ValueError, match="GITHUB_TOKEN"):
            scan_github(org="acme")


class TestScanGitHubCli:
    @responses.activate
    def test_scan_github_stdout(self, gh_token):
        responses.add(
            responses.GET,
            f"{BASE}/orgs/acme/actions/secrets",
            json=_secrets_response([_make_secret("CLI_SECRET", visibility="private")]),
            status=200,
        )
        responses.add(
            responses.GET,
            f"{BASE}/orgs/acme/repos",
            json=[],
            status=200,
        )

        runner = CliRunner()
        result = runner.invoke(main, ["scan", "github", "--org", "acme"])

        assert result.exit_code == 0
        data = json.loads(result.output)
        assert isinstance(data, list)
        assert len(data) == 1
        assert data[0]["name"] == "CLI_SECRET"
        assert data[0]["provider"] == "github"

    @responses.activate
    def test_scan_github_to_file(self, gh_token, tmp_path):
        responses.add(
            responses.GET,
            f"{BASE}/orgs/acme/actions/secrets",
            json=_secrets_response([_make_secret("FILE_SECRET")]),
            status=200,
        )
        responses.add(
            responses.GET,
            f"{BASE}/orgs/acme/repos",
            json=[],
            status=200,
        )

        outfile = str(tmp_path / "gh_inventory.json")
        runner = CliRunner()
        result = runner.invoke(
            main, ["scan", "github", "--org", "acme", "--out", outfile]
        )

        assert result.exit_code == 0
        assert "1 item(s)" in result.output

        with open(outfile) as fh:
            data = json.load(fh)
        assert len(data) == 1
        assert data[0]["github_metadata"]["org"] == "acme"
