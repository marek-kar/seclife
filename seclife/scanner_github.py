import logging
import os
import time
from datetime import datetime
from typing import Any, Dict, List, Optional

import requests

from seclife.models import GitHubMetadata, InventoryItem, SecretType

logger = logging.getLogger(__name__)

BASE_URL = "https://api.github.com"
DEFAULT_PER_PAGE = 100


class GitHubClient:
    def __init__(self, token: str, base_url: str = BASE_URL) -> None:
        self._base_url = base_url.rstrip("/")
        self._session = requests.Session()
        self._session.headers.update(
            {
                "Authorization": f"token {token}",
                "Accept": "application/vnd.github.v3+json",
            }
        )

    def _request(
        self,
        method: str,
        path: str,
        params: Optional[Dict[str, Any]] = None,
        max_retries: int = 3,
    ) -> requests.Response:
        url = f"{self._base_url}{path}"
        for attempt in range(max_retries):
            resp = self._session.request(method, url, params=params)
            if resp.status_code == 403 and "rate limit" in resp.text.lower():
                reset_at = resp.headers.get("X-RateLimit-Reset")
                if reset_at:
                    wait = max(int(reset_at) - int(time.time()), 1)
                else:
                    wait = 2**attempt
                logger.warning(
                    "Rate limited, waiting %ds (attempt %d/%d)",
                    wait,
                    attempt + 1,
                    max_retries,
                )
                time.sleep(wait)
                continue
            resp.raise_for_status()
            return resp
        resp.raise_for_status()
        return resp

    def _paginate(
        self, path: str, key: str, params: Optional[Dict[str, Any]] = None
    ) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        merged_params: Dict[str, Any] = {"per_page": DEFAULT_PER_PAGE}
        if params:
            merged_params.update(params)
        page = 1
        while True:
            merged_params["page"] = page
            resp = self._request("GET", path, params=merged_params)
            data = resp.json()
            items = data.get(key, []) if isinstance(data, dict) else data
            if not items:
                break
            results.extend(items)
            if len(items) < DEFAULT_PER_PAGE:
                break
            page += 1
        return results

    def list_org_secrets(self, org: str) -> List[Dict[str, Any]]:
        return self._paginate(f"/orgs/{org}/actions/secrets", key="secrets")

    def list_repos(self, org: str) -> List[Dict[str, Any]]:
        return self._paginate(f"/orgs/{org}/repos", key="")

    def list_repo_secrets(self, owner: str, repo: str) -> List[Dict[str, Any]]:
        return self._paginate(f"/repos/{owner}/{repo}/actions/secrets", key="secrets")

    def list_environments(self, owner: str, repo: str) -> List[Dict[str, Any]]:
        return self._paginate(f"/repos/{owner}/{repo}/environments", key="environments")

    def list_environment_secrets(
        self, owner: str, repo: str, environment: str
    ) -> List[Dict[str, Any]]:
        return self._paginate(
            f"/repos/{owner}/{repo}/environments/{environment}/secrets",
            key="secrets",
        )


def _parse_updated_at(raw: Optional[str]) -> Optional[datetime]:
    if not raw:
        return None
    try:
        return datetime.strptime(raw.replace("Z", "+00:00"), "%Y-%m-%dT%H:%M:%S%z")
    except (ValueError, TypeError):
        return None


def _build_item(
    org: str,
    secret: Dict[str, Any],
    repo: Optional[str] = None,
    environment: Optional[str] = None,
) -> InventoryItem:
    secret_name = secret.get("name", "")
    visibility = secret.get("visibility")
    selected_repos_count = secret.get("selected_repositories_count")
    updated_at = _parse_updated_at(secret.get("updated_at"))

    if environment:
        location = "github://{}/{}/environments/{}/secrets/{}".format(
            org, repo, environment, secret_name
        )
    elif repo:
        location = "github://{}/{}/secrets/{}".format(org, repo, secret_name)
    else:
        location = "github://{}/secrets/{}".format(org, secret_name)

    return InventoryItem(
        name=secret_name,
        location=location,
        secret_type=SecretType.OTHER,
        provider="github",
        last_changed_at=updated_at,
        github_metadata=GitHubMetadata(
            org=org,
            repo=repo,
            environment=environment,
            secret_name=secret_name,
            visibility=visibility,
            selected_repos_count=selected_repos_count,
            updated_at=updated_at,
        ),
    )


def scan_github(
    org: str,
    repos: Optional[List[str]] = None,
    token: Optional[str] = None,
    base_url: str = BASE_URL,
) -> List[InventoryItem]:
    resolved_token = token or os.environ.get("GITHUB_TOKEN", "")
    if not resolved_token:
        raise ValueError("GITHUB_TOKEN environment variable is not set")

    client = GitHubClient(resolved_token, base_url=base_url)
    items: List[InventoryItem] = []

    try:
        org_secrets = client.list_org_secrets(org)
        for secret in org_secrets:
            items.append(_build_item(org, secret))
    except Exception as exc:
        logger.warning("Failed to list org secrets for %s: %s", org, exc)

    if repos is None:
        try:
            all_repos = client.list_repos(org)
            repo_names = [r["name"] for r in all_repos]
        except Exception as exc:
            logger.warning("Failed to list repos for %s: %s", org, exc)
            repo_names = []
    else:
        repo_names = repos

    for repo_name in repo_names:
        try:
            repo_secrets = client.list_repo_secrets(org, repo_name)
            for secret in repo_secrets:
                items.append(_build_item(org, secret, repo=repo_name))
        except Exception as exc:
            logger.warning(
                "Failed to list repo secrets for %s/%s: %s", org, repo_name, exc
            )

        try:
            environments = client.list_environments(org, repo_name)
            for env in environments:
                env_name = env.get("name", "")
                try:
                    env_secrets = client.list_environment_secrets(
                        org, repo_name, env_name
                    )
                    for secret in env_secrets:
                        items.append(
                            _build_item(
                                org, secret, repo=repo_name, environment=env_name
                            )
                        )
                except Exception as exc:
                    logger.warning(
                        "Failed to list env secrets for %s/%s/%s: %s",
                        org,
                        repo_name,
                        env_name,
                        exc,
                    )
        except Exception as exc:
            logger.warning(
                "Failed to list environments for %s/%s: %s", org, repo_name, exc
            )

    return items
