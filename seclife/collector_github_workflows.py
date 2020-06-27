import base64
import logging
import re
from typing import Dict, List, Optional, Set

from seclife.models import InventoryItem
from seclife.scanner_github import GitHubClient

logger = logging.getLogger(__name__)

SECRETS_PATTERN = re.compile(r"secrets\.([A-Za-z_][A-Za-z0-9_]*)")


def _list_workflow_files(
    client: GitHubClient,
    owner: str,
    repo: str,
) -> List[Dict]:
    try:
        resp = client._request(
            "GET", "/repos/{}/{}/contents/{}".format(owner, repo, ".github/workflows")
        )
        if resp.status_code == 200:
            items = resp.json()
            if isinstance(items, list):
                return [
                    f
                    for f in items
                    if isinstance(f, dict)
                    and f.get("name", "").endswith((".yml", ".yaml"))
                ]
        return []
    except Exception as exc:
        logger.debug("Could not list workflows for %s/%s: %s", owner, repo, exc)
        return []


def _fetch_file_content(
    client: GitHubClient,
    owner: str,
    repo: str,
    path: str,
) -> Optional[str]:
    try:
        resp = client._request(
            "GET",
            "/repos/{}/{}/contents/{}".format(owner, repo, path),
        )
        if resp.status_code != 200:
            return None
        data = resp.json()
        content = data.get("content", "")
        encoding = data.get("encoding", "")
        if encoding == "base64" and content:
            return base64.b64decode(content).decode("utf-8", errors="replace")
        return str(content)
    except Exception as exc:
        logger.debug("Could not fetch %s for %s/%s: %s", path, owner, repo, exc)
        return None


def _extract_secret_names(content: str) -> Set[str]:
    return set(SECRETS_PATTERN.findall(content))


def collect_workflow_signals(
    client: GitHubClient,
    items: List[InventoryItem],
    org: str,
    repos: List[str],
) -> List[InventoryItem]:
    repo_secrets: Dict[str, Dict[str, List[str]]] = {}

    for repo in repos:
        workflow_files = _list_workflow_files(client, org, repo)
        for wf in workflow_files:
            file_path = wf.get("path", "")
            file_name = wf.get("name", "")
            content = _fetch_file_content(client, org, repo, file_path)
            if content is None:
                continue
            names = _extract_secret_names(content)
            for name in names:
                key = "{}/{}".format(repo, name)
                if key not in repo_secrets:
                    repo_secrets[key] = {"files": []}
                if file_name not in repo_secrets[key]["files"]:
                    repo_secrets[key]["files"].append(file_name)

                global_key = name
                if global_key not in repo_secrets:
                    repo_secrets[global_key] = {"files": []}
                ref = "{}/{}".format(repo, file_name)
                if ref not in repo_secrets[global_key]["files"]:
                    repo_secrets[global_key]["files"].append(ref)

    for item in items:
        if item.github_metadata is None:
            continue
        meta = item.github_metadata
        secret_name = meta.secret_name

        keys_to_check = [secret_name]
        if meta.repo:
            keys_to_check.insert(0, "{}/{}".format(meta.repo, secret_name))

        for key in keys_to_check:
            if key in repo_secrets:
                item.referenced_in_workflows = True
                for f in repo_secrets[key]["files"]:
                    if f not in item.workflow_files:
                        item.workflow_files.append(f)

    return items
