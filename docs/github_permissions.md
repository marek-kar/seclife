# GitHub Token Permissions for seclife

seclife uses the GitHub REST API to inventory Actions secrets. It never reads
secret values (the API does not expose them).

## Classic Personal Access Token (PAT)

| Scope | Required | Purpose |
|-------|----------|---------|
| `repo` | Yes (for private repos) | List repo secrets, environments, and environment secrets |
| `admin:org` → `read:org` | Yes (for org secrets) | List organization-level Actions secrets |

If you only scan public repositories, the `repo` scope is not strictly required,
but environment listing may still need it.

### Creating a Classic PAT

1. Go to **Settings → Developer settings → Personal access tokens → Tokens (classic)**
2. Click **Generate new token**
3. Select scopes: `repo`, `read:org`
4. Copy the token and export it:

```bash
export GITHUB_TOKEN=ghp_...
```

## Fine-Grained Personal Access Token

Fine-grained tokens provide more precise control:

| Permission | Access Level | Purpose |
|------------|-------------|---------|
| **Actions secrets** | Read | List repo and environment secrets |
| **Environments** | Read | List environments per repository |
| **Organization secrets** | Read | List org-level secrets |
| **Metadata** | Read | Required for all API access |

### Creating a Fine-Grained PAT

1. Go to **Settings → Developer settings → Personal access tokens → Fine-grained tokens**
2. Click **Generate new token**
3. Set **Resource owner** to your organization
4. Select target repositories (or all)
5. Under **Repository permissions**, grant:
   - Actions secrets: Read
   - Environments: Read
   - Metadata: Read
6. Under **Organization permissions**, grant:
   - Organization secrets: Read
7. Copy the token and export it:

```bash
export GITHUB_TOKEN=github_pat_...
```

## GitHub App Token

For automated/CI usage, a GitHub App installation token is recommended:

| Permission | Access Level |
|------------|-------------|
| **Secrets** (repository) | Read |
| **Environments** (repository) | Read |
| **Organization secrets** (organization) | Read |

Install the app on target repositories and generate an installation access token
using the app's private key.

## API Endpoints Used

seclife calls the following GitHub REST API endpoints:

| Endpoint | Purpose |
|----------|---------|
| `GET /orgs/{org}/actions/secrets` | List org-level Actions secrets |
| `GET /orgs/{org}/repos` | Discover repositories (when `--repos` is omitted) |
| `GET /repos/{owner}/{repo}/actions/secrets` | List repo-level secrets |
| `GET /repos/{owner}/{repo}/environments` | List environments |
| `GET /repos/{owner}/{repo}/environments/{env}/secrets` | List environment secrets |
| `GET /repos/{owner}/{repo}/contents/{path}` | Fetch workflow files (with `--workflow-scan`) |

## Rate Limits

seclife handles GitHub API rate limits automatically:

- On HTTP 403 with `rate limit` in the response, seclife reads the
  `X-RateLimit-Reset` header and waits until the reset time.
- Up to 3 retries per request before failing.
- Authenticated requests have a limit of 5,000 requests/hour.

To reduce API calls on large organizations:
- Use `--repos repo1,repo2` to scope scanning to specific repositories.
- Avoid `--workflow-scan` unless needed (it fetches file contents per workflow).

## Security Notes

- **Never commit tokens to version control.** Use environment variables or a
  secret manager for CI pipelines.
- **Rotate tokens regularly.** GitHub PATs should be rotated at least every 90 days.
- **Use fine-grained tokens when possible.** They provide least-privilege access.
- seclife **never reads secret values**. The GitHub API does not expose them.
  Only metadata (name, visibility, timestamps) is collected.
