# GitHub Auth

A simple Python library for authenticating with GitHub. Supports three flows: **PAT**, **OAuth 2.0**, and **GitHub App**.

## Installation

```bash
pip install httpx pydantic[README.md](README.md)

# Only needed for GitHub App authentication
pip install "pyjwt[crypto]"
```

## Usage

### PAT Login

Authenticate with an email and a [Personal Access Token](https://github.com/settings/tokens).
Required scopes: `read:user`, `user:email`.

```python
from src.github_auth.auth.auth import GitHubAuth

auth = GitHubAuth()
result = auth.login_with_pat("user@example.com", "ghp_xxx")
print(result.user.login)
print(result.user.email)
```

### Verify a Token

Check if a token is valid and retrieve the associated user (no email check).

```python
user = auth.verify_token("ghp_xxx")
print(user.login)
```

### OAuth 2.0

```python
auth = GitHubAuth.for_oauth(
    client_id="your_client_id",
    client_secret="your_client_secret",
    callback_url="https://yourapp.com/auth/callback",
)

# Step 1 — redirect the user
url, state = auth.get_oauth_url()
session["oauth_state"] = state
# redirect to url ...

# Step 2 — handle the callback
result = auth.exchange_oauth_code(code=request.args["code"], state=session["oauth_state"])
print(result.user.login)
```

### GitHub App

```python
auth = GitHubAuth.for_app(
    app_id="123456",
    app_private_key=open("private-key.pem").read(),
)

installations = auth.get_app_installations()
token_data = auth.get_installation_token(installations[0]["id"])
# token_data["token"] expires in 1 hour
```

## Access Restrictions

Restrict login to members of a specific organisation or team:

```python
auth = GitHubAuth.for_oauth(
    client_id="...",
    client_secret="...",
    required_org="my-org",           # org members only
    required_team="my-org/backend",  # team members only
)
```

Works the same way for PAT login.

## Exceptions

All exceptions inherit from `GitHubAuthError`.

| Exception | Raised when |
|---|---|
| `InvalidTokenError` | Token is invalid, expired, or lacks required scopes |
| `EmailMismatchError` | Provided email does not match the GitHub account |
| `OrgMembershipError` | User is not a member of the required organisation |
| `TeamMembershipError` | User is not a member of the required team |
| `OAuthConfigError` | `client_id` or `client_secret` are missing |
| `AppConfigError` | `app_id` or `app_private_key` are missing |

```python
from src.github_auth.exceptions import GitHubAuthError, InvalidTokenError

try:
    result = auth.login_with_pat(email, token)
except InvalidTokenError:
    print("Bad token")
except GitHubAuthError as e:
    print(f"Auth failed: {e}")
```
