from src.github_auth.exceptions import GitHubAuthError
from src.github_auth.auth.auth import GitHubAuth

YOUR_EMAIL = "ciurea.marius1@gmail.com"
YOUR_PAT = "Your private access token"

auth = GitHubAuth()

print("\n── Test 1: PAT login ──")
try:
    result = auth.login_with_pat(YOUR_EMAIL, YOUR_PAT)
    print(f"     login      : {result.user.login}")
    print(f"     email      : {result.user.email}")
    print(f"     name       : {result.user.name}")
    print(f"     auth method: {result.user.auth_method}")
except GitHubAuthError as e:
    print(f"{e}")

print("\n── Test 2: verify_token ──")
try:
    user = auth.verify_token(YOUR_PAT)
    print(f"Token valid — {user.login} ({user.email})")
except GitHubAuthError as e:
    print(e)

print("\n── Test 3: OAuth URL generation ──")
try:
    oauth_auth = GitHubAuth.for_oauth(
        client_id="client id",
        client_secret="client_secret",
    )
    url, state = oauth_auth.get_oauth_url()
    print(f"URL generated correctly")
    print(f"     {url[:80]}...")
except GitHubAuthError as e:
    print(f"e")
