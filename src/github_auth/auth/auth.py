"""
GitHubAuth — main authentication client for GitHub.com.

Supports three authentication flows:
  1. PAT Login   — email + Personal Access Token (no redirect needed)
  2. OAuth 2.0   — browser redirect flow
  3. GitHub App  — server-to-server using a signed JWT

This class is a thin facade that delegates to specialised handlers:
  - GitHubApiClient   → HTTP requests, headers, error handling
  - MembershipChecker → org / team access restrictions
  - OAuthHandler      → OAuth 2.0 state management and code exchange
  - AppAuthHandler    → GitHub App JWT and installation tokens
"""

from typing import Optional

import httpx

from src.github_auth.data_models.models import GitHubConfig, GitHubUser, AuthResult, AuthMethod
from src.github_auth.exceptions import EmailMismatchError, InvalidTokenError
from src.github_auth.auth._http_client import GitHubApiClient
from src.github_auth.auth._membership import MembershipChecker
from src.github_auth.auth._oauth import OAuthHandler
from src.github_auth.auth._app_auth import AppAuthHandler


class GitHubAuth:
    """
    Authentication client for GitHub.com.

    Instantiate with a GitHubConfig, or use the convenience constructors
    for common scenarios.

    Examples:
        # PAT login only — no extra config needed
        auth = GitHubAuth()
        result = auth.login_with_pat("user@example.com", "ghp_xxx")

        # OAuth 2.0
        auth = GitHubAuth.for_oauth(client_id="...", client_secret="...")
        url, state = auth.get_oauth_url()

        # GitHub App
        auth = GitHubAuth.for_app(app_id="...", app_private_key="...")
        token = auth.get_installation_token(installation_id)

        # Custom config (e.g. with org restriction)
        config = GitHubConfig.with_oauth(
            client_id="...",
            client_secret="...",
            required_org="my-org",
        )
        auth = GitHubAuth(config)
    """

    def __init__(self, config: Optional[GitHubConfig] = None) -> None:
        self.config = config or GitHubConfig.default()
        self._api        = GitHubApiClient(self.config)
        self._membership = MembershipChecker(self.config, self._api)
        self._oauth      = OAuthHandler(self.config)
        self._app        = AppAuthHandler(self.config, self._api)

    @classmethod
    def for_oauth(cls, client_id: str, client_secret: str, **kwargs) -> "GitHubAuth":
        """
        Create a GitHubAuth instance pre-configured for OAuth 2.0.

        Args:
            client_id:     OAuth App client ID.
            client_secret: OAuth App client secret.
            **kwargs:      Additional GitHubConfig.with_oauth() parameters
                           (e.g. callback_url, required_org, required_team).

        Example:
            auth = GitHubAuth.for_oauth(
                client_id="Ov23liXXXXXX",
                client_secret="abc123...",
                callback_url="https://myapp.com/auth/callback",
            )
        """
        return cls(GitHubConfig.with_oauth(client_id=client_id, client_secret=client_secret, **kwargs))

    @classmethod
    def for_app(cls, app_id: str, app_private_key: str, **kwargs) -> "GitHubAuth":
        """
        Create a GitHubAuth instance pre-configured for GitHub App authentication.

        Args:
            app_id:          GitHub App ID.
            app_private_key: PEM private key string.
            **kwargs:        Additional GitHubConfig.with_app() parameters.

        Example:
            auth = GitHubAuth.for_app(
                app_id="123456",
                app_private_key=open("private-key.pem").read(),
            )
        """
        return cls(GitHubConfig.with_app(app_id=app_id, app_private_key=app_private_key, **kwargs))

    def login_with_pat(self, email: str, pat_token: str) -> AuthResult:
        """
        Authenticate using an email address and a Personal Access Token.

        Args:
            email:     The user's email address.
            pat_token: A Personal Access Token with scopes: read:user, user:email.

        Returns:
            AuthResult containing a populated GitHubUser.

        Raises:
            InvalidTokenError:   Token is invalid, expired, or lacks required scopes.
            EmailMismatchError:  Provided email does not match the GitHub account.
            OrgMembershipError:  User is not a member of the required organisation.
            TeamMembershipError: User is not a member of the required team.
        """
        with httpx.Client() as client:
            user_data = self._api.fetch_user(client, pat_token)
            self._verify_email(email, user_data)
            self._membership.check_org(client, pat_token, user_data["login"])
            self._membership.check_team(client, pat_token, user_data["login"])

        return AuthResult(user=self._api.build_user(user_data, pat_token, AuthMethod.PAT))

    def verify_token(self, github_token: str) -> GitHubUser:
        """
        Verify a GitHub token and return the associated user.

        Args:
            github_token: A GitHub PAT or OAuth access token.

        Returns:
            A GitHubUser populated from the GitHub API.

        Raises:
            InvalidTokenError: Token is invalid or expired.
        """
        with httpx.Client() as client:
            user_data = self._api.fetch_user(client, github_token)
        return self._api.build_user(user_data, github_token, AuthMethod.PAT)

    def get_oauth_url(self, state: Optional[str] = None) -> tuple[str, str]:
        """
        Generate the GitHub OAuth 2.0 authorisation URL to redirect the user to.

        Returns:
            (url, state) — redirect the user to url; store state in the session.

        Raises:
            OAuthConfigError: client_id is not set in the config.

        Example:
            url, state = auth.get_oauth_url()
            session["oauth_state"] = state
            return redirect(url)
        """
        return self._oauth.build_authorize_url(state)

    def exchange_oauth_code(self, code: str, state: str) -> AuthResult:
        """
        Exchange the authorisation code received at the OAuth callback for an access token.

        The state is validated against the value stored by get_oauth_url()
        to prevent CSRF attacks.

        Args:
            code:  The one-time code received from GitHub in the callback query string.
            state: The state value from the callback — must match the stored value.

        Returns:
            AuthResult containing a populated GitHubUser.

        Raises:
            OAuthConfigError:  client_id or client_secret are missing.
            InvalidTokenError: Code is invalid, already used, or state does not match.
        """
        self._oauth.consume_state(state)

        with httpx.Client() as client:
            github_token = self._oauth.exchange_code(client, code)
            user_data    = self._api.fetch_user(client, github_token)
            self._membership.check_org(client, github_token, user_data["login"])
            self._membership.check_team(client, github_token, user_data["login"])

        return AuthResult(user=self._api.build_user(user_data, github_token, AuthMethod.OAUTH))

    def get_app_installations(self) -> list[dict]:
        """
        List all installations of the GitHub App.

        Returns:
            A list of installation objects from the GitHub API.

        Raises:
            AppConfigError: app_id or app_private_key are not set.

        Example:
            for inst in auth.get_app_installations():
                print(inst["id"], inst["account"]["login"])
        """
        return self._app.list_installations()

    def get_installation_token(self, installation_id: int) -> dict:
        """
        Obtain a short-lived installation access token for a specific installation.

        The token expires after one hour.

        Args:
            installation_id: The installation ID (obtained from get_app_installations()).

        Returns:
            A dict with keys: token, expires_at, permissions, repository_selection.

        Raises:
            AppConfigError:    app_id or app_private_key are not set.
            InvalidTokenError: Installation not found or App JWT is invalid.

        Example:
            token_data = auth.get_installation_token(12345678)
            headers = {"Authorization": f"Bearer {token_data['token']}"}
        """
        return self._app.get_installation_token(installation_id)

    @staticmethod
    def _verify_email(email: str, user_data: dict) -> None:
        if not email:
            return
        github_email = user_data.get("email") or ""
        if not github_email or email.lower() != github_email.lower():
            raise EmailMismatchError(
                f"The email '{email}' does not match the GitHub account "
                f"linked to this token ('{github_email}')."
            )


