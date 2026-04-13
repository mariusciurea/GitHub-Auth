"""
GitHub App (server-to-server) authentication: JWT generation and installation tokens.
"""

import time

import httpx

try:
    import jwt as pyjwt
    HAS_JWT = True
except ImportError:
    HAS_JWT = False

from src.github_auth.data_models.models import GitHubConfig
from src.github_auth.exceptions import AppConfigError
from src.github_auth.auth._http_client import GitHubApiClient


class AppAuthHandler:
    """
    Handles GitHub App authentication:
        - Generate a signed JWT to authenticate as the App.
        - List App installations.
        - Obtain short-lived installation access tokens.
    """

    def __init__(self, config: GitHubConfig, api_client: GitHubApiClient) -> None:
        self._config = config
        self._api = api_client

    def generate_jwt(self) -> str:
        """
        Create a signed RS256 JWT for authenticating as the GitHub App.

        Raises:
            AppConfigError: pyjwt is not installed, or app_id / app_private_key are missing.
        """
        if not HAS_JWT:
            raise AppConfigError(
                "pyjwt[crypto] is required for GitHub App authentication. "
                "Install it with: pip install 'pyjwt[crypto]'"
            )
        if not self._config.app_id or not self._config.app_private_key:
            raise AppConfigError(
                "app_id and app_private_key are required for GitHub App authentication."
            )
        now = int(time.time())
        payload = {
            "iat": now - 60,    # 60 s back-slack for clock skew
            "exp": now + 600,   # GitHub maximum: 10 minutes
            "iss": self._config.app_id,
        }
        private_key = self._config.app_private_key.replace("\\n", "\n")
        return pyjwt.encode(payload, private_key, algorithm="RS256")

    def list_installations(self) -> list[dict]:
        """
        Return all installations of the GitHub App.

        Raises:
            AppConfigError: app credentials are not configured.
        """
        app_jwt = self.generate_jwt()
        with httpx.Client() as client:
            resp = client.get(
                f"{self._config.api_url}/app/installations",
                headers=self._api.app_headers(app_jwt),
            )
            self._api.raise_for_status(resp, "List app installations")
            return resp.json()

    def get_installation_token(self, installation_id: int) -> dict:
        """
        Obtain a short-lived access token for a specific App installation.

        Returns:
            Dict with keys: token, expires_at, permissions, repository_selection.

        Raises:
            AppConfigError:    app credentials are not configured.
            InvalidTokenError: installation not found or JWT is invalid.
        """
        app_jwt = self.generate_jwt()
        with httpx.Client() as client:
            resp = client.post(
                f"{self._config.api_url}/app/installations/{installation_id}/access_tokens",
                headers=self._api.app_headers(app_jwt),
            )
            self._api.raise_for_status(resp, "Get installation token")
            return resp.json()
