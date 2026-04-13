"""
Handles the GitHub OAuth 2.0 authorisation-code flow.
"""

import secrets
import time
from typing import Optional
from urllib.parse import urlencode

import httpx

from src.github_auth.data_models.models import GitHubConfig
from src.github_auth.exceptions import OAuthConfigError, InvalidTokenError


class OAuthHandler:
    """
    Manages the OAuth 2.0 redirect flow:
        1. Build the authorisation URL (with CSRF state).
        2. Validate the state on callback.
        3. Exchange the one-time code for an access token.
    """

    def __init__(self, config: GitHubConfig) -> None:
        self._config = config
        self._pending_states: dict[str, str] = {}  # state → issued timestamp

    def build_authorize_url(self, state: Optional[str] = None) -> tuple[str, str]:
        """
        Generate the GitHub OAuth authorisation URL.

        Returns:
            (url, state) — redirect the user to url and store state in the session.

        Raises:
            OAuthConfigError: client_id is not configured.
        """
        if not self._config.client_id:
            raise OAuthConfigError(
                "client_id is not set. Create an OAuth App at "
                "github.com → Settings → Developer settings → OAuth Apps."
            )
        if state is None:
            state = secrets.token_urlsafe(32)

        self._pending_states[state] = str(time.time())

        params = {
            "client_id": self._config.client_id,
            "redirect_uri": self._config.callback_url,
            "scope": " ".join(self._config.scopes),
            "state": state,
        }
        url = f"{self._config.base_url}/login/oauth/authorize?{urlencode(params)}"
        return url, state

    def consume_state(self, state: str) -> None:
        """
        Validate and consume the CSRF state from the OAuth callback.

        Raises:
            InvalidTokenError: state is unknown or has already been consumed.
        """
        if state not in self._pending_states:
            raise InvalidTokenError(
                "OAuth state is invalid or has already been used. "
                "This may indicate a CSRF attempt or an expired session."
            )
        del self._pending_states[state]

    def exchange_code(self, client: httpx.Client, code: str) -> str:
        """
        Exchange the authorisation code for a GitHub access token.

        Returns:
            The GitHub access token string.

        Raises:
            OAuthConfigError:  client_id or client_secret are missing.
            InvalidTokenError: GitHub returned an error (bad/expired code).
        """
        if not self._config.client_id or not self._config.client_secret:
            raise OAuthConfigError(
                "client_id and client_secret are required for OAuth 2.0."
            )
        resp = client.post(
            f"{self._config.base_url}/login/oauth/access_token",
            json={
                "client_id": self._config.client_id,
                "client_secret": self._config.client_secret,
                "code": code,
                "redirect_uri": self._config.callback_url,
            },
            headers={"Accept": "application/json"},
        )
        data = resp.json()
        if "error" in data:
            raise InvalidTokenError(
                f"OAuth error: {data.get('error_description', data['error'])}"
            )
        return data["access_token"]
