"""
Low-level GitHub API access: headers, error handling, user fetching, and user building.
"""

import httpx

from src.github_auth.data_models.models import GitHubConfig, GitHubUser, AuthMethod
from src.github_auth.exceptions import InvalidTokenError


class GitHubApiClient:
    """
    Handles all raw HTTP communication with the GitHub API.

    Responsibilities:
        - Build Authorization headers (token / Bearer).
        - Raise typed exceptions on non-2xx responses.
        - Fetch the authenticated user (with email fallback).
        - Map raw API data to a GitHubUser model.
    """

    def __init__(self, config: GitHubConfig) -> None:
        self._config = config

    @staticmethod
    def auth_headers(token: str) -> dict:
        return {
            "Authorization": f"token {token}",
            "Accept": "application/vnd.github.v3+json",
        }

    @staticmethod
    def app_headers(app_jwt: str) -> dict:
        return {
            "Authorization": f"Bearer {app_jwt}",
            "Accept": "application/vnd.github.v3+json",
        }

    @staticmethod
    def raise_for_status(resp: httpx.Response, context: str = "") -> None:
        """Raise InvalidTokenError"""
        if resp.status_code in (401, 403):
            raise InvalidTokenError(
                f"{context}: invalid token or insufficient permissions. "
                f"Status {resp.status_code}: {resp.text[:200]}"
            )
        if not resp.is_success:
            raise InvalidTokenError(
                f"{context}: GitHub API error. "
                f"Status {resp.status_code}: {resp.text[:200]}"
            )

    def fetch_user(self, client: httpx.Client, token: str) -> dict:
        """
        Fetch the authenticated user from /user.

        If the public email is None, falls back to /user/emails
        to find the primary verified address.
        """
        resp = client.get(
            f"{self._config.api_url}/user",
            headers=self.auth_headers(token),
        )
        self.raise_for_status(resp, "Fetch user")
        user_data = resp.json()

        if not user_data.get("email"):
            user_data["email"] = self._fetch_primary_email(client, token)

        return user_data

    def _fetch_primary_email(self, client: httpx.Client, token: str) -> str | None:
        """Return primary e-mail address"""
        resp = client.get(
            f"{self._config.api_url}/user/emails",
            headers=self.auth_headers(token),
        )
        if not resp.is_success:
            return None
        return next(
            (e["email"] for e in resp.json() if e.get("primary") and e.get("verified")),
            None,
        )

    @staticmethod
    def build_user(user_data: dict, token: str, method: AuthMethod) -> GitHubUser:
        """Build GitHubUser"""

        return GitHubUser(
            login=user_data["login"],
            email=user_data.get("email"),
            name=user_data.get("name"),
            avatar_url=user_data.get("avatar_url"),
            company=user_data.get("company"),
            auth_method=method,
            github_token=token,
            raw=user_data,
        )
