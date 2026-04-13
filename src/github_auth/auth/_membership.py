"""
Validates that an authenticated user is a member of a required org or team.
"""

import httpx

from src.github_auth.data_models.models import GitHubConfig
from src.github_auth.exceptions import OrgMembershipError, TeamMembershipError
from src.github_auth.auth._http_client import GitHubApiClient


class MembershipChecker:
    """
    Checks GitHub organisation and team membership.

    Both checks are no-ops when the corresponding restriction is not configured.
    """

    def __init__(self, config: GitHubConfig, api_client: GitHubApiClient) -> None:
        self._config = config
        self._api = api_client

    def check_org(self, client: httpx.Client, token: str, username: str) -> None:
        """Raise OrgMembershipError if the user is not a member of the required org."""
        if not self._config.required_org:
            return
        resp = client.get(
            f"{self._config.api_url}/orgs/{self._config.required_org}/members/{username}",
            headers=self._api.auth_headers(token),
        )
        if resp.status_code != 204:
            raise OrgMembershipError(
                f"User '{username}' is not a member of organisation "
                f"'{self._config.required_org}'."
            )

    def check_team(self, client: httpx.Client, token: str, username: str) -> None:
        """Raise TeamMembershipError if the user is not a member of the required team."""
        if not self._config.required_team:
            return
        org, team = self._config.required_team.split("/", 1)
        resp = client.get(
            f"{self._config.api_url}/orgs/{org}/teams/{team}/memberships/{username}",
            headers=self._api.auth_headers(token),
        )
        if not resp.is_success:
            raise TeamMembershipError(
                f"User '{username}' is not a member of team '{self._config.required_team}'."
            )
