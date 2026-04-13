class GitHubAuthError(Exception):
    """Base exception for all GitHub authentication errors."""
    pass


class InvalidTokenError(GitHubAuthError):
    """Raised when a GitHub token is invalid, expired, or lacks the required scopes."""
    pass


class EmailMismatchError(GitHubAuthError):
    """Raised when the provided email does not match the GitHub account linked to the token."""
    pass


class OrgMembershipError(GitHubAuthError):
    """Raised when the user is not a member of the required GitHub organisation."""
    pass


class TeamMembershipError(GitHubAuthError):
    """Raised when the user is not a member of the required GitHub team."""
    pass


class OAuthConfigError(GitHubAuthError):
    """Raised when client_id or client_secret are missing from the config."""
    pass


class AppConfigError(GitHubAuthError):
    """Raised when app_id or app_private_key are missing from the config."""
    pass