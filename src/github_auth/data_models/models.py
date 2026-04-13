from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class AuthMethod(str, Enum):
    OAUTH = "oauth2"
    PAT = "pat"
    APP = "github_app"


class GitHubConfig(BaseModel):
    """
    Configuration for GitHub.com authentication.
    Example:
        config = GitHubConfig.default()
        config = GitHubConfig.with_oauth(client_id="...", client_secret="...")
        config = GitHubConfig.with_app(app_id="...", app_private_key="...")
    """

    base_url: str = "https://github.com"
    api_url: str = "https://api.github.com"

    # OAuth 2.0
    client_id: Optional[str] = None
    client_secret: Optional[str] = None
    callback_url: str = "http://localhost:8000/auth/callback"
    scopes: list[str] = Field(default_factory=lambda: ["read:user", "user:email"])

    # GitHub App
    app_id: Optional[str] = None
    app_private_key: Optional[str] = None  # PEM string

    # Optional access restrictions
    required_org: Optional[str] = None
    required_team: Optional[str] = None  # format: "org/team-slug"

    model_config = {"frozen": True}

    @classmethod
    def default(cls) -> "GitHubConfig":
        """
        Minimal config for PAT login only — no OAuth or App credentials needed.

        Example:
            config = GitHubConfig.default()
            auth = GitHubAuth(config)
            result = auth.login_with_pat(email, pat_token)
        """
        return cls()

    @classmethod
    def with_oauth(
        cls,
        client_id: str,
        client_secret: str,
        callback_url: str = "http://localhost:8000/auth/callback",
        scopes: Optional[list[str]] = None,
        required_org: Optional[str] = None,
        required_team: Optional[str] = None,
    ) -> "GitHubConfig":
        """
        Config for the OAuth 2.0 redirect flow.

        Args:
            client_id:     OAuth App client ID from GitHub Developer Settings.
            client_secret: OAuth App client secret.
            callback_url:  Must match the Authorization callback URL set in your OAuth App.
            scopes:        GitHub permission scopes to request.
                           Defaults to ["read:user", "user:email"].
            required_org:  If set, only members of this GitHub organisation are allowed.
            required_team: If set, only members of this team are allowed
                           (format: "org/team-slug").

        Example:
            config = GitHubConfig.with_oauth(
                client_id="Ov23liXXXXXX",
                client_secret="abc123...",
                callback_url="https://myapp.com/auth/callback",
            )
        """
        return cls(
            client_id=client_id,
            client_secret=client_secret,
            callback_url=callback_url,
            scopes=scopes or ["read:user", "user:email"],
            required_org=required_org,
            required_team=required_team,
        )

    @classmethod
    def with_app(
        cls,
        app_id: str,
        app_private_key: str,
        required_org: Optional[str] = None,
        required_team: Optional[str] = None,
    ) -> "GitHubConfig":
        """
        Config for GitHub App (server-to-server) authentication.

        Args:
            app_id:          GitHub App ID (found in App settings).
            app_private_key: PEM private key generated in the App settings.
            required_org:    If set, only members of this organisation are allowed.
            required_team:   If set, only members of this team are allowed
                             (format: "org/team-slug").

        Example:
            config = GitHubConfig.with_app(
                app_id="123456",
                app_private_key=open("private-key.pem").read(),
            )
        """
        return cls(
            app_id=app_id,
            app_private_key=app_private_key,
            required_org=required_org,
            required_team=required_team,
        )


class GitHubUser(BaseModel):
    """
    Authenticated GitHub user

    Attributes:
        login:        GitHub username (e.g. "marius-ciurea").
        email:        Primary verified email address. May be None if not accessible.
        name:         Display name set on the GitHub profile.
        avatar_url:   URL of the user's profile picture.
        company:      Company field from the GitHub profile.
        auth_method:  The authentication method used (PAT, OAuth, or GitHub App).
        github_token: The original GitHub token used for this session.
        raw:          Full raw response from the GitHub API /user endpoint.
    """

    login: str
    email: Optional[str] = None
    name: Optional[str] = None
    avatar_url: Optional[str] = None
    company: Optional[str] = None
    auth_method: AuthMethod
    github_token: str
    raw: dict = Field(default_factory=dict, exclude=True)


class AuthResult(BaseModel):
    """
    Result returned after a successful authentication attempt.

    Attributes:
        user:    The authenticated GitHub user.
        success: Always True when returned — failed attempts raise exceptions instead.

    Example:
        result = auth.login_with_pat(email, pat_token)
        if result:
            print(result.user.login)
    """

    user: GitHubUser
    success: bool = True

    def __bool__(self) -> bool:
        return self.success