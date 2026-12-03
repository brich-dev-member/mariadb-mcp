import hashlib
import logging
import os
import time
from typing import Dict, Optional, Tuple

from fastmcp.server.auth.auth import AccessToken
from fastmcp.server.auth.oauth_proxy import OAuthProxy
from fastmcp.server.auth.providers.google import GoogleTokenVerifier
from fastmcp.server.dependencies import get_access_token

logger = logging.getLogger(__name__)

GOOGLE_SCOPES = ["openid", "https://www.googleapis.com/auth/userinfo.email"]


class DomainGoogleTokenVerifier(GoogleTokenVerifier):
    """verify_token runs on every MCP request and calls Google twice; the cache bounds that to once per token per TTL."""

    def __init__(self, *, allowed_domain: str, cache_ttl_seconds: int = 300, **kwargs):
        super().__init__(**kwargs)
        self.allowed_domain = allowed_domain
        self.cache_ttl_seconds = cache_ttl_seconds
        self._cache: Dict[str, Tuple[float, AccessToken]] = {}

    async def verify_token(self, token: str) -> Optional[AccessToken]:
        key = hashlib.sha256(token.encode()).hexdigest()
        now = time.time()
        cached = self._cache.get(key)
        if cached and cached[0] > now:
            return cached[1]

        access_token = await super().verify_token(token)
        if access_token is None:
            return None

        user = access_token.claims.get("google_user_data") or {}
        if user.get("hd") != self.allowed_domain or not user.get("verified_email"):
            logger.warning(f"AUTH REJECTED: email={user.get('email')} hd={user.get('hd')}")
            return None

        expires_at = min(access_token.expires_at or now + self.cache_ttl_seconds, now + self.cache_ttl_seconds)
        self._cache = {k: v for k, v in self._cache.items() if v[0] > now}
        self._cache[key] = (expires_at, access_token)
        return access_token


def build_google_auth() -> Optional[OAuthProxy]:
    client_id = os.getenv("MCP_GOOGLE_CLIENT_ID")
    if not client_id:
        logger.warning("MCP_GOOGLE_CLIENT_ID not set: Google login disabled, every caller is anonymous.")
        return None

    client_secret = os.getenv("MCP_GOOGLE_CLIENT_SECRET")
    base_url = os.getenv("MCP_BASE_URL")
    allowed_domain = os.getenv("MCP_ALLOWED_DOMAIN")
    missing = [n for n, v in [("MCP_GOOGLE_CLIENT_SECRET", client_secret), ("MCP_BASE_URL", base_url),
                              ("MCP_ALLOWED_DOMAIN", allowed_domain)] if not v]
    if missing:
        raise ValueError(f"Google login requires {', '.join(missing)}.")

    logger.info(f"Google login enabled: base_url={base_url}, domain={allowed_domain}")
    return OAuthProxy(
        upstream_authorization_endpoint="https://accounts.google.com/o/oauth2/v2/auth",
        upstream_token_endpoint="https://oauth2.googleapis.com/token",
        upstream_client_id=client_id,
        upstream_client_secret=client_secret,
        token_verifier=DomainGoogleTokenVerifier(allowed_domain=allowed_domain, required_scopes=GOOGLE_SCOPES),
        base_url=base_url,
        issuer_url=base_url,
    )


def current_caller() -> str:
    access_token = get_access_token()
    if access_token is None:
        return "anonymous"
    return access_token.claims.get("email") or access_token.claims.get("sub") or "unknown"
