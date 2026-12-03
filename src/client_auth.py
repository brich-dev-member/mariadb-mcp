import hmac
import logging
from typing import Dict, Optional
from urllib.parse import parse_qs

logger = logging.getLogger(__name__)


class ClientAuthMiddleware:
    """Pure ASGI: BaseHTTPMiddleware buffers responses and would break the SSE stream."""

    def __init__(self, app, tokens: Dict[str, str], required: bool):
        self.app = app
        self.tokens = tokens
        self.required = required

    def _resolve(self, auth_header: str) -> Optional[str]:
        scheme, _, token = auth_header.partition(" ")
        if scheme.lower() != "bearer" or not token:
            return None
        for name, expected in self.tokens.items():
            if hmac.compare_digest(token.encode(), expected.encode()):
                return name
        return None

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        auth_header = headers.get("authorization", "")
        client = self._resolve(auth_header)
        if client is None and self.required:
            logger.warning(f"CLIENT REJECTED: path={scope.get('path')}")
            await send({"type": "http.response.start", "status": 401,
                        "headers": [(b"content-type", b"text/plain; charset=utf-8")]})
            await send({"type": "http.response.body", "body": b"Unauthorized"})
            return

        session_id = parse_qs(scope.get("query_string", b"").decode()).get("session_id", [""])[0]
        logger.info(f"CLIENT: name={client or ('invalid-token' if auth_header else 'anonymous')} method={scope.get('method')} path={scope.get('path')} session_id={session_id}")
        return await self.app(scope, receive, send)
