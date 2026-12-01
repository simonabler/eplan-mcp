"""Static bearer authentication for every HTTP request (not stdio)."""
import hmac
import re


class BearerTokenMiddleware:
    def __init__(self, app, token):
        if not re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", token):
            raise ValueError("MCP_AUTH_TOKEN must be a non-empty bearer token")
        self.app = app
        self.expected = token.encode("ascii")

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = [value for name, value in scope.get("headers", [])
                   if name.lower() == b"authorization"]
        if len(headers) == 1:
            scheme, sep, token = headers[0].partition(b" ")
            if (sep and scheme.lower() == b"bearer"
                    and hmac.compare_digest(token, self.expected)):
                await self.app(scope, receive, send)
                return
        body = b"Unauthorized"
        await send({"type": "http.response.start", "status": 401,
                    "headers": [(b"www-authenticate", b"Bearer"),
                                (b"cache-control", b"no-store"),
                                (b"content-type", b"text/plain"),
                                (b"content-length", str(len(body)).encode("ascii"))]})
        await send({"type": "http.response.body", "body": body})
