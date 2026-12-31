"""
Hardened Local Development HTTP Server for ACL Generator.
- Loopback-only (127.0.0.1) with strict Host header validation (anti-DNS-rebinding).
- Strict origin-form URL check (blocks absolute-form / single-letter URI schemes like 'a://server.py' on Windows).
- Explicit path allowlist: serves ONLY /, /index.html, and static frontend assets under /src/.
- Streams the resolved allowlisted file directly (eliminates SimpleHTTPRequestHandler parser-differential bypasses).
- Blocks .git/, .env, server.py, test runners, hidden dot-segments, symlinks outside root, directory listings,
  and non-GET/HEAD HTTP methods (405).
- Enforces security headers (CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Cache-Control)
  and explicit text/javascript MIME type for ES Modules on Windows.
"""

import http.server
import os
import posixpath
import urllib.parse

PORT = int(os.environ.get("PORT", "8000"))
HOST = "127.0.0.1"
DIRECTORY = os.path.realpath(os.path.dirname(os.path.abspath(__file__)))

ALLOWED_SRC_EXTENSIONS = frozenset({
    ".js", ".mjs", ".css", ".svg", ".png", ".jpg", ".jpeg", ".webp", ".woff2", ".woff"
})

MIME_MAP = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".mjs": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".woff2": "font/woff2",
    ".woff": "font/woff",
}

SECURITY_HEADERS = (
    (
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; "
        "base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
    ),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Cache-Control", "no-store"),
)


def is_allowed_host(host_header, port):
    if not host_header:
        return False
    host_val = host_header.strip().lower()
    allowed = {
        "127.0.0.1",
        f"127.0.0.1:{port}",
        "localhost",
        f"localhost:{port}",
        "[::1]",
        f"[::1]:{port}",
    }
    return host_val in allowed


def resolve_allowed_path(raw_url_path, root_dir=DIRECTORY):
    """
    Returns absolute real filesystem path if raw_url_path is a strict origin-form URL
    pointing to an explicitly allowlisted resource, otherwise returns None (fail-closed).
    """
    if not isinstance(raw_url_path, str):
        return None

    # Strict RFC 9110 origin-form requirement: MUST start with single '/' and never '//' or a URI scheme (e.g. 'a://server.py')
    if not raw_url_path.startswith("/") or raw_url_path.startswith("//"):
        return None

    parsed = urllib.parse.urlsplit(raw_url_path)
    if parsed.scheme or parsed.netloc:
        return None

    # Reject raw encoded/unencoded backslashes, null bytes, or control characters
    if "\\" in parsed.path or "\x00" in parsed.path:
        return None
    unquoted = urllib.parse.unquote(parsed.path)
    if "\\" in unquoted or "\x00" in unquoted or any(ord(ch) < 0x20 for ch in unquoted):
        return None

    raw_segments = [seg for seg in unquoted.split("/") if seg != ""]
    for seg in raw_segments:
        if seg in (".", "..") or seg.startswith(".") or ":" in seg:
            return None

    normalized = posixpath.normpath("/" + "/".join(raw_segments))
    root_real = os.path.realpath(root_dir)
    if normalized == "/" or normalized == "/index.html":
        index_raw = os.path.join(root_dir, "index.html")
        if os.path.islink(index_raw):
            return None
        candidate = os.path.realpath(index_raw)
        expected_index = os.path.realpath(os.path.join(root_real, "index.html"))
        if candidate != expected_index or not os.path.isfile(candidate):
            return None
        return candidate
    elif normalized.startswith("/src/"):
        _, req_ext = posixpath.splitext(normalized)
        if req_ext.lower() not in ALLOWED_SRC_EXTENSIONS:
            return None
        rel_target = normalized.lstrip("/")
        src_real = os.path.realpath(os.path.join(root_real, "src"))
        candidate = os.path.realpath(os.path.join(root_dir, *rel_target.split("/")))
        try:
            if os.path.commonpath([src_real, candidate]) != src_real or candidate == src_real:
                return None
        except ValueError:
            return None
        _, resolved_ext = os.path.splitext(candidate)
        if resolved_ext.lower() not in ALLOWED_SRC_EXTENSIONS:
            return None
        if not os.path.isfile(candidate):
            return None
        return candidate
    else:
        return None


class HardenedHandler(http.server.BaseHTTPRequestHandler):
    server_version = "ACL-Generator-Local"
    sys_version = ""

    def version_string(self):
        return self.server_version

    def _send_security_headers(self):
        for header, value in SECURITY_HEADERS:
            self.send_header(header, value)

    def end_headers(self):
        self._send_security_headers()
        super().end_headers()

    def _validate_and_resolve(self):
        bound_port = self.server.server_address[1]
        if not is_allowed_host(self.headers.get("Host"), bound_port):
            self.send_error(403, "Forbidden: Invalid Host header")
            return None

        resolved = resolve_allowed_path(self.path, DIRECTORY)
        if resolved is None:
            self.send_error(403, "Forbidden: Resource not allowlisted")
            return None
        return resolved

    def _serve_resolved(self, head_only=False):
        resolved = self._validate_and_resolve()
        if resolved is None:
            return
        try:
            with open(resolved, "rb") as f:
                data = f.read()
        except OSError:
            self.send_error(404, "Not Found")
            return

        _, ext = os.path.splitext(resolved)
        ctype = MIME_MAP.get(ext.lower(), "application/octet-stream")
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if not head_only:
            self.wfile.write(data)

    def do_GET(self):
        self._serve_resolved(head_only=False)

    def do_HEAD(self):
        self._serve_resolved(head_only=True)

    def do_POST(self):
        self.send_error(405, "Method Not Allowed")

    def do_PUT(self):
        self.send_error(405, "Method Not Allowed")

    def do_DELETE(self):
        self.send_error(405, "Method Not Allowed")

    def do_PATCH(self):
        self.send_error(405, "Method Not Allowed")

    def do_OPTIONS(self):
        self.send_error(405, "Method Not Allowed")


class ReusableThreadingHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def create_server(host=HOST, port=PORT):
    return ReusableThreadingHTTPServer((host, port), HardenedHandler)


if __name__ == "__main__":
    with create_server(HOST, PORT) as httpd:
        actual_port = httpd.server_address[1]
        print(f"[SYS-INIT] ACL Generator local dev server active at http://{HOST}:{actual_port}")
        print("[SYS-SEC] Loopback-only allowlisted server (do not expose publicly). Press Ctrl+C to stop.")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\n[SYS-SHUTDOWN] Server stopped.")
