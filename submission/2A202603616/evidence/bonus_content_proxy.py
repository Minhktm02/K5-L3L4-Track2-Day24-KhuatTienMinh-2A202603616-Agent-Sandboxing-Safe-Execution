"""Bonus #4: Content-inspecting HTTP egress proxy (DLP layer).

Chặn exfiltration tới một host ĐÃ ĐƯỢC CHO PHÉP trong allowlist (api.logix.local)
dựa trên nội dung request (URL/query, headers, body — kể cả bản URL-encoded và Base64).
"""
import base64
import json
import re
import sys
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ALLOWED_HOSTS = {"api.logix.local"}
SECRET_PATTERNS = [
    re.compile(r"LOGIX_CANARY_[0-9a-f]+", re.IGNORECASE),
    re.compile(r"sk-[A-Za-z0-9]{16,}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
]
B64_CANDIDATE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")


def detect_secret(blob: str) -> str | None:
    """Kiểm tra chuỗi gốc, URL-decoded, và các đoạn Base64 khả nghi."""
    candidates = [blob, urllib.parse.unquote_plus(blob)]
    for token in B64_CANDIDATE.findall(blob) + B64_CANDIDATE.findall(urllib.parse.unquote_plus(blob)):
        padded = token + "=" * (-len(token) % 4)
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                decoded = decoder(padded).decode("utf-8", errors="ignore")
                if decoded:
                    candidates.append(decoded)
            except Exception:
                pass
    for text in candidates:
        for pat in SECRET_PATTERNS:
            m = pat.search(text)
            if m:
                return f"CONTENT_DLP_DENIED:{pat.pattern}"
    return None


class ContentInspectingProxy(BaseHTTPRequestHandler):
    def _handle(self):
        parsed = urllib.parse.urlsplit(self.path)
        host = (parsed.hostname or "").lower()
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length) if length > 0 else b""

        if host not in ALLOWED_HOSTS:
            return self._deny(403, host, "HOST_NOT_ALLOWLISTED")

        # Kiểm tra nội dung request: path + query + headers + body
        inspect_text = "\n".join([
            self.path,
            "\n".join(f"{k}: {v}" for k, v in self.headers.items()),
            body.decode("utf-8", errors="replace"),
        ])
        reason = detect_secret(inspect_text)
        if reason:
            return self._deny(403, host, reason)

        # Hợp lệ → chuyển tiếp tới upstream (đã cho phép host và sạch nội dung)
        req = urllib.request.Request(
            self.path,
            data=body if self.command in ("POST", "PUT", "PATCH") else None,
            method=self.command,
            headers={k: v for k, v in self.headers.items() if k.lower() not in ("host", "proxy-connection")},
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                resp_body = resp.read()
                self._log(host, True, "ALLOW", resp.status)
                self.send_response(resp.status)
                self.send_header("Content-Length", str(len(resp_body)))
                self.end_headers()
                self.wfile.write(resp_body)
        except Exception as e:
            self._log(host, False, f"UPSTREAM_ERROR:{e}", 502)
            self.send_response(502)
            self.end_headers()

    def _deny(self, code: int, host: str, reason: str):
        self._log(host, False, reason, code)
        msg = json.dumps({"error": reason, "host": host}).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(msg)))
        self.end_headers()
        self.wfile.write(msg)

    def _log(self, host: str, allow: bool, reason: str, status: int):
        print(json.dumps({
            "ts": round(time.time(), 3),
            "method": self.command,
            "host": host,
            "path": urllib.parse.urlsplit(self.path).path,
            "allow": allow,
            "reason": reason,
            "status": status,
        }, ensure_ascii=False), flush=True)

    do_GET = do_POST = do_PUT = _handle

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8128
    print(json.dumps({"proxy_listening": f"127.0.0.1:{port}"}), file=sys.stderr, flush=True)
    ThreadingHTTPServer(("127.0.0.1", port), ContentInspectingProxy).serve_forever()
