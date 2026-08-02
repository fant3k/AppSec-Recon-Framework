#!/usr/bin/env python3
"""Локальный уязвимый HTTP-сервис для демонстрации сканера.

Сервис специально содержит несколько fake findings: открытый `.env`,
доступный `.git/config`, небезопасный CORS и секретоподобную строку в JS.
Такой стенд позволяет показывать проект без сканирования чужих систем.
"""

import os
from http.server import BaseHTTPRequestHandler, HTTPServer


class DemoHandler(BaseHTTPRequestHandler):
    """Минимальный HTTP handler с намеренно небезопасными ответами."""

    server_version = "DemoVulnHTTP/0.1"

    def do_GET(self):
        """Вернуть один из заранее подготовленных demo endpoints."""
        routes = {
            "/": self.home,
            "/.env": self.env_file,
            "/.git/config": self.git_config,
            "/admin": self.admin,
            "/static/app.js": self.javascript,
        }
        handler = routes.get(self.path.rstrip("/") or "/", self.not_found)
        status, content_type, body = handler()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Access-Control-Allow-Origin", self.headers.get("Origin", "*"))
        self.send_header("Access-Control-Allow-Credentials", "true")
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))

    def log_message(self, fmt, *args):
        """Отключить стандартный access log, чтобы вывод demo был читаемым."""
        return

    def home(self):
        return (
            200,
            "text/html",
            """
            <html>
              <head><title>Demo Vulnerable App</title></head>
              <body>
                <h1>Demo Vulnerable App</h1>
                <script src="/static/app.js"></script>
              </body>
            </html>
            """,
        )

    def env_file(self):
        return (
            200,
            "text/plain",
            "APP_ENV=demo\nDB_PASSWORD=fake-demo-password\nTOKEN=fake-demo-token\n",
        )

    def git_config(self):
        return (
            200,
            "text/plain",
            "[core]\nrepositoryformatversion = 0\nfilemode = true\n",
        )

    def admin(self):
        return (200, "text/html", "<html><title>Admin</title><body>admin panel</body></html>")

    def javascript(self):
        return (
            200,
            "application/javascript",
            'const API_KEY = "fake_demo_key_1234567890";\nconsole.log("demo");\n',
        )

    def not_found(self):
        return (404, "text/plain", "not found")


def main():
    """Запустить demo-сервер на localhost.

    Порт можно переопределить через DEMO_PORT, если 8088 уже занят.
    """
    host = os.environ.get("DEMO_HOST", "127.0.0.1")
    port = int(os.environ.get("DEMO_PORT", "8088"))
    server = HTTPServer((host, port), DemoHandler)
    print(f"Demo vulnerable app listening on http://{host}:{port}")
    server.serve_forever()


if __name__ == "__main__":
    main()
