#!/usr/bin/env python3
"""留句话：一个任何人都能留言的轻量网站。

只用 Python 标准库 + SQLite，适合 1GB 内存的小服务器。
环境变量：
  HOST               监听地址，默认 127.0.0.1
  PORT               监听端口，默认 8081
  DB_PATH            SQLite 文件路径，默认 ./guestbook.db
  ADMIN_TOKEN        管理员删除留言的令牌；不设置则禁用删除接口
  TRUST_PROXY        设为 1 时信任 X-Forwarded-For（只在自己反向代理后开启）
"""

import hashlib
import hmac
import json
import os
import re
import sqlite3
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

BASE_DIR = Path(__file__).resolve().parent
INDEX_FILE = BASE_DIR / "index.html"
DB_PATH = Path(os.environ.get("DB_PATH", BASE_DIR / "guestbook.db"))
ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "")
TRUST_PROXY = os.environ.get("TRUST_PROXY") == "1"

ALLOWED_COLORS = {"blue", "orange", "green", "pink", "yellow"}
MAX_BODY_BYTES = 8192
MIN_INTERVAL_SECONDS = 15
MAX_PER_HOUR = 10
URL_PATTERN = re.compile(r"(https?://|www\.)", re.IGNORECASE)
CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def connect_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


def init_db() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with connect_db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                content TEXT NOT NULL,
                color TEXT NOT NULL DEFAULT 'blue',
                ip_hash TEXT NOT NULL,
                created_at INTEGER NOT NULL
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_messages_created ON messages(created_at DESC)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_messages_ip_time ON messages(ip_hash, created_at DESC)"
        )


def clean_text(value: object, limit: int) -> str:
    if not isinstance(value, str):
        return ""
    value = CONTROL_CHARS.sub("", value).strip()
    return value[:limit]


class GuestbookHandler(BaseHTTPRequestHandler):
    server_version = "Guestbook/1.0"

    def log_message(self, format: str, *args: object) -> None:
        print(f"{self.address_string()} - {format % args}", flush=True)

    def client_ip(self) -> str:
        if TRUST_PROXY:
            forwarded = self.headers.get("X-Forwarded-For", "")
            if forwarded:
                return forwarded.split(",")[0].strip()
        return self.client_address[0]

    def ip_hash(self) -> str:
        return hashlib.sha256(self.client_ip().encode("utf-8")).hexdigest()

    def send_bytes(self, body: bytes, content_type: str, status: int = 200) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "connect-src 'self'; base-uri 'none'; form-action 'self'",
        )
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, payload: dict, status: int = 200) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_bytes(body, "application/json; charset=utf-8", status)

    def read_json(self) -> dict | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None
        if length <= 0 or length > MAX_BODY_BYTES:
            return None
        try:
            data = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None
        return data if isinstance(data, dict) else None

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            self.send_bytes(INDEX_FILE.read_bytes(), "text/html; charset=utf-8")
            return
        if parsed.path == "/health":
            self.send_json({"ok": True})
            return
        if parsed.path == "/api/messages":
            self.list_messages(parse_qs(parsed.query))
            return
        self.send_json({"error": "页面不存在"}, 404)

    def list_messages(self, query: dict) -> None:
        try:
            limit = min(max(int(query.get("limit", ["30"])[0]), 1), 50)
        except ValueError:
            limit = 30
        before_raw = query.get("before", [None])[0]
        try:
            before = int(before_raw) if before_raw else None
        except ValueError:
            before = None

        with connect_db() as conn:
            total = conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
            if before:
                rows = conn.execute(
                    """
                    SELECT id, name, content, color, created_at
                    FROM messages WHERE id < ? ORDER BY id DESC LIMIT ?
                    """,
                    (before, limit + 1),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT id, name, content, color, created_at
                    FROM messages ORDER BY id DESC LIMIT ?
                    """,
                    (limit + 1,),
                ).fetchall()

        has_more = len(rows) > limit
        messages = [dict(row) for row in rows[:limit]]
        self.send_json({"messages": messages, "total": total, "has_more": has_more})

    def do_POST(self) -> None:
        if urlparse(self.path).path != "/api/messages":
            self.send_json({"error": "页面不存在"}, 404)
            return

        data = self.read_json()
        if data is None:
            self.send_json({"error": "提交内容不对，再试一次"}, 400)
            return

        # 蜜罐字段：真人看不见，机器人填了就装作成功但不存。
        if clean_text(data.get("website"), 100):
            self.send_json({"ok": True}, 201)
            return

        name = clean_text(data.get("name"), 20) or "匿名访客"
        content = clean_text(data.get("content"), 500)
        color = data.get("color") if data.get("color") in ALLOWED_COLORS else "blue"

        if not content:
            self.send_json({"error": "先写一句话再发"}, 400)
            return
        if len(URL_PATTERN.findall(content)) > 1:
            self.send_json({"error": "一条留言最多放一个链接"}, 400)
            return

        now = int(time.time())
        ip_hash = self.ip_hash()
        with connect_db() as conn:
            recent = conn.execute(
                """
                SELECT COUNT(*) AS count, MAX(created_at) AS latest
                FROM messages WHERE ip_hash = ? AND created_at > ?
                """,
                (ip_hash, now - 3600),
            ).fetchone()
            if recent["latest"] and now - recent["latest"] < MIN_INTERVAL_SECONDS:
                wait = MIN_INTERVAL_SECONDS - (now - recent["latest"])
                self.send_json({"error": f"发得有点快，{wait} 秒后再试"}, 429)
                return
            if recent["count"] >= MAX_PER_HOUR:
                self.send_json({"error": "这一小时留言够多了，歇一会儿再来"}, 429)
                return

            duplicate = conn.execute(
                """
                SELECT 1 FROM messages
                WHERE ip_hash = ? AND content = ? AND created_at > ?
                LIMIT 1
                """,
                (ip_hash, content, now - 600),
            ).fetchone()
            if duplicate:
                self.send_json({"error": "这句话刚刚已经贴上墙了"}, 409)
                return

            cursor = conn.execute(
                """
                INSERT INTO messages (name, content, color, ip_hash, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (name, content, color, ip_hash, now),
            )
            message_id = cursor.lastrowid

        self.send_json(
            {
                "message": {
                    "id": message_id,
                    "name": name,
                    "content": content,
                    "color": color,
                    "created_at": now,
                }
            },
            201,
        )

    def do_DELETE(self) -> None:
        match = re.fullmatch(r"/api/messages/(\d+)", urlparse(self.path).path)
        if not match:
            self.send_json({"error": "页面不存在"}, 404)
            return
        token = self.headers.get("X-Admin-Token", "")
        if not ADMIN_TOKEN or not hmac.compare_digest(token, ADMIN_TOKEN):
            self.send_json({"error": "没有删除权限"}, 403)
            return
        with connect_db() as conn:
            cursor = conn.execute(
                "DELETE FROM messages WHERE id = ?", (int(match.group(1)),)
            )
        if cursor.rowcount == 0:
            self.send_json({"error": "这条留言已经不在了"}, 404)
            return
        self.send_json({"ok": True})


def main() -> None:
    init_db()
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "8081"))
    server = ThreadingHTTPServer((host, port), GuestbookHandler)
    print(f"留句话已启动：http://{host}:{port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
