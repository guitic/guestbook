#!/usr/bin/env python3
"""留句话：一个任何人都能留言的轻量网站。

Python 标准库 HTTP 服务 + MySQL（驱动 PyMySQL）。
环境变量：
  HOST               监听地址，默认 127.0.0.1
  PORT               监听端口，默认 8081
  MYSQL_HOST         MySQL 地址，默认 127.0.0.1（设了 MYSQL_SOCKET 则走 socket）
  MYSQL_PORT         MySQL 端口，默认 3306
  MYSQL_SOCKET       MySQL Unix socket 路径，设置后优先于 HOST/PORT
  MYSQL_USER         MySQL 用户，默认 guestbook
  MYSQL_PASSWORD     MySQL 密码
  MYSQL_DB           数据库名，默认 guestbook
  ADMIN_TOKEN        管理员删除留言的令牌；不设置则禁用删除接口
  TRUST_PROXY        设为 1 时信任 X-Forwarded-For（只在自己反向代理后开启）
"""

import hashlib
import hmac
import json
import os
import re
import secrets
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pymysql
import pymysql.cursors

BASE_DIR = Path(__file__).resolve().parent
INDEX_FILE = BASE_DIR / "index.html"
ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "")
TRUST_PROXY = os.environ.get("TRUST_PROXY") == "1"

ALLOWED_COLORS = {"blue", "orange", "green", "pink", "yellow"}
MAX_BODY_BYTES = 8192
MIN_INTERVAL_SECONDS = 15
MAX_PER_HOUR = 10
URL_PATTERN = re.compile(r"(https?://|www\.)", re.IGNORECASE)
CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


@contextmanager
def connect_db():
    kwargs = {
        "user": os.environ.get("MYSQL_USER", "guestbook"),
        "password": os.environ.get("MYSQL_PASSWORD", ""),
        "database": os.environ.get("MYSQL_DB", "guestbook"),
        "charset": "utf8mb4",
        "cursorclass": pymysql.cursors.DictCursor,
        "autocommit": True,
        "connect_timeout": 5,
        "read_timeout": 10,
        "write_timeout": 10,
    }
    socket_path = os.environ.get("MYSQL_SOCKET", "")
    if socket_path:
        kwargs["unix_socket"] = socket_path
    else:
        kwargs["host"] = os.environ.get("MYSQL_HOST", "127.0.0.1")
        kwargs["port"] = int(os.environ.get("MYSQL_PORT", "3306"))
    conn = pymysql.connect(**kwargs)
    try:
        yield conn
    finally:
        conn.close()


def init_db() -> None:
    # 服务器重启时 MySQL 可能还没起来，等它一会儿。
    last_error = None
    for _ in range(60):
        try:
            with connect_db() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        CREATE TABLE IF NOT EXISTS messages (
                            id BIGINT PRIMARY KEY AUTO_INCREMENT,
                            name VARCHAR(20) NOT NULL,
                            content VARCHAR(500) NOT NULL,
                            color VARCHAR(10) NOT NULL DEFAULT 'blue',
                            ip_hash CHAR(64) NOT NULL,
                            created_at BIGINT NOT NULL,
                            delete_token_hash CHAR(64) NULL,
                            INDEX idx_messages_created (created_at DESC),
                            INDEX idx_messages_ip_time (ip_hash, created_at DESC)
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
                        """
                    )
                    # 老表没有删除钥匙这一列的话，补上。
                    cur.execute(
                        """
                        SELECT COUNT(*) AS n FROM INFORMATION_SCHEMA.COLUMNS
                        WHERE TABLE_SCHEMA = DATABASE()
                          AND TABLE_NAME = 'messages'
                          AND COLUMN_NAME = 'delete_token_hash'
                        """
                    )
                    if cur.fetchone()["n"] == 0:
                        cur.execute(
                            "ALTER TABLE messages ADD COLUMN delete_token_hash CHAR(64) NULL"
                        )
            return
        except pymysql.MySQLError as exc:
            last_error = exc
            time.sleep(2)
    raise RuntimeError(f"连不上 MySQL：{last_error}")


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
            try:
                with connect_db() as conn:
                    with conn.cursor() as cur:
                        cur.execute("SELECT 1")
                self.send_json({"ok": True})
            except pymysql.MySQLError:
                self.send_json({"ok": False}, 503)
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
            with conn.cursor() as cur:
                cur.execute("SELECT COUNT(*) AS total FROM messages")
                total = cur.fetchone()["total"]
                if before:
                    cur.execute(
                        """
                        SELECT id, name, content, color, created_at
                        FROM messages WHERE id < %s ORDER BY id DESC LIMIT %s
                        """,
                        (before, limit + 1),
                    )
                else:
                    cur.execute(
                        """
                        SELECT id, name, content, color, created_at
                        FROM messages ORDER BY id DESC LIMIT %s
                        """,
                        (limit + 1,),
                    )
                rows = cur.fetchall()

        has_more = len(rows) > limit
        messages = rows[:limit]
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
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT COUNT(*) AS count, MAX(created_at) AS latest
                    FROM messages WHERE ip_hash = %s AND created_at > %s
                    """,
                    (ip_hash, now - 3600),
                )
                recent = cur.fetchone()
                if recent["latest"] and now - recent["latest"] < MIN_INTERVAL_SECONDS:
                    wait = MIN_INTERVAL_SECONDS - (now - recent["latest"])
                    self.send_json({"error": f"发得有点快，{wait} 秒后再试"}, 429)
                    return
                if recent["count"] >= MAX_PER_HOUR:
                    self.send_json({"error": "这一小时留言够多了，歇一会儿再来"}, 429)
                    return

                cur.execute(
                    """
                    SELECT 1 FROM messages
                    WHERE ip_hash = %s AND content = %s AND created_at > %s
                    LIMIT 1
                    """,
                    (ip_hash, content, now - 600),
                )
                if cur.fetchone():
                    self.send_json({"error": "这句话刚刚已经贴上墙了"}, 409)
                    return

                # 删除钥匙：只发给发帖人，库里只存哈希。谁有钥匙谁能删。
                delete_token = secrets.token_urlsafe(32)
                delete_token_hash = hashlib.sha256(
                    delete_token.encode("utf-8")
                ).hexdigest()
                cur.execute(
                    """
                    INSERT INTO messages
                        (name, content, color, ip_hash, created_at, delete_token_hash)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    """,
                    (name, content, color, ip_hash, now, delete_token_hash),
                )
                message_id = cur.lastrowid

        self.send_json(
            {
                "message": {
                    "id": message_id,
                    "name": name,
                    "content": content,
                    "color": color,
                    "created_at": now,
                },
                "delete_token": delete_token,
            },
            201,
        )

    def do_DELETE(self) -> None:
        match = re.fullmatch(r"/api/messages/(\d+)", urlparse(self.path).path)
        if not match:
            self.send_json({"error": "页面不存在"}, 404)
            return
        message_id = int(match.group(1))
        admin_token = self.headers.get("X-Admin-Token", "")
        is_admin = bool(ADMIN_TOKEN) and hmac.compare_digest(admin_token, ADMIN_TOKEN)
        with connect_db() as conn:
            with conn.cursor() as cur:
                if not is_admin:
                    # 不是管理员，就得拿这条留言自己的删除钥匙来。
                    owner_token = self.headers.get("X-Delete-Token", "")
                    cur.execute(
                        "SELECT delete_token_hash FROM messages WHERE id = %s",
                        (message_id,),
                    )
                    row = cur.fetchone()
                    if row is None:
                        self.send_json({"error": "这条留言已经不在了"}, 404)
                        return
                    stored = row["delete_token_hash"] or ""
                    given = hashlib.sha256(owner_token.encode("utf-8")).hexdigest()
                    if not owner_token or not stored or not hmac.compare_digest(given, stored):
                        self.send_json({"error": "只能删自己贴的留言"}, 403)
                        return
                cur.execute("DELETE FROM messages WHERE id = %s", (message_id,))
                deleted = cur.rowcount
        if deleted == 0:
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
