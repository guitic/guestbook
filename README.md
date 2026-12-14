# 留句话

一个任何人都能进入、不用注册登录就能留言的网站。

## 功能

- 匿名留言，可选昵称和留言纸颜色
- 留言按最新顺序贴在墙上，可加载更多
- MySQL 保存留言，重启不丢
- 防刷：同一 IP 15 秒一条、每小时最多 10 条、重复内容拦截、蜜罐字段
- 自己删自己的：发帖时服务器发一把删除钥匙存在发帖人浏览器里，只有自己的留言有删除按钮，别人删不了；换设备/清浏览器数据后钥匙就没了
- 管理员删除：设置 `ADMIN_TOKEN` 后，打开 `/#admin` 输入令牌即可删除任何留言
- 后端只用 Python 标准库 HTTP 服务，数据库驱动是 PyMySQL

## 本地运行

先准备一个 MySQL 数据库和用户：

```sql
CREATE DATABASE guestbook CHARACTER SET utf8mb4;
CREATE USER 'guestbook'@'localhost' IDENTIFIED BY '换成你的密码';
GRANT ALL PRIVILEGES ON guestbook.* TO 'guestbook'@'localhost';
```

装驱动并启动（表会在首次启动时自动建好）：

```bash
pip install pymysql
cd guestbook
MYSQL_PASSWORD=你的密码 ADMIN_TOKEN=换成你的令牌 python3 app.py
```

打开 http://127.0.0.1:8081

## 部署要点

- 程序默认只监听 `127.0.0.1:8081`，前面用现有的 HTTPS 服务反向代理，或改 `HOST=0.0.0.0` 直接对外
- 数据库连接用环境变量配：`MYSQL_HOST` / `MYSQL_PORT`，或 `MYSQL_SOCKET` 走 Unix socket；`MYSQL_USER` / `MYSQL_PASSWORD` / `MYSQL_DB`
- 走反向代理时设 `TRUST_PROXY=1`，限流才能按访客真实 IP 算
- 备份用 `mysqldump guestbook > backup.sql`
