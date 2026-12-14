#!/bin/sh
cd /opt/guestbook || exit 1
if [ ! -f .admin-token ]; then
  head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > .admin-token
  chmod 600 .admin-token
fi
ADMIN_TOKEN=$(cat .admin-token)
export ADMIN_TOKEN
export HOST=0.0.0.0
PORT=${PORT:-30183}
export PORT
export TRUST_PROXY=1
export MYSQL_SOCKET=/opt/guestbook/mysql-run/mysql.sock
export MYSQL_USER=guestbook
export MYSQL_DB=guestbook
if [ -f .db-password ]; then
  MYSQL_PASSWORD=$(cat .db-password)
  export MYSQL_PASSWORD
fi
# 没有 systemd 的机器上，自己把 MySQL 拉起来（已在跑就不重复启动）。
if [ -f /opt/guestbook/my.cnf ]; then
  mkdir -p /opt/guestbook/mysql-run
  if [ ! -f /opt/guestbook/mysql-run/mysql.pid ] || ! kill -0 "$(cat /opt/guestbook/mysql-run/mysql.pid)" 2>/dev/null; then
    setsid mysqld --defaults-file=/opt/guestbook/my.cnf >> /opt/guestbook/mysql.log 2>&1 < /dev/null &
  fi
fi
exec flock -n /opt/guestbook/.lock python3 app.py >> /opt/guestbook/guestbook.log 2>&1
