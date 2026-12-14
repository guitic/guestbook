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
export DB_PATH=/opt/guestbook/guestbook.db
exec flock -n /opt/guestbook/.lock python3 app.py >> /opt/guestbook/guestbook.log 2>&1
