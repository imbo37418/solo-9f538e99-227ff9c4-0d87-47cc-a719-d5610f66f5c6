#!/usr/bin/env bash
# 不依赖 Docker 的本机双实例启动方式（需要 fastapi/uvicorn/httpx，见 README）。
set -euo pipefail
cd "$(dirname "$0")/.."

export PYTHONPATH="${PYTHONPATH:-}:$(pwd)"
mkdir -p data

# 多网段装机路由预置表（与 docker-compose.yml 保持一致；可在 /docs 用 /routes/config 改）
DEMO_ROUTES='10.10.0.0/16:10.0.0.254,10.20.0.0/16:10.0.0.254,10.30.0.0/16:10.0.0.254,10.40.0.0/16:10.0.0.254,10.50.0.0/16:10.0.0.254,10.60.1.0/24:10.0.0.253,10.60.2.0/24:10.0.0.253,172.16.0.0/12:10.0.0.254,192.168.10.0/24:10.0.0.254,192.168.20.0/24:10.0.0.254,192.168.30.0/24:10.0.0.254,192.168.40.0/24:10.0.0.254'

SERVER_ID=A \
PEER_API=http://127.0.0.1:9102 \
PEER_DOCS_URL=http://127.0.0.1:9102/docs \
SERVER_IP=10.0.0.1 \
DEFAULT_GATEWAY=10.0.0.1 \
ROUTES="$DEMO_ROUTES" \
UDP_PORT=6767 \
DB_PATH=data/dhcp-a.db \
python3 -m uvicorn app.main:app --host 127.0.0.1 --port 9101 &
PID_A=$!

SERVER_ID=B \
PEER_API=http://127.0.0.1:9101 \
PEER_DOCS_URL=http://127.0.0.1:9101/docs \
SERVER_IP=10.0.0.2 \
DEFAULT_GATEWAY=10.0.0.2 \
ROUTES="$DEMO_ROUTES" \
UDP_PORT=6768 \
DB_PATH=data/dhcp-b.db \
python3 -m uvicorn app.main:app --host 127.0.0.1 --port 9102 &
PID_B=$!

echo "server A pid=$PID_A (HTTP 9101 / UDP 6767), server B pid=$PID_B (HTTP 9102 / UDP 6768)"
echo "路由演示: python3 scripts/route_demo.py --http http://127.0.0.1:9101 --server 127.0.0.1 --port 6767"
trap 'kill $PID_A $PID_B 2>/dev/null || true' INT TERM
wait
