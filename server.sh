#!/bin/bash
# Openclaw Security Platform 服务管理脚本
# 用法: ./server.sh {start|stop|restart|status|logs}

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SERVER_DIR="$SCRIPT_DIR/platform-server"
PID_FILE="/tmp/openclaw-server.pid"
LOG_FILE="/tmp/openclaw-server.log"

start() {
  if [ -f "$PID_FILE" ] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
    echo "⚠️  服务已在运行 (PID: $(cat "$PID_FILE"))"
    return 1
  fi

  echo "🚀 启动 Openclaw Security Platform Server..."

  # 加载 .env
  if [ -f "$SERVER_DIR/.env" ]; then
    set -a
    source "$SERVER_DIR/.env"
    set +a
  fi

  setsid node "$SERVER_DIR/dist/index.js" > "$LOG_FILE" 2>&1 < /dev/null &
  echo $! > "$PID_FILE"
  sleep 1

  if kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
    echo "✅ 服务已启动 (PID: $(cat "$PID_FILE"), PORT: ${PORT:-3000})"
    echo "🌐 Web UI: http://localhost:${PORT:-3000}/web"
  else
    echo "❌ 启动失败，查看日志: $LOG_FILE"
    rm -f "$PID_FILE"
    return 1
  fi
}

stop() {
  if [ ! -f "$PID_FILE" ]; then
    echo "⚠️  未找到 PID 文件，尝试查找进程..."
    pkill -f "node.*platform-server/dist/index.js" && echo "✅ 服务已停止" || echo "❌ 未找到运行中的服务"
    return
  fi

  PID=$(cat "$PID_FILE")
  if kill -0 "$PID" 2>/dev/null; then
    kill "$PID"
    echo "✅ 服务已停止 (PID: $PID)"
  else
    echo "⚠️  进程 $PID 已不存在"
  fi
  rm -f "$PID_FILE"
}

status() {
  if [ -f "$PID_FILE" ] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
    echo "🟢 服务运行中 (PID: $(cat "$PID_FILE"))"
  else
    echo "🔴 服务未运行"
    rm -f "$PID_FILE" 2>/dev/null
  fi
}

logs() {
  if [ -f "$LOG_FILE" ]; then
    tail -f "$LOG_FILE"
  else
    echo "❌ 日志文件不存在: $LOG_FILE"
  fi
}

case "${1:-}" in
  start)   start ;;
  stop)    stop ;;
  restart) stop; sleep 1; start ;;
  status)  status ;;
  logs)    logs ;;
  *)
    echo "用法: $0 {start|stop|restart|status|logs}"
    exit 1
    ;;
esac
