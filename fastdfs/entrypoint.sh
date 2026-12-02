#!/bin/sh
# =====================================================================
# FastDFS 容器入口：按 ROLE 渲染配置并启动对应守护进程
#   ROLE=tracker  只起 tracker
#   ROLE=storage  起 storage + nginx（nginx 抢占 PID1，前台运行）
#   ROLE=all      三个一起（单机验证）
# 只用 POSIX sh，保证 debian slim 里能直接跑
# =====================================================================
set -eu

BASE_PATH="${BASE_PATH:-/data/fastdfs}"
ROLE="${ROLE:-all}"
TRACKER_HOST="${TRACKER_HOST:-127.0.0.1}"
TRACKER_PORT="${TRACKER_PORT:-22122}"
STORAGE_PORT="${STORAGE_PORT:-23000}"
HTTP_PORT="${HTTP_PORT:-8888}"
GROUP_NAME="${GROUP_NAME:-group1}"
BIND_ADDR="${BIND_ADDR:-}"
RESERVED_SPACE="${RESERVED_SPACE:-20%}"
USE_STORAGE_ID="${USE_STORAGE_ID:-false}"
LOG_LEVEL="${LOG_LEVEL:-info}"
ACCESS_LOG="${ACCESS_LOG:-false}"

export BASE_PATH TRACKER_HOST TRACKER_PORT STORAGE_PORT HTTP_PORT \
       GROUP_NAME BIND_ADDR RESERVED_SPACE USE_STORAGE_ID LOG_LEVEL ACCESS_LOG

T=/opt/fastdfs-init

render() {
    tpl="$1"
    out="$2"
    vars="$3"
    # shellcheck disable=SC2086
    envsubst "$vars" < "$tpl" > "$out"
}

prepare_dirs() {
    mkdir -p "$BASE_PATH/tracker" "$BASE_PATH/storage" \
             "$BASE_PATH/nginx" "$BASE_PATH/client"
    # use_storage_id=true 时必须挂载真实的 storage_ids.conf 覆盖空文件
    [ -f /etc/fdfs/storage_ids.conf ] || : > /etc/fdfs/storage_ids.conf
}

render_all() {
    render "$T/tracker.conf.tpl" /etc/fdfs/tracker.conf \
        '${BASE_PATH} ${TRACKER_PORT} ${BIND_ADDR} ${RESERVED_SPACE} ${USE_STORAGE_ID} ${LOG_LEVEL}'
    render "$T/storage.conf.tpl" /etc/fdfs/storage.conf \
        '${BASE_PATH} ${GROUP_NAME} ${TRACKER_HOST} ${TRACKER_PORT} ${STORAGE_PORT} ${BIND_ADDR} ${USE_STORAGE_ID} ${LOG_LEVEL} ${ACCESS_LOG}'
    render "$T/client.conf.tpl" /etc/fdfs/client.conf \
        '${BASE_PATH} ${TRACKER_HOST} ${TRACKER_PORT} ${USE_STORAGE_ID} ${LOG_LEVEL}'
    render "$T/mod_fastdfs.conf.tpl" /etc/fdfs/mod_fastdfs.conf \
        '${BASE_PATH} ${GROUP_NAME} ${TRACKER_HOST} ${TRACKER_PORT} ${STORAGE_PORT}'
    render "$T/nginx.conf.tpl" /usr/local/nginx/conf/nginx.conf \
        '${BASE_PATH} ${GROUP_NAME} ${HTTP_PORT}'
}

start_tracker() {
    echo "[entrypoint] start tracker :${TRACKER_PORT} base=${BASE_PATH}"
    fdfs_trackerd /etc/fdfs/tracker.conf start
}

start_storage() {
    echo "[entrypoint] wait tracker ${TRACKER_HOST}:${TRACKER_PORT} ..."
    i=0
    while ! nc -z "$TRACKER_HOST" "$TRACKER_PORT" 2>/dev/null; do
        i=$((i + 1))
        if [ "$i" -ge 60 ]; then
            echo "[entrypoint] WARN tracker 端口 60s 未就绪，仍然尝试启动 storage" >&2
            break
        fi
        sleep 1
    done
    echo "[entrypoint] start storage :${STORAGE_PORT} group=${GROUP_NAME} store=${BASE_PATH}/storage"
    fdfs_storaged /etc/fdfs/storage.conf start
}

start_nginx() {
    nginx -t
    # nginx 前台运行，作为容器 PID1 的子进程，退出即容器退出
    exec nginx -g 'daemon off;'
}

# tracker 角色没有前台进程可 exec，靠轮询兜住 PID1
wait_daemon() {
    name="$1"
    while pidof "$name" > /dev/null 2>&1; do
        sleep 10
    done
    echo "[entrypoint] ${name} 已退出，容器结束" >&2
    exit 1
}

prepare_dirs
render_all

case "$ROLE" in
    tracker)
        start_tracker
        wait_daemon fdfs_trackerd
        ;;
    storage)
        start_storage
        start_nginx
        ;;
    all)
        start_tracker
        start_storage
        start_nginx
        ;;
    *)
        echo "[entrypoint] 未知 ROLE: ${ROLE}（可选 tracker / storage / all）" >&2
        exit 1
        ;;
esac
