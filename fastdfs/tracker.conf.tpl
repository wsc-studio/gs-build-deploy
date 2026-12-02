# 由 /opt/fastdfs-init/entrypoint.sh 用 envsubst 渲染
# 可替换变量：BASE_PATH TRACKER_PORT BIND_ADDR RESERVED_SPACE USE_STORAGE_ID LOG_LEVEL

disabled = false
bind_addr = ${BIND_ADDR}
port = ${TRACKER_PORT}
address_family = auto
connect_timeout = 5
network_timeout = 60

base_path = ${BASE_PATH}/tracker
max_connections = 1024
accept_threads = 1
work_threads = 4

# 可写磁盘剩余空间低于该值就不再分配新文件
reserved_storage_space = ${RESERVED_SPACE}

log_level = ${LOG_LEVEL}
run_by_group =
run_by_user =
allow_hosts = *
check_active_interval = 120
thread_stack_size = 256KB

# storage 6.x 默认开启每日日志轮转
log_file_rotate_everyday = true
log_file_rotate_time = 00:00
log_file_keep_days = 15

use_storage_id = ${USE_STORAGE_ID}
storage_ids_filename = storage_ids.conf
id_type_in_filename = id
trust_storage_server_id = true

use_connection_pool = true
connection_pool_max_idle_time = 3600
sync_log_buff_interval = 1
