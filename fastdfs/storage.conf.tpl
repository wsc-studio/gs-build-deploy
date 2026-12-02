# 由 /opt/fastdfs-init/entrypoint.sh 用 envsubst 渲染
# 可替换变量：BASE_PATH GROUP_NAME TRACKER_HOST TRACKER_PORT STORAGE_PORT
#             BIND_ADDR USE_STORAGE_ID LOG_LEVEL ACCESS_LOG

disabled = false
group_name = ${GROUP_NAME}
bind_addr = ${BIND_ADDR}
client_bind = true
port = ${STORAGE_PORT}
address_family = auto
connect_timeout = 5
network_timeout = 60

heart_beat_interval = 30
stat_report_interval = 60

base_path = ${BASE_PATH}/storage
max_connections = 1024
buff_size = 256KB
accept_threads = 1
work_threads = 4

disk_rw_separated = true
disk_reader_threads = 2
disk_writer_threads = 1
sync_min_threads = 1
sync_max_threads = auto
sync_wait_msec = 10
sync_interval = 0
sync_start_time = 00:00
sync_end_time = 23:59
write_mark_file_freq = 500
disk_recovery_threads = 4

# 上传路径：/data/fastdfs/storage/data/00/00/xxx
# mod_fastdfs.conf 里的 store_path0 必须与此完全一致，否则 nginx 下载 404
store_path_count = 1
store_path0 = ${BASE_PATH}/storage
subdir_count_per_path = 256

# tracker 地址（ROLE=all 时就是 127.0.0.1）
tracker_server = ${TRACKER_HOST}:${TRACKER_PORT}

log_level = ${LOG_LEVEL}
run_by_group =
run_by_user =
allow_hosts = *

file_distribute_path_mode = 0
file_distribute_rotate_count = 100
fsync_after_written_bytes = 0
sync_binlog_buff_interval = 1
sync_stat_file_interval = 60
thread_stack_size = 512KB

upload_priority = 10
if_alias_prefix =
check_file_duplicate = 0
file_signature_method = hash
key_namespace = FastDFS
keep_alive = 0
file_sync_skip_invalid_record = false

use_connection_pool = true
connection_pool_max_idle_time = 3600

compress_binlog = true
compress_binlog_time = 01:30
check_store_path_mark = true

sync_log_buff_interval = 1
log_file_rotate_everyday = true
log_file_rotate_time = 00:00
log_file_compress_old = false
log_file_compress_days_before = 7
log_file_rotate_on_size = 0
log_file_keep_days = 15
log_file_delete_old_time = 01:30

use_storage_id = ${USE_STORAGE_ID}
storage_ids_filename = storage_ids.conf

[error-log]
# storage 6.x 新增：默认已把错误写入 base_path/logs/storaged.log

[access-log]
enabled = ${ACCESS_LOG}
time_precision = us
