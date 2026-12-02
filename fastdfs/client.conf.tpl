# 由 /opt/fastdfs-init/entrypoint.sh 用 envsubst 渲染
# 可替换变量：BASE_PATH TRACKER_HOST TRACKER_PORT USE_STORAGE_ID LOG_LEVEL
# 供容器内 fdfs_upload_file / fdfs_test / fdfs_download_file 等命令行工具使用

connect_timeout = 5
network_timeout = 60
base_path = ${BASE_PATH}/client
log_level = ${LOG_LEVEL}

connect_first_by = tracker
tracker_server = ${TRACKER_HOST}:${TRACKER_PORT}

use_connection_pool = false
connection_pool_max_idle_time = 3600
load_fdfs_parameters_from_tracker = false

use_storage_id = ${USE_STORAGE_ID}
storage_ids_filename = storage_ids.conf
