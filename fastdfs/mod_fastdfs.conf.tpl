# 由 /opt/fastdfs-init/entrypoint.sh 用 envsubst 渲染
# 可替换变量：BASE_PATH GROUP_NAME TRACKER_HOST TRACKER_PORT STORAGE_PORT
# 该文件是 nginx 的 fastdfs-nginx-module 读取的配置，默认路径固定 /etc/fdfs/mod_fastdfs.conf

connect_timeout = 2
network_timeout = 30

base_path = ${BASE_PATH}/nginx
log_level = info
log_filename = ${BASE_PATH}/nginx/mod_fastdfs.log

load_fdfs_parameters_from_tracker = true
storage_sync_file_max_delay = 86400

use_storage_id = false
storage_ids_filename = storage_ids.conf

tracker_server = ${TRACKER_HOST}:${TRACKER_PORT}
storage_server_port = ${STORAGE_PORT}

group_name = ${GROUP_NAME}
# 下载 URL 带 group 名：/<group>/M00/00/00/xxx，与 nginx location 保持一致
url_have_group_name = true

# 必须与 storage.conf 的 store_path0 完全一致
store_path_count = 1
store_path0 = ${BASE_PATH}/storage

response_mode = proxy
if_alias_prefix =
flv_support = true
flv_extension = flv

# 0 = 使用 group_name + store_path0；多组时改为映射列表
group_count = 0
