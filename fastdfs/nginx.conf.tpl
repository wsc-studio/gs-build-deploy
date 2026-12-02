# 由 /opt/fastdfs-init/entrypoint.sh 用 envsubst 渲染
# 可替换变量：BASE_PATH GROUP_NAME HTTP_PORT
# 注意：nginx 自己的 $remote_addr / $http_* 等变量不含花括号，envsubst 不会动它们

user root;
worker_processes auto;
error_log ${BASE_PATH}/nginx/error.log warn;
pid /usr/local/nginx/logs/nginx.pid;

worker_rlimit_nofile 65535;

events {
    use epoll;
    worker_connections 10240;
    multi_accept on;
}

http {
    include       mime.types;
    default_type  application/octet-stream;

    log_format main '$remote_addr - $remote_user [$time_local] "$request" '
                    '$status $body_bytes_sent "$http_referer" '
                    '"$http_user_agent" "$http_x_forwarded_for" $request_time';

    access_log ${BASE_PATH}/nginx/access.log main;

    sendfile        on;
    tcp_nopush      on;
    keepalive_timeout  65;
    server_tokens   off;
    client_max_body_size 1024m;

    server {
        listen      ${HTTP_PORT};
        server_name _;

        # 容器 HEALTHCHECK / K8s probe 用
        location = /healthz {
            access_log off;
            default_type text/plain;
            return 200 "ok\n";
        }

        # FastDFS 下载：/<group>/M00/00/00/xxx
        # 必须与 mod_fastdfs.conf 的 url_have_group_name = true 配套
        location ~ /${GROUP_NAME}/M00 {
            ngx_fastdfs_module;
        }

        location / {
            default_type text/plain;
            return 404 "not found\n";
        }
    }
}
