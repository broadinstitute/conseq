#!/usr/bin/env bash
# Starts the dashboard under mprocs:
#   nginx   proxies /     to the vite dev server (localhost:5173)
#           and     /data to the pipeline directory
#   vite    npm run dev
#
#   PORT=8080                  the port nginx listens on
#   DATA_DIR=<pipeline dir>    the directory served at /data
#   CONSEQ_STATE_DIR=<dir>     passed to the dev server (default: $DATA_DIR/state)
set -euo pipefail

cd "$(dirname "$0")"
HERE="$PWD"

PORT="${PORT:-8080}"
VITE_PORT=5173
DATA_DIR="${DATA_DIR:-/Users/pmontgom/dev/depmap/pipeline/preprocessing-pipeline}"
export CONSEQ_STATE_DIR="${CONSEQ_STATE_DIR:-$DATA_DIR/state}"

for tool in mprocs nginx npm; do
  command -v "$tool" >/dev/null || { echo "$tool is not installed" >&2; exit 1; }
done
[ -d "$DATA_DIR" ] || { echo "DATA_DIR does not exist: $DATA_DIR" >&2; exit 1; }
[ -d node_modules ] || npm install

# nginx's mime.types, from wherever this nginx build keeps its config
NGINX_CONF_DIR="$(dirname "$(nginx -V 2>&1 | sed -n 's/.*--conf-path=\([^ ]*\).*/\1/p')")"
MIME_TYPES="$NGINX_CONF_DIR/mime.types"
[ -f "$MIME_TYPES" ] || MIME_TYPES=""

# Everything nginx writes, and the mprocs config, goes under .nginx/, not into its install prefix.
PREFIX="$HERE/.nginx"
mkdir -p "$PREFIX/tmp"
cat > "$PREFIX/nginx.conf" <<CONF
daemon off;
pid $PREFIX/nginx.pid;
error_log stderr warn;

events {}

http {
  ${MIME_TYPES:+include $MIME_TYPES;}
  # logs, scripts and the like should show in the browser, not download
  default_type text/plain;
  access_log off;
  client_body_temp_path $PREFIX/tmp/body;
  proxy_temp_path $PREFIX/tmp/proxy;
  fastcgi_temp_path $PREFIX/tmp/fastcgi;
  uwsgi_temp_path $PREFIX/tmp/uwsgi;
  scgi_temp_path $PREFIX/tmp/scgi;

  map \$http_upgrade \$connection_upgrade {
    default upgrade;
    ''      close;
  }

  server {
    listen 127.0.0.1:$PORT;
    server_name localhost;

    # the pipeline directory: the report, and the files it links to
    location /data/ {
      alias $DATA_DIR/;
      autoindex on;
      add_header Cache-Control no-cache;
    }

    # the dashboard (including vite's websocket for hot reload)
    location / {
      proxy_pass http://127.0.0.1:$VITE_PORT;
      proxy_http_version 1.1;
      proxy_set_header Host \$host;
      proxy_set_header Upgrade \$http_upgrade;
      proxy_set_header Connection \$connection_upgrade;
    }
  }
}
CONF

nginx -t -p "$PREFIX" -c "$PREFIX/nginx.conf" -e "$PREFIX/error.log" >/dev/null 2>&1 || { nginx -t -p "$PREFIX" -c "$PREFIX/nginx.conf" -e "$PREFIX/error.log"; exit 1; }

# mprocs clears the screen when it starts, so the startup messages go in a process of their own
cat > "$PREFIX/mprocs.yaml" <<YAML
procs:
  info:
    shell: "echo 'Dashboard:  http://localhost:$PORT/?report=/data/state/exec-report.json'; echo 'Data:       $DATA_DIR  ->  http://localhost:$PORT/data/'; echo 'State dir:  $CONSEQ_STATE_DIR'; sleep 10000"
  nginx:
    shell: "nginx -p '$PREFIX' -c '$PREFIX/nginx.conf' -e /dev/stderr"
  vite:
    shell: "npm run dev -- --port $VITE_PORT --strictPort"
YAML

exec mprocs --config "$PREFIX/mprocs.yaml"
