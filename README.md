# sen-auth

个人支付宝授权模块的后端：**Go + SQLite + 单文件静态二进制**，Docker 镜像约 **10 MB**（`scratch`）。

- 客户端协议：`/api/v1/client/auth/key|login|me`（兼容明文与 AES-256-GCM 信封）
- 管理后台：`/admin`（口令登录 + 会话、多 UID 绑定、Secret 管理、统计、开关）
- 纯 Go SQLite（`modernc.org/sqlite`，无 cgo）；AES-GCM / SHA-256 / HMAC 全部标准库
- 明文 HTTP 监听 18080，TLS 交给反向代理（Lucky / nginx / Caddy）

## 镜像

- GitHub Container Registry：`ghcr.io/aierliz/senauth:latest`（CI 自动构建 amd64 + arm64）
- Docker Hub：`<你的用户名>/senauth:latest`（在仓库 Variables 里设置 `DOCKERHUB_USERNAME`、Secrets 里设置 `DOCKERHUB_TOKEN` 后自动推送）

```bash
docker pull ghcr.io/aierliz/senauth:latest
```

## 构建

```bash
go build -trimpath -ldflags="-s -w" -o sen .     # 本机
docker build -t sen-auth:go .                    # 镜像（多阶段）
```

## 运行

```bash
# 用发布好的镜像（多架构，约 10 MB）
docker compose pull
docker compose up -d

# 或从源码构建
docker compose -f deploy/docker-compose.build.yml up -d --build
```

数据目录默认 `./data`（SQLite），首次可把旧库放进去接管：

```bash
mkdir -p data && cp /path/to/sen.db data/sen.db
```

- 数据卷 `./data:/data`，只读根文件系统 + `tmpfs /tmp`，非 root（10001）。
- 健康检查：镜像内置 `/sen healthcheck`（GET `/healthz`）。
- 配置：`deploy/config.docker.json`（`db=/data/sen.db`、`web=/web`、`public_url` 按需修改）。
- 「重启授权服务」会让进程退出，由 Docker `restart` 拉起。

## 数据库

与旧版 Python 服务共用同一套表（`users / bindings / secrets / sessions / tokens / issued_keys / settings / request_log`），
可直接接管现有 `sen.db`；口令（PBKDF2-SHA256）、会话、客户端 token 均兼容。

## 安全说明

- 管理口令只存 PBKDF2 哈希；登录失败 5 次锁 60 秒。
- 后台会话、客户端 token 都有过期时间，可随时撤销。
- UID 在后台默认打码，点击显示；Secret 只显示掩码与一次性生成提示。
- 反向代理需透传 `X-Forwarded-For`，并把公网入口限制在代理层。

## 验收

`tests/` 下的端到端脚本来自主仓库，使用 `SEN_SERVER_CMD=<本二进制>` 运行；当前通过：
服务端 43 项、浏览器（Chromium）14 项。
