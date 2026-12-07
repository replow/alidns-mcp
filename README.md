# 阿里云 DNS MCP 服务

[![test](https://github.com/replow/alidns-mcp/actions/workflows/test.yml/badge.svg)](https://github.com/replow/alidns-mcp/actions/workflows/test.yml)

基于 Python 3.12+、官方 MCP SDK 1.30.0 Streamable HTTP，以及阿里云 DNS SDK `alibabacloud-alidns20150109` 4.6.1 和 `alibabacloud-credentials` 1.0.12 的单租户私有服务。通过域名精确白名单限制可操作范围；写操作采用先规划、后提交的两步流程。

## 安全边界与限制

- `/mcp` 的所有请求均须携带 `Authorization: Bearer <MCP_AUTH_TOKEN>`。令牌至少 32 个字符，建议用 `openssl rand -hex 32` 生成；务必保密、定期轮换。`/healthz` 无鉴权，仅显示 `ok`，不代表阿里云凭证或 DNS 操作可用。
- 本服务是单租户私有端点，不是 OAuth 授权服务器。不要把静态 Bearer 令牌当作适合公开分发的通用 MCP 授权方案；公开分发应采用符合 MCP 要求的 OAuth 2.1 授权方案，并另行完成安全设计。
- `ALIDNS_ALLOWED_DOMAINS` 是**精确域名**白名单，不是后缀授权。例如允许 `example.com` 不意味着允许 `sub.example.com`。在阿里云 RAM 中也应尽量收紧权限，不要只依赖应用层白名单。
- `MCP_ALLOWED_HOSTS` 是精确 Host 允许列表，可包含域名和端口；`MCP_ALLOWED_ORIGINS` 是精确 Origin 允许列表。无 `Origin` 的请求允许通过该项检查，但仍必须通过 Host 和 Bearer 鉴权；Origin 检查不替代鉴权。生产环境只配置实际使用的值。
- `prepare_change` 返回的确认令牌是敏感凭证。客户端在 `apply_change` 之前必须向用户展示计划并取得批准，但服务端两步流程**不能证明真人点击**：持有令牌的客户端仍可自行 prepare/apply。仅连接可信客户端。
- 仅支持单进程、单 worker；SQLite 文件需放在持久化目录。不要运行多个副本或多 worker，也不提供事务批量变更、自动回滚或跨系统原子性。
- 写入失败或超时不自动重试；计划会标记为 `failed` 或 `uncertain`，须先人工核查云端实际状态，再决定后续操作。进程异常可能遗留 `executing`，同样不可重放，需核对云端。所有动作的“重新查询 → 写入”均不是原子条件写入，无法阻止控制台或其他客户端在这个窗口内并发修改。
- 应用默认日志不记录 AccessKey 或令牌；不要启用 MCP/HTTP/SDK 的 DEBUG 或请求体日志。审计会保存 DNS 变更前后的内容，TXT 等记录可能包含敏感信息；应限制 SQLite 文件、备份和审计数据的访问权限并按策略清理，切勿将其公开。数据库目录必须由服务用户拥有、权限 `0700`，数据库及 WAL/SHM 必须私有（`0600`）；启动遇到不安全的既有路径会拒绝运行，不会擅自改权限。

## 配置

以下是环境变量说明，示例域名需替换为实际值。列表以英文逗号分隔。

| 变量 | 要求及说明 |
| --- | --- |
| `MCP_AUTH_TOKEN` | 必填；至少 32 个字符，建议 `openssl rand -hex 32` 生成。 |
| `ALIDNS_ALLOWED_DOMAINS` | 必填；精确域名白名单，如 `example.com,example.net`。 |
| `MCP_ALLOWED_HOSTS` | 必填；允许的 Host，如 `127.0.0.1:8000,localhost:8000,dns-mcp.example.com`。端口是 Host 的一部分，非默认端口需写明。 |
| `MCP_ALLOWED_ORIGINS` | 精确 Origin 列表，如 `https://dns-mcp.example.com`；无 Origin 的请求允许。生产环境应明确配置。 |
| `ALIDNS_READ_ONLY` | `false` 允许走两步写入；设为 `true` 启用只读模式。 |
| `ALIDNS_PLAN_TTL_SECONDS` | 计划有效期，示例 `300` 秒。 |
| `ALIDNS_DB_PATH` | SQLite 状态与审计数据库路径，容器内示例 `/data/state.sqlite3`。 |
| `ALIBABA_CLOUD_REGION_ID` | 阿里云地域，默认 `cn-hangzhou`。 |
| `ALIBABA_CLOUD_ACCESS_KEY_ID`、`ALIBABA_CLOUD_ACCESS_KEY_SECRET` | 使用环境变量凭证时提供；不要提交到版本库。 |
| `ALIBABA_CLOUD_SECURITY_TOKEN` | 使用临时凭证时按需提供。 |

云凭证由阿里云官方 `CredentialClient` 默认凭证链解析，可使用上述环境变量，或在 ECS 上考虑 RAM 角色；具体来源、优先级和角色支持以所用官方 credentials 版本的行为与文档为准。应为服务单独配置最小权限 RAM 身份。不要把真实凭证放在镜像、客户端配置、仓库或命令历史中。

## Docker Compose 快速部署

前提：服务器安装 Docker 和 Compose，宿主机安装 Nginx，域名已解析至服务器；已准备 TLS 证书。仓库的 Compose 服务名为 `alidns-mcp`，后端只绑定宿主机 `127.0.0.1:8000`；Nginx 安装在宿主机，负责公网 HTTPS。确认服务器防火墙仅开放需要的 80/443 等端口，不要对公网开放后端 8000。

1. 在项目根目录创建 `.env`，限制权限（如 `chmod 600 .env`），并填入以下配置。将占位值替换为实际值，**不要提交此文件**；如使用 ECS RAM 角色，是否删除环境变量凭证项以及如何配置角色，以官方凭证链实际行为为准。

   ```dotenv
   MCP_AUTH_TOKEN=<至少32字符的随机令牌>
   ALIDNS_ALLOWED_DOMAINS=example.com,example.net
   MCP_ALLOWED_HOSTS=127.0.0.1:8000,localhost:8000,dns-mcp.example.com
   MCP_ALLOWED_ORIGINS=https://dns-mcp.example.com
   ALIDNS_READ_ONLY=false
   ALIDNS_PLAN_TTL_SECONDS=300
   ALIDNS_DB_PATH=/data/state.sqlite3
   ALIBABA_CLOUD_REGION_ID=cn-hangzhou
   ALIBABA_CLOUD_ACCESS_KEY_ID=<RAM身份的AccessKey ID>
   ALIBABA_CLOUD_ACCESS_KEY_SECRET=<RAM身份的AccessKey Secret>
   # 使用临时凭证时填写：
   # ALIBABA_CLOUD_SECURITY_TOKEN=<临时安全令牌>
   ```

   在受信任的终端运行 `openssl rand -hex 32` 生成令牌并安全填入 `.env`；不要复用示例或将生成结果写入日志。确认 Compose 实际把所需变量传入容器，且为 `/data` 配置持久卷并限制宿主机访问权限。

2. 在项目目录执行：

   ```sh
   docker compose up -d --build alidns-mcp
   docker compose ps
   curl --fail http://127.0.0.1:8000/healthz
   ```

   健康检查预期仅显示 `ok`。不要将令牌直接写进 shell 命令行或截图中。

3. 参照 `deploy/ram-policy.json.example` 给服务使用的 RAM 身份授权；参照 `deploy/nginx.conf.example` 配置宿主机 Nginx，替换域名与证书路径，并确保域名也在 `MCP_ALLOWED_HOSTS`、Origin 在 `MCP_ALLOWED_ORIGINS` 中。检查并重载：

   ```sh
   sudo nginx -t && sudo systemctl reload nginx
   ```

   之后客户端使用 `https://dns-mcp.example.com/mcp`，并验证证书、鉴权和访问限制。部署前检查实际 Compose 端口映射、环境传递及持久卷，切勿将配置文件中的占位值视为真实密钥。

## 原生 Python 部署

需要 Python 3.12+。在项目根目录创建虚拟环境并安装项目：

```sh
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.lock
python -m pip install --no-deps .
```

在受保护的服务环境中设置上表环境变量；将 `ALIDNS_DB_PATH` 改为运行用户可写、受限且持久化的绝对路径，例如 `/var/lib/alidns-mcp/state.sqlite3`。使用项目提供的启动入口：

```sh
alidns-mcp
```

服务应仅监听 `127.0.0.1:8000`，使用单进程单 worker；再用上面的健康检查及宿主机 Nginx 配置接入。以项目实际服务管理器配置为准，不要使用多 worker 示例。不要在公开网络上直接暴露原生服务。

## RAM 最小动作权限

示例策略 `deploy/ram-policy.json.example` 仅包含：

- 查询：`alidns:DescribeDomains`、`alidns:DescribeDomainRecords`、`alidns:DescribeDomainRecordInfo`。
- 记录变更：`alidns:AddDomainRecord`、`alidns:UpdateDomainRecord`、`alidns:DeleteDomainRecord`、`alidns:SetDomainRecordStatus`。

不包含添加或删除域名的操作。只读部署应删除四个记录变更 Action，并同时设置 `ALIDNS_READ_ONLY=true`。示例 `Resource` 使用 `*`，**不是域名级 RAM 限制**。若要在 RAM 层按域名收紧，须依据阿里云最新 RAM 文档逐项确认这些 Action 对资源类型、资源级授权与条件键的支持后另行配置；不要假设某个 ARN 可用。应用白名单是额外限制，不替代 RAM 最小权限。

## 客户端配置

以下为通用示意；不同 MCP 客户端的 JSON 字段和环境变量插值语法可能不同，请依客户端文档调整。`${MCP_AUTH_TOKEN}` 表示从客户端安全环境读取令牌的占位符，**不是所有客户端都支持自动展开**；若不支持，应使用其密钥管理功能，切勿提交实际令牌。

```json
{
  "mcpServers": {
    "alidns": {
      "url": "https://dns-mcp.example.com/mcp",
      "headers": {
        "Authorization": "Bearer ${MCP_AUTH_TOKEN}"
      }
    }
  }
}
```

## 工具与写入流程

- `list_domains(page_number, page_size)`：列出允许访问的域名。
- `list_records(domain, page_number, page_size, rr_keyword, record_type)`：查询指定白名单域名的记录。
- `get_record(domain, record_id)`：查询记录详情。
- `prepare_change(domain, operation, record_id?, rr?, record_type?, value?, ttl?, priority?, line?, status?)`：只查询云端、不修改 DNS，但会在本地写入计划与审计；返回 `before`、`after` 及随机、短期有效的 `confirmation_token`；`operation` 为 `add`、`update`、`delete` 或 `set_status`，工具状态为 `ENABLE` 或 `DISABLE`（适配层转换为云 API 的 `Enable` / `Disable`）。
- `apply_change(plan_id, confirmation_token)`：提交计划。服务端检查过期、单次使用及目标记录变更情况；计划和审计保存在 SQLite 中。
- `list_audit(limit)`：查询审计记录；结果可能含敏感 DNS 数据。

客户端应先调用 `prepare_change`，向用户展示域名、动作、`before` 和 `after` 并取得明确批准，然后才调用 `apply_change`。令牌不要写入日志、聊天记录或持久化到不受保护的位置。发生 `failed`、`uncertain`、超时或结果不明时，先人工查询阿里云实际记录，不要盲目重放；根据核查结果重新准备计划。过期、已使用或目标记录发生变化时应重新查询并准备计划。

## 离线测试

在虚拟环境中安装测试依赖并运行：

```sh
python -m pip install '.[test]'
pytest
```

测试应全程使用 mock，不连接真实服务器或阿里云，也不使用真实凭证。安装依赖可能需要访问包索引；若运行环境必须完全离线，请预先准备可信的本地依赖包源。

## 支持范围与交付验证

支持 `A`、`AAAA`、`CNAME`、`MX`、`TXT`、`NS`、`SRV`、`CAA`、`REDIRECT_URL`、`FORWARD_URL`。TTL 限定 60–86400 秒，MX 优先级 1–50；阿里云套餐、线路和记录值格式的额外约束由云端判断。`rr` 使用相对于当前 zone 的记录名（根记录填 `@`）；国际化名称请用 punycode。这里的“管理域名”指 DNS 解析记录，不含域名注册、转移、添加/删除域名、DNSSEC、权重编辑或批量事务。`get_record` 合并详情与列表快照，展示/比对列表中的权重和负载均衡状态，但不修改这些字段。

当前代码已通过 **60 项离线测试**，包括官方 MCP Python 客户端与内存 HTTP 传输的协议交互，以及官方阿里云 SDK 请求参数序列化。没有使用真实 AccessKey、没有调用真实阿里云 API、没有部署到服务器。当前本地环境无 Docker，**容器镜像尚未实际构建运行**；正式使用前须在目标服务器验证镜像、HTTPS、RAM 权限，并先对测试域名验收。详细结果见 `TESTING.md`。
