# 验证记录

交付版本：0.1.0。仅代码交付，没有部署、没有配置任何实际 MCP 客户端、没有访问真实阿里云 DNS。

## 已验证

- Python 3.12.16 / Linux aarch64，官方 MCP SDK 1.30.0。
- `PYTHONPATH=src python -m pytest -q`：**60 passed**。一条 Starlette TestClient 使用 httpx 的弃用提醒，仅影响未来测试依赖迁移，不是运行失败。
- `pip check`：No broken requirements found。
- 全部源码 `compileall` 通过。
- Nginx 1.26.3：将模板包在独立的临时 http 配置中、使用临时自签名证书后，`nginx -t` 通过；未启动或重载 Nginx。

## 覆盖内容

1. 域名精确白名单、跨域 record_id 拒绝、分页参数校验。
2. 新增、修改、删除、启用/暂停的 prepare/apply 流程；prepare 不写云。
3. 错误令牌、到期、单次使用、并发重复提交仅执行一次。
4. 修改前快照及新增匹配集变化拒绝提交；权重从列表补入快照并检测变化。
5. 只读模式、SQLite 重启恢复、确认令牌只存摘要、审计无明文确认令牌。
6. 云调用失败脱敏、precondition 失败不写云、写入异常标 uncertain 并禁止重放。
7. 私有存储目录/文件权限，拒绝不安全权限、符号链接及硬链接。
8. 真实官方 SDK 请求模型的 COMBINATION 过滤参数、Enable/Disable 状态、增改删字段序列化（仅序列化，不发请求）。
9. ASGI 端点 Bearer、Host、Origin、重复 Authorization 拒绝；健康检查。
10. JSON-RPC initialize → tools/list → prepare → apply 的完整离线 HTTP 交互。
11. 官方 MCP Python ClientSession + Streamable HTTP 客户端，经内存 ASGI HTTP 传输完成初始化、列工具、调用工具。
12. 无状态请求不能关闭共享数据库：连续 MCP 请求可正常写计划和提交。

## 尚未验证 / 上线前必做

- 当前环境无 Docker：**未实际构建/运行 Docker 镜像或 Compose**。
- 未验证真实 RAM 权限、云端响应/套餐/线路限制、凭证来源、限额和 DNS 生效时间。Mock 和 SDK 序列化测试不能替代真实 API 契约验收。
- 未验证目标机器的 TLS 证书、公网可达性、Nginx 转发和防火墙。
- 应先用测试域名配置只读模式，验证查询；再明确批准后，针对测试记录验收新增/修改/暂停/启用/删除。
- 不保证跨系统原子性；所有前置检查与云写入之间均存在并发窗口。`executing` / `uncertain` 必须人工对账，禁止盲目重放。
- 双阶段令牌不是独立的人审系统；可信客户端仍须落实真实用户批准，不要自动串联 prepare/apply。
