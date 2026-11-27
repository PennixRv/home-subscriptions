# SublinkPro 订阅发布器

由同一 Compose 管理官方 SublinkPro、自有发布器和无网络的 Mihomo 校验服务。发布器只接续已有的 OpenClash 和 FlClash 原生订阅，不创建、重签或另行托管分享。两端从同一个 `home-rules` 批次和节点快照派生，共用有序规则、节点编号、策略组和默认 DNS 配置；仅允许端别增加 fake-IP 例外。SublinkPro 自行管理节点来源和模板，客户端自身配置不在此项目维护。

## 本地验证

需要 Python 3.12 或更新版、PyYAML、Node.js 和 Docker Compose。测试只使用合成数据，不指向现有服务。

```sh
python3 -m unittest -v
docker build --tag home-subscriptions:local .
python3 smoke_compose.py
```

## 部署边界

- 将 `compose.env.example` 和 `publisher.example.json` 的参数写入私有部署目录。`api` 指向不经重试代理的管理入口；同一入口用于受限原生清单，必须对照 SublinkPro 实际看到的来源地址验证 `inventory_cidr`。`verify_origin` 是客户端使用的 HTTPS 分享入口，不用管理 API 代替。
- 对现有服务做原位接续。保留实际 Compose 项目、应用镜像摘要、数据库、模板、日志、访问权限和出站路径；物理挂载、反代、出站网桥以及其他部署专属配置由部署端管理。没有完成核对前，不用通用示例覆盖现役 Compose 配置。`docker compose config -q` 只检查合成配置，不证明持久状态或网络等价。
- `PUBLISHER_STATE` 必须接续在用编号、分享登记与锁。发布器得以写入自身状态和私有校验暂存区，规则、数据库、模板、配置和密钥只读。不要增加 Docker socket 或为了规避 SQLite WAL 不可读而将数据库改为可写。故障时保留状态以便核对，禁止把暂存区或节点配置上传为 CI 工件。
- `PUBLISH_SCHEDULE_ENABLED=0` 为默认。已知旧发布任务停止、两条原生分享回读且隔离演练通过后，才启用自动调度。按上海时间每小时 `05`、`35` 分运行，停机后不重放积压时段。手动发布同样持有 `.publish.lock`：`docker compose exec publisher python3 /app/publisher.py publish`。

## 中断处理

若存在旧格式 `pending-release.json`，应由它所属的现役发布器结清再迁移，不把它转写成新版本。新格式在每次模板写入或恢复前记录写入意图。请求结果未知时，调度不会继续，普通发布与恢复也拒绝请求。

`docker compose exec publisher python3 /app/publisher.py pending-digest` 只打印当前待恢复记录的摘要。摘要匹配只防止对错事务执行恢复，**不是服务端已停止处理旧请求的证明**。仅当维护者已经停掉其他管理写入、验证原请求不可能继续执行，并按该部署经过演练的步骤恢复原生服务后，才可用 `recover --settled-digest <摘要>` 明确处理当前事务。没有证明时不执行；遇到陌生内容、绑定漂移或恢复请求再次中断则继续停写，不覆盖整个数据库。成功恢复需两条原生分享逐条回读；结清后移除本轮前态，不另留旧部署备份。
