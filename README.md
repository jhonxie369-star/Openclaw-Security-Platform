# Openclaw Security Platform

面向 OpenClaw 的运行时安全防护平台。监控并阻断 AI Agent 在用户机器上执行的高危操作（反弹 Shell、凭证窃取、破坏性命令等），支持多机集中管理、细粒度策略下发、动态规则热更新。

---

## 项目构成

```
Openclaw-Platform/
├── platform-server/        # 控制面：Node.js + Fastify + PostgreSQL
├── platform-ui/            # Web UI：React + AntD + Vite（暗色主题）
├── guard-client/           # 数据面：OpenClaw plugin（TypeScript）
├── rules/                  # YAML 规则仓库（54 条内置规则）
├── server.sh               # 服务启停脚本
└── README.md               # 本文件
```

### 三端职责

| 组件 | 进程形态 | 主要职责 |
|------|---------|---------|
| **guard-client** | OpenClaw gateway 的 plugin | 拦截 `before_tool_call`，按规则检测，命中后上报 + 可选阻断 |
| **platform-server** | 单进程后端（3300 端口） | 规则/策略 CRUD、Agent 认证、心跳、事件入库、Agent 升级分发 |
| **platform-ui** | 静态资源（由 server 托管 `/web`） | 管理员 Web 控制台 |

---

## 核心概念

### 规则（Rule）
一条检测逻辑。包含：
- **applies_to**：作用点（`exec` / `write` / `edit`，对应 OpenClaw hook 点）
- **engine** + **engine_config**：检测引擎和配置
  - 已实现：`regex`, `keyword`
  - 预留：`llm`, `hybrid`, `ast`, `custom`
- **severity**：严重级别（critical / high / medium / low）

### 策略（Policy）
规则集合 + 运行参数：
- **rule_ids**：包含哪些规则
- **default_mode**：命中后的行为
  - `monitor`：仅上报
  - `enforce`：按 severity 决定阻断
- **rule_overrides**：个别规则的行为覆盖（强制监控 / 强制阻断）
- **block_severity**：哪些严重级别会真正阻断（仅 enforce 生效）

### 绑定（Binding）
策略怎么下发到机器。四种方式：
1. `all`：所有机器
2. `machine`：指定 agent_id
3. `group` + `cluster/namespace`：集群命名空间组
4. `group` + `label:role=web`：标签选择器（动态匹配）

### 多策略合并
一台机器可以同时命中多个策略，按"最严格"合并：
- `rule_ids`：并集
- `default_mode`：`enforce > monitor`
- `block_severity`：并集
- `heartbeat_interval`：取最小（更频繁）
- 同一规则的 mode：`enforce > monitor`

---

## 快速开始

### 环境依赖
- Node.js 18+
- PostgreSQL 14+（默认 `localhost:5433`）

### 启动
```bash
# 1. 初始化数据库
cd platform-server
cp .env.example .env  # 填入 DB 密码等
npm install
npm run migrate

# 2. 构建 UI 并启动 server
cd ../platform-ui
npm install
npm run build

cd ../platform-server
npm run build
cd ..
./server.sh start

# 3. 打开 Web UI
# http://localhost:3300/web
```

### 接入第一台机器
1. UI 进入"Agent 接入"页面
2. 生成 enrollment token
3. 按页面生成的一键安装脚本在目标机器执行
4. 稍等 30 秒回到 UI，机器会出现在"机器管理"页

---

## 核心流程

### Agent 心跳 + 规则下发
```
Agent 启动 → 内存规则池为空
       ↓
每 30s 心跳，带上自己的 policy_version
       ↓
Server 计算该机器命中的所有策略 → 合并 → 算 policy_version（SHA256）
       ↓
version 变了？
  ├ 是 → 返回完整 rules[] + 新 version
  │     Agent 整包替换内存规则池（<1ms 原子切换）
  └ 否 → 返回空 rules[]（100 字节响应）
```

详见下文"核心流程"章节。

### 命中检测
```
OpenClaw 调用 guard-client 的 before_tool_call hook
       ↓
按工具名路由到 op（exec/write/edit）
       ↓
遍历适用该 op 的规则，首条命中即返回
       ↓
查 rule_mode_map[rule_id]（多策略合并后的模式）
  ├ enforce + severity ∈ block_severity → 阻断
  └ 其他                                    → 仅上报
       ↓
事件入队，下一次批量上报到 platform
```

### 规则修改（三种入口，同一 API）
| 入口 | 场景 | X-Source header |
|------|------|-----|
| Web UI | 管理员点击编辑 | `ui` |
| YAML 文件 + `rules-sync` CLI | Detection as Code / Git 管理 | `yaml` |
| REST API | AI/Script 自动化 | `api` |

统一落库 `guard_rules` 表，客户端下次心跳自动同步。

### Agent 升级
1. 管理员在"Agent 版本管理"页上传新 tgz
2. 选择要升级的机器（下拉可多选）
3. 机器下次心跳收到升级指令 → 下载 tgz → 校验 SHA256 → `openclaw plugins install`
4. **OpenClaw 会自动重启 gateway 加载新版本**（注意：会中断当前 AI 任务）

---

## Web UI 页面

| 页面 | 路径 | 说明 |
|------|------|------|
| 机器管理 | `/web/machine-management` | 机器列表、标签管理、删除机器 |
| 规则管理 | `/web/guard-rules` | 规则 CRUD + 测试 |
| 策略管理 | `/web/policies` | 策略 CRUD + 下发绑定 |
| Agent 接入 | `/web/agent-onboarding` | 生成 token + 一键脚本 |
| Agent 版本管理 | `/web/agent-releases` | 上传 tgz + 版本推送 |
| 审计日志 | `/web/runtime-audit-log` | 命中事件历史 |

---

## 开发

### 服务管理
```bash
./server.sh start      # 启动
./server.sh stop       # 停止
./server.sh restart    # 重启
./server.sh status     # 状态
./server.sh logs       # 看日志（tail -f /tmp/openclaw-server.log）
```

### YAML 规则同步
```bash
cd platform-server
npm run rules:diff     # 对比 rules/*.yaml 和 DB
npm run rules:sync     # 把 YAML 推到 DB
npm run rules:export   # 从 DB 导出为 YAML（用于 Git 同步）
```

### UI 热开发
```bash
cd platform-ui
npm run dev            # vite dev server，通常 :5173
```

### Agent 本地构建
```bash
cd guard-client
npm run build          # tsup 打包到 dist/
npm pack               # 生成 guard-client-<version>.tgz
```

---

## 数据库

核心表：
- `guard_rules` - 规则（含 engine/engine_config/applies_to/severity）
- `guard_rule_categories` - 规则分类字典
- `guard_policies` - 策略（含 default_mode/rule_overrides/block_severity）
- `guard_policy_bindings` - 策略→目标绑定（all/machine/group 三种 target_type）
- `pods` - 机器（含 labels JSONB、guard_plugin_version、upgrade_status）
- `agent_releases` - Agent 版本仓库
- `command_events` - 命中事件
- `bootstrap_tokens` - Enrollment token（支持注销）

详细 schema 见 `platform-server/init-db.sql`。

---

## 安全模型

- **控制面 ↔ Agent**：双层鉴权
  - 首次注册：Enrollment token（X-Enrollment-Token 头，单次/限次使用，可注销）
  - 后续请求：Agent token（`Bearer agt.<clientId>.<secret>`）
- **Admin API**：HTTP Basic auth（用户名密码在 `.env`）
- **数据面 ↔ Gateway**：OpenClaw plugin 沙箱，通过 hook 拦截工具调用

规则修改来源追踪：每条规则记录 `last_modified_source = ui | yaml | api`，冲突时软提示（不硬锁）。

---

## 约束与已知行为

- **Agent 升级会重启 gateway**：OpenClaw 检测到插件版本变化自动发 SIGUSR1，**会中断当前正在运行的 AI 任务**。这是 OpenClaw 设计行为，平台无法抑制。建议避开业务高峰期推送。
- **单线程检测引擎**：实测 20 万 QPS 吞吐，规则数量级到 1000 条以内完全够用。
- **整包规则替换**：规则变化时服务端返回全量规则，Agent 原子切换（利用 Node.js 单线程 + 引用赋值，无半新半旧状态）。
- **时间存储**：所有 `timestamp without time zone` 列都存 UTC。pg 驱动注册了类型解析器保证正确时区行为。

---

## 文档

- `rules/README.md` - 规则 YAML 格式 + 三种修改方式说明

---

## License

内部项目，未公开发布。
