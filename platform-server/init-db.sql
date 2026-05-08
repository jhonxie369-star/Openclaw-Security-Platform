-- Openclaw Security Platform 数据库初始化脚本

-- 1. Pods 表（终端 Pod 注册信息）
CREATE TABLE IF NOT EXISTS pods (
  pod_id VARCHAR(255) PRIMARY KEY,
  agent_id VARCHAR(64),
  display_name VARCHAR(255),
  cluster_name VARCHAR(255) NOT NULL,
  namespace VARCHAR(255) NOT NULL,
  pod_ip VARCHAR(50),
  previous_pod_ip VARCHAR(50),
  ip_changed_at TIMESTAMP,
  hostname VARCHAR(255),
  metadata JSONB DEFAULT '{}',
  last_heartbeat TIMESTAMP NOT NULL DEFAULT NOW(),
  created_at TIMESTAMP NOT NULL DEFAULT NOW(),
  guard_policy_version VARCHAR(64),
  guard_policy_applied BOOLEAN NOT NULL DEFAULT FALSE,
  guard_policy_target_matched BOOLEAN NOT NULL DEFAULT FALSE,
  guard_policy_enabled BOOLEAN NOT NULL DEFAULT TRUE,
  guard_block_on_violation BOOLEAN NOT NULL DEFAULT FALSE,
  guard_block_severity TEXT[] NOT NULL DEFAULT ARRAY['critical']::TEXT[],
  guard_heartbeat_interval INTEGER NOT NULL DEFAULT 30,
  guard_rule_count INTEGER NOT NULL DEFAULT 0,
  guard_rule_count_by_op JSONB NOT NULL DEFAULT '{}'::JSONB,
  guard_plugin_version VARCHAR(64),
  guard_last_policy_at TIMESTAMP
);

ALTER TABLE pods ADD COLUMN IF NOT EXISTS agent_id VARCHAR(64);
ALTER TABLE pods ADD COLUMN IF NOT EXISTS display_name VARCHAR(255);
ALTER TABLE pods ADD COLUMN IF NOT EXISTS previous_pod_ip VARCHAR(50);
ALTER TABLE pods ADD COLUMN IF NOT EXISTS ip_changed_at TIMESTAMP;
ALTER TABLE pods ADD COLUMN IF NOT EXISTS guard_policy_version VARCHAR(64);
ALTER TABLE pods ADD COLUMN IF NOT EXISTS guard_policy_applied BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE pods ADD COLUMN IF NOT EXISTS guard_policy_target_matched BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE pods ADD COLUMN IF NOT EXISTS guard_policy_enabled BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE pods ADD COLUMN IF NOT EXISTS guard_block_on_violation BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE pods ADD COLUMN IF NOT EXISTS guard_block_severity TEXT[] NOT NULL DEFAULT ARRAY['critical']::TEXT[];
ALTER TABLE pods ADD COLUMN IF NOT EXISTS guard_heartbeat_interval INTEGER NOT NULL DEFAULT 30;
ALTER TABLE pods ADD COLUMN IF NOT EXISTS guard_rule_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE pods ADD COLUMN IF NOT EXISTS guard_rule_count_by_op JSONB NOT NULL DEFAULT '{}'::JSONB;
ALTER TABLE pods ADD COLUMN IF NOT EXISTS guard_plugin_version VARCHAR(64);
ALTER TABLE pods ADD COLUMN IF NOT EXISTS guard_last_policy_at TIMESTAMP;
ALTER TABLE pods ADD COLUMN IF NOT EXISTS labels JSONB NOT NULL DEFAULT '{}'::JSONB;

CREATE INDEX IF NOT EXISTS idx_pods_labels ON pods USING GIN(labels);

CREATE INDEX IF NOT EXISTS idx_pods_cluster ON pods(cluster_name);
CREATE INDEX IF NOT EXISTS idx_pods_namespace ON pods(namespace);
CREATE INDEX IF NOT EXISTS idx_pods_heartbeat ON pods(last_heartbeat);
CREATE UNIQUE INDEX IF NOT EXISTS idx_pods_agent_id_unique ON pods(agent_id) WHERE agent_id IS NOT NULL;

-- 2. Security Events 表（安全事件）
CREATE TABLE IF NOT EXISTS security_events (
  id SERIAL PRIMARY KEY,
  event_id VARCHAR(255) UNIQUE NOT NULL,
  category VARCHAR(100) NOT NULL,
  sub_category VARCHAR(100) NOT NULL,
  sub_category_description TEXT,
  threat_level VARCHAR(20) NOT NULL,
  event_time TIMESTAMP NOT NULL,
  recommendation TEXT,
  event_info TEXT,
  pod_id VARCHAR(255),
  cluster_name VARCHAR(255),
  namespace VARCHAR(255),
  pod_ip VARCHAR(50),
  created_at TIMESTAMP NOT NULL DEFAULT NOW()
);

ALTER TABLE security_events ADD COLUMN IF NOT EXISTS pod_ip VARCHAR(50);

CREATE INDEX IF NOT EXISTS idx_security_event_time ON security_events(event_time);
CREATE INDEX IF NOT EXISTS idx_security_category ON security_events(category);
CREATE INDEX IF NOT EXISTS idx_security_threat_level ON security_events(threat_level);
CREATE INDEX IF NOT EXISTS idx_security_pod_id ON security_events(pod_id);

-- 3. Gateway Auth Logs 表（Gateway 认证日志）
CREATE TABLE IF NOT EXISTS gateway_auth_logs (
  id SERIAL PRIMARY KEY,
  event_id VARCHAR(255) UNIQUE NOT NULL,
  event_type VARCHAR(50) NOT NULL,
  log_timestamp TIMESTAMP NOT NULL,
  conn_id VARCHAR(255),
  remote_ip VARCHAR(50),
  client VARCHAR(100),
  client_version VARCHAR(50),
  disconnect_code VARCHAR(50),
  disconnect_reason TEXT,
  auth_mode VARCHAR(50),
  auth_reason TEXT,
  user_agent TEXT,
  subsystem VARCHAR(100),
  log_level VARCHAR(20),
  runtime VARCHAR(50),
  runtime_version VARCHAR(50),
  hostname VARCHAR(255),
  log_file TEXT,
  raw_line TEXT,
  pod_id VARCHAR(255),
  cluster_name VARCHAR(255),
  namespace VARCHAR(255),
  created_at TIMESTAMP NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_gateway_auth_timestamp ON gateway_auth_logs(log_timestamp);
CREATE INDEX IF NOT EXISTS idx_gateway_auth_type ON gateway_auth_logs(event_type);
CREATE INDEX IF NOT EXISTS idx_gateway_auth_pod_id ON gateway_auth_logs(pod_id);

-- 4. Token Usage 表（Token 使用量）
CREATE TABLE IF NOT EXISTS token_usage (
  id SERIAL PRIMARY KEY,
  event_id VARCHAR(255) UNIQUE NOT NULL,
  session_key VARCHAR(255),
  agent_id VARCHAR(255),
  model VARCHAR(100),
  input_tokens INTEGER,
  output_tokens INTEGER,
  total_tokens INTEGER,
  cache_read_tokens INTEGER,
  cache_write_tokens INTEGER,
  event_time TIMESTAMP NOT NULL,
  extra_info JSONB DEFAULT '{}',
  pod_id VARCHAR(255),
  cluster_name VARCHAR(255),
  namespace VARCHAR(255),
  created_at TIMESTAMP NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_token_usage_time ON token_usage(event_time);
CREATE INDEX IF NOT EXISTS idx_token_usage_model ON token_usage(model);
CREATE INDEX IF NOT EXISTS idx_token_usage_pod_id ON token_usage(pod_id);

-- 5. Tool Call Logs 表（工具调用日志）
CREATE TABLE IF NOT EXISTS tool_call_logs (
  id SERIAL PRIMARY KEY,
  event_id VARCHAR(255) UNIQUE NOT NULL,
  session_key VARCHAR(255),
  agent_id VARCHAR(255),
  run_id VARCHAR(255),
  tool_call_id VARCHAR(255),
  tool_name VARCHAR(100),
  params JSONB DEFAULT '{}',
  result JSONB DEFAULT '{}',
  is_success BOOLEAN,
  error_message TEXT,
  duration_ms INTEGER,
  event_time TIMESTAMP NOT NULL,
  action VARCHAR(20) DEFAULT 'allow',
  pod_id VARCHAR(255),
  cluster_name VARCHAR(255),
  namespace VARCHAR(255),
  created_at TIMESTAMP NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_tool_call_time ON tool_call_logs(event_time);
CREATE INDEX IF NOT EXISTS idx_tool_call_tool_name ON tool_call_logs(tool_name);
CREATE INDEX IF NOT EXISTS idx_tool_call_pod_id ON tool_call_logs(pod_id);
CREATE INDEX IF NOT EXISTS idx_tool_call_action ON tool_call_logs(action);

-- 6. Command Events 表（guard-client 运行时检测事件）
CREATE TABLE IF NOT EXISTS command_events (
  id SERIAL PRIMARY KEY,
  event_id VARCHAR(255) UNIQUE NOT NULL,
  pod_id VARCHAR(255),
  cluster_name VARCHAR(255) DEFAULT 'default',
  namespace VARCHAR(255) DEFAULT 'default',
  command TEXT NOT NULL,
  tool_name VARCHAR(100) DEFAULT 'exec',
  op_point VARCHAR(20),                          -- OpenClaw hook 点：exec/write/edit/...
  rule_id VARCHAR(255) NOT NULL,
  severity VARCHAR(20) NOT NULL,
  reason TEXT,
  category VARCHAR(100),
  action VARCHAR(20) DEFAULT 'allow',
  -- 引擎元数据
  decision_engine VARCHAR(32),                   -- regex/llm/hybrid/... 哪个引擎判定的
  confidence NUMERIC(3,2),                       -- LLM 给的置信度
  llm_reasoning TEXT,                            -- LLM 判定的理由
  llm_tokens JSONB,                              -- LLM 调用的 token 消耗
  event_time TIMESTAMP NOT NULL,
  session_key VARCHAR(255),
  run_id VARCHAR(255),
  tool_call_id VARCHAR(255),
  created_at TIMESTAMP NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_command_events_time ON command_events(event_time);
CREATE INDEX IF NOT EXISTS idx_command_events_pod_id ON command_events(pod_id);
CREATE INDEX IF NOT EXISTS idx_command_events_severity ON command_events(severity);
CREATE INDEX IF NOT EXISTS idx_command_events_action ON command_events(action);
CREATE INDEX IF NOT EXISTS idx_command_events_cluster ON command_events(cluster_name, namespace);
CREATE INDEX IF NOT EXISTS idx_command_events_op_point ON command_events(op_point);
CREATE INDEX IF NOT EXISTS idx_command_events_engine ON command_events(decision_engine);

-- 7. Guard 策略表（客户端 heartbeat 拉取）
CREATE TABLE IF NOT EXISTS guard_policy (
  id INTEGER PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  policy_version VARCHAR(64) NOT NULL DEFAULT '1.1.0',
  block_on_violation BOOLEAN NOT NULL DEFAULT FALSE,
  block_severity TEXT[] NOT NULL DEFAULT ARRAY['critical']::TEXT[],
  heartbeat_interval INTEGER NOT NULL DEFAULT 30,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  target_scope VARCHAR(20) NOT NULL DEFAULT 'all' CHECK (target_scope IN ('all', 'pods', 'groups')),
  target_pod_ids TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  target_groups TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  updated_at TIMESTAMP NOT NULL DEFAULT NOW()
);

ALTER TABLE guard_policy ADD COLUMN IF NOT EXISTS target_scope VARCHAR(20) NOT NULL DEFAULT 'all';
ALTER TABLE guard_policy ADD COLUMN IF NOT EXISTS target_pod_ids TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[];
ALTER TABLE guard_policy ADD COLUMN IF NOT EXISTS target_groups TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[];

INSERT INTO guard_policy (id, policy_version)
VALUES (1, '1.1.0')
ON CONFLICT (id) DO NOTHING;

-- 8. Guard 动态规则表
--    检测引擎抽象：engine + engine_config 支持 regex / llm / hybrid / keyword / ast / custom
--    作用点抽象：applies_to 数组，对应 OpenClaw hook 点（exec/write/edit，未来扩展 read/network/delete）
CREATE TABLE IF NOT EXISTS guard_rules (
  id                    SERIAL PRIMARY KEY,
  rule_id               VARCHAR(128) UNIQUE NOT NULL,
  name                  VARCHAR(255) NOT NULL,
  description           TEXT,

  -- 分类与标签
  category              VARCHAR(64) NOT NULL,
  tags                  TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  severity              VARCHAR(20) NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low')),

  -- 作用点：OpenClaw hook 点子集（exec/write/edit）
  applies_to            TEXT[] NOT NULL DEFAULT ARRAY['exec','write','edit']::TEXT[] CHECK (array_length(applies_to, 1) >= 1),

  -- 检测引擎抽象
  engine                VARCHAR(32) NOT NULL DEFAULT 'regex' CHECK (engine IN ('regex','keyword','ast','llm','hybrid','custom')),
  engine_config         JSONB NOT NULL DEFAULT '{}'::JSONB,
  -- regex:   { pattern: "...", flags: "i" }
  -- keyword: { keywords: ["..."], case_sensitive: false }
  -- llm:     { model, prompt_template, threshold, timeout_ms }
  -- hybrid:  { prefilter: {...}, llm: {...}, fallback_on_llm_error }

  -- 判定模式
  decision_mode         VARCHAR(20) NOT NULL DEFAULT 'deterministic' CHECK (decision_mode IN ('deterministic','probabilistic')),
  confidence_threshold  NUMERIC(3,2),

  -- 执行模式（sync 同步阻断 / async 异步只告警，LLM 引擎预留）
  execution_mode        VARCHAR(20) NOT NULL DEFAULT 'sync' CHECK (execution_mode IN ('sync','async')),

  -- 命中后给审计人员看的解释
  reason                TEXT NOT NULL,

  -- 运营字段
  "references"          TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  false_positive        TEXT,
  test_positive         TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  test_negative         TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],

  -- 生命周期
  status                VARCHAR(20) NOT NULL DEFAULT 'published' CHECK (status IN ('draft','testing','published','deprecated')),
  version               INTEGER NOT NULL DEFAULT 1,
  enabled               BOOLEAN NOT NULL DEFAULT TRUE,

  -- 修改来源追踪（支持三种修改方式：UI / YAML sync / API）
  last_modified_source  VARCHAR(20) NOT NULL DEFAULT 'api' CHECK (last_modified_source IN ('ui','yaml','api')),
  last_modified_by      VARCHAR(128),

  created_at            TIMESTAMP NOT NULL DEFAULT NOW(),
  updated_at            TIMESTAMP NOT NULL DEFAULT NOW(),
  created_by            VARCHAR(64),
  updated_by            VARCHAR(64)
);

CREATE INDEX IF NOT EXISTS idx_guard_rules_enabled ON guard_rules(enabled);
CREATE INDEX IF NOT EXISTS idx_guard_rules_severity ON guard_rules(severity);
CREATE INDEX IF NOT EXISTS idx_guard_rules_category ON guard_rules(category);
CREATE INDEX IF NOT EXISTS idx_guard_rules_applies_to ON guard_rules USING GIN(applies_to);
CREATE INDEX IF NOT EXISTS idx_guard_rules_engine ON guard_rules(engine);
CREATE INDEX IF NOT EXISTS idx_guard_rules_status ON guard_rules(status);
CREATE INDEX IF NOT EXISTS idx_guard_rules_last_modified_source ON guard_rules(last_modified_source);

-- 8.1 规则分类字典（UI 分类树用）
CREATE TABLE IF NOT EXISTS guard_rule_categories (
  code        VARCHAR(64) PRIMARY KEY,
  name        VARCHAR(128) NOT NULL,
  parent_code VARCHAR(64),
  description TEXT,
  sort_order  INTEGER NOT NULL DEFAULT 0,
  created_at  TIMESTAMP NOT NULL DEFAULT NOW()
);

INSERT INTO guard_rule_categories (code, name, parent_code, sort_order) VALUES
  ('intrusion',              '入侵行为',       NULL,                10),
  ('reverse-shell',          '反弹 Shell',     'intrusion',         11),
  ('privilege-escalation',   '权限提升',       'intrusion',         12),
  ('persistence',            '持久化',         'intrusion',         13),
  ('exfiltration',           '数据外带',       NULL,                20),
  ('webhook-upload',         'Webhook 上传',   'exfiltration',      21),
  ('dns-tunnel',             'DNS 隧道',       'exfiltration',      22),
  ('credential-theft',       '凭证窃取',       NULL,                30),
  ('hardcoded-secret',       '硬编码凭证',     'credential-theft',  31),
  ('ssh-key-read',           'SSH 密钥访问',   'credential-theft',  32),
  ('supply-chain',           '供应链攻击',     NULL,                40),
  ('dangerous-command',      '危险命令',       NULL,                50),
  ('download-execute',       '下载并执行',     'dangerous-command', 51),
  ('destructive',            '破坏性操作',     'dangerous-command', 52),
  ('other',                  '其他',           NULL,                99)
ON CONFLICT (code) DO NOTHING;

DROP VIEW IF EXISTS v_global_threat_overview;

-- 9. 视图：全局威胁态势
CREATE OR REPLACE VIEW v_global_threat_overview AS
SELECT
  pod_id,
  cluster_name,
  namespace,
  COUNT(*) FILTER (WHERE severity = 'critical') AS critical_count,
  COUNT(*) FILTER (WHERE severity = 'high') AS high_count,
  COUNT(*) FILTER (WHERE severity = 'medium') AS medium_count,
  COUNT(*) FILTER (WHERE severity = 'low') AS low_count,
  COUNT(*) AS total_events
FROM (
  SELECT pod_id, cluster_name, namespace, threat_level AS severity, event_time FROM security_events
  UNION ALL
  SELECT pod_id, cluster_name, namespace, severity, event_time FROM command_events
) all_events
WHERE event_time >= NOW() - INTERVAL '24 hours'
GROUP BY pod_id, cluster_name, namespace;

-- v_pod_health 视图移到第 11 节末尾（在 pods 表 ALTER 之后）

-- ============================================================
-- 11. Agent 版本管理（支持平台推送升级）
-- ============================================================

-- Agent 发布版本表
CREATE TABLE IF NOT EXISTS agent_releases (
  id              SERIAL PRIMARY KEY,
  version         VARCHAR(32) UNIQUE NOT NULL,    -- semver，如 1.1.0
  tgz_filename    VARCHAR(255) NOT NULL,          -- 存储文件名（相对平台 releases 目录）
  tgz_size        BIGINT,
  sha256          VARCHAR(64) NOT NULL,           -- 校验
  release_notes   TEXT,
  is_latest       BOOLEAN NOT NULL DEFAULT FALSE, -- 标记"最新"版本（默认升级目标）
  uploaded_by     VARCHAR(64),
  created_at      TIMESTAMP NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_agent_releases_version ON agent_releases(version);
CREATE INDEX IF NOT EXISTS idx_agent_releases_latest ON agent_releases(is_latest) WHERE is_latest = TRUE;

-- 确保同时只有一条 is_latest=TRUE
CREATE UNIQUE INDEX IF NOT EXISTS uniq_agent_releases_latest
  ON agent_releases((1)) WHERE is_latest = TRUE;

-- Pod 字段扩展：每台机器的目标版本和升级状态
ALTER TABLE pods ADD COLUMN IF NOT EXISTS guard_target_version VARCHAR(32);
ALTER TABLE pods ADD COLUMN IF NOT EXISTS guard_upgrade_status VARCHAR(20)
  CHECK (guard_upgrade_status IS NULL OR guard_upgrade_status IN ('pending','downloading','verifying','installing','ready','success','failed','skipped'));
ALTER TABLE pods ADD COLUMN IF NOT EXISTS guard_upgrade_error TEXT;
ALTER TABLE pods ADD COLUMN IF NOT EXISTS guard_upgrade_at TIMESTAMP;


-- ============================================================
-- 12. 视图：v_pod_health（必须在所有 pods 字段 ALTER 之后）
-- ============================================================

DROP VIEW IF EXISTS v_pod_health;

CREATE OR REPLACE VIEW v_pod_health AS
SELECT
  p.pod_id,
  p.agent_id,
  p.display_name,
  p.cluster_name,
  p.namespace,
  p.pod_ip,
  p.previous_pod_ip,
  p.ip_changed_at,
  p.hostname,
  p.last_heartbeat,
  p.guard_policy_version,
  p.guard_policy_applied,
  p.guard_policy_target_matched,
  p.guard_policy_enabled,
  p.guard_block_on_violation,
  p.guard_block_severity,
  p.guard_heartbeat_interval,
  p.guard_rule_count,
  p.guard_rule_count_by_op,
  p.guard_plugin_version,
  p.guard_last_policy_at,
  p.guard_target_version,
  p.guard_upgrade_status,
  p.guard_upgrade_error,
  p.guard_upgrade_at,
  p.labels,
  CASE
    WHEN p.last_heartbeat >= NOW() - INTERVAL '5 minutes' THEN 'active'
    ELSE 'inactive'
  END AS status,
  COALESCE(sa.event_count, 0) AS event_count,
  COALESCE(sa.critical_count, 0) AS critical_count,
  COALESCE(s24.event_count_24h, 0) AS event_count_24h,
  COALESCE(s24.critical_count_24h, 0) AS critical_count_24h,
  COALESCE(s24.high_count_24h, 0) AS high_count_24h,
  p.created_at
FROM pods p
LEFT JOIN (
  SELECT
    pod_id,
    COUNT(*) AS event_count,
    COUNT(*) FILTER (WHERE severity = 'critical') AS critical_count
  FROM (
    SELECT pod_id, threat_level AS severity, event_time FROM security_events
    UNION ALL
    SELECT pod_id, severity, event_time FROM command_events
  ) all_events
  GROUP BY pod_id
) sa ON p.pod_id = sa.pod_id
LEFT JOIN (
  SELECT
    pod_id,
    COUNT(*) AS event_count_24h,
    COUNT(*) FILTER (WHERE severity = 'critical') AS critical_count_24h,
    COUNT(*) FILTER (WHERE severity = 'high') AS high_count_24h
  FROM (
    SELECT pod_id, threat_level AS severity, event_time FROM security_events
    UNION ALL
    SELECT pod_id, severity, event_time FROM command_events
  ) all_events
  WHERE event_time >= NOW() - INTERVAL '24 hours'
  GROUP BY pod_id
) s24 ON p.pod_id = s24.pod_id;


-- ============================================================
-- 13. 策略管理（Phase A：规则集 + 多对多绑定）
-- ============================================================

-- 策略表（= 规则集 + 运行参数）
CREATE TABLE IF NOT EXISTS guard_policies (
  id                    SERIAL PRIMARY KEY,
  policy_id             VARCHAR(128) UNIQUE NOT NULL,         -- 业务主键，UI 可编辑
  name                  VARCHAR(255) NOT NULL,
  description           TEXT,
  rule_ids              TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  -- 运行模式：monitor（仅监控）/ enforce（监控+阻断）
  default_mode          VARCHAR(16) NOT NULL DEFAULT 'monitor'
    CHECK (default_mode IN ('monitor','enforce')),
  -- 策略内对单条规则的 mode override：{ rule_id: 'monitor'|'enforce' }
  rule_overrides        JSONB NOT NULL DEFAULT '{}'::JSONB,
  -- enforce 模式下，哪些 severity 真正阻断
  block_severity        TEXT[] NOT NULL DEFAULT ARRAY['critical']::TEXT[],
  heartbeat_interval    INTEGER NOT NULL DEFAULT 30,
  enabled               BOOLEAN NOT NULL DEFAULT TRUE,
  is_builtin            BOOLEAN NOT NULL DEFAULT FALSE,
  created_at            TIMESTAMP NOT NULL DEFAULT NOW(),
  updated_at            TIMESTAMP NOT NULL DEFAULT NOW(),
  created_by            VARCHAR(64),
  updated_by            VARCHAR(64)
);

CREATE INDEX IF NOT EXISTS idx_guard_policies_enabled ON guard_policies(enabled);

-- 策略绑定表（多对多）
--   target_type = 'all'     → 绑定到所有机器
--   target_type = 'machine' → target_value = agent_id 或 pod_id
--   target_type = 'group'   → target_value = group key (cluster/namespace)
CREATE TABLE IF NOT EXISTS guard_policy_bindings (
  id            SERIAL PRIMARY KEY,
  policy_id     VARCHAR(128) NOT NULL REFERENCES guard_policies(policy_id) ON DELETE CASCADE,
  target_type   VARCHAR(20) NOT NULL CHECK (target_type IN ('all','machine','group')),
  target_value  VARCHAR(255),                                 -- all 时为 NULL
  created_at    TIMESTAMP NOT NULL DEFAULT NOW(),
  created_by    VARCHAR(64),
  UNIQUE (policy_id, target_type, target_value)
);

CREATE INDEX IF NOT EXISTS idx_guard_policy_bindings_policy ON guard_policy_bindings(policy_id);
CREATE INDEX IF NOT EXISTS idx_guard_policy_bindings_target ON guard_policy_bindings(target_type, target_value);

-- 从旧 guard_policy 迁移：生成一条内置默认策略（兜底），绑定到 all
-- 只在 guard_policies 为空时做一次迁移
DO $$
DECLARE
  legacy RECORD;
  existing_rule_ids TEXT[];
BEGIN
  IF NOT EXISTS (SELECT 1 FROM guard_policies WHERE is_builtin = TRUE) THEN
    SELECT * INTO legacy FROM guard_policy WHERE id = 1;
    SELECT COALESCE(array_agg(rule_id), ARRAY[]::TEXT[]) INTO existing_rule_ids
      FROM guard_rules WHERE enabled = TRUE AND status = 'published';

    INSERT INTO guard_policies (
      policy_id, name, description, rule_ids,
      default_mode, block_severity, heartbeat_interval,
      enabled, is_builtin, created_by
    ) VALUES (
      'default',
      '默认策略',
      '系统内置策略，包含全部已发布规则，绑定到所有机器，默认为仅监控模式。',
      COALESCE(existing_rule_ids, ARRAY[]::TEXT[]),
      'monitor',
      COALESCE(legacy.block_severity, ARRAY['critical']::TEXT[]),
      COALESCE(legacy.heartbeat_interval, 30),
      COALESCE(legacy.enabled, TRUE),
      TRUE,
      'system'
    );

    -- 默认绑定到 all（所有机器）
    INSERT INTO guard_policy_bindings (policy_id, target_type, target_value, created_by)
    VALUES ('default', 'all', NULL, 'system')
    ON CONFLICT DO NOTHING;
  END IF;
END $$;
