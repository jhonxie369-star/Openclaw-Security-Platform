-- Openclaw Security Platform 认证相关表结构

-- 1. 客户端注册表
CREATE TABLE IF NOT EXISTS clients (
  client_id VARCHAR(64) PRIMARY KEY,
  client_secret_hash VARCHAR(128) NOT NULL,  -- SHA-256(agent token secret)
  pod_id VARCHAR(255) NOT NULL,
  cluster_name VARCHAR(255) NOT NULL,
  namespace VARCHAR(255) NOT NULL,
  pod_ip VARCHAR(50),
  hostname VARCHAR(255),
  environment VARCHAR(50),  -- kubernetes/docker/standalone
  status VARCHAR(20) DEFAULT 'active',  -- active/revoked/suspended
  failed_auth_count INTEGER NOT NULL DEFAULT 0,
  locked_until TIMESTAMP,
  registered_at TIMESTAMP DEFAULT NOW(),
  last_seen TIMESTAMP,
  metadata JSONB DEFAULT '{}'
);

ALTER TABLE clients ADD COLUMN IF NOT EXISTS failed_auth_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE clients ADD COLUMN IF NOT EXISTS locked_until TIMESTAMP;

CREATE INDEX IF NOT EXISTS idx_clients_pod_id ON clients(pod_id);
CREATE INDEX IF NOT EXISTS idx_clients_status ON clients(status);
CREATE INDEX IF NOT EXISTS idx_clients_cluster ON clients(cluster_name);
CREATE INDEX IF NOT EXISTS idx_clients_last_seen ON clients(last_seen);

-- 已注册客户端使用 agent_id/client_id 作为稳定机器标识；旧 pod_id 作为展示名保留。
UPDATE pods p
SET
  agent_id = c.client_id,
  display_name = COALESCE(NULLIF(p.display_name, ''), p.pod_id)
FROM clients c
WHERE p.pod_id = c.pod_id
  AND p.agent_id IS NULL;

UPDATE guard_policy gp
SET target_pod_ids = COALESCE(
  (
    SELECT array_agg(DISTINCT COALESCE(c.client_id, target_id))
    FROM unnest(gp.target_pod_ids) AS target_id
    LEFT JOIN clients c ON c.pod_id = target_id
  ),
  ARRAY[]::TEXT[]
);

DO $$
DECLARE
  r RECORD;
BEGIN
  FOR r IN
    SELECT p.pod_id AS old_pod_id, p.agent_id
    FROM pods p
    WHERE p.agent_id IS NOT NULL
      AND p.pod_id <> p.agent_id
  LOOP
    IF NOT EXISTS (SELECT 1 FROM pods p2 WHERE p2.pod_id = r.agent_id) THEN
      UPDATE security_events SET pod_id = r.agent_id WHERE pod_id = r.old_pod_id;
      UPDATE gateway_auth_logs SET pod_id = r.agent_id WHERE pod_id = r.old_pod_id;
      UPDATE token_usage SET pod_id = r.agent_id WHERE pod_id = r.old_pod_id;
      UPDATE tool_call_logs SET pod_id = r.agent_id WHERE pod_id = r.old_pod_id;
      UPDATE command_events SET pod_id = r.agent_id WHERE pod_id = r.old_pod_id;
      UPDATE pods SET pod_id = r.agent_id WHERE pod_id = r.old_pod_id;
    END IF;
  END LOOP;
END $$;

-- 2. Bootstrap Token 表
-- token 字段存 SHA-256(enrollment token)，兼容历史明文 token 行。
CREATE TABLE IF NOT EXISTS bootstrap_tokens (
  token VARCHAR(128) PRIMARY KEY,
  token_hint VARCHAR(32),
  description TEXT,
  cluster_name VARCHAR(255),  -- 可选：限制集群
  namespace VARCHAR(255),     -- 可选：限制命名空间
  max_uses INTEGER DEFAULT -1,  -- -1 = 无限制
  used_count INTEGER DEFAULT 0,
  failed_auth_count INTEGER NOT NULL DEFAULT 0,
  locked_until TIMESTAMP,
  expires_at TIMESTAMP,
  created_at TIMESTAMP DEFAULT NOW(),
  created_by VARCHAR(255)
);

ALTER TABLE bootstrap_tokens ADD COLUMN IF NOT EXISTS failed_auth_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE bootstrap_tokens ADD COLUMN IF NOT EXISTS locked_until TIMESTAMP;
ALTER TABLE bootstrap_tokens ADD COLUMN IF NOT EXISTS token_hint VARCHAR(32);
ALTER TABLE bootstrap_tokens ADD COLUMN IF NOT EXISTS revoked_at TIMESTAMP;
ALTER TABLE bootstrap_tokens ADD COLUMN IF NOT EXISTS revoked_by VARCHAR(64);

CREATE INDEX IF NOT EXISTS idx_bootstrap_tokens_expires ON bootstrap_tokens(expires_at);

-- 3. 认证审计日志表
CREATE TABLE IF NOT EXISTS auth_audit_logs (
  id SERIAL PRIMARY KEY,
  client_id VARCHAR(64),
  event_type VARCHAR(50),  -- register/auth_success/auth_failed/revoked
  ip_address VARCHAR(50),
  user_agent TEXT,
  details JSONB DEFAULT '{}',
  created_at TIMESTAMP DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_auth_audit_client ON auth_audit_logs(client_id);
CREATE INDEX IF NOT EXISTS idx_auth_audit_type ON auth_audit_logs(event_type);
CREATE INDEX IF NOT EXISTS idx_auth_audit_time ON auth_audit_logs(created_at);

-- 4. Bootstrap Token 需要按环境手动创建，避免测试默认密钥进入生产环境。
-- 示例：
-- INSERT INTO bootstrap_tokens (token, token_hint, description, max_uses, expires_at)
-- VALUES (sha256('enr_xxx'), 'enr_abcd...wxyz', 'bootstrap token for cluster xxx', 10, NOW() + INTERVAL '7 days');
