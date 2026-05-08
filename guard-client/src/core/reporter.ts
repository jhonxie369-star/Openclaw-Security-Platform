import axios from 'axios';
import https from 'https';
import { existsSync, readFileSync, writeFileSync, mkdirSync } from 'fs';
import path from 'path';
import { getPodMeta } from './pod-identity.js';
import { getPolicy, updatePolicy } from './policy.js';
import { loadRules } from './detector.js';
import { getStableConfigPath } from './config.js';
import { runUpgrade, type AgentUpgradeInstruction } from './upgrader.js';
import { AGENT_VERSION } from './version.js';

export interface CommandEvent {
  event_id: string;
  command: string;
  tool_name: string;
  op_point?: string;
  rule_id: string;
  severity: string;
  reason: string;
  category: string;
  action: 'allow' | 'block';
  decision_engine?: string;
  confidence?: number;
  llm_reasoning?: string;
  llm_tokens?: Record<string, any>;
  event_time: string;
  session_key?: string;
  run_id?: string;
  tool_call_id?: string;
}

interface Config {
  platformUrl: string;
  mode: 'online' | 'offline';
  verifySsl?: boolean;
  enrollmentToken?: string;
  agentId?: string;
  agentToken?: string;
  configPath?: string;
}

let config: Config = { platformUrl: '', mode: 'offline' };
let client: ReturnType<typeof axios.create> | null = null;
let heartbeatTimer: ReturnType<typeof setTimeout> | null = null;
let heartbeatActive = false;

const queue: CommandEvent[] = [];
let uploadTimer: ReturnType<typeof setInterval> | null = null;
let flushInProgress = false;

const BATCH_SIZE = 100;
const MAX_QUEUE_SIZE = parseInt(process.env.GUARD_MAX_QUEUE_SIZE || '5000', 10);

export function initReporter(cfg: Config): void {
  config = cfg;
  if (config.mode !== 'online' || !config.platformUrl) return;

  client = axios.create({
    baseURL: config.platformUrl,
    timeout: 10000,
    headers: { 'Content-Type': 'application/json' },
    httpsAgent: config.verifySsl === false ? new https.Agent({ rejectUnauthorized: false }) : undefined,
  });
  applyAgentToken();
}

function applyAgentToken(): void {
  if (!client || !config.agentToken) return;
  client.defaults.headers.common.Authorization = `Bearer ${config.agentToken}`;
}

function persistAgentCredentials(agentId: string, agentToken: string): void {
  // 优先写入 config 解析出来的路径（已加载时会是稳定路径或已迁移的位置）；
  // 如果 configPath 缺失，写入稳定路径作为兜底
  const targetPath = config.configPath || getStableConfigPath();
  try {
    const dir = path.dirname(targetPath);
    if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
    const existing = existsSync(targetPath)
      ? JSON.parse(readFileSync(targetPath, 'utf-8'))
      : {};
    const next = {
      ...existing,
      agentId,
      agentToken,
    };
    delete next.enrollmentToken;
    writeFileSync(targetPath, `${JSON.stringify(next, null, 2)}\n`, { mode: 0o600 });
    // 记录回到 config，供升级等后续流程使用
    config = { ...config, configPath: targetPath };
  } catch (err: any) {
    console.warn('[Guard] 保存 agent 凭证失败:', err.message);
  }
}

export function enqueueEvent(event: CommandEvent): void {
  if (queue.length >= MAX_QUEUE_SIZE) {
    queue.shift();
  }
  queue.push(event);
  if (queue.length >= BATCH_SIZE) {
    void flushEvents();
  }
}

export async function flushEvents(): Promise<void> {
  if (!client || queue.length === 0 || flushInProgress) return;
  flushInProgress = true;

  const batch = queue.splice(0, BATCH_SIZE);

  try {
    const meta = getPodMeta();
    const events = batch.map(e => ({ ...e, ...meta, agent_id: config.agentId }));
    await client.post('/api/v1/terminal/command-events', { events });
  } catch {
    queue.unshift(...batch);
    if (queue.length > MAX_QUEUE_SIZE) {
      queue.splice(0, queue.length - MAX_QUEUE_SIZE);
    }
  } finally {
    flushInProgress = false;
  }
}

export function startUploadTimer(intervalMs = 30000): void {
  if (uploadTimer) return;
  uploadTimer = setInterval(() => void flushEvents(), intervalMs);
}

export async function registerMachine(): Promise<void> {
  if (!client) return;
  const meta = getPodMeta();
  try {
    if (!config.agentToken && config.enrollmentToken) {
      const res = await client.post('/api/v1/terminal/register', {
        ...meta,
        agent_id: config.agentId,
        metadata: { node_version: process.version, platform: process.platform },
      }, {
        headers: { 'X-Enrollment-Token': config.enrollmentToken },
      });
      const agentToken = res.data?.agent_token;
      const agentId = res.data?.agent_id || res.data?.client_id;
      if (agentToken && agentId) {
        config = { ...config, agentId, agentToken, enrollmentToken: undefined };
        applyAgentToken();
        persistAgentCredentials(agentId, agentToken);
      }
    }

    if (!config.agentToken) {
      console.warn('[Guard] Missing agentToken/enrollmentToken; terminal API calls will be rejected');
      return;
    }

    await client.post('/api/v1/terminal/machine-register', {
      ...meta,
      agent_id: config.agentId,
      metadata: { node_version: process.version, platform: process.platform },
    });
  } catch (err: any) {
    console.warn('[Guard] Pod registration failed:', err.message);
  }
}

export function startHeartbeat(intervalMs = 30000): void {
  if (heartbeatTimer) return;
  heartbeatActive = true;
  let nextIntervalMs = intervalMs;

  const beat = async () => {
    if (!client || !heartbeatActive) return;
    const meta = getPodMeta();
    try {
      const res = await client.post('/api/v1/terminal/heartbeat', {
        ...meta,
        agent_id: config.agentId,
        plugin_version: AGENT_VERSION,
        policy_version: getPolicy().policy_version,
      });
      const policy = res.data?.data;
      if (policy) {
        updatePolicy(policy);
        if (policy.policy_changed || policy.force_refresh) {
          loadRules(policy.rules || []);
        }
        if (Number.isFinite(policy.heartbeat_interval)) {
          nextIntervalMs = Math.max(5000, policy.heartbeat_interval * 1000);
        }

        // 处理升级指令（不 await，避免阻塞 heartbeat 循环；升级内部会派独立进程执行）
        const upgradeInstr: AgentUpgradeInstruction | null = policy.agent_upgrade || null;
        if (upgradeInstr && upgradeInstr.target_version) {
          void runUpgrade(upgradeInstr, {
            platformUrl: config.platformUrl,
            authHeader: config.agentToken ? `Bearer ${config.agentToken}` : undefined,
            verifySsl: config.verifySsl !== false,
            currentVersion: AGENT_VERSION,
          }).catch(err => console.warn('[Guard] 升级异常:', err.message));
        }
      }
    } catch {}
    if (!heartbeatActive) return;
    heartbeatTimer = setTimeout(beat, nextIntervalMs);
  };

  void beat();
}

export async function stopAll(): Promise<void> {
  heartbeatActive = false;
  if (heartbeatTimer) { clearTimeout(heartbeatTimer); heartbeatTimer = null; }
  if (uploadTimer) { clearInterval(uploadTimer); uploadTimer = null; }
  await flushEvents();
}
