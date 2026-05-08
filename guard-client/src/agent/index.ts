#!/usr/bin/env node
/**
 * Guard Agent - 独立进程形态
 * 监听 ClawKeeper 写入的 JSONL 日志文件，解析危险命令事件并上报到平台
 *
 * 用法：
 *   CONFIG_PATH=./config.json node dist/agent/index.js
 */

import { readFileSync, existsSync, statSync, createReadStream, watchFile, unwatchFile } from 'fs';
import { createInterface } from 'readline';
import path from 'path';
import os from 'os';
import { randomBytes } from 'crypto';
import { detect } from '../core/detector.js';
import { initReporter, enqueueEvent, registerMachine, startHeartbeat, startUploadTimer, stopAll } from '../core/reporter.js';
import { getPodId } from '../core/pod-identity.js';
import { loadConfig as loadGuardConfig, resolveConfigPath } from '../core/config.js';

// agent 独立进程形态的 plugin 目录：默认指向 openclaw 插件目录
const DEFAULT_PLUGIN_DIR = path.join(os.homedir(), '.openclaw/extensions/guard-client');

function loadConfig() {
  // 优先使用环境变量 CONFIG_PATH（老用法，保持兼容）
  if (process.env.CONFIG_PATH) {
    const p = process.env.CONFIG_PATH;
    if (!existsSync(p)) {
      console.warn(`[Guard Agent] CONFIG_PATH 指定的文件不存在: ${p}, 进入 offline 模式`);
      return { platformUrl: '', mode: 'offline' as const };
    }
    try {
      return { ...JSON.parse(readFileSync(p, 'utf-8')), configPath: p };
    } catch (err: any) {
      console.warn(`[Guard Agent] config 解析失败: ${err.message}, 进入 offline 模式`);
      return { platformUrl: '', mode: 'offline' as const };
    }
  }
  // 默认走新的 config 模块（支持自动迁移 + 稳定路径）
  const cfg = loadGuardConfig(DEFAULT_PLUGIN_DIR);
  if (cfg.mode === 'offline') {
    console.warn(`[Guard Agent] config.json 未找到（检查 ${resolveConfigPath(DEFAULT_PLUGIN_DIR)}），进入 offline 模式`);
  }
  return cfg;
}

function currentDateString(): string {
  const timeZone = process.env.LOG_TIMEZONE || 'Asia/Shanghai';
  const parts = new Intl.DateTimeFormat('en-CA', {
    timeZone,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
  }).formatToParts(new Date());
  const values = Object.fromEntries(parts.map(part => [part.type, part.value]));
  return `${values.year}-${values.month}-${values.day}`;
}

// 获取今天的 ClawKeeper JSONL 日志路径
function getTodayLogPath(): string {
  const workspace = process.env.OPENCLAW_WORKSPACE
    || path.join(os.homedir(), '.openclaw', 'workspace');
  return path.join(workspace, 'log', `${currentDateString()}.jsonl`);
}

function createEventId(prefix = 'agent'): string {
  return `${prefix}_${Date.now()}_${randomBytes(6).toString('hex')}`;
}

// 从 JSONL 日志行解析危险命令事件
async function parseLogLine(line: string): Promise<void> {
  try {
    const record = JSON.parse(line);

    // ClawKeeper 格式：blocked_tool_call 或 before_tool_call with guard.rule === 'dangerous-command'
    if (record.type !== 'blocked_tool_call' && record.type !== 'before_tool_call') return;
    if (!record.params?.command) return;

    const command = record.params.command as string;
    const guardMeta = record.guard;

    // 如果 ClawKeeper 已经标记了危险命令，直接使用其结果
    if (guardMeta?.rule === 'dangerous-command') {
      enqueueEvent({
        event_id: createEventId(),
        command,
        tool_name: record.toolName || 'exec',
        op_point: 'exec',
        rule_id: guardMeta.pattern || 'clawkeeper-detected',
        severity: (guardMeta.severity || 'high').toLowerCase(),
        reason: guardMeta.reason || 'dangerous command detected by ClawKeeper',
        category: 'dangerous-command',
        action: record.type === 'blocked_tool_call' ? 'block' : 'allow',
        decision_engine: 'clawkeeper',
        event_time: record.timestamp || new Date().toISOString(),
        session_key: record.sessionKey,
        run_id: record.runId,
        tool_call_id: record.toolCallId,
      });
      return;
    }

    // 否则用我们自己的规则引擎检测
    const result = await detect({ op: 'exec', content: command, toolName: record.toolName || 'exec' });
    if (!result.matched) return;

    enqueueEvent({
      event_id: createEventId(),
      command,
      tool_name: record.toolName || 'exec',
      op_point: result.op_point,
      rule_id: result.rule_id!,
      severity: result.severity!,
      reason: result.reason!,
      category: result.category!,
      action: 'allow',
      decision_engine: result.decision_engine,
      confidence: result.confidence,
      llm_reasoning: result.llm_reasoning,
      event_time: record.timestamp || new Date().toISOString(),
      session_key: record.sessionKey,
      run_id: record.runId,
      tool_call_id: record.toolCallId,
    });
  } catch {}
}

// 读取文件新增内容
const filePositions = new Map<string, number>();

async function readNewLines(filePath: string): Promise<void> {
  const lastPos = filePositions.get(filePath) || 0;
  if (!existsSync(filePath)) {
    filePositions.delete(filePath);
    return;
  }
  const stats = statSync(filePath);
  if (stats.size <= lastPos) return;

  const stream = createReadStream(filePath, { start: lastPos, encoding: 'utf8' });
  const rl = createInterface({ input: stream, crlfDelay: Infinity });

  let newPos = lastPos;
  for await (const line of rl) {
    newPos += Buffer.byteLength(line, 'utf8') + 1;
    if (line.trim()) await parseLogLine(line);
  }
  filePositions.set(filePath, newPos);
}

let activeLogPath: string | null = null;
let retryTimer: ReturnType<typeof setTimeout> | null = null;

async function watchLogFile(logPath: string): Promise<void> {
  if (activeLogPath === logPath) return;

  if (!existsSync(logPath)) {
    console.log(`[Guard Agent] Log file not found yet: ${logPath}, will retry...`);
    if (retryTimer) clearTimeout(retryTimer);
    retryTimer = setTimeout(() => watchLogFile(getTodayLogPath()), 10000);
    return;
  }

  if (activeLogPath) {
    unwatchFile(activeLogPath);
  }
  activeLogPath = logPath;

  const stats = statSync(logPath);
  filePositions.set(logPath, stats.size); // 从当前末尾开始，不处理历史

  console.log(`[Guard Agent] Watching: ${logPath}`);

  watchFile(logPath, { interval: 3000 }, async (curr, prev) => {
    if (curr.size > prev.size) {
      await readNewLines(logPath);
    } else if (curr.size < prev.size) {
      filePositions.set(logPath, 0); // 文件轮转
    }
  });
}

async function main() {
  const config = loadConfig();
  initReporter(config);

  if (config.mode === 'online') {
    await registerMachine();
    startHeartbeat(30000);
    startUploadTimer(30000);
    console.log(`[Guard Agent] Connected to platform: ${config.platformUrl}, pod_id: ${getPodId()}`);
  } else {
    console.log('[Guard Agent] Offline mode, events will not be uploaded');
  }

  const logPath = getTodayLogPath();
  await watchLogFile(logPath);

  setInterval(() => {
    void watchLogFile(getTodayLogPath());
  }, 60000);

  const shutdown = async () => {
    if (retryTimer) clearTimeout(retryTimer);
    if (activeLogPath) unwatchFile(activeLogPath);
    await stopAll();
    process.exit(0);
  };

  process.on('SIGTERM', () => void shutdown());
  process.on('SIGINT', () => void shutdown());

  console.log('[Guard Agent] Started, waiting for events...');
}

main().catch(err => {
  console.error('[Guard Agent] Fatal error:', err);
  process.exit(1);
});
