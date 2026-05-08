/**
 * Config 路径解析
 *
 * 稳定路径：~/.openclaw/guard-client/config.json
 * 老路径：  ~/.openclaw/extensions/guard-client/config.json（插件目录内，会被 openclaw plugins install --force 清掉）
 *
 * 策略：
 *   1. 优先读稳定路径
 *   2. 如果稳定路径不存在但老路径存在，自动迁移（复制 + 保留 0600 权限）
 *   3. 否则返回稳定路径（由调用方处理"文件不存在=offline 模式"）
 *
 * 迁移发生时打印日志，方便运维排查。
 */

import { readFileSync, writeFileSync, existsSync, mkdirSync, chmodSync } from 'fs';
import path from 'path';
import os from 'os';

const STABLE_DIR = path.join(os.homedir(), '.openclaw', 'guard-client');
const STABLE_PATH = path.join(STABLE_DIR, 'config.json');

export interface GuardConfig {
  platformUrl: string;
  mode: 'online' | 'offline';
  verifySsl?: boolean;
  enrollmentToken?: string;
  agentId?: string;
  agentToken?: string;
  configPath?: string;
}

export function resolveConfigPath(pluginDir: string): string {
  const legacyPath = path.join(pluginDir, 'config.json');

  // 新路径已存在，直接用
  if (existsSync(STABLE_PATH)) return STABLE_PATH;

  // 新路径不存在但老路径存在，迁移
  if (existsSync(legacyPath)) {
    try {
      mkdirSync(STABLE_DIR, { recursive: true });
      const content = readFileSync(legacyPath, 'utf-8');
      writeFileSync(STABLE_PATH, content, { mode: 0o600 });
      try { chmodSync(STABLE_PATH, 0o600); } catch {}
      console.log(`[Guard] 迁移 config.json: ${legacyPath} -> ${STABLE_PATH}`);
    } catch (err: any) {
      console.warn(`[Guard] config 迁移失败: ${err.message}，使用老路径`);
      return legacyPath;
    }
  }

  return STABLE_PATH;
}

export function loadConfig(pluginDir: string): GuardConfig {
  const configPath = resolveConfigPath(pluginDir);
  if (!existsSync(configPath)) {
    return { platformUrl: '', mode: 'offline' };
  }
  try {
    return { ...JSON.parse(readFileSync(configPath, 'utf-8')), configPath };
  } catch {
    return { platformUrl: '', mode: 'offline' };
  }
}

export function getStableConfigPath(): string {
  return STABLE_PATH;
}

export function ensureConfigDir(): void {
  if (!existsSync(STABLE_DIR)) {
    mkdirSync(STABLE_DIR, { recursive: true });
  }
}
