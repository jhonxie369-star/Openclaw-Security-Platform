import { existsSync, readFileSync } from 'fs';
import path from 'path';
import { Pool } from 'pg';

function loadEnvFile(): void {
  const envPath = path.resolve(process.cwd(), '.env');
  if (!existsSync(envPath)) return;

  for (const line of readFileSync(envPath, 'utf-8').split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const match = trimmed.match(/^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/);
    if (!match || process.env[match[1]] !== undefined) continue;

    let value = match[2].trim();
    if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
      value = value.slice(1, -1);
    }
    process.env[match[1]] = value;
  }
}

function createPool(): Pool {
  return new Pool({
    host: process.env.DB_HOST || 'localhost',
    port: parseInt(process.env.DB_PORT || '5433', 10),
    database: process.env.DB_NAME || 'openclaw',
    user: process.env.DB_USER || 'postgres',
    password: process.env.DB_PASSWORD || '',
    max: 1,
    connectionTimeoutMillis: parseInt(process.env.DB_CONNECTION_TIMEOUT_MS || '5000', 10),
    idleTimeoutMillis: parseInt(process.env.DB_IDLE_TIMEOUT_MS || '30000', 10),
  });
}

async function runSqlFile(pool: Pool, fileName: string): Promise<void> {
  const filePath = path.resolve(process.cwd(), fileName);
  if (!existsSync(filePath)) {
    throw new Error(`SQL file not found: ${filePath}`);
  }
  await pool.query(readFileSync(filePath, 'utf-8'));
  console.log(`[migrate] applied ${fileName}`);
}

async function main(): Promise<void> {
  loadEnvFile();
  const pool = createPool();
  try {
    await runSqlFile(pool, 'init-db.sql');
    await runSqlFile(pool, 'init-auth.sql');
  } finally {
    await pool.end();
  }
}

main().catch((error) => {
  console.error('[migrate] failed:', error);
  process.exit(1);
});
