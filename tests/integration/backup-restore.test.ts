import { afterEach, beforeEach, describe, expect, it } from 'bun:test';
import { existsSync, mkdtempSync, mkdirSync, readdirSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

const REPO_ROOT = join(import.meta.dir, '../..');
const CLI_PATH = join(REPO_ROOT, 'src/cli/index.ts');
const VAULT_PASSWORD = 'TestPassword123!';
const BACKUP_PASSWORD = 'BackupPassword123!';

async function run(
  command: string[],
  options: { cwd: string; env: Record<string, string>; input?: string[] }
): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  const process = Bun.spawn({
    cmd: command,
    cwd: options.cwd,
    env: { ...globalThis.process.env, ...options.env },
    stdout: 'pipe',
    stderr: 'pipe',
    stdin: options.input === undefined ? 'ignore' : 'pipe'
  });

  if (options.input !== undefined && process.stdin) {
    for (const line of options.input) {
      process.stdin.write(`${line}\n`);
      await Bun.sleep(400);
    }
    process.stdin.end();
  }

  const [exitCode, stdout, stderr] = await Promise.all([
    process.exited,
    new Response(process.stdout).text(),
    new Response(process.stderr).text()
  ]);
  return { exitCode, stdout, stderr };
}

describe('backup and restore CLI', () => {
  let root: string;
  let home: string;
  let backupPath: string;
  let env: Record<string, string>;

  beforeEach(async () => {
    root = mkdtempSync(join(tmpdir(), 'secrets-cli-backup-integration-'));
    home = join(root, 'home');
    backupPath = join(root, 'vault.enc');
    mkdirSync(home);
    env = { HOME: home, USERPROFILE: home };

    const setup = await run([
      'bun',
      '-e',
      `
        import { VaultManager } from './src/core/vault.ts';
        const vault = new VaultManager();
        vault.initialize('${VAULT_PASSWORD}');
        vault.addSecret('BEFORE_BACKUP', 'original', 'dev');
        vault.lock();
      `
    ], { cwd: REPO_ROOT, env });
    expect(setup.exitCode).toBe(0);
  });

  afterEach(() => {
    rmSync(root, { recursive: true, force: true });
  });

  it('creates, validates, and atomically restores an encrypted backup', async () => {
    const backup = await run(
      ['bun', CLI_PATH, 'backup', '--output', backupPath],
      {
        cwd: root,
        env,
        input: [VAULT_PASSWORD, BACKUP_PASSWORD, BACKUP_PASSWORD]
      }
    );
    expect(backup.exitCode).toBe(0);
    expect(existsSync(backupPath)).toBe(true);
    expect(backup.stdout).toContain('Additional encryption: yes');

    const mutate = await run([
      'bun',
      '-e',
      `
        import { VaultManager } from './src/core/vault.ts';
        const vault = new VaultManager();
        vault.unlock('${VAULT_PASSWORD}');
        vault.addSecret('AFTER_BACKUP', 'replace-me', 'dev');
        vault.lock();
      `
    ], { cwd: REPO_ROOT, env });
    expect(mutate.exitCode).toBe(0);

    const restore = await run(
      ['bun', CLI_PATH, 'restore', backupPath, '--force'],
      {
        cwd: root,
        env,
        input: [BACKUP_PASSWORD, VAULT_PASSWORD]
      }
    );
    expect(restore.exitCode).toBe(0);
    expect(restore.stdout).toContain('Vault restored and verified');

    const verify = await run([
      'bun',
      '-e',
      `
        import { VaultManager } from './src/core/vault.ts';
        const vault = new VaultManager();
        vault.unlock('${VAULT_PASSWORD}');
        console.log(JSON.stringify({
          before: vault.getSecret('BEFORE_BACKUP', 'dev') !== null,
          after: vault.getSecret('AFTER_BACKUP', 'dev') !== null
        }));
        vault.lock();
      `
    ], { cwd: REPO_ROOT, env });
    expect(verify.exitCode).toBe(0);
    expect(verify.stdout).toContain('{"before":true,"after":false}');

    const preRestoreBackups = readdirSync(join(home, '.secrets', 'backups'))
      .filter(file => file.startsWith('vault-pre-restore-') && file.endsWith('.enc'));
    expect(preRestoreBackups).toHaveLength(1);
  }, 10_000);
});
