import { afterEach, beforeEach, describe, expect, it } from 'bun:test';
import { copyFileSync, existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { parse as parseYaml, stringify as stringifyYaml } from 'yaml';

const REPO_ROOT = join(import.meta.dir, '../..');
const CLI_PATH = join(REPO_ROOT, 'src/cli/index.ts');
const TEST_PASSWORD = 'TestPassword123!';

async function run(
  command: string[],
  options: { cwd: string; env: Record<string, string>; input?: string }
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
    process.stdin.write(options.input);
    process.stdin.end();
  }

  const [exitCode, stdout, stderr] = await Promise.all([
    process.exited,
    new Response(process.stdout).text(),
    new Response(process.stderr).text()
  ]);

  return { exitCode, stdout, stderr };
}

describe('project secret isolation', () => {
  let root: string;
  let home: string;
  let projectPath: string;
  let env: Record<string, string>;

  beforeEach(async () => {
    root = mkdtempSync(join(tmpdir(), 'secrets-cli-integration-'));
    home = join(root, 'home');
    projectPath = join(root, 'project-a');
    mkdirSync(home);
    mkdirSync(projectPath);
    env = { HOME: home, USERPROFILE: home, TEST_PROJECT_PATH: projectPath };

    const setup = await run([
      'bun',
      '-e',
      `
        import { Database } from 'bun:sqlite';
        import { VaultManager } from './src/core/vault.ts';
        import { ProjectManager } from './src/core/project.ts';
        import { VAULT_DB_PATH } from './src/utils/constants.ts';

        const vault = new VaultManager();
        vault.initialize('${TEST_PASSWORD}');
        vault.addSecret('PROJECT_A_KEY', 'allowed-value', 'dev');
        vault.addSecret('PROJECT_B_KEY', 'must-not-leak', 'dev');

        const db = new Database(VAULT_DB_PATH);
        const projects = new ProjectManager(db);
        projects.initProject(process.env.TEST_PROJECT_PATH!);
        db.close();
        process.exit(0);
      `
    ], { cwd: REPO_ROOT, env });

    expect(setup.exitCode).toBe(0);

    const link = await run(
      ['bun', CLI_PATH, 'project', 'link', 'PROJECT_A_KEY', '--env', 'dev'],
      { cwd: projectPath, env, input: `${TEST_PASSWORD}\n` }
    );
    if (link.exitCode !== 0) {
      throw new Error(`project link failed:\n${link.stdout}\n${link.stderr}`);
    }
    expect(existsSync(join(home, '.secrets', 'session'))).toBe(false);

    // Simulate an untrusted repository change requesting another known Secret.
    // The local Vault approval must still prevent access.
    const configPath = join(projectPath, '.secrets.yaml');
    const config = parseYaml(readFileSync(configPath, 'utf8'));
    config.secrets.push({ key: 'PROJECT_B_KEY', environments: ['dev'] });
    writeFileSync(configPath, stringifyYaml(config));
  });

  afterEach(() => {
    rmSync(root, { recursive: true, force: true });
  });

  it('sync writes only secrets authorized by the project manifest', async () => {
    const result = await run(
      ['bun', CLI_PATH, 'sync', '--env', 'dev'],
      { cwd: projectPath, env, input: `${TEST_PASSWORD}\n` }
    );

    expect(result.exitCode).toBe(0);
    const dotenv = readFileSync(join(projectPath, '.env'), 'utf8');
    expect(dotenv).toContain('PROJECT_A_KEY=allowed-value');
    expect(dotenv).not.toContain('PROJECT_B_KEY');
    expect(dotenv).not.toContain('must-not-leak');
  });

  it('run injects only secrets authorized by the project manifest', async () => {
    const inspectorPath = join(projectPath, 'inspect.ts');
    writeFileSync(inspectorPath, `
      console.log(JSON.stringify({
        allowed: process.env.PROJECT_A_KEY,
        forbidden: process.env.PROJECT_B_KEY
      }));
    `);

    const result = await run(
      ['bun', CLI_PATH, 'run', '--env', 'dev', 'bun', inspectorPath],
      { cwd: projectPath, env, input: `${TEST_PASSWORD}\n` }
    );

    expect(result.exitCode).toBe(0);
    expect(result.stdout).toContain('"allowed":"allowed-value"');
    expect(result.stdout).not.toContain('must-not-leak');
    expect(result.stdout).not.toContain('"forbidden"');
  });

  it('sync rejects a copied manifest without local path registration', async () => {
    const copiedProject = join(root, 'copied-project');
    mkdirSync(copiedProject);
    copyFileSync(
      join(projectPath, '.secrets.yaml'),
      join(copiedProject, '.secrets.yaml')
    );

    const result = await run(
      ['bun', CLI_PATH, 'sync', '--env', 'dev'],
      { cwd: copiedProject, env, input: `${TEST_PASSWORD}\n` }
    );

    expect(result.exitCode).toBe(1);
    expect(`${result.stdout}\n${result.stderr}`).toContain('Project not initialized');
    expect(existsSync(join(copiedProject, '.env'))).toBe(false);
  });

  it('run rejects directories without a project manifest', async () => {
    const uninitialized = join(root, 'uninitialized');
    mkdirSync(uninitialized);

    const noopPath = join(uninitialized, 'noop.ts');
    writeFileSync(noopPath, "console.log('should not run');\n");

    const result = await run(
      ['bun', CLI_PATH, 'run', '--env', 'dev', 'bun', noopPath],
      { cwd: uninitialized, env, input: `${TEST_PASSWORD}\n` }
    );

    expect(result.exitCode).toBe(1);
    expect(`${result.stdout}\n${result.stderr}`).toContain('Project not initialized');
  });
});
