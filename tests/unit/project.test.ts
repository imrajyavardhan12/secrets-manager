import { afterEach, beforeEach, describe, expect, it } from 'bun:test';
import { mkdtempSync, mkdirSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { normalizeProjectPath } from '../../src/storage/filesystem.js';
import type { Database } from 'bun:sqlite';
import { ProjectManager } from '../../src/core/project.js';
import { initializeDatabase } from '../../src/storage/database.js';
import { saveProjectConfig } from '../../src/storage/filesystem.js';

const PROJECT_NAME = 'test-project';

describe('ProjectManager', () => {
  let root: string;
  let projectPath: string;
  let db: Database;
  let manager: ProjectManager;

  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), 'secrets-cli-project-'));
    projectPath = join(root, PROJECT_NAME);
    mkdirSync(projectPath);
    db = initializeDatabase(join(root, 'vault.db'));
    manager = new ProjectManager(db);
  });

  afterEach(() => {
    db.close();
    rmSync(root, { recursive: true, force: true });
  });

  it('initializes an empty, deny-by-default project manifest', () => {
    const project = manager.initProject(projectPath);
    const config = manager.loadProjectConfig(projectPath);

    expect(project.name).toBe(PROJECT_NAME);
    expect(config?.project.id).toBe(project.id);
    expect(config?.environments).toEqual(['dev', 'staging', 'prod']);
    expect(config?.secrets).toEqual([]);
  });

  it('links a secret only to explicit environments', () => {
    manager.initProject(projectPath);
    manager.linkSecret(projectPath, 'API_KEY', ['dev', 'prod']);

    expect(manager.getLinkedSecretKeys(projectPath, 'dev')).toEqual(['API_KEY']);
    expect(manager.getLinkedSecretKeys(projectPath, 'staging')).toEqual([]);
    expect(manager.getLinkedSecretKeys(projectPath, 'prod')).toEqual(['API_KEY']);
  });

  it('denies manifest requests that have not been approved locally', () => {
    manager.initProject(projectPath);
    manager.linkSecret(projectPath, 'APPROVED_KEY', ['dev']);

    const tampered = manager.loadProjectConfig(projectPath)!;
    tampered.secrets.push({ key: 'UNAPPROVED_KEY', environments: ['dev'] });
    saveProjectConfig(projectPath, tampered);

    expect(manager.getLinkedSecretKeys(projectPath, 'dev')).toEqual(['APPROVED_KEY']);
  });

  it('merges duplicate links and stores them deterministically', () => {
    manager.initProject(projectPath);
    manager.linkSecret(projectPath, 'API_KEY', ['prod']);
    const config = manager.linkSecret(projectPath, 'API_KEY', ['dev', 'prod']);

    expect(config.secrets).toEqual([{
      key: 'API_KEY',
      environments: ['dev', 'prod']
    }]);
  });

  it('can unlink selected environments or the complete secret', () => {
    manager.initProject(projectPath);
    manager.linkSecret(projectPath, 'API_KEY', ['dev', 'staging', 'prod']);

    manager.unlinkSecret(projectPath, 'API_KEY', ['staging']);
    expect(manager.getLinkedSecretKeys(projectPath, 'staging')).toEqual([]);
    expect(manager.getLinkedSecretKeys(projectPath, 'dev')).toEqual(['API_KEY']);

    manager.unlinkSecret(projectPath, 'API_KEY');
    expect(manager.loadProjectConfig(projectPath)?.secrets).toEqual([]);
  });

  it('preserves project identity and links when initialized again', () => {
    const original = manager.initProject(projectPath);
    manager.linkSecret(projectPath, 'API_KEY', ['dev']);

    const reinitialized = manager.initProject(projectPath, { name: 'renamed-project' });
    const config = manager.loadProjectConfig(projectPath);

    expect(reinitialized.id).toBe(original.id);
    expect(reinitialized.created_at).toBe(original.created_at);
    expect(config?.project.name).toBe('renamed-project');
    expect(config?.secrets).toEqual([{
      key: 'API_KEY',
      environments: ['dev']
    }]);
  });

  it('revokes local approval even if the manifest request was already removed', () => {
    manager.initProject(projectPath);
    manager.linkSecret(projectPath, 'API_KEY', ['dev']);

    const tampered = manager.loadProjectConfig(projectPath)!;
    tampered.secrets = [];
    saveProjectConfig(projectPath, tampered);

    manager.unlinkSecret(projectPath, 'API_KEY', ['dev']);
    tampered.secrets = [{ key: 'API_KEY', environments: ['dev'] }];
    saveProjectConfig(projectPath, tampered);

    expect(manager.getLinkedSecretKeys(projectPath, 'dev')).toEqual([]);
  });

  it('does not trust a manifest without local project registration', () => {
    manager.initProject(projectPath);
    const copiedProject = join(root, 'copied-project');
    mkdirSync(copiedProject);
    saveProjectConfig(copiedProject, manager.loadProjectConfig(projectPath)!);

    expect(manager.isProjectInitialized(copiedProject)).toBe(false);
  });

  it('assigns a fresh local identity when initializing a copied manifest', () => {
    const original = manager.initProject(projectPath);
    manager.linkSecret(projectPath, 'API_KEY', ['dev']);
    const copiedProject = join(root, 'copied-project');
    mkdirSync(copiedProject);
    saveProjectConfig(copiedProject, manager.loadProjectConfig(projectPath)!);

    const copied = manager.initProject(copiedProject);

    expect(copied.id).not.toBe(original.id);
    expect(manager.loadProjectConfig(copiedProject)?.project.id).toBe(copied.id);
    expect(manager.getLinkedSecretKeys(copiedProject, 'dev')).toEqual([]);
  });

  it('finds the initialized project from a nested directory', () => {
    manager.initProject(projectPath);
    const nested = join(projectPath, 'src', 'nested');
    mkdirSync(nested, { recursive: true });

    expect(manager.findProjectRoot(nested)).toBe(normalizeProjectPath(projectPath));
  });
});
