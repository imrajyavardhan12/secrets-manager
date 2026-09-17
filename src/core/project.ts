import { Database } from 'bun:sqlite';
import { randomUUID } from 'crypto';
import type { Project, ProjectRow, ProjectConfig, Environment } from '../types/index.js';
import {
  findProjectRoot,
  getProjectName,
  loadProjectConfig,
  saveProjectConfig,
  updateGitignore,
  writeEnvFile,
  detectEnvironment,
  fileExists,
  normalizeProjectPath
} from '../storage/filesystem.js';
import { PROJECT_CONFIG_FILE } from '../utils/constants.js';
import { ProjectNotInitializedError } from '../utils/errors.js';
import { join } from 'path';

export class ProjectManager {
  private db: Database;

  constructor(db: Database) {
    this.db = db;
  }

  findProjectRoot(startPath: string): string | null {
    return findProjectRoot(startPath);
  }

  detectEnvironment(projectPath: string): string {
    return detectEnvironment(projectPath);
  }

  initProject(projectPath: string, options: { name?: string; envs?: Environment[] } = {}): Project {
    projectPath = normalizeProjectPath(projectPath);
    const existingProject = this.getProject(projectPath);
    const existingConfig = loadProjectConfig(projectPath);
    const name = options.name ?? existingConfig?.project.name ?? getProjectName(projectPath);
    // The manifest is repository-controlled and must not choose a local Vault
    // identity. Only an existing path registration may retain its identity.
    const id = existingProject?.id ?? randomUUID();
    const createdAt = existingProject?.created_at ?? Date.now();

    const config: ProjectConfig = {
      version: '1.0',
      project: { name, id },
      environments: options.envs ?? existingConfig?.environments ?? ['dev', 'staging', 'prod'],
      secrets: existingConfig?.secrets ?? []
    };

    saveProjectConfig(projectPath, config);
    updateGitignore(projectPath);

    const stmt = this.db.prepare(`
      INSERT INTO projects (id, name, path, created_at)
      VALUES (?, ?, ?, ?)
      ON CONFLICT(path) DO UPDATE SET name = excluded.name
    `);
    stmt.run(id, name, projectPath, createdAt);

    return {
      id,
      name,
      path: projectPath,
      created_at: createdAt,
      last_synced_at: existingProject?.last_synced_at
    };
  }

  getProject(projectPath: string): Project | null {
    const normalizedPath = normalizeProjectPath(projectPath);
    const stmt = this.db.prepare('SELECT * FROM projects WHERE path = ?');
    const row = stmt.get(normalizedPath) as ProjectRow | null;

    if (!row) {
      return null;
    }

    return this.rowToProject(row);
  }

  getProjectById(id: string): Project | null {
    const stmt = this.db.prepare('SELECT * FROM projects WHERE id = ?');
    const row = stmt.get(id) as ProjectRow | null;

    if (!row) {
      return null;
    }

    return this.rowToProject(row);
  }

  listProjects(): Project[] {
    const stmt = this.db.prepare('SELECT * FROM projects ORDER BY name');
    const rows = stmt.all() as ProjectRow[];
    return rows.map(row => this.rowToProject(row));
  }

  deleteProject(projectPath: string): boolean {
    const stmt = this.db.prepare('DELETE FROM projects WHERE path = ?');
    const result = stmt.run(normalizeProjectPath(projectPath));
    return result.changes > 0;
  }

  linkSecret(projectPath: string, key: string, environments?: Environment[]): ProjectConfig {
    projectPath = normalizeProjectPath(projectPath);
    const project = this.requireRegisteredProject(projectPath);
    const config = this.requireProjectConfig(projectPath);
    const targetEnvironments = environments ?? config.environments;
    const existing = config.secrets.find(secret => secret.key === key);

    if (existing) {
      existing.environments = this.sortEnvironments([
        ...existing.environments,
        ...targetEnvironments
      ]);
    } else {
      config.secrets.push({
        key,
        environments: this.sortEnvironments(targetEnvironments)
      });
      config.secrets.sort((a, b) => a.key.localeCompare(b.key));
    }

    // Persist the portable request before local approval. If approval fails, the
    // intersection remains deny-by-default and no Secret can be accessed.
    saveProjectConfig(projectPath, config);

    const approve = this.db.prepare(`
      INSERT OR IGNORE INTO project_links (project_id, secret_key, environment, added_at)
      VALUES (?, ?, ?, ?)
    `);
    for (const environment of targetEnvironments) {
      approve.run(project.id, key, environment, Date.now());
    }

    return config;
  }

  unlinkSecret(projectPath: string, key: string, environments?: Environment[]): ProjectConfig {
    projectPath = normalizeProjectPath(projectPath);
    const project = this.requireRegisteredProject(projectPath);
    const config = this.requireProjectConfig(projectPath);
    const existing = config.secrets.find(secret => secret.key === key);

    if (existing) {
      if (!environments) {
        config.secrets = config.secrets.filter(secret => secret.key !== key);
      } else {
        const removed = new Set(environments);
        existing.environments = existing.environments.filter(environment => !removed.has(environment));
        if (existing.environments.length === 0) {
          config.secrets = config.secrets.filter(secret => secret.key !== key);
        }
      }

      // Remove the portable request first so a partial failure remains denied.
      saveProjectConfig(projectPath, config);
    }

    // Always revoke the local approval, even if an untrusted manifest already
    // removed its request. Otherwise re-adding that request would revive access.
    if (environments) {
      const remove = this.db.prepare(`
        DELETE FROM project_links
        WHERE project_id = ? AND secret_key = ? AND environment = ?
      `);
      for (const environment of environments) {
        remove.run(project.id, key, environment);
      }
    } else {
      this.db.prepare(`
        DELETE FROM project_links WHERE project_id = ? AND secret_key = ?
      `).run(project.id, key);
    }

    return config;
  }

  getLinkedSecretKeys(projectPath: string, environment: Environment): string[] {
    projectPath = normalizeProjectPath(projectPath);
    const project = this.getProject(projectPath);
    if (!project) {
      return [];
    }

    const config = this.requireProjectConfig(projectPath);
    const requested = new Set(
      config.secrets
        .filter(secret => secret.environments.includes(environment))
        .map(secret => secret.key)
    );
    const approvals = this.db.prepare(`
      SELECT secret_key FROM project_links
      WHERE project_id = ? AND environment = ?
      ORDER BY secret_key
    `).all(project.id, environment) as Array<{ secret_key: string }>;

    return approvals
      .map(approval => approval.secret_key)
      .filter(key => requested.has(key));
  }

  syncToEnv(projectPath: string, secrets: Record<string, string>, environment: string): void {
    projectPath = normalizeProjectPath(projectPath);
    writeEnvFile(projectPath, secrets, environment);

    const stmt = this.db.prepare('UPDATE projects SET last_synced_at = ? WHERE path = ?');
    stmt.run(Date.now(), projectPath);
  }

  loadProjectConfig(projectPath: string): ProjectConfig | null {
    return loadProjectConfig(normalizeProjectPath(projectPath));
  }

  private requireProjectConfig(projectPath: string): ProjectConfig {
    const config = loadProjectConfig(projectPath);
    if (!config) {
      throw new ProjectNotInitializedError();
    }
    return config;
  }

  private requireRegisteredProject(projectPath: string): Project {
    const project = this.getProject(projectPath);
    if (!project) {
      throw new ProjectNotInitializedError();
    }
    return project;
  }

  private sortEnvironments(environments: Environment[]): Environment[] {
    const order: Environment[] = ['dev', 'staging', 'prod', 'all'];
    return [...new Set(environments)].sort((a, b) => order.indexOf(a) - order.indexOf(b));
  }

  isProjectInitialized(projectPath: string): boolean {
    const normalizedPath = normalizeProjectPath(projectPath);
    return fileExists(join(normalizedPath, PROJECT_CONFIG_FILE))
      && this.getProject(normalizedPath) !== null;
  }

  private rowToProject(row: ProjectRow): Project {
    return {
      id: row.id,
      name: row.name,
      path: row.path,
      created_at: row.created_at,
      last_synced_at: row.last_synced_at ?? undefined
    };
  }
}
