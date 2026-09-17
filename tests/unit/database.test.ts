import { afterEach, beforeEach, describe, expect, it } from 'bun:test';
import { Database } from 'bun:sqlite';
import { mkdtempSync, readFileSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { getSchemaVersion, migrateDatabase } from '../../src/storage/database.js';
import { UnsupportedVaultVersionError } from '../../src/utils/errors.js';

const LEGACY_SCHEMA_PATH = join(import.meta.dir, '../fixtures/vault-schema-1.0.sql');

describe('database migrations', () => {
  let root: string;
  let db: Database;

  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), 'secrets-cli-migration-'));
    db = new Database(join(root, 'vault.db'), { create: true });
    db.exec(readFileSync(LEGACY_SCHEMA_PATH, 'utf8'));
  });

  afterEach(() => {
    db.close();
    rmSync(root, { recursive: true, force: true });
  });

  it('migrates an actual 1.0 schema without losing existing rows', () => {
    db.prepare(`
      INSERT INTO projects (id, name, path, created_at)
      VALUES ('project-1', 'legacy-project', '/legacy/project', 100)
    `).run();
    db.prepare(`
      INSERT INTO secrets (id, key, value, environment, created_at, updated_at)
      VALUES ('secret-1', 'LEGACY_KEY', 'encrypted-value', 'dev', 100, 100)
    `).run();
    db.prepare(`
      INSERT INTO project_secrets (project_id, secret_id, added_at)
      VALUES ('project-1', 'secret-1', 100)
    `).run();

    migrateDatabase(db);

    const migratedTable = db.prepare(`
      SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'project_links'
    `).get() as { name: string } | null;
    const project = db.prepare(`
      SELECT name FROM projects WHERE id = 'project-1'
    `).get() as { name: string } | null;
    const secret = db.prepare(`
      SELECT key, value FROM secrets WHERE id = 'secret-1'
    `).get() as { key: string; value: string } | null;
    const legacyLink = db.prepare(`
      SELECT project_id, secret_id FROM project_secrets
      WHERE project_id = 'project-1' AND secret_id = 'secret-1'
    `).get();

    expect(migratedTable?.name).toBe('project_links');
    expect(getSchemaVersion(db)).toBe('1.1.0');
    expect(project?.name).toBe('legacy-project');
    expect(secret).toEqual({ key: 'LEGACY_KEY', value: 'encrypted-value' });
    expect(legacyLink).not.toBeNull();
  });

  it('rejects unknown future schemas without changing their version', () => {
    db.prepare("UPDATE vault_meta SET value = '99.0.0' WHERE key = 'version'").run();

    expect(() => migrateDatabase(db)).toThrow(UnsupportedVaultVersionError);
    expect(getSchemaVersion(db)).toBe('99.0.0');

    const projectLinks = db.prepare(`
      SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'project_links'
    `).get();
    expect(projectLinks).toBeNull();
  });

  it('enables foreign keys on the migrated connection', () => {
    migrateDatabase(db);
    db.prepare(`
      INSERT INTO projects (id, name, path, created_at)
      VALUES ('project-1', 'legacy-project', '/legacy/project', 100)
    `).run();
    db.prepare(`
      INSERT INTO project_links (project_id, secret_key, environment, added_at)
      VALUES ('project-1', 'API_KEY', 'dev', 100)
    `).run();

    db.prepare("DELETE FROM projects WHERE id = 'project-1'").run();

    const linkCount = db.prepare('SELECT COUNT(*) AS count FROM project_links')
      .get() as { count: number };
    expect(linkCount.count).toBe(0);
  });
});
