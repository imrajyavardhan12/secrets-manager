import { Database } from 'bun:sqlite';
import { ProjectManager } from '../core/project.js';
import { migrateDatabase } from '../storage/database.js';
import { VAULT_DB_PATH } from '../utils/constants.js';

/**
 * Run a synchronous Project operation with a migrated, foreign-key-enabled
 * Vault connection that is closed on every return and error path.
 */
export function withProjectManager<T>(operation: (manager: ProjectManager) => T): T {
  const db = new Database(VAULT_DB_PATH);

  try {
    migrateDatabase(db);
    return operation(new ProjectManager(db));
  } finally {
    db.close();
  }
}
