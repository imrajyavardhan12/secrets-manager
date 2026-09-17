import { Command } from 'commander';
import { getVaultManager } from '../../core/vault.js';
import { BackupManager } from '../../core/backup.js';
import { ensureUnlocked, promptBackupPassword } from '../prompts.js';
import { success, info, displayError } from '../output.js';
import { statSync } from 'fs';

export function createBackupCommand(): Command {
  return new Command('backup')
    .description('Create an encrypted, atomic, integrity-checked Vault backup')
    .option('-o, --output <file>', 'Output file')
    .action(async (options) => {
      try {
        const vault = getVaultManager();

        if (!vault.isInitialized()) {
          info('Vault not initialized. Run: secrets init');
          process.exit(1);
        }

        await ensureUnlocked(vault);

        const backupPassword = await promptBackupPassword();
        const backupManager = new BackupManager();
        const { path, metadata } = backupManager.createBackup(options.output, backupPassword);

        const stats = statSync(path);
        const sizeKB = Math.round(stats.size / 1024);

        success(`Backup created: ${path}`);
        console.log(`  Size: ${sizeKB} KB`);
        console.log(`  Secrets: ${metadata.secrets_count}`);
        console.log(`  Additional encryption: ${metadata.encrypted ? 'yes' : 'no'}`);
        console.log();
        info('Store this file securely - it contains your complete encrypted Vault.');
      } catch (err) {
        displayError(err as Error);
        process.exit(1);
      }
    });
}
