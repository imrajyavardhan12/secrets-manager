import { Command } from 'commander';
import { resetVaultManager } from '../../core/vault.js';
import { BackupManager } from '../../core/backup.js';
import { promptRestoreConfirmation, promptPassword } from '../prompts.js';
import { success, info, warning, displayError } from '../output.js';

export function createRestoreCommand(): Command {
  return new Command('restore')
    .description('Validate and atomically restore a Vault backup')
    .argument('<file>', 'Backup file to restore')
    .option('--force', 'Overwrite current Vault without confirmation')
    .option('--discard-current', 'Skip the pre-restore snapshot when the current Vault is unrecoverably corrupt')
    .action(async (file, options) => {
      try {
        const backupManager = new BackupManager();
        const metadata = backupManager.getBackupInfo(file);

        console.log();
        console.log('Backup Information:');
        console.log(`  Created: ${new Date(metadata.created_at).toISOString()}`);
        console.log(`  Format: ${metadata.version}`);
        if (metadata.schema_version) {
          console.log(`  Vault schema: ${metadata.schema_version}`);
        }
        console.log(`  Secrets: ${metadata.secrets_count}`);
        console.log(`  Additional encryption: ${metadata.encrypted ? 'yes' : 'no'}`);
        console.log();

        if (options.discardCurrent) {
          warning('The current Vault will be discarded without a pre-restore snapshot.');
        }
        if (!options.force) {
          warning('This will replace your current Vault after validation.');
          const confirmed = await promptRestoreConfirmation();
          if (!confirmed) {
            info('Restore cancelled');
            return;
          }
        }

        const backupPassword = backupManager.isEncryptedBackup(file)
          ? await promptPassword('Backup password')
          : undefined;
        const vaultPassword = await promptPassword('Restored Vault Master Password');

        // No Vault connection may remain open across the atomic file swap.
        resetVaultManager();
        const result = backupManager.restoreBackup(file, {
          backupPassword,
          vaultPassword,
          discardCurrent: options.discardCurrent
        });

        success('Vault restored and verified');
        if (result.preRestoreBackupPath) {
          info(`Previous Vault preserved at: ${result.preRestoreBackupPath}`);
        }
      } catch (err) {
        displayError(err as Error);
        process.exit(1);
      }
    });
}
