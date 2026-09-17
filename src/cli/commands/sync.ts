import { Command } from 'commander';
import { getVaultManager } from '../../core/vault.js';
import { ensureUnlocked } from '../prompts.js';
import { withProjectManager } from '../project-context.js';
import { success, info, displayError, printSyncedSecrets } from '../output.js';
import { validateEnvironment } from '../../utils/validation.js';
import { ENV_FILE } from '../../utils/constants.js';
import { ProjectNotInitializedError } from '../../utils/errors.js';
import type { Environment } from '../../types/index.js';

export function createSyncCommand(): Command {
  return new Command('sync')
    .description('Sync secrets to .env file')
    .option('-e, --env <environment>', 'Environment')
    .option('--output <file>', 'Output file', ENV_FILE)
    .option('--dry-run', 'Show what would be written without writing')
    .action(async (options) => {
      try {
        const vault = getVaultManager();

        if (!vault.isInitialized()) {
          info('Vault not initialized. Run: secrets init');
          process.exit(1);
        }

        await ensureUnlocked(vault);

        const synced = withProjectManager(projectManager => {
          const projectPath = projectManager.findProjectRoot(process.cwd());
          if (!projectPath || !projectManager.isProjectInitialized(projectPath)) {
            throw new ProjectNotInitializedError();
          }

          let environment: Environment;
          if (options.env) {
            environment = validateEnvironment(options.env) as Environment;
          } else {
            environment = projectManager.detectEnvironment(projectPath) as Environment;
            info(`Using environment: ${environment} (auto-detected)`);
          }

          const linkedKeys = projectManager.getLinkedSecretKeys(projectPath, environment);
          if (linkedKeys.length === 0) {
            info(`No secrets linked to this project for ${environment}`);
            info(`Link one with: secrets project link <KEY> --env ${environment}`);
            return null;
          }

          const secrets = vault.getSecretsForProject(linkedKeys, environment);
          const secretKeys = Object.keys(secrets);

          if (secretKeys.length === 0) {
            info(`Linked secrets have no values for ${environment}`);
            return null;
          }

          if (options.dryRun) {
            info('Dry run - would sync:');
            for (const key of secretKeys) {
              console.log(`  • ${key}`);
            }
            return null;
          }

          projectManager.syncToEnv(projectPath, secrets, environment);
          return { secretKeys, environment };
        });

        if (synced) {
          printSyncedSecrets(synced.secretKeys, synced.environment, options.output);
        }
      } catch (err) {
        displayError(err as Error);
        process.exit(1);
      }
    });
}
