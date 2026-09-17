import { Command } from 'commander';
import { spawn } from 'bun';
import { getVaultManager } from '../../core/vault.js';
import { ensureUnlocked } from '../prompts.js';
import { withProjectManager } from '../project-context.js';
import { info, displayError } from '../output.js';
import { validateEnvironment } from '../../utils/validation.js';
import { ProjectNotInitializedError } from '../../utils/errors.js';
import type { Environment } from '../../types/index.js';

export function createRunCommand(): Command {
  return new Command('run')
    .description('Run a command with secrets injected as environment variables')
    .argument('<command...>', 'Command to run')
    .option('-e, --env <environment>', 'Environment')
    .allowUnknownOption(true)
    .action(async (commandArgs, options) => {
      try {
        const vault = getVaultManager();

        if (!vault.isInitialized()) {
          info('Vault not initialized. Run: secrets init');
          process.exit(1);
        }

        await ensureUnlocked(vault);

        const { projectPath, environment, linkedKeys, secrets } = withProjectManager(projectManager => {
          const projectPath = projectManager.findProjectRoot(process.cwd());
          if (!projectPath || !projectManager.isProjectInitialized(projectPath)) {
            throw new ProjectNotInitializedError();
          }

          const environment = options.env
            ? validateEnvironment(options.env) as Environment
            : projectManager.detectEnvironment(projectPath) as Environment;
          const linkedKeys = projectManager.getLinkedSecretKeys(projectPath, environment);
          const secrets = vault.getSecretsForProject(linkedKeys, environment);

          return { projectPath, environment, linkedKeys, secrets };
        });
        const secretCount = Object.keys(secrets).length;

        if (linkedKeys.length === 0) {
          info(`No secrets linked to this project for ${environment}`);
        } else if (secretCount === 0) {
          info(`Linked secrets have no values for ${environment}`);
        }

        if (secretCount > 0) {
          info(`Injecting ${secretCount} secrets into environment`);
        }
        info(`Running: ${commandArgs.join(' ')}`);
        console.log();

        const [cmd, ...args] = commandArgs;

        const proc = spawn({
          cmd: [cmd, ...args],
          env: { ...process.env, ...secrets },
          cwd: projectPath,
          stdout: 'inherit',
          stderr: 'inherit',
          stdin: 'inherit'
        });

        const exitCode = await proc.exited;
        process.exit(exitCode);
      } catch (err) {
        displayError(err as Error);
        process.exit(1);
      }
    });
}
