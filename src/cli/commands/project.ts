import { Command } from 'commander';
import { getVaultManager } from '../../core/vault.js';
import { ensureUnlocked } from '../prompts.js';
import { withProjectManager } from '../project-context.js';
import { success, info, displayError } from '../output.js';
import { validateEnvironment, validateSecretKey } from '../../utils/validation.js';
import { ProjectNotInitializedError, SecretNotFoundError } from '../../utils/errors.js';
import type { Environment } from '../../types/index.js';

function parseEnvironments(value: string): Environment[] {
  return [...new Set(value.split(',').map(environment => (
    validateEnvironment(environment.trim()) as Environment
  )))];
}

export function createProjectCommand(): Command {
  const project = new Command('project')
    .description('Project management commands');

  project
    .command('init')
    .description('Initialize secrets for a project')
    .option('--name <name>', 'Project name (default: directory name)')
    .option('--envs <envs>', 'Environments (comma-separated)', 'dev,staging,prod')
    .action(async (options) => {
      try {
        const vault = getVaultManager();

        if (!vault.isInitialized()) {
          info('Vault not initialized. Run: secrets init');
          process.exit(1);
        }

        await ensureUnlocked(vault);

        const projectPath = process.cwd();
        const envs = parseEnvironments(options.envs);
        const initializedProject = withProjectManager(projectManager => (
          projectManager.initProject(projectPath, {
            name: options.name,
            envs
          })
        ));

        success(`Project initialized: ${initializedProject.name}`);
        success('Created .secrets.yaml');
        success('Updated .gitignore');

        console.log();
        info('Next steps:');
        console.log('  1. Add a secret: secrets add <KEY>');
        console.log('  2. Link it: secrets project link <KEY>');
        console.log('  3. Sync to .env: secrets sync');
      } catch (err) {
        displayError(err as Error);
        process.exit(1);
      }
    });

  project
    .command('link')
    .description('Authorize a secret for the current project')
    .argument('<key>', 'Secret key to link')
    .option('-e, --env <environments>', 'Comma-separated environments (defaults to project environments)')
    .action(async (key, options) => {
      try {
        validateSecretKey(key);

        const vault = getVaultManager();
        if (!vault.isInitialized()) {
          info('Vault not initialized. Run: secrets init');
          process.exit(1);
        }
        await ensureUnlocked(vault);

        const { projectName, environments } = withProjectManager(projectManager => {
          const projectPath = projectManager.findProjectRoot(process.cwd());
          if (!projectPath || !projectManager.isProjectInitialized(projectPath)) {
            throw new ProjectNotInitializedError();
          }

          if (!vault.listSecrets().some(secret => secret.key === key)) {
            throw new SecretNotFoundError(key, 'any');
          }

          const config = projectManager.loadProjectConfig(projectPath)!;
          const environments = options.env
            ? parseEnvironments(options.env)
            : config.environments;

          projectManager.linkSecret(projectPath, key, environments);
          return { projectName: config.project.name, environments };
        });

        success(`Linked ${key} to ${projectName} (${environments.join(', ')})`);
      } catch (err) {
        displayError(err as Error);
        process.exit(1);
      }
    });

  project
    .command('unlink')
    .description('Remove a secret authorization from the current project')
    .argument('<key>', 'Secret key to unlink')
    .option('-e, --env <environments>', 'Only unlink comma-separated environments')
    .action(async (key, options) => {
      try {
        validateSecretKey(key);

        const vault = getVaultManager();
        if (!vault.isInitialized()) {
          info('Vault not initialized. Run: secrets init');
          process.exit(1);
        }
        await ensureUnlocked(vault);

        const { projectName, environments } = withProjectManager(projectManager => {
          const projectPath = projectManager.findProjectRoot(process.cwd());
          if (!projectPath || !projectManager.isProjectInitialized(projectPath)) {
            throw new ProjectNotInitializedError();
          }

          const config = projectManager.loadProjectConfig(projectPath)!;
          const environments = options.env ? parseEnvironments(options.env) : undefined;
          projectManager.unlinkSecret(projectPath, key, environments);
          return { projectName: config.project.name, environments };
        });

        const scope = environments ? ` (${environments.join(', ')})` : '';
        success(`Unlinked ${key} from ${projectName}${scope}`);
      } catch (err) {
        displayError(err as Error);
        process.exit(1);
      }
    });

  project
    .command('secrets')
    .description('List requested secrets and local approvals for the current project')
    .action(async () => {
      try {
        const vault = getVaultManager();
        if (!vault.isInitialized()) {
          info('Vault not initialized. Run: secrets init');
          process.exit(1);
        }
        await ensureUnlocked(vault);

        const entries = withProjectManager(projectManager => {
          const projectPath = projectManager.findProjectRoot(process.cwd());
          if (!projectPath || !projectManager.isProjectInitialized(projectPath)) {
            throw new ProjectNotInitializedError();
          }

          const config = projectManager.loadProjectConfig(projectPath)!;
          return config.secrets.map(secret => {
            const approved = secret.environments.filter(environment => (
              projectManager.getLinkedSecretKeys(projectPath, environment).includes(secret.key)
            ));
            const pending = secret.environments.filter(environment => !approved.includes(environment));
            return { ...secret, approved, pending };
          });
        });

        if (entries.length === 0) {
          info('No secrets requested by this project');
          return;
        }

        console.log();
        for (const entry of entries) {
          const approved = entry.approved.length > 0 ? entry.approved.join(', ') : 'none';
          console.log(`  ${entry.key}`);
          console.log(`    Approved locally: ${approved}`);
          if (entry.pending.length > 0) {
            console.log(`    Pending approval: ${entry.pending.join(', ')}`);
          }
        }
        console.log();
      } catch (err) {
        displayError(err as Error);
        process.exit(1);
      }
    });

  project
    .command('list')
    .alias('ls')
    .description('List all registered projects')
    .action(async () => {
      try {
        const vault = getVaultManager();

        if (!vault.isInitialized()) {
          info('Vault not initialized. Run: secrets init');
          process.exit(1);
        }

        await ensureUnlocked(vault);

        const projects = withProjectManager(projectManager => projectManager.listProjects());

        if (projects.length === 0) {
          info('No projects found');
          return;
        }

        console.log();
        for (const p of projects) {
          console.log(`  ${p.name}`);
          console.log(`    Path: ${p.path}`);
          if (p.last_synced_at) {
            console.log(`    Last synced: ${new Date(p.last_synced_at).toISOString()}`);
          }
          console.log();
        }
      } catch (err) {
        displayError(err as Error);
        process.exit(1);
      }
    });

  return project;
}
