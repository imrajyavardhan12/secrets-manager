import { existsSync, unlinkSync } from 'fs';
import { LegacySessionCleanupError } from '../utils/errors.js';

/** Remove the pre-1.1 session file, which contains disk-recoverable key material. */
export function removeLegacySessionFile(sessionPath: string): void {
  if (!existsSync(sessionPath)) {
    return;
  }

  try {
    // Unlink directly rather than overwriting: overwriting may follow a symlink,
    // and reliable secure erasure is not available on modern filesystems.
    unlinkSync(sessionPath);
  } catch {
    // Continuing would leave known Master Key material recoverable on disk.
    throw new LegacySessionCleanupError();
  }
}
