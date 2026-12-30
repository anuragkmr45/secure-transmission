import { lstatSync, realpathSync } from 'node:fs';
import { dirname, isAbsolute, relative, resolve, sep } from 'node:path';

// Resolve existing ancestors as well as the final component so a junction or
// symlink outside the repository cannot redirect live evidence into its tree.
export function isRepositoryEvidencePath(path, repository) {
  const canonicalRepository = realpathSync(repository);
  let ancestor = resolve(path);
  while (true) {
    try {
      lstatSync(ancestor);
      break;
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
      const parent = dirname(ancestor);
      if (parent === ancestor) throw error;
      ancestor = parent;
    }
  }
  const canonicalPath = resolve(realpathSync(ancestor), relative(ancestor, resolve(path)));
  const fromRepository = relative(canonicalRepository, canonicalPath);
  return fromRepository === '' || (fromRepository !== '..'
    && !fromRepository.startsWith(`..${sep}`) && !isAbsolute(fromRepository));
}
