import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";

/**
 * True when Node was started with this module, false when it was imported.
 *
 * npm links every command to its file, so `process.argv[1]` is the link
 * (`node_modules/.bin/...`) while `import.meta.url` is the real file. Both are
 * resolved before they are compared. Comparing file names is not enough: the
 * link has another name, and a program of the same name may import this module.
 */
export function isMainModule(moduleUrl: string, entry: string | undefined = process.argv[1]): boolean {
  if (!entry) return false;
  try {
    return realpathSync(entry) === realpathSync(fileURLToPath(moduleUrl));
  } catch {
    return false;
  }
}
