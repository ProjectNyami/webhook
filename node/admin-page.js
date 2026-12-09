import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));

function firstReadable(paths) {
  const failures = [];
  for (const path of paths) {
    try {
      return readFileSync(path, "utf8");
    } catch (error) {
      failures.push(`${path} (${error.code || error.message})`);
    }
  }
  throw new Error(`admin.html could not be read; tried ${failures.join(", ")}`);
}

export const ADMIN_PAGE = firstReadable([
  join(here, "admin.html"),
  join(here, "..", "admin.html"),
]);
