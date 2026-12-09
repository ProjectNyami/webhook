import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const directory = process.argv[2] || "./data";
mkdirSync(directory, { recursive: true, mode: 0o700 });
const target = join(directory, "secrets.env");
if (existsSync(target)) {
  process.stderr.write(
    `${target} already exists; refusing to overwrite. Remove it yourself if you are ` +
      "certain the current master key is not in use.\n",
  );
  process.exit(1);
}
const lines = [
  `NYAMI_MASTER_KEY=${randomBytes(32).toString("base64")}`,
  `NYAMI_ADMIN_TOKEN=${randomBytes(32).toString("base64url")}`,
  `NYAMI_PROVISION_SECRET=${randomBytes(32).toString("base64url")}`,
  "NYAMI_ENROLL_PATH=/v1/enroll",
  "NYAMI_ADMIN_PATH=/h5nq7w2cb",
  "PORT=8787",
  "HOST=127.0.0.1",
  "",
];
writeFileSync(target, lines.join("\n"), { mode: 0o600 });
process.stdout.write(
  `wrote ${target}\n` +
    "Load it before starting the server, for example with `node --env-file=<path> server.js`.\n" +
    "The master key decrypts stored routes and events: back it up, never commit it.\n" +
    "The provisioning secret is compiled into clients; rotate it and re-enroll to revoke it.\n",
);
