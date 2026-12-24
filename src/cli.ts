#!/usr/bin/env node
import { main } from "./main.js";
import { NAME } from "./version.js";

main(process.argv.slice(2)).then(
  (code) => process.exit(code),
  (error: unknown) => {
    // Anything unexpected ends the session. A proxy that is not sure does not forward.
    process.stderr.write(`${NAME}: internal error: ${error instanceof Error ? (error.stack ?? error.message) : String(error)}\n`);
    process.exit(1);
  },
);
