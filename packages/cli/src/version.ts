import { createRequire } from "node:module";

/** This scanx build's version (from this package's package.json), read once. */
export const SCANX_VERSION = (createRequire(import.meta.url)("../package.json") as { version: string }).version;
