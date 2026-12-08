import { createInterface, type Interface } from "node:readline/promises";
import { Writable, type Readable } from "node:stream";

/** The operator pressed Ctrl-C (or input ended): the wizard stops and writes nothing. */
export class SetupCancelled extends Error {
  constructor() { super("setup cancelled"); }
}

export interface TextAsk {
  /** The answers-file key (dotted), e.g. `db.host`. */
  key: string;
  question: string;
  default?: string;
  /** An error message, or null when the answer is fine. */
  validate?: (v: string) => string | null;
  /** An empty answer is allowed (when there is no default). */
  optional?: boolean;
}
export interface SecretAsk {
  key: string;
  question: string;
  /** Answers mode: the environment variable that may hold the secret instead of the file. */
  envVar?: string;
  /** The value already configured: kept on Enter, never shown. */
  current?: string;
  required?: boolean;
}
export interface ConfirmAsk { key: string; question: string; default: boolean }
export interface ChoiceAsk<T extends string> { key: string; question: string; options: readonly T[]; default: T }
export interface ListAsk { key: string; question: string; default: string[]; validate?: (v: string) => string | null }

/** How the wizard asks. The TTY asks a person; the answers file answers from JSON (automation, tests). */
export interface Prompter {
  text(a: TextAsk): Promise<string>;
  secret(a: SecretAsk): Promise<string>;
  confirm(a: ConfirmAsk): Promise<boolean>;
  choice<T extends string>(a: ChoiceAsk<T>): Promise<T>;
  list(a: ListAsk): Promise<string[]>;
  say(line: string): void;
  close(): void;
  /** A person answers (failed live checks may be retried); false for an answers file. */
  readonly interactive: boolean;
  /** An advanced setting only an answers file gives (never asked); undefined otherwise. */
  preset(key: string): string | undefined;
}

const YES = new Set(["y", "yes", "true"]);
const NO = new Set(["n", "no", "false"]);
/** A list answer: comma separated; `-` is the empty list. */
const splitList = (s: string) => (s.trim() === "-" ? [] : s.split(",").map((x) => x.trim()).filter(Boolean));
const firstError = (items: string[], validate?: (v: string) => string | null) => {
  for (const i of items) {
    const e = validate?.(i);
    if (e) return `${i}: ${e}`;
  }
  return null;
};

/**
 * Questions on a terminal (node:readline/promises). Secrets are typed with the
 * echo muted and never enter readline's history; Ctrl-C or the end of input
 * rejects the pending question with SetupCancelled.
 */
export class TtyPrompter implements Prompter {
  private readonly rl: Interface;
  private readonly abort = new AbortController();
  private muted = false;

  constructor(input: Readable, private readonly output: Writable, o: { terminal?: boolean } = {}) {
    const sink = new Writable({
      write: (chunk, enc, cb) => {
        if (!this.muted) output.write(chunk, enc);
        cb();
      },
    });
    this.rl = createInterface({
      input, output: sink, terminal: o.terminal ?? !!(input as { isTTY?: boolean }).isTTY, historySize: 0,
    });
    this.rl.on("SIGINT", () => this.abort.abort());
    this.rl.on("close", () => this.abort.abort());
  }

  private async ask(q: string): Promise<string> {
    if (this.abort.signal.aborted) throw new SetupCancelled();
    try {
      return (await this.rl.question(q, { signal: this.abort.signal })).trim();
    } catch (err) {
      if (this.abort.signal.aborted || (err as Error)?.name === "AbortError") throw new SetupCancelled();
      throw err;
    }
  }

  async text(a: TextAsk): Promise<string> {
    for (;;) {
      const typed = await this.ask(`${a.question}${a.default !== undefined && a.default !== "" ? ` [${a.default}]` : ""}${a.optional && a.default ? " (- to clear)" : ""}: `);
      // An optional answer is cleared with "-" (Enter would take the default).
      if (typed === "-" && a.optional) return "";
      const v = typed || (a.default ?? "");
      if (v === "" && !a.optional) {
        this.say("  an answer is required");
        continue;
      }
      const e = v === "" ? null : a.validate?.(v) ?? null;
      if (!e) return v;
      this.say(`  ${e}`);
    }
  }

  async secret(a: SecretAsk): Promise<string> {
    for (;;) {
      this.output.write(`${a.question}${a.current ? " (set — press Enter to keep)" : ""}: `);
      this.muted = true;
      let v: string;
      try {
        v = await this.ask("");
      } finally {
        this.muted = false;
        this.output.write("\n");
      }
      if (v === "-" && a.current && !a.required) return "";
      if (v !== "") return v;
      if (a.current) return a.current;
      if (!a.required) return "";
      this.say("  an answer is required");
    }
  }

  async confirm(a: ConfirmAsk): Promise<boolean> {
    for (;;) {
      const v = (await this.ask(`${a.question} ${a.default ? "[Y/n]" : "[y/N]"}: `)).toLowerCase();
      if (v === "") return a.default;
      if (YES.has(v)) return true;
      if (NO.has(v)) return false;
      this.say("  answer y or n");
    }
  }

  async choice<T extends string>(a: ChoiceAsk<T>): Promise<T> {
    for (;;) {
      const v = (await this.ask(`${a.question} (${a.options.join("/")}) [${a.default}]: `)) || a.default;
      if ((a.options as readonly string[]).includes(v)) return v as T;
      this.say(`  choose one of ${a.options.join(", ")}`);
    }
  }

  async list(a: ListAsk): Promise<string[]> {
    for (;;) {
      const shown = a.default.length > 0 ? ` [${a.default.join(", ")}]` : "";
      const raw = await this.ask(`${a.question} (comma separated, - for none)${shown}: `);
      const items = raw === "" ? a.default : splitList(raw);
      const e = firstError(items, a.validate);
      if (!e) return items;
      this.say(`  ${e}`);
    }
  }

  say(line: string): void {
    this.output.write(`${line}\n`);
  }

  close(): void {
    this.rl.close();
  }

  readonly interactive = true;

  preset(): string | undefined {
    return undefined;
  }
}

/**
 * `scanx setup --answers <file.json>`: the same keys as the questions (nested
 * objects or dotted names). A missing answer takes the default; a secret may
 * come from its environment variable instead of the file. Any invalid or
 * missing required answer is an error naming the key.
 */
export class AnswersPrompter implements Prompter {
  constructor(
    private readonly answers: Record<string, unknown>,
    private readonly env: Record<string, string | undefined>,
    private readonly out: (line: string) => void,
  ) {}

  private lookup(key: string): unknown {
    if (Object.hasOwn(this.answers, key)) return this.answers[key];
    let cur: unknown = this.answers;
    for (const part of key.split(".")) {
      if (!cur || typeof cur !== "object" || Array.isArray(cur) || !Object.hasOwn(cur, part)) return undefined;
      cur = (cur as Record<string, unknown>)[part];
    }
    return cur;
  }

  private scalar(key: string): string | undefined {
    const v = this.lookup(key);
    if (v === undefined || v === null) return undefined;
    if (typeof v === "string" || typeof v === "number" || typeof v === "boolean") return String(v).trim();
    throw new Error(`answers: ${key} must be a string, number or boolean`);
  }

  async text(a: TextAsk): Promise<string> {
    const given = this.scalar(a.key);
    if (given === "-" && a.optional) return "";
    const v = given || a.default || "";
    if (v === "") {
      if (a.optional) return "";
      throw new Error(`answers: ${a.key} is required`);
    }
    const e = a.validate?.(v);
    if (e) throw new Error(`answers: ${a.key}: ${e}`);
    return v;
  }

  async secret(a: SecretAsk): Promise<string> {
    const given = this.scalar(a.key);
    if (given === "-" && !a.required) return "";
    const v = given || (a.envVar ? this.env[a.envVar] : undefined) || a.current || "";
    if (v === "" && a.required) throw new Error(`answers: ${a.key} is required${a.envVar ? ` (or set ${a.envVar})` : ""}`);
    return v;
  }

  async confirm(a: ConfirmAsk): Promise<boolean> {
    const v = this.scalar(a.key)?.toLowerCase();
    if (v === undefined || v === "") return a.default;
    if (YES.has(v)) return true;
    if (NO.has(v)) return false;
    throw new Error(`answers: ${a.key} must be true or false`);
  }

  async choice<T extends string>(a: ChoiceAsk<T>): Promise<T> {
    const v = this.scalar(a.key) || a.default;
    if (!(a.options as readonly string[]).includes(v)) throw new Error(`answers: ${a.key} must be one of ${a.options.join(", ")}`);
    return v as T;
  }

  async list(a: ListAsk): Promise<string[]> {
    const v = this.lookup(a.key);
    let items: string[];
    if (v === undefined || v === null) items = a.default;
    else if (Array.isArray(v) && v.every((x) => typeof x === "string")) items = v.map((x) => x.trim()).filter(Boolean);
    else if (typeof v === "string") items = splitList(v);
    else throw new Error(`answers: ${a.key} must be a list of strings`);
    const e = firstError(items, a.validate);
    if (e) throw new Error(`answers: ${a.key}: ${e}`);
    return items;
  }

  say(line: string): void {
    this.out(line);
  }

  close(): void {}

  readonly interactive = false;

  preset(key: string): string | undefined {
    return this.scalar(key) || undefined;
  }
}
