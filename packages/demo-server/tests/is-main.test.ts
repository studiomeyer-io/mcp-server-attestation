import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { isMainModule } from "../src/is-main.js";

describe("isMainModule", () => {
  let dir: string;
  let file: string;
  let url: string;

  beforeEach(() => {
    // The space matters: a file URL encodes it, process.argv[1] does not.
    dir = mkdtempSync(join(tmpdir(), "is main "));
    file = join(dir, "server.js");
    url = pathToFileURL(file).href;
    writeFileSync(file, "");
  });

  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it("recognises the file itself", () => {
    expect(isMainModule(url, file)).toBe(true);
  });

  it("recognises the link npm creates for a command", () => {
    const link = join(dir, "some-command");
    symlinkSync(file, link);
    expect(isMainModule(url, link)).toBe(true);
  });

  it("stays quiet when a program of the same name imports the module", () => {
    mkdirSync(join(dir, "app"));
    const other = join(dir, "app", "server.js");
    writeFileSync(other, "");
    expect(isMainModule(url, other)).toBe(false);
  });

  it("stays quiet without an entry file", () => {
    expect(isMainModule(url, "")).toBe(false);
    expect(isMainModule(url, join(dir, "missing.js"))).toBe(false);
  });
});
