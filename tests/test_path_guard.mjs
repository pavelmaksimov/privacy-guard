import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";

import {
  evaluatePath,
  evaluateShellCommand,
  evaluateToolCall,
  loadPolicy,
} from "../hooks/privacy-path-guard.mjs";

const EXAMPLE_POLICY = loadPolicy(
  resolve(import.meta.dirname, "..", "hooks", "privacy-paths.example.json"),
);
const HOME = resolve(homedir());

test("example policy denies secrets and vaults while keeping .env.example readable", () => {
  assert.equal(evaluatePath(join(HOME, ".ssh/id_ed25519"), { policy: EXAMPLE_POLICY }).decision, "deny");
  assert.equal(evaluatePath(join(HOME, "dev/app/.env"), { policy: EXAMPLE_POLICY }).decision, "deny");
  assert.equal(evaluatePath("/tmp/pg-vault.json", { policy: EXAMPLE_POLICY }).decision, "deny");
  assert.equal(evaluatePath(join(HOME, "dev/app/.env.example"), { policy: EXAMPLE_POLICY }).decision, "allow");
});

test("guard_roots, mixed_roots, allow_roots and .guarded marker work with symlink protection", () => {
  const tmpRoot = mkdtempSync(join(tmpdir(), "pg-oss-test-"));
  try {
    const guardedDir = join(tmpRoot, "client-docs");
    const subDir = join(guardedDir, "nested");
    mkdirSync(subDir, { recursive: true });
    writeFileSync(join(guardedDir, ".guarded"), "deep\n", "utf8");
    const doc = join(subDir, "note.txt");
    writeFileSync(doc, "hello", "utf8");

    const res = evaluatePath(doc, { policy: EXAMPLE_POLICY });
    assert.equal(res.decision, "guard");
    assert.equal(res.mode, "deep");

    const link = join(tmpRoot, "innocent.txt");
    symlinkSync(doc, link);
    const linkRes = evaluatePath(link, { policy: EXAMPLE_POLICY });
    assert.equal(linkRes.decision, "guard");
    assert.equal(linkRes.viaSymlink, true);

    assert.equal(evaluatePath(join(HOME, "Documents/scan.pdf"), { policy: EXAMPLE_POLICY }).decision, "guard");
    assert.equal(evaluatePath(join(HOME, "notes/memo.md"), { policy: EXAMPLE_POLICY }).decision, "allow");
    assert.equal(evaluatePath(join(HOME, "notes/scan.pdf"), { policy: EXAMPLE_POLICY }).decision, "guard");
    assert.equal(evaluatePath(join(HOME, "dev/project/main.py"), { policy: EXAMPLE_POLICY }).decision, "allow");
  } finally {
    rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test("shell evaluator permits safe privacy-guard commands and blocks raw reads and demask to stdout", () => {
  assert.equal(
    evaluateShellCommand(`privacy-guard redact-doc ${join(HOME, "Documents/scan.pdf")} --mode auto --json`, {
      policy: EXAMPLE_POLICY,
    }).decision,
    "allow",
  );
  assert.equal(
    evaluateShellCommand(`cat ${join(HOME, "Documents/scan.pdf")}`, { policy: EXAMPLE_POLICY }).decision,
    "guard",
  );
  assert.equal(
    evaluateShellCommand(`cat ${join(HOME, "dev/app/.env")}`, { policy: EXAMPLE_POLICY }).decision,
    "deny",
  );
  assert.equal(
    evaluateShellCommand("privacy-guard demask --vault /tmp/pg-vault.json --file /tmp/a.txt", {
      policy: EXAMPLE_POLICY,
    }).decision,
    "deny",
  );
  assert.equal(
    evaluateShellCommand(
      "privacy-guard demask --vault /tmp/pg-vault.json --file /tmp/a.txt --out /tmp/restored.txt",
      { policy: EXAMPLE_POLICY },
    ).decision,
    "allow",
  );
});

test("evaluateToolCall enforces policy on Read and Bash tools", () => {
  const denied = evaluateToolCall({
    toolName: "Read",
    input: { file_path: join(HOME, ".ssh/config") },
    policy: EXAMPLE_POLICY,
  });
  assert.equal(denied.decision, "deny");

  const allowed = evaluateToolCall({
    toolName: "Read",
    input: { file_path: join(HOME, "dev/repo/README.md") },
    policy: EXAMPLE_POLICY,
  });
  assert.equal(allowed.decision, "allow");
});
