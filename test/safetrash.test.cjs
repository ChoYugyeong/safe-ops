const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");
const { AUDIT_LOG, apply, classify, expandPath, list, measure, plan, purge, restore } = require("../bin/safetrash.cjs");

const cliPath = path.join(__dirname, "..", "bin", "safetrash.cjs");
const CLI_ROOT = fs.mkdtempSync(path.join(os.tmpdir(), "safetrash-cli-"));

function workspace() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "safetrash-"));
  const quarantine = path.join(dir, "quarantine");
  const victim = path.join(dir, "victim");
  fs.mkdirSync(victim, { recursive: true });
  fs.writeFileSync(path.join(victim, "keep.txt"), "important");
  return { dir, quarantine, victim };
}

function clean(dir) {
  fs.rmSync(dir, { recursive: true, force: true });
}

function runCli(args) {
  return spawnSync(process.execPath, [cliPath, ...args], {
    encoding: "utf8",
    timeout: 15000,
    env: { ...process.env, SAFETRASH_ROOT: CLI_ROOT },
  });
}

test("expandPath resolves variables and tilde", () => {
  const env = { LOCALAPPDATA: "C:\\Users\\x\\AppData\\Local" };
  assert.equal(expandPath("%LOCALAPPDATA%\\prog", env), path.resolve("C:\\Users\\x\\AppData\\Local\\prog"));
  assert.equal(expandPath("~"), os.homedir());
});

test("a normal directory is allowed and measured", () => {
  const { dir, victim } = workspace();
  try {
    const result = classify(victim);
    assert.equal(result.ok, true);
    assert.equal(result.kind, "directory");
    assert.equal(result.entries, 1);
    assert.equal(result.bytes, "important".length);
  } finally {
    clean(dir);
  }
});

test("the home directory is refused", () => {
  const result = classify(os.homedir());
  assert.equal(result.ok, false);
  assert.match(result.reason, /home directory/);
});

test("a filesystem root is refused", () => {
  const result = classify(path.parse(os.homedir()).root);
  assert.equal(result.ok, false);
  assert.match(result.reason, /filesystem root/);
});

test("tool configuration directories are refused", () => {
  for (const target of [path.join(os.homedir(), ".claude"), path.join(os.homedir(), ".agents"), path.join(os.homedir(), ".ssh")]) {
    const result = classify(target);
    assert.equal(result.ok, false, target);
    assert.match(result.reason, /protected path/);
  }
});

test("an ancestor of a protected path is refused", () => {
  const parent = path.dirname(path.join(os.homedir(), ".claude"));
  assert.equal(classify(parent).ok, false);
});

test("wildcards are refused instead of expanded", () => {
  const result = classify(path.join(os.tmpdir(), "*"));
  assert.equal(result.ok, false);
  assert.match(result.reason, /wildcard/);
});

test("a missing path is refused", () => {
  const result = classify(path.join(os.tmpdir(), `nope-${Date.now()}`));
  assert.equal(result.ok, false);
  assert.match(result.reason, /does not exist/);
});

test("plan reports totals and refuses the whole batch when one entry is denied", () => {
  const { dir, victim } = workspace();
  try {
    const good = plan([victim]);
    assert.equal(good.ok, true);
    assert.equal(good.totalEntries >= 1, true);
    assert.equal(good.totalBytes >= "important".length, true);

    const mixed = plan([victim, os.homedir()]);
    assert.equal(mixed.ok, false);
    assert.equal(mixed.entries[1].ok, false);
  } finally {
    clean(dir);
  }
});

test("measure counts nested files without following links", () => {
  const { dir, victim } = workspace();
  try {
    fs.mkdirSync(path.join(victim, "nested"));
    fs.writeFileSync(path.join(victim, "nested", "a.txt"), "12345");
    const size = measure(victim);
    // entries counts every child (keep.txt, nested/, nested/a.txt)
    assert.equal(size.entries, 3);
    assert.equal(size.bytes, "important".length + 5);
  } finally {
    clean(dir);
  }
});

test("apply refuses a recently modified target unless allowRecent is set", () => {
  const { dir, quarantine, victim } = workspace();
  try {
    const planned = plan([victim]);
    const refused = apply(planned, { quarantine, reason: "recency guard", owner: "tester" });
    assert.equal(refused.applied, false);
    assert.match(refused.reason, /modified in the last 5 minutes/);
    assert.equal(fs.existsSync(victim), true, "nothing may move without the acknowledgement");

    const allowed = apply(planned, { quarantine, reason: "recency guard", owner: "tester", allowRecent: true });
    assert.equal(allowed.applied, true);
  } finally {
    clean(dir);
  }
});

test("apply moves the target, records checksums and writes an audit log", () => {
  const { dir, quarantine, victim } = workspace();
  try {
    const result = apply(plan([victim]), { quarantine, reason: "test move", owner: "tester", allowRecent: true });
    assert.equal(result.applied, true);
    assert.equal(fs.existsSync(victim), false);

    const manifest = JSON.parse(fs.readFileSync(path.join(result.dir, "manifest.json"), "utf8"));
    assert.equal(manifest.reason, "test move");
    assert.equal(manifest.owner, "tester");
    assert.equal(manifest.entries.length, 1);
    assert.equal(manifest.entries[0].verified, true);
    assert.equal(manifest.totalEntries >= 1, true);

    const log = fs.readFileSync(path.join(quarantine, AUDIT_LOG), "utf8").trim().split("\n").map(JSON.parse);
    assert.equal(log.at(-1).action, "apply");
    assert.equal(log.at(-1).id, result.id);

    const items = list({ quarantine });
    assert.equal(items.length, 1);
    assert.equal(items[0].id, result.id);
  } finally {
    clean(dir);
  }
});

test("identical basenames get distinct destinations", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "safetrash-dupes-"));
  const quarantine = path.join(dir, "quarantine");
  try {
    const a = path.join(dir, "a", "same.txt");
    const b = path.join(dir, "b", "same.txt");
    fs.mkdirSync(path.dirname(a), { recursive: true });
    fs.mkdirSync(path.dirname(b), { recursive: true });
    fs.writeFileSync(a, "one");
    fs.writeFileSync(b, "two");

    const result = apply(plan([a, b]), { quarantine, reason: "dupes", owner: "tester", allowRecent: true });
    assert.equal(result.applied, true);
    const names = result.manifest.entries.map((entry) => entry.storedAs);
    assert.equal(new Set(names).size, 2);
  } finally {
    clean(dir);
  }
});

test("apply refuses a denied plan and requires a reason", () => {
  const { dir, quarantine, victim } = workspace();
  try {
    const refused = apply(plan([os.homedir()]), { quarantine, reason: "should not happen" });
    assert.equal(refused.applied, false);
    assert.throws(() => apply(plan([victim]), { quarantine, allowRecent: true }), /reason is required/);
    assert.equal(fs.existsSync(victim), true);
  } finally {
    clean(dir);
  }
});

test("restore verifies checksums and refuses to overwrite", () => {
  const { dir, quarantine, victim } = workspace();
  try {
    const result = apply(plan([victim]), { quarantine, reason: "restore test", owner: "tester", allowRecent: true });
    const restored = restore(result.id, { quarantine });
    assert.deepEqual(restored.restored, [victim]);
    assert.equal(fs.readFileSync(path.join(victim, "keep.txt"), "utf8"), "important");

    const again = apply(plan([victim]), { quarantine, reason: "second move", owner: "tester", allowRecent: true });
    fs.mkdirSync(victim, { recursive: true });
    assert.throws(() => restore(again.id, { quarantine }), /refusing to overwrite/);
  } finally {
    clean(dir);
  }
});

test("restore reports a tampered file instead of restoring it", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "safetrash-tamper-"));
  const quarantine = path.join(dir, "quarantine");
  try {
    const file = path.join(dir, "file.bin");
    fs.writeFileSync(file, "original");
    const result = apply(plan([file]), { quarantine, reason: "tamper test", owner: "tester", allowRecent: true });
    fs.writeFileSync(path.join(result.dir, result.manifest.entries[0].storedAs), "tampered");

    const restored = restore(result.id, { quarantine });
    assert.equal(restored.restored.length, 0);
    assert.match(restored.problems.join(" "), /checksum mismatch/);
  } finally {
    clean(dir);
  }
});

test("apply is refused while the host lock is held", () => {
  const { dir, quarantine, victim } = workspace();
  try {
    const lockPath = path.join(quarantine, ".safe-trash.lock");
    fs.mkdirSync(quarantine, { recursive: true });
    fs.writeFileSync(lockPath, JSON.stringify({ owner: "other-agent", ttlSeconds: 600 }), "utf8");

    const result = apply(plan([victim]), { quarantine, reason: "lock test", owner: "tester", allowRecent: true });
    assert.equal(result.applied, false);
    assert.match(result.reason, /lock .*held by other-agent/);
    assert.equal(fs.existsSync(victim), true);
  } finally {
    clean(dir);
  }
});

test("purge removes the transaction and logs it", () => {
  const { dir, quarantine, victim } = workspace();
  try {
    const result = apply(plan([victim]), { quarantine, reason: "purge test", owner: "tester", allowRecent: true });
    assert.equal(purge(result.id, { quarantine, owner: "tester" }).purged, true);
    assert.equal(fs.existsSync(result.dir), false);
    assert.equal(list({ quarantine }).length, 0);
    const log = fs.readFileSync(path.join(quarantine, AUDIT_LOG), "utf8").trim().split("\n").map(JSON.parse);
    assert.equal(log.at(-1).action, "purge");
  } finally {
    clean(dir);
  }
});

test("CLI plan returns 1 when any path is refused and 0 with totals when allowed", () => {
  const { dir, victim } = workspace();
  try {
    const denied = runCli(["plan", "--path", os.homedir()]);
    assert.equal(denied.status, 1);
    assert.match(denied.stdout, /DENY/);

    const allowed = runCli(["plan", "--path", victim]);
    assert.equal(allowed.status, 0);
    assert.match(allowed.stdout, /TOTAL/);
  } finally {
    clean(dir);
  }
});

test("CLI apply refuses without --yes and round-trips with it", () => {
  const { dir, victim } = workspace();
  try {
    const no = runCli(["apply", "--path", victim, "--reason", "x"]);
    assert.equal(no.status, 2);
    assert.equal(fs.existsSync(victim), true);

    const applied = runCli(["apply", "--path", victim, "--reason", "cli test", "--yes", "--allow-recent", "--owner", "tester"]);
    assert.equal(applied.status, 0, applied.stderr);
    const parsed = JSON.parse(applied.stdout);
    assert.equal(parsed.applied, true);
    assert.equal(fs.existsSync(victim), false);

    const restored = runCli(["restore", "--id", parsed.id, "--yes"]);
    assert.equal(restored.status, 0, restored.stderr);
    assert.equal(fs.existsSync(path.join(victim, "keep.txt")), true);
  } finally {
    clean(dir);
  }
});

// Hold a directory as a child process's working directory (on Windows this
// blocks renaming it, like a shell or dev server left open inside a worktree).
function holdAsCwd(target) {
  const { spawn } = require("node:child_process");
  const child = spawn(process.execPath, ["-e", "process.stdout.write('ready');setTimeout(()=>{},30000)"], { cwd: target });
  return new Promise((resolve) => child.stdout.once("data", () => resolve(child)));
}

async function release(child) {
  if (child.exitCode !== null) return;
  const exited = new Promise((resolve) => child.once("exit", resolve));
  child.kill();
  await exited;
}

function multiWorkspace(names) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "safetrash-multi-"));
  const quarantine = path.join(dir, "quarantine");
  const targets = names.map((name) => {
    const target = path.join(dir, name);
    fs.mkdirSync(target);
    fs.writeFileSync(path.join(target, "f.txt"), name);
    return target;
  });
  return { dir, quarantine, targets };
}

function transactionDirs(quarantine) {
  if (!fs.existsSync(quarantine)) return [];
  return fs.readdirSync(quarantine, { withFileTypes: true }).filter((e) => e.isDirectory()).map((e) => e.name);
}

test("back-to-back applies get distinct transactions, each fully restorable", () => {
  const { dir, quarantine, targets } = multiWorkspace(["a", "b", "c", "d", "e"]);
  try {
    // A tight loop lands several applies in the same second (usually the same millisecond).
    const ids = targets.map((target) => apply(plan([target]), { quarantine, reason: "burst", owner: "tester", allowRecent: true }).id);
    assert.equal(new Set(ids).size, targets.length, `ids must be unique: ${ids.join(", ")}`);
    for (const id of ids) {
      const manifest = JSON.parse(fs.readFileSync(path.join(quarantine, id, "manifest.json"), "utf8"));
      assert.equal(manifest.entries.length, 1);
      assert.equal(manifest.id, id);
    }
    for (const id of ids) assert.equal(restore(id, { quarantine }).restored.length, 1);
    for (const target of targets) assert.equal(fs.existsSync(path.join(target, "f.txt")), true);
  } finally {
    clean(dir);
  }
});

test("an explicit transaction id that already exists is refused and its manifest kept", () => {
  const { dir, quarantine, targets } = multiWorkspace(["first", "second"]);
  try {
    const first = apply(plan([targets[0]]), { quarantine, id: "fixed-id", reason: "one", owner: "tester", allowRecent: true });
    assert.equal(first.applied, true);
    const before = fs.readFileSync(path.join(quarantine, "fixed-id", "manifest.json"), "utf8");

    assert.throws(
      () => apply(plan([targets[1]]), { quarantine, id: "fixed-id", reason: "two", owner: "tester", allowRecent: true }),
      /transaction already exists/,
    );
    assert.equal(fs.existsSync(targets[1]), true, "the second target must not move");
    assert.equal(fs.readFileSync(path.join(quarantine, "fixed-id", "manifest.json"), "utf8"), before);
  } finally {
    clean(dir);
  }
});

test("precheck refuses the batch before moving anything when a target vanished after plan", () => {
  const { dir, quarantine, targets } = multiWorkspace(["a", "b", "c"]);
  try {
    const planned = plan(targets);
    fs.rmSync(targets[1], { recursive: true });
    const result = apply(planned, { quarantine, reason: "vanished", owner: "tester", allowRecent: true });
    assert.equal(result.applied, false);
    assert.match(result.reason, /cannot be moved, nothing was moved/);
    assert.equal(fs.existsSync(targets[0]), true);
    assert.equal(fs.existsSync(targets[2]), true);
    assert.deepEqual(transactionDirs(quarantine), []);
    assert.equal(fs.readdirSync(dir).some((name) => name.includes("safetrash-probe")), false, "no probe names left behind");
  } finally {
    clean(dir);
  }
});

test("precheck refuses the batch when a target is held as a process's cwd", { skip: process.platform !== "win32" }, async () => {
  const { dir, quarantine, targets } = multiWorkspace(["a", "held", "c"]);
  const child = await holdAsCwd(targets[1]);
  try {
    const result = apply(plan(targets), { quarantine, reason: "locked", owner: "tester", allowRecent: true });
    assert.equal(result.applied, false);
    assert.match(result.reason, /held: E(BUSY|PERM|ACCES)/);
    for (const target of targets) assert.equal(fs.existsSync(target), true);
    assert.deepEqual(transactionDirs(quarantine), []);
  } finally {
    await release(child);
    clean(dir);
  }
});

test("a move that fails partway rolls the already-moved targets back", { skip: process.platform !== "win32" }, async () => {
  const { dir, quarantine, targets } = multiWorkspace(["a", "b", "held", "d"]);
  const child = await holdAsCwd(targets[2]);
  try {
    // skipPrecheck simulates the lock appearing between the precheck and the move.
    assert.throws(
      () => apply(plan(targets), { quarantine, reason: "race", owner: "tester", allowRecent: true, skipPrecheck: true }),
      (error) => /rolled back 2 already-moved target\(s\)/.test(error.message) && error.stuck.length === 0,
    );
    for (const target of targets) assert.equal(fs.readFileSync(path.join(target, "f.txt"), "utf8"), path.basename(target));
    assert.deepEqual(transactionDirs(quarantine), [], "the emptied transaction directory is removed");
    const log = fs.readFileSync(path.join(quarantine, AUDIT_LOG), "utf8").trim().split("\n").map(JSON.parse);
    assert.equal(log.at(-1).action, "apply-failed");
    assert.deepEqual(log.at(-1).rolledBack.sort(), [targets[0], targets[1]].sort());
  } finally {
    await release(child);
    clean(dir);
  }
});

test("a failed move rolls back on any platform (injected rename failure)", () => {
  const { dir, quarantine, targets } = multiWorkspace(["a", "b", "c"]);
  try {
    let calls = 0;
    const flaky = (from, to) => {
      calls += 1;
      if (calls === 2) throw Object.assign(new Error("EBUSY: injected"), { code: "EBUSY" });
      fs.renameSync(from, to);
    };
    assert.throws(
      () => apply(plan(targets), { quarantine, reason: "flaky", owner: "tester", allowRecent: true, _rename: flaky }),
      /rolled back 1 already-moved/,
    );
    for (const target of targets) assert.equal(fs.existsSync(target), true);
    assert.deepEqual(transactionDirs(quarantine), []);
  } finally {
    clean(dir);
  }
});

test("targets that cannot be rolled back get a manifest so restore still works", () => {
  const { dir, quarantine, targets } = multiWorkspace(["a", "b", "c"]);
  try {
    let calls = 0;
    const flaky = (from, to) => {
      calls += 1;
      if (calls === 3) throw Object.assign(new Error("EBUSY: injected"), { code: "EBUSY" });
      fs.renameSync(from, to);
    };
    let caught;
    try {
      apply(plan(targets), {
        quarantine,
        reason: "stuck",
        owner: "tester",
        allowRecent: true,
        _rename: flaky,
        _rollbackRename: () => {
          throw new Error("EPERM: injected");
        },
      });
    } catch (error) {
      caught = error;
    }
    assert.ok(caught, "apply must throw");
    assert.match(caught.message, /2 target\(s\) could not be moved back/);
    assert.equal(fs.existsSync(targets[2]), true, "the failed target never moved");

    const manifest = JSON.parse(fs.readFileSync(path.join(quarantine, caught.id, "manifest.json"), "utf8"));
    assert.equal(manifest.partial, true);
    assert.deepEqual(manifest.entries.map((entry) => entry.resolved), [targets[0], targets[1]]);
    assert.equal(manifest.entries.some((entry) => "destination" in entry), false);

    const restored = restore(caught.id, { quarantine });
    assert.deepEqual(restored.restored.sort(), [targets[0], targets[1]].sort());
    for (const target of targets) assert.equal(fs.existsSync(path.join(target, "f.txt")), true);
  } finally {
    clean(dir);
  }
});
