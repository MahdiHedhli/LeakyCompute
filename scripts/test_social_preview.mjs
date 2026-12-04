import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFile, mkdir, mkdtemp, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, before, beforeEach, test } from "node:test";
import { promisify } from "node:util";

const exec = promisify(execFile);
const root = path.resolve(import.meta.dirname, "..");
const renderer = "scripts/update_social_preview.mjs";
const html = "public/index.html";
const png = "public/assets/leakycompute-social-preview.png";
const base = "public/assets/leakycompute-social-base.png";
const stats = {
  updated_at: "2020-12-03T23:59:59Z",
  archive_snapshot: { hosts: 101 },
  indexed_observed: { records: 202, hosts: 999 },
  reverified: { hosts: 303 },
};

let fixture;
let original;
function hash(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

async function run(payload, ...flags) {
  const data = typeof payload === "string" ? payload : JSON.stringify(payload);
  await writeFile(path.join(fixture, "stats.json"), data);
  return exec(process.execPath, [renderer, "--stats-file", "stats.json", ...flags], {
    cwd: fixture,
    env: { ...process.env, TZ: "America/New_York" },
  });
}

async function snapshot() {
  const image = await readFile(path.join(fixture, png));
  const index = await readFile(path.join(fixture, html), "utf8");
  const tags = ["og:image", "og:image:secure_url", "twitter:image"];
  const versions = tags.map((tag) => {
    const match = index.match(new RegExp(`(?:name|property)="${tag}" content="([^"]+)"`));
    assert.ok(match, `missing ${tag}`);
    const url = new URL(match[1]);
    assert.equal(url.origin + url.pathname, "https://leakycompute.mahdihedhli.com/assets/leakycompute-social-preview.png");
    return url.searchParams.get("v");
  });
  assert.ok(versions[0]);
  assert.deepEqual(versions, Array(3).fill(versions[0]));
  return { image: hash(image), html: hash(index), version: versions[0] };
}

before(async () => {
  fixture = await mkdtemp(path.join(tmpdir(), "leaky-social-preview-"));
  await mkdir(path.join(fixture, "public/assets"), { recursive: true });
  await mkdir(path.join(fixture, "scripts"));
  await symlink(path.join(root, "node_modules"), path.join(fixture, "node_modules"), "junction");
  for (const file of [renderer, "scripts/social_preview_meta.mjs", base, html, png]) {
    await copyFile(path.join(root, file), path.join(fixture, file));
  }
  await run(stats);
  original = await snapshot();
  assert.equal(original.version, original.image);
  await copyFile(path.join(fixture, html), path.join(fixture, "baseline.html"));
  await copyFile(path.join(fixture, png), path.join(fixture, "baseline.png"));
});
beforeEach(async () => {
  await copyFile(path.join(fixture, "baseline.html"), path.join(fixture, html));
  await copyFile(path.join(fixture, "baseline.png"), path.join(fixture, png));
});
after(async () => {
  if (fixture) await rm(fixture, { recursive: true, force: true });
});

test("different timestamps on the same UTC date preserve both files", async () => {
  await run({ ...stats, updated_at: "2020-12-02T19:00:01-05:00" });
  assert.deepEqual(await snapshot(), original);
});

test("an unchanged card keeps its existing legacy timestamp URLs", async () => {
  const filename = path.join(fixture, html);
  const index = await readFile(filename, "utf8");
  await writeFile(filename, index.replaceAll(original.version, "20201203000000"));
  const legacy = await snapshot();
  await run({ ...stats, updated_at: "2020-12-03T10:10:10Z" });
  assert.deepEqual(await snapshot(), legacy);
});

for (const [name, update] of [
  ["archive count", { archive_snapshot: { hosts: 100 } }],
  ["indexed record count", { indexed_observed: { ...stats.indexed_observed, records: 203 } }],
  ["reverified count", { reverified: { hosts: 304 } }],
  ["UTC date rollover", { updated_at: "2020-12-03T19:00:00-05:00" }],
]) {
  test(`${name} changes the image and all three URLs, once`, async () => {
    await run({ ...stats, ...update });
    const changed = await snapshot();
    assert.notEqual(changed.image, original.image);
    assert.equal(changed.version, changed.image);
    await run({ ...stats, ...update });
    assert.deepEqual(await snapshot(), changed);
  });
}

test("legacy indexed hosts render the same card and extra fields stay private", async () => {
  const marker = "PRIVATE_FIXTURE_MARKER";
  const result = await run({
    ...stats, indexed_observed: { hosts: 202 }, unrelated: { detail: marker },
  });
  assert.deepEqual(await snapshot(), original);
  assert.doesNotMatch(result.stdout + result.stderr, /PRIVATE_FIXTURE_MARKER/);
});

for (const [name, payload, error, ...flags] of [
  ["degraded stats", { ...stats, control_plane_degraded: true }, /degraded/i],
  ["malformed health flag", { ...stats, control_plane_degraded: "false" }, /control_plane_degraded/],
  ["malformed JSON", "PRIVATE_FIXTURE_MARKER", /must be valid JSON/],
  ["invalid payload", [], /must be an object/],
  ["null timestamp", { ...stats, updated_at: null }, /timestamp/],
  ["invalid timestamp", { ...stats, updated_at: "invalid" }, /timestamp/],
  ["future timestamp", { ...stats, updated_at: new Date(Date.now() + 86400000).toISOString() }, /in the future/],
  ["missing count", { ...stats, archive_snapshot: {} }, /archive_snapshot.hosts/],
  ["invalid records even with a valid fallback", { ...stats, indexed_observed: { records: "202", hosts: 202 } }, /indexed_observed.records/],
  ["fractional count", { ...stats, reverified: { hosts: 1.5 } }, /reverified.hosts/],
  ["oversize count", { ...stats, archive_snapshot: { hosts: 100_000_001 } }, /archive_snapshot.hosts/],
  ["negative count under override", { ...stats, control_plane_degraded: true, reverified: { hosts: -1 } }, /reverified.hosts/, "--allow-degraded"],
]) {
  test(`${name} fails and preserves both published files`, async () => {
    await assert.rejects(run(payload, ...flags), (failure) => {
      assert.match(failure.stderr, error);
      assert.doesNotMatch(failure.stdout + failure.stderr, /PRIVATE_FIXTURE_MARKER/);
      return true;
    });
    assert.deepEqual(await snapshot(), original);
  });
}

test("a missing published image is restored with its original URL", async () => {
  await rm(path.join(fixture, png));
  await run(stats);
  assert.deepEqual(await snapshot(), original);
});

test("missing Twitter metadata fails before either file is changed", async () => {
  const filename = path.join(fixture, html);
  const broken = (await readFile(filename, "utf8")).replace('name="twitter:image"', 'name="wrong"');
  await writeFile(filename, broken);
  await assert.rejects(run({ ...stats, reverified: { hosts: 404 } }), /twitter:image/);
  assert.equal(await readFile(filename, "utf8"), broken);
  assert.equal(hash(await readFile(path.join(fixture, png))), original.image);
});

test("the explicit degraded override still accepts valid aggregate counts", async () => {
  await run({ ...stats, control_plane_degraded: true, reverified: { hosts: 0 } }, "--allow-degraded");
  const changed = await snapshot();
  assert.notEqual(changed.image, original.image);
  assert.equal(changed.version, changed.image);
});
