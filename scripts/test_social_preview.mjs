import assert from "node:assert/strict";
import { test } from "node:test";
import { cp, mkdtemp, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { currentVersion, validateStats, versionFor } from "./social_preview_stats.mjs";

const root = fileURLToPath(new URL("../", import.meta.url));
const fixture = JSON.parse(await readFile(new URL("./fixtures/social-preview.json", import.meta.url)));
const imageUrl = "https://leakycompute.mahdihedhli.com/assets/leakycompute-social-preview.png";

for (const item of fixture.cases) {
  test(item.name, () => {
    const stats = {
      ...fixture.base,
      aggregate_completed_at: item.stamp,
      reverified: { hosts: item.reverified ?? fixture.base.reverified.hosts },
    };
    const validate = () => validateStats(stats, false, fixture.previousVersion, Date.parse(fixture.now));
    if (item.error) assert.throws(validate, new RegExp(item.error));
    else {
      const result = validate();
      assert.equal(result.reverified, stats.reverified.hosts);
      assert.equal(versionFor(result.updatedAt), item.stamp.replace(/\D/g, "").slice(0, 14));
    }
  });
}

test("degraded responses and absent completion fail closed even with a fresh live timestamp", () => {
  const now = Date.parse(fixture.now);
  assert.throws(() => validateStats({ ...fixture.base, control_plane_degraded: true }, false, fixture.previousVersion, now), /degraded/);
  assert.throws(() => validateStats({ ...fixture.base, aggregate_completed_at: null }, true, fixture.previousVersion, now), /completion/);
});

test("inconsistent or invalid metadata cannot establish a baseline", () => {
  const url = imageUrl + "?v=";
  assert.throws(() => currentVersion(url + "20261229022017 " + url + "20261229022018 " + url + "20261229022017", imageUrl), /consistent/);
  assert.throws(() => currentVersion((url + "20260230022017 ").repeat(3), imageUrl), /invalid/);
});

test("renderer preserves the last good files on rejection and updates both on a newer generation", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "social-preview-test-"));
  try {
    for (const file of [
      "scripts/update_social_preview.mjs", "scripts/social_preview_stats.mjs",
      "public/index.html", "public/assets/leakycompute-social-base.png",
      "public/assets/leakycompute-social-preview.png",
    ]) {
      const target = path.join(dir, file);
      const { mkdir } = await import("node:fs/promises");
      await mkdir(path.dirname(target), { recursive: true });
      await cp(path.join(root, file), target);
    }
    await symlink(path.join(root, "node_modules"), path.join(dir, "node_modules"), "dir");
    const indexPath = path.join(dir, "public/index.html");
    const imagePath = path.join(dir, "public/assets/leakycompute-social-preview.png");
    const statsPath = path.join(dir, "stats.json");
    const now = Date.now();
    const previous = new Date(now - 3600000);
    const next = new Date(now - 60000);
    const oldVersion = versionFor(previous);
    const originalHtml = (await readFile(indexPath, "utf8")).replace(/(?<=leakycompute-social-preview\.png\?v=)\d{14}/g, oldVersion);
    await writeFile(indexPath, originalHtml);
    const originalImage = await readFile(imagePath);
    const run = async (stamp) => {
      await writeFile(statsPath, JSON.stringify({ ...fixture.base, aggregate_completed_at: stamp }));
      return spawnSync(process.execPath, ["scripts/update_social_preview.mjs", "--stats-file", statsPath], { cwd: dir, encoding: "utf8" });
    };
    let result = await run(new Date(now - 7200000).toISOString());
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /roll back/);
    assert.equal(await readFile(indexPath, "utf8"), originalHtml);
    assert.deepEqual(await readFile(imagePath), originalImage);
    result = await run(previous.toISOString());
    assert.equal(result.status, 0, result.stderr);
    assert.deepEqual(await readFile(imagePath), originalImage);
    result = await run(next.toISOString());
    assert.equal(result.status, 0, result.stderr);
    assert.equal(currentVersion(await readFile(indexPath, "utf8"), imageUrl), versionFor(next));
    assert.notDeepEqual(await readFile(imagePath), originalImage);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
