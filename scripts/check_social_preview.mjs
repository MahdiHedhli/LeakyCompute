import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import sharp from "sharp";
import { socialImageVersion } from "./social_preview_meta.mjs";

const root = new URL("../", import.meta.url);
const index = await readFile(new URL("public/index.html", root), "utf8");
const workflow = await readFile(
  new URL(".github/workflows/update-social-preview.yml", root),
  "utf8"
);
const discoveryWorkflow = await readFile(
  new URL(".github/workflows/scheduled-discovery.yml", root),
  "utf8"
);
const pagesWorkflow = await readFile(
  new URL(".github/workflows/deploy-pages.yml", root),
  "utf8"
);
const renderer = await readFile(
  new URL("scripts/update_social_preview.mjs", root),
  "utf8"
);

for (const required of [
  'property="og:type" content="website"',
  'property="og:image:type" content="image/png"',
  'property="og:image:width" content="1200"',
  'property="og:image:height" content="630"',
  'name="twitter:card" content="summary_large_image"',
  'rel="canonical" href="https://leakycompute.mahdihedhli.com/index.html"',
]) {
  assert.match(index, new RegExp(required), `missing social metadata: ${required}`);
}

const imageVersion = socialImageVersion(index);
const image = await readFile(new URL("public/assets/leakycompute-social-preview.png", root));
if (!/^\d{14}$/.test(imageVersion)) {
  assert.equal(imageVersion, createHash("sha256").update(image).digest("hex"), "card URL must match PNG bytes");
}
const metadata = await sharp(image).metadata();
assert.equal(metadata.format, "png");
assert.equal(metadata.width, 1200);
assert.equal(metadata.height, 630);

assert.match(workflow, /workflow_run:[\s\S]*workflows: \["Governed discovery"\]/);
assert.match(workflow, /github\.event\.workflow_run\.conclusion == 'success'/);
assert.match(workflow, /cron: "29 4 \* \* \*"/);
assert.match(workflow, /cron: "17 7 \* \* \*"/);
assert.match(workflow, /permissions:\s*\n\s*contents: write/);
assert.doesNotMatch(workflow, /\$\{\{\s*secrets\./, "preview refresh must use no repository secrets");
assert.match(workflow, /run: npm ci/);
assert.match(renderer, /control_plane_degraded === true/);
assert.match(renderer, /preserving the last good social card/);
assert.match(
  discoveryWorkflow,
  /Publish current aggregate generation[\s\S]*\/v1\/admin\/control\/reconcile/
);
assert.ok(
  discoveryWorkflow.indexOf("Publish current aggregate generation") <
    discoveryWorkflow.indexOf("- name: Summarise"),
  "aggregate publication must complete before the governed workflow succeeds"
);
assert.match(workflow, /changed: \$\{\{ steps\.commit\.outputs\.changed \}\}/);
assert.match(workflow, /git push origin HEAD:main\n\s*echo "changed=true" >> "\$GITHUB_OUTPUT"/);
assert.match(workflow, /needs: refresh\n\s*if: needs\.refresh\.outputs\.changed == 'true'/);
assert.match(workflow, /uses: \.\/\.github\/workflows\/deploy-pages\.yml\s+with:\s+checkout_ref: main/);
assert.match(pagesWorkflow, /workflow_call:\s+inputs:\s+checkout_ref:/);
assert.match(pagesWorkflow, /ref: \$\{\{ inputs\.checkout_ref \|\| github\.sha \}\}/);
assert.doesNotMatch(pagesWorkflow, /^  workflow_run:/m, "a successful no-op must skip Pages");

console.log(
  "social preview checks passed (metadata, 1200x630 PNG, aggregate and Pages hooks, fail-closed refresh)"
);
