const MAX_AGE_MS = 48 * 60 * 60 * 1000;
const CLOCK_SKEW_MS = 5 * 60 * 1000;

function integer(value, label) {
  if (!Number.isSafeInteger(value) || value < 0 || value > 100_000_000) {
    throw new Error(`${label} must be a bounded non-negative integer`);
  }
  return value;
}

export function versionFor(date) {
  return date.toISOString().replace(/\D/g, "").slice(0, 14);
}

export function currentVersion(html, imageUrl) {
  const escaped = imageUrl.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const matches = [...html.matchAll(new RegExp(`${escaped}\\?v=([0-9]{14})(?=["'\\s>])`, "g"))];
  if (matches.length < 3 || new Set(matches.map((match) => match[1])).size !== 1) {
    throw new Error("social metadata must contain one consistent version; preserving the last good social card");
  }
  const version = matches[0][1];
  const iso = version.replace(/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})$/, "$1-$2-$3T$4:$5:$6Z");
  const date = new Date(iso);
  if (!Number.isFinite(date.getTime()) || versionFor(date) !== version) {
    throw new Error("social metadata version is invalid; preserving the last good social card");
  }
  return version;
}

export function validateStats(stats, allowDegraded, previousVersion, now = Date.now()) {
  if (!stats || typeof stats !== "object" || Array.isArray(stats)) {
    throw new Error("stats response must be an object");
  }
  if (stats.control_plane_degraded === true && !allowDegraded) {
    throw new Error("strong control plane is degraded; preserving the last good social card");
  }
  if (typeof previousVersion !== "string" || !/^\d{14}$/.test(previousVersion)) {
    throw new Error("missing previous preview version; preserving the last good social card");
  }
  // The live activity timestamp is independent of aggregate publication.
  const stamp = stats.aggregate_completed_at;
  if (typeof stamp !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{3})?Z$/.test(stamp)) {
    throw new Error("aggregate completion timestamp is missing or invalid; preserving the last good social card");
  }
  const updatedAt = new Date(stamp);
  const time = updatedAt.getTime();
  if (!Number.isFinite(time) || updatedAt.toISOString() !== (stamp.includes(".") ? stamp : stamp.replace("Z", ".000Z"))) {
    throw new Error("aggregate completion timestamp is invalid; preserving the last good social card");
  }
  if (time > now + CLOCK_SKEW_MS) {
    throw new Error("aggregate completion is unexpectedly in the future; preserving the last good social card");
  }
  if (now - time > MAX_AGE_MS) {
    throw new Error("aggregate completion is stale; preserving the last good social card");
  }
  if (versionFor(updatedAt) < previousVersion) {
    throw new Error("aggregate version would roll back; preserving the last good social card");
  }
  return {
    archive: integer(stats.archive_snapshot?.hosts, "archive_snapshot.hosts"),
    indexed: integer(stats.indexed_observed?.records ?? stats.indexed_observed?.hosts, "indexed_observed.records"),
    reverified: integer(stats.reverified?.hosts, "reverified.hosts"),
    updatedAt,
  };
}
