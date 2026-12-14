import type { DependencyRef, RegistryCheckResult } from "../types.js";

async function fetchJsonWithTimeout(
  url: string,
  timeoutMs: number
): Promise<{ status: number; data?: unknown; error?: string }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      headers: { Accept: "application/json", "User-Agent": "slopscan/0.1.0" },
      signal: controller.signal,
    });
    if (!res.ok) {
      return { status: res.status };
    }
    const data = await res.json();
    return { status: res.status, data };
  } catch (err) {
    return {
      status: 0,
      error: err instanceof Error ? err.message : String(err),
    };
  } finally {
    clearTimeout(timer);
  }
}

function daysSince(isoDate: string): number | undefined {
  const ts = Date.parse(isoDate);
  if (!Number.isFinite(ts)) return undefined;
  return Math.max(0, Math.floor((Date.now() - ts) / (1000 * 60 * 60 * 24)));
}

export async function checkNpmRegistry(
  name: string,
  timeoutMs: number
): Promise<RegistryCheckResult> {
  const encoded = encodeURIComponent(name);
  const metaUrl = `https://registry.npmjs.org/${encoded}`;
  const dlUrl = `https://api.npmjs.org/downloads/point/last-week/${encoded}`;

  const meta = await fetchJsonWithTimeout(metaUrl, timeoutMs);
  if (meta.error) {
    return { ecosystem: "npm", name, exists: true, error: meta.error };
  }
  if (meta.status === 404) {
    return { ecosystem: "npm", name, exists: false };
  }
  if (meta.status < 200 || meta.status >= 300 || !meta.data || typeof meta.data !== "object") {
    return {
      ecosystem: "npm",
      name,
      exists: true,
      error: `Unexpected npm registry HTTP ${meta.status}`,
    };
  }

  const doc = meta.data as {
    time?: Record<string, string>;
    versions?: Record<string, unknown>;
  };

  const createdAt = doc.time?.created;
  const ageDays = createdAt ? daysSince(createdAt) : undefined;
  const versionCount = doc.versions ? Object.keys(doc.versions).length : undefined;

  let weeklyDownloads: number | undefined;
  const dl = await fetchJsonWithTimeout(dlUrl, timeoutMs);
  if (dl.status === 200 && dl.data && typeof dl.data === "object") {
    const count = (dl.data as { downloads?: unknown }).downloads;
    if (typeof count === "number") {
      weeklyDownloads = count;
    }
  }

  return {
    ecosystem: "npm",
    name,
    exists: true,
    ageDays,
    weeklyDownloads,
    versionCount,
    createdAt,
  };
}

export async function checkPypiRegistry(
  name: string,
  timeoutMs: number
): Promise<RegistryCheckResult> {
  const encoded = encodeURIComponent(name);
  const url = `https://pypi.org/pypi/${encoded}/json`;
  const res = await fetchJsonWithTimeout(url, timeoutMs);

  if (res.error) {
    return { ecosystem: "pypi", name, exists: true, error: res.error };
  }
  if (res.status === 404) {
    return { ecosystem: "pypi", name, exists: false };
  }
  if (res.status < 200 || res.status >= 300 || !res.data || typeof res.data !== "object") {
    return {
      ecosystem: "pypi",
      name,
      exists: true,
      error: `Unexpected PyPI HTTP ${res.status}`,
    };
  }

  const doc = res.data as {
    releases?: Record<string, Array<{ upload_time_iso_8601?: string; upload_time?: string }>>;
  };

  let earliestTs = Infinity;
  let earliestIso: string | undefined;
  const releases = doc.releases ?? {};
  const versionCount = Object.keys(releases).length;

  for (const files of Object.values(releases)) {
    if (!Array.isArray(files)) continue;
    for (const file of files) {
      const iso = file.upload_time_iso_8601 ?? file.upload_time;
      if (!iso) continue;
      const ts = Date.parse(iso);
      if (Number.isFinite(ts) && ts < earliestTs) {
        earliestTs = ts;
        earliestIso = iso;
      }
    }
  }

  return {
    ecosystem: "pypi",
    name,
    exists: true,
    ageDays: earliestIso ? daysSince(earliestIso) : undefined,
    versionCount,
    createdAt: earliestIso,
  };
}

export async function defaultRegistryFetcher(
  dep: DependencyRef,
  timeoutMs: number
): Promise<RegistryCheckResult> {
  return dep.ecosystem === "npm"
    ? checkNpmRegistry(dep.name, timeoutMs)
    : checkPypiRegistry(dep.name, timeoutMs);
}
