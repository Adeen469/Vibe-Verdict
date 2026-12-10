// Optional R2 artifact storage (REPORTS_BUCKET binding) for report
// screenshots / PDFs. Without the binding the API answers 503 with the
// reason (disabled, never a fake success). Keys are tied to an
// unguessable history/job UUID; filenames and content types are
// whitelisted and size is capped. Ownership checks arrive with Phase 6
// auth, same as history.
import type { R2Like } from "./bindings";

export const ARTIFACT_MAX_BYTES = 5 * 1024 * 1024;
export const ARTIFACT_TYPES: Record<string, string> = {
  "screenshot.png": "image/png",
  "screenshot.jpg": "image/jpeg",
  "report.pdf": "application/pdf",
};
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function artifactKey(id: string, name: string): string | null {
  if (!UUID_RE.test(id) || !(name in ARTIFACT_TYPES)) return null;
  return `artifacts/${id}/${name}`;
}

export type ArtifactResult =
  | { ok: true; key: string }
  | { ok: false; status: number; error: string; reason?: string };

const DISABLED: ArtifactResult = {
  ok: false, status: 503, error: "Artifact storage disabled",
  reason: "REPORTS_BUCKET (R2) binding not configured; create the bucket and uncomment the wrangler.toml block",
};

export async function putArtifact(
  bucket: R2Like | undefined, id: string, name: string,
  body: ArrayBuffer, contentType: string,
): Promise<ArtifactResult> {
  const key = artifactKey(id, name);
  if (!key) return { ok: false, status: 400, error: "Invalid artifact id or name" };
  if (!bucket) return DISABLED;
  if (contentType.split(";")[0].trim().toLowerCase() !== ARTIFACT_TYPES[name])
    return { ok: false, status: 415, error: `Content-Type must be ${ARTIFACT_TYPES[name]}` };
  if (body.byteLength === 0 || body.byteLength > ARTIFACT_MAX_BYTES)
    return { ok: false, status: 413, error: `Artifact must be 1..${ARTIFACT_MAX_BYTES} bytes` };
  await bucket.put(key, body, { httpMetadata: { contentType: ARTIFACT_TYPES[name] } });
  return { ok: true, key };
}

export async function getArtifact(
  bucket: R2Like | undefined, id: string, name: string,
): Promise<{ ok: true; body: ArrayBuffer | ReadableStream; contentType: string } | Extract<ArtifactResult, { ok: false }>> {
  const key = artifactKey(id, name);
  if (!key) return { ok: false, status: 400, error: "Invalid artifact id or name" };
  if (!bucket) return DISABLED as Extract<ArtifactResult, { ok: false }>;
  const obj = await bucket.get(key);
  if (!obj || obj.body === null) return { ok: false, status: 404, error: "Artifact not found" };
  return { ok: true, body: obj.body as ArrayBuffer | ReadableStream,
    contentType: obj.httpMetadata?.contentType ?? ARTIFACT_TYPES[name] };
}

export async function deleteArtifact(
  bucket: R2Like | undefined, id: string, name: string,
): Promise<ArtifactResult> {
  const key = artifactKey(id, name);
  if (!key) return { ok: false, status: 400, error: "Invalid artifact id or name" };
  if (!bucket) return DISABLED;
  await bucket.delete(key);
  return { ok: true, key };
}
