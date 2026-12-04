/**
 * URL guards for links built from API or user data (defence in depth: the
 * backend validates URLs too, but a stored value must never become a
 * `javascript:`, `data:` or other script-capable link in the browser).
 *
 * - `safeHttpUrl` accepts only absolute `http:`/`https:` URLs. Relative
 *   values are rejected on purpose: a value that came from the API or a
 *   user is meant to point outside Governed Code, and a relative or
 *   protocol-relative value ("//host") would be resolved against Governed Code's
 *   own origin.
 * - `safeAppPath` accepts in-app paths ("/findings?x=1") that the backend
 *   builds for drill-down links; it rejects protocol-relative ("//host")
 *   and backslash ("/\host") forms that browsers treat as another origin.
 *
 * Links Governed Code builds itself from constants and encoded IDs (API download
 * paths, NVD/CWE links) do not need these guards.
 */

/** Returns the URL (as given, trimmed) when it is an absolute http(s) URL; otherwise undefined. */
export function safeHttpUrl(u: string | null | undefined): string | undefined {
  if (typeof u !== "string") return undefined;
  const s = u.trim();
  // Require the scheme to be spelled out; URL() would otherwise strip tabs and
  // newlines inside the scheme, which we never want to pass on.
  if (!/^https?:\/\//i.test(s)) return undefined;
  let parsed: URL;
  try {
    parsed = new URL(s);
  } catch {
    return undefined;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return undefined;
  if (!parsed.hostname) return undefined;
  return s;
}

/** Returns the path when it is an in-app path ("/…", not "//…" or "/\…"); otherwise undefined. */
export function safeAppPath(u: string | null | undefined): string | undefined {
  if (typeof u !== "string") return undefined;
  if (!u.startsWith("/") || u.startsWith("//") || u.startsWith("/\\")) return undefined;
  // Tabs and newlines are stripped by URL parsing and can turn "/\t/host"
  // into "//host".
  if (/[\u0000-\u001f\u007f]/.test(u)) return undefined;
  return u;
}
