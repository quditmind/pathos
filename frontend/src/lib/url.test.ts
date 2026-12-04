import { describe, expect, it } from "vitest";
import { safeAppPath, safeHttpUrl } from "./url";

describe("safeHttpUrl", () => {
  it.each([
    ["https://github.com/acme/app/pull/1", "https://github.com/acme/app/pull/1"],
    ["http://intranet.example:8080/x?y=1#z", "http://intranet.example:8080/x?y=1#z"],
    ["  HTTPS://Example.com/  ", "HTTPS://Example.com/"],
  ])("accepts %j", (input, want) => {
    expect(safeHttpUrl(input)).toBe(want);
  });

  it.each([
    null,
    undefined,
    "",
    "javascript:alert(1)",
    "JavaScript:alert(1)",
    " javascript:alert(1)",
    "java\tscript:alert(1)",
    "data:text/html,<b>x</b>",
    "vbscript:msgbox",
    "file:///etc/passwd",
    "ftp://example.com/",
    "mailto:a@example.com",
    "//evil.example/",
    "/findings",
    "example.com",
    "https://",
    "ht\ntps://example.com",
  ])("rejects %j", (input) => {
    expect(safeHttpUrl(input)).toBeUndefined();
  });
});

describe("safeAppPath", () => {
  it.each(["/findings", "/findings?finding=1&x=2", "/scans/abc#log"])("accepts %j", (p) => {
    expect(safeAppPath(p)).toBe(p);
  });
  it.each([null, undefined, "", "findings", "//evil.example", "/\\evil.example", "/\t/evil.example", "https://example.com", "javascript:alert(1)"])(
    "rejects %j",
    (p) => {
      expect(safeAppPath(p)).toBeUndefined();
    },
  );
});
