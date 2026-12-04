import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { AppLink } from "@/features/monitoring/shared";
import { ExternalUrl } from "@/features/repos/badges";

// Links rendered from API or user data must only ever be http(s) (or, for
// drill-down links, in-app paths); anything else is shown as plain text.
describe("links from API data", () => {
  it("ExternalUrl renders an http(s) URL as a link", () => {
    render(<ExternalUrl href="https://app.example.com/login" />);
    expect(screen.getByRole("link")).toHaveAttribute("href", "https://app.example.com/login");
  });

  it.each(["javascript:alert(1)", "data:text/html,x", "//evil.example/"])("ExternalUrl shows %j as text, not a link", (v) => {
    render(<ExternalUrl href={v} />);
    expect(screen.queryByRole("link")).toBeNull();
    expect(screen.getByText(v)).toBeInTheDocument();
  });

  it("AppLink renders an http(s) URL as an external link", () => {
    render(<AppLink href="https://scm.example.com/acme/app">open</AppLink>);
    const a = screen.getByRole("link", { name: "open" });
    expect(a).toHaveAttribute("href", "https://scm.example.com/acme/app");
    expect(a).toHaveAttribute("rel", "noreferrer noopener");
  });

  it.each(["javascript:alert(1)", "//evil.example/x", "/\\evil.example"])("AppLink renders %j as text", (v) => {
    render(<AppLink href={v}>label</AppLink>);
    expect(screen.queryByRole("link")).toBeNull();
    expect(screen.getByText("label")).toBeInTheDocument();
  });
});
