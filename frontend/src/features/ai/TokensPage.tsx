import { useState, type FormEvent } from "react";
import { Copy, KeyRound, RefreshCw, Trash2 } from "lucide-react";
import { api } from "@/api/client";
import type { ApiToken } from "@/api/types";
import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import { Badge, Card, EmptyState, Input, Label, PageHeader, Select, Skeleton, Table, Td, Th } from "@/components/ui/primitives";
import { formatDateTime } from "@/lib/utils";
import { useAIMutation, useTokens } from "./api";
import { ErrorPanel } from "@/components/ui/error-panel";

export function TokensPage() {
  const tokens = useTokens();
  const [name, setName] = useState("");
  const [days, setDays] = useState("30");
  const [scopes, setScopes] = useState<string[]>(["mcp"]);
  const [created, setCreated] = useState<{ secret: string; url: string; api: string; scopes: string[] } | null>(null);
  const create = useAIMutation((body: unknown) => api<{ secret: string; mcp_url: string; api_url: string; token: ApiToken }>("/api/v1/me/tokens", { method: "POST", body }));
  const toggleScope = (sc: string) => setScopes((x) => (x.includes(sc) ? x.filter((y) => y !== sc) : [...x, sc]));
  const revoke = useAIMutation((id: string) => api(`/api/v1/me/tokens/${id}`, { method: "DELETE" }));
  // Rotation: same name, scopes and expiry, new secret with the current prefix; the old token is revoked.
  const rotate = useAIMutation((id: string) => api<{ secret: string; mcp_url: string; api_url: string; token: ApiToken }>(`/api/v1/me/tokens/${id}/rotate`, { method: "POST" }));
  const submit = (e: FormEvent) => {
    e.preventDefault();
    create.mutate({ name: name.trim(), days: Number(days), scopes }, { onSuccess: (r) => { setCreated({ secret: r.secret, url: r.mcp_url, api: r.api_url, scopes: r.token.scopes }); setName(""); } });
  };
  const now = Date.now();
  const command = created ? `claude mcp add --transport http governedcode ${created.url} --header "Authorization: Bearer ${created.secret}"` : "";

  return (
    <>
      <PageHeader title="API tokens" description="Personal tokens for the Governed Code MCP server (review findings from your own AI assistant) and for the REST API (scripts, CI, integrations). Tokens act with your current permissions, never more, and stop working when you are deactivated." />
      <Card className="mb-4 p-4">
        <form onSubmit={submit} className="flex flex-wrap items-end gap-3">
          {create.isError && <div className="w-full"><ErrorPanel error={create.error} /></div>}
          {rotate.isError && <div className="w-full"><ErrorPanel error={rotate.error} /></div>}
          <div><Label htmlFor="t-name">Name</Label><Input id="t-name" required maxLength={100} placeholder="Claude Code on laptop" value={name} onChange={(e) => setName(e.target.value)} className="w-64" /></div>
          <div><Label htmlFor="t-days">Expires in</Label>
            <Select id="t-days" value={days} onChange={(e) => setDays(e.target.value)}>{["7", "30", "90"].map((d) => <option key={d} value={d}>{d} days</option>)}</Select></div>
          <fieldset className="flex flex-wrap items-center gap-3 text-[12.5px]">
            <legend className="mb-1 text-[12px] font-medium">Allows</legend>
            {([["mcp", "MCP server"], ["api:read", "REST API: read"], ["api:write", "REST API: read and write"]] as const).map(([k, l]) => (
              <label key={k} className="flex items-center gap-1"><input type="checkbox" className="accent-[var(--primary)]" checked={scopes.includes(k)} onChange={() => toggleScope(k)} /> {l}</label>
            ))}
          </fieldset>
          <Button type="submit" disabled={create.isPending || !name.trim() || !scopes.length}><KeyRound /> Create token</Button>
        </form>
      </Card>
      <Card>
        {tokens.isPending ? <Skeleton className="m-4 h-16" /> : !tokens.data?.items.length ? <EmptyState icon={<KeyRound />} title="No tokens" /> : (
          <Table>
            <thead><tr><Th>Name</Th><Th>Token</Th><Th>Allows</Th><Th>Status</Th><Th>Last used</Th><Th>Expires</Th><Th /></tr></thead>
            <tbody>
              {tokens.data.items.map((t) => {
                const expired = new Date(t.expires_at).getTime() < now;
                return (
                  <tr key={t.id}>
                    <Td className="font-medium">{t.name}</Td>
                    <Td className="font-mono text-[12px]">{t.prefix}…{t.legacy_prefix && !t.revoked_at && <> <span title="Created by PATHOS 3.x. It still works; rotate it to get a token with the current prefix (GC-PLAT-1402)."><Badge tone="warning">old prefix</Badge></span></>}</Td>
                    <Td className="text-[12px]">{t.scopes.map((sc) => ({ mcp: "MCP", "api:read": "REST read", "api:write": "REST write" } as Record<string, string>)[sc] ?? sc).join(", ")}</Td>
                    <Td>{t.revoked_at ? <Badge>revoked</Badge> : expired ? <Badge tone="warning">expired</Badge> : <Badge tone="success">active</Badge>}</Td>
                    <Td className="tabular text-[12px] text-muted-foreground">{formatDateTime(t.last_used_at)}</Td>
                    <Td className="tabular text-[12px] text-muted-foreground">{formatDateTime(t.expires_at)}</Td>
                    <Td className="whitespace-nowrap">{!t.revoked_at && !expired && <>
                      <Button size="icon" variant="ghost" aria-label={`Rotate ${t.name}`} title="Rotate: new secret, same name, permissions and expiry; the old secret stops working"
                        onClick={() => rotate.mutate(t.id, { onSuccess: (r) => setCreated({ secret: r.secret, url: r.mcp_url, api: r.api_url, scopes: r.token.scopes }) })}><RefreshCw /></Button>
                      <Button size="icon" variant="ghost" aria-label={`Revoke ${t.name}`} onClick={() => revoke.mutate(t.id)}><Trash2 /></Button>
                    </>}</Td>
                  </tr>
                );
              })}
            </tbody>
          </Table>
        )}
      </Card>
      <Dialog open={!!created} onOpenChange={(o) => !o && setCreated(null)} title="Token created" description="Copy it now: it is not shown again."
        footer={<Button onClick={() => setCreated(null)}>Done</Button>}>
        {created && (
          <div className="space-y-3 text-[13px]">
            <div className="flex gap-2"><Input readOnly value={created.secret} className="font-mono text-[12px]" onFocus={(e) => e.target.select()} />
              <Button variant="secondary" size="icon" aria-label="Copy token" onClick={() => void navigator.clipboard?.writeText(created.secret)}><Copy /></Button></div>
            {created.scopes.includes("mcp") && (
              <>
                <p className="text-muted-foreground">Add Governed Code to Claude Code:</p>
                <pre className="overflow-x-auto rounded-md bg-surface-muted p-2 text-[11.5px]">{command}</pre>
              </>
            )}
            {created.scopes.some((sc) => sc.startsWith("api:")) && (
              <>
                <p className="text-muted-foreground">Call the REST API{created.scopes.includes("api:write") ? "" : " (read-only)"}:</p>
                <pre className="overflow-x-auto rounded-md bg-surface-muted p-2 text-[11.5px]">{`curl -H "Authorization: Bearer ${created.secret}" ${created.api}/findings?severity=critical`}</pre>
                <p className="text-[12px] text-muted-foreground">Tokens cannot manage tokens, sign-in or MFA. Every change made with a token is in the audit log with the token's id.</p>
              </>
            )}
            <p className="text-[12px] text-muted-foreground">Then ask, for example: “List my pending high-severity findings in Governed Code and review them.” Your reviews are attributed to you and follow the approval policy.</p>
            <p className="text-[12px] text-muted-foreground">
              Works with a Claude Pro or Max plan: Claude Code does the review on your subscription; Governed Code only stores the result.
              If Governed Code uses its own local certificate (the default <code>https://localhost</code> install), start Claude Code with
              <code className="mx-1">NODE_EXTRA_CA_CERTS=governedcode-local-ca.crt claude</code> after exporting the CA with
              <code className="mx-1">docker compose cp proxy:/data/caddy/pki/authorities/local/root.crt governedcode-local-ca.crt</code>.
            </p>
          </div>
        )}
      </Dialog>
    </>
  );
}
