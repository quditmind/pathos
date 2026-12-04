---
title: Integrations and API tokens
section: user-guide
group: connect
order: 22
version: "1.0"
updated: 2026-11-19
summary: Webhooks to Slack, Teams or a SIEM, Jira and ServiceNow tickets, and personal REST API and MCP tokens.
---
# Integrations and API tokens

Dashboards, the executive overview and saved reports are described in [Dashboards and reporting](dashboards.md). Notification rules and e-mail are in [Administration](administration.md#notifications).

## Webhooks (Slack, Microsoft Teams, SIEM)

**Administration → Notifications → Webhooks → New webhook** (permission `notifications.manage`). Pick the format (**JSON** for a SIEM or your own service, **Slack**, **Microsoft Teams**), paste the URL (it is stored encrypted and only its host is shown afterwards), choose the events and, optionally, a minimum severity. **Test** sends a sample message at once; **Deliveries** shows what was sent and any errors. Failed deliveries are retried for about nine hours.

For JSON webhooks, keep the signing secret shown at creation and check the `X-GovernedCode-Signature` header on every request (see [Notifications API](../api-reference/notifications.md)). Internal addresses (for example an on-premises SIEM) need **Allow an internal address**.

- Slack: create an *Incoming Webhook* for the channel and use its URL.
- Teams: create a *Workflows* webhook (“Post to a channel when a webhook request is received”) and use its URL. Old Office 365 connector URLs (`webhook.office.com`) were retired in May 2026 and are refused. If the flow's **Who can trigger the flow** is *Any user in my tenant* or *Specific users in my tenant*, set **Trigger authentication** with a Microsoft Entra app (tenant ID, client ID, client secret); Governed Code then sends a bearer token with each message (see the [user guide](connectors.md#microsoft-teams-workflows)).

## Jira and ServiceNow

An administrator (permission `settings.manage`) adds a connection under **Administration → Integrations**: the server URL, a technical user's credentials (Jira Cloud: e-mail + API token; Jira Data Center: a personal access token; ServiceNow: user + password or an OAuth token) and the Jira project or ServiceNow table. **Test** checks the credentials. A Jira Cloud API token created **with scopes** only works through the Atlassian API gateway: set **Token type** to *scoped* (see [Jira scoped API tokens](connectors.md#jira-scoped-api-tokens)).

Then anyone who triages findings can open a finding and choose **Open a ticket in… → Create ticket**. The ticket contains the finding's facts and a link back to Governed Code, never code or secret values. The finding shows the ticket's key and status, refreshed every few minutes. Closing the ticket does not close the finding: the next scan does, once the issue is gone.


With the Governed Code 3.0 feature flag `connectors` on, **Integrations** opens inside [Connectors](connectors.md) (**Monitoring › Manage in Integrations**) with the same actions (add, test, edit, delete); `/admin/integrations` then leads there.

## REST API tokens

User menu → **API tokens (MCP)**: enter a **Name**, choose **Expires in** (7, 30 or 90 days) and what it **Allows**: **MCP server**, **REST API: read** and/or **REST API: read and write**, then **Create token**. Copy the token at once; it is not shown again.

- Use it as `Authorization: Bearer <token>` with `https://<Governed Code>/api/v1/…`, or add Governed Code to an AI assistant with the command shown for MCP tokens (see [AI features](ai-analyst.md#mcp-review-findings-from-your-own-ai-assistant)).
- A token has exactly your current permissions, never more, and stops working if you are deactivated; revoke it at any time with the bin icon in the token list.
- Tokens cannot manage tokens, sign-in or MFA. Changes made with a token are recorded in the audit log with the token's id.

**Related APIs.** [Integrations and reporting](../api-reference/integrations-reporting.md), [Notifications](../api-reference/notifications.md).
