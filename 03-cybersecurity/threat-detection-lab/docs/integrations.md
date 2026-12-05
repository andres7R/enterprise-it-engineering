# Integrations

Maintainer: Andrés Ramírez.

Delivery is configured by one JSON file and runs after reports are written.
Nothing is sent unless `--send` is passed. See `examples/integrations.json`.

| Target | Endpoint | Credential | Typical floor |
|---|---|---|---|
| `elastic` / `opensearch` | `POST /_bulk`, NDJSON | API key or basic | informational |
| `splunk_hec` | `POST /services/collector/event` | HEC token | low |
| `sentinel` | Logs Ingestion API on a DCE, custom DCR stream | Entra ID client credentials | medium |
| `slack` | incoming webhook, Block Kit | webhook URL | high |
| `teams` | incoming webhook, Adaptive Card | webhook URL | critical |
| `jira` | `POST /rest/api/3/issue`, ADF body | email + API token | critical |
| `servicenow` | `POST /api/now/table/sn_si_incident` | user + password | critical |
| `webhook` | any JSON endpoint | custom headers | n/a |

## Rules that make this safe to run from cron

- **Dry run by default.** Without `--send`, each target prints the method, URL,
  redacted headers and payload size to `delivery-log.json` and sends nothing.
- **Secrets by reference only.** Values use `${env:NAME}` and resolve at send
  time. During a dry run a missing variable produces a warning and a visible
  placeholder, so CI renders every request without holding credentials. With
  `--send` a missing variable is a hard failure.
- **Redaction.** `Authorization`, `X-API-Key` and `Cookie` never reach the log.
- **Severity floors per target.** The lake takes everything; chat takes high and
  above; the ticket queue takes critical. Without floors, integration turns into
  an alert storm and the channel gets muted within a week.
- **Retries that respect the server.** Exponential backoff on 5xx and 429 only.
  A 4xx is a configuration error and fails immediately rather than being retried
  into a rate limit.
- **Ticket creation is opt-in** behind `--open-cases`, because a ticket is a
  side effect in someone else's system.

## Setting up Microsoft Sentinel

The Logs Ingestion API needs a Data Collection Endpoint, a Data Collection Rule
with a custom stream, and an app registration granted Monitoring Metrics
Publisher on the DCR. The engine fetches a token with the client credentials
flow against `https://monitor.azure.com/.default` and posts rows to the stream.
Column names in `sentinel_rows` must match the DCR stream declaration.

## Verifying before enabling

```bash
python detection_engine.py run ... --integrations examples/integrations.json \
    --output reports            # dry run, inspect reports/delivery-log.json
SLACK_WEBHOOK_URL=... python detection_engine.py run ... --send
```
