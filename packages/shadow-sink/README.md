# @archwayai/shadow-sink

Zero-dependency Apache-2.0 shadow-soak capture server, Postgres-compatible SQL store adapter, and strictly escaped HTML Shadow Outbox Inspector for commerce and growth apps.

## Endpoints

| Method & Path                                                | Purpose                                                                                               |
| ------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------- |
| `GET /health`, `GET /ready`                                  | Liveness and store readiness checks.                                                                  |
| `POST /resend/emails`, `POST /resend/emails/batch`           | Drop-in Resend email capture (`{ id: "shdw_mail_<uuid>" }` / `{ data: [...] }`).                      |
| `POST /ses/v2/email/outbound-emails`, `POST /ses`            | Drop-in AWS SES email capture (`{ MessageId: "shdw_ses_<uuid>" }`).                                   |
| `POST /twilio/2010-04-01/Accounts/:accountSid/Messages.json` | Drop-in Twilio SMS / WhatsApp capture (`{ sid: "SM_shdw_<uuid>", status: "queued" }`).                |
| `POST /meta/:version/:targetId/messages`                     | Drop-in Meta social reply capture (`{ message_id: "shdw_meta_<uuid>" }`).                             |
| `POST /shopify-mutation`                                     | Intercepted Shopify GraphQL mutation capture (`{ data: {}, extensions: { shadowSink: true, ... } }`). |
| `POST /webhook/:app/:topic`, `POST /events`                  | Arbitrary outbound webhook / print / 3PL / billing / Flows capture (scrubbing auth headers).          |
| `GET /v1/events`, `GET /v1/events/:id`, `GET /v1/stats`      | Filterable query API (protected by `SHADOW_SINK_AUTH_TOKEN` when configured).                         |
| `GET /`                                                      | Self-contained HTML Shadow Outbox Inspector (`SHADOW SOAK — ZERO LIVE ACTIONS`, zero inline JS).      |

## CLI

```bash
SHADOW_SINK_PORT=4190 SHADOW_SINK_HOST=127.0.0.1 archway-shadow-sink
```

## Postgres Store

`PostgresShadowSinkStore` accepts any minimal `QueryExecutor` (`{ query(text, params?) }`) with zero native driver dependencies. Run `sql/0001_shadow_sink_events.sql` (or call `store.migrate()`) to create `shadow_sink_events` and its indexes.
