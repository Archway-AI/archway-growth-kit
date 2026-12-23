// Self-contained, strictly HTML-escaped Shadow Outbox Inspector UI (zero inline scripts, zero XSS).
import {
  SHADOW_SINK_CHANNELS,
  type ShadowSinkEvent,
  type ShadowSinkEventFilter,
  type ShadowSinkStats,
} from "./store.ts";

export function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function renderStatBadges(counts: Readonly<Record<string, number>>): string {
  const entries = Object.entries(counts).toSorted(([a], [b]) => a.localeCompare(b));
  if (entries.length === 0) return '<span class="muted">none</span>';
  return entries
    .map(
      ([key, count]) =>
        `<span class="badge"><strong>${escapeHtml(key)}</strong>: ${escapeHtml(String(count))}</span>`,
    )
    .join(" ");
}

function extractEmailPreview(payload: unknown): {
  readonly html?: string;
  readonly text?: string;
} | null {
  if (typeof payload !== "object" || payload === null || Array.isArray(payload)) return null;
  const rec = payload as Record<string, unknown>;
  const html = typeof rec["html"] === "string" ? rec["html"] : undefined;
  const text = typeof rec["text"] === "string" ? rec["text"] : undefined;
  if (html !== undefined || text !== undefined) {
    return {
      ...(html !== undefined ? { html } : {}),
      ...(text !== undefined ? { text } : {}),
    };
  }
  const content = rec["Content"];
  if (typeof content === "object" && content !== null && !Array.isArray(content)) {
    const simple = (content as Record<string, unknown>)["Simple"];
    if (typeof simple === "object" && simple !== null && !Array.isArray(simple)) {
      const body = (simple as Record<string, unknown>)["Body"];
      if (typeof body === "object" && body !== null && !Array.isArray(body)) {
        const bodyRec = body as Record<string, unknown>;
        const sesHtml =
          typeof bodyRec["Html"] === "object" && bodyRec["Html"] !== null
            ? (bodyRec["Html"] as Record<string, unknown>)["Data"]
            : undefined;
        const sesText =
          typeof bodyRec["Text"] === "object" && bodyRec["Text"] !== null
            ? (bodyRec["Text"] as Record<string, unknown>)["Data"]
            : undefined;
        if (typeof sesHtml === "string" || typeof sesText === "string") {
          return {
            ...(typeof sesHtml === "string" ? { html: sesHtml } : {}),
            ...(typeof sesText === "string" ? { text: sesText } : {}),
          };
        }
      }
    }
  }
  return null;
}

function safePrettyJson(value: unknown): string {
  try {
    return JSON.stringify(value, null, 2) ?? "null";
  } catch {
    return String(value);
  }
}

export function renderShadowOutboxHtml(params: {
  readonly events: readonly ShadowSinkEvent[];
  readonly stats: ShadowSinkStats;
  readonly filter: ShadowSinkEventFilter;
}): string {
  const { events, stats, filter } = params;
  const channelOptions = ["", ...SHADOW_SINK_CHANNELS]
    .map((ch) => {
      const selected = (filter.channel ?? "") === ch ? " selected" : "";
      const label = ch === "" ? "All channels" : ch;
      return `<option value="${escapeHtml(ch)}"${selected}>${escapeHtml(label)}</option>`;
    })
    .join("");

  const rows =
    events.length === 0
      ? '<tr><td colspan="7" class="empty">No shadow events captured matching the current filter.</td></tr>'
      : events
          .map((ev) => {
            const emailPreview = ev.channel === "email" ? extractEmailPreview(ev.payload) : null;
            const emailSection = emailPreview
              ? `<div class="preview-block">
                  ${emailPreview.text !== undefined ? `<h4>Text body</h4><pre>${escapeHtml(emailPreview.text)}</pre>` : ""}
                  ${emailPreview.html !== undefined ? `<h4>HTML source (escaped)</h4><pre>${escapeHtml(emailPreview.html)}</pre>` : ""}
                </div>`
              : "";
            const detail = `<details>
                <summary>Inspect payload</summary>
                ${emailSection}
                <h4>Scrubbed headers</h4>
                <pre>${escapeHtml(safePrettyJson(ev.headers))}</pre>
                <h4>Captured JSON</h4>
                <pre>${escapeHtml(safePrettyJson(ev.payload))}</pre>
              </details>`;
            return `<tr>
              <td class="mono">${escapeHtml(ev.receivedAt)}</td>
              <td><span class="pill">${escapeHtml(ev.channel)}</span><div class="sub">${escapeHtml(ev.provider)}</div></td>
              <td>${escapeHtml(ev.app)}${ev.store ? `<div class="sub">${escapeHtml(ev.store)}</div>` : ""}</td>
              <td class="mono">${escapeHtml(ev.recipient ?? "-")}</td>
              <td>${escapeHtml(ev.subject ?? ev.topic ?? "-")}</td>
              <td class="mono">${escapeHtml(ev.id)}${ev.idempotencyKey ? `<div class="sub">idem: ${escapeHtml(ev.idempotencyKey)}</div>` : ""}</td>
              <td>${detail}</td>
            </tr>`;
          })
          .join("\n");

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Archway Shadow Outbox Inspector</title>
  <style>
    :root { color-scheme: light; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; }
    body { margin: 0; background: #f5f3ef; color: #1f1d1a; }
    .banner { background: #7c2d12; color: #fff7ed; padding: 12px 20px; font-weight: 700; letter-spacing: 0.04em; text-align: center; }
    main { max-width: 1320px; margin: 0 auto; padding: 20px; }
    h1 { margin: 0 0 12px; font-size: 22px; }
    .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; margin-bottom: 18px; }
    .card { background: #fff; border: 1px solid #e2ddd5; border-radius: 8px; padding: 12px 14px; }
    .card h2 { margin: 0 0 8px; font-size: 12px; text-transform: uppercase; letter-spacing: 0.05em; color: #5c554c; }
    .total { font-size: 28px; font-weight: 700; }
    .badge { display: inline-block; background: #f2ede6; border-radius: 4px; padding: 2px 6px; margin: 2px 4px 2px 0; font-size: 12px; }
    .filters { display: flex; flex-wrap: wrap; gap: 10px; align-items: end; background: #fff; border: 1px solid #e2ddd5; border-radius: 8px; padding: 12px 14px; margin-bottom: 18px; }
    .filters label { display: flex; flex-direction: column; gap: 4px; font-size: 12px; color: #5c554c; }
    .filters input, .filters select { padding: 6px 8px; border: 1px solid #cfc8be; border-radius: 4px; font-size: 13px; background: #fff; color: #1f1d1a; }
    .filters button, .filters a.reset { padding: 7px 14px; border-radius: 4px; font-size: 13px; cursor: pointer; text-decoration: none; }
    .filters button { background: #1f1d1a; color: #fff; border: 1px solid #1f1d1a; }
    .filters a.reset { background: #f2ede6; color: #1f1d1a; border: 1px solid #cfc8be; }
    .table-wrap { overflow-x: auto; background: #fff; border: 1px solid #e2ddd5; border-radius: 8px; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { text-align: left; vertical-align: top; padding: 10px 12px; border-bottom: 1px solid #ece7df; }
    th { background: #faf8f5; font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; color: #5c554c; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; word-break: break-word; }
    .sub { font-size: 11px; color: #6e665c; margin-top: 2px; }
    .pill { display: inline-block; background: #ede9fe; color: #4c1d95; padding: 2px 7px; border-radius: 999px; font-size: 11px; font-weight: 600; }
    .muted, .empty { color: #6e665c; text-align: center; padding: 24px; }
    details summary { cursor: pointer; color: #9a3412; font-weight: 600; }
    details pre { max-width: 520px; max-height: 280px; overflow: auto; background: #faf8f5; border: 1px solid #e2ddd5; padding: 8px; border-radius: 4px; font-size: 11px; white-space: pre-wrap; word-break: break-word; }
    details h4 { margin: 8px 0 4px; font-size: 11px; text-transform: uppercase; color: #5c554c; }
  </style>
</head>
<body>
  <div class="banner">SHADOW SOAK — ZERO LIVE ACTIONS</div>
  <main>
    <h1>Shadow Outbox Inspector</h1>
    <section class="stats">
      <div class="card">
        <h2>Total Captured</h2>
        <div class="total">${escapeHtml(String(stats.total))}</div>
      </div>
      <div class="card">
        <h2>By App</h2>
        <div>${renderStatBadges(stats.byApp)}</div>
      </div>
      <div class="card">
        <h2>By Channel</h2>
        <div>${renderStatBadges(stats.byChannel)}</div>
      </div>
      <div class="card">
        <h2>By Store</h2>
        <div>${renderStatBadges(stats.byStore)}</div>
      </div>
    </section>
    <form class="filters" method="GET" action="/">
      <label>App<input name="app" value="${escapeHtml(filter.app ?? "")}" placeholder="campaigns" /></label>
      <label>Store<input name="store" value="${escapeHtml(filter.store ?? "")}" placeholder="shop.myshopify.com" /></label>
      <label>Channel<select name="channel">${channelOptions}</select></label>
      <label>Recipient<input name="recipient" value="${escapeHtml(filter.recipient ?? "")}" placeholder="buyer@example.com" /></label>
      <label>Limit<input name="limit" type="number" min="1" max="1000" value="${escapeHtml(String(filter.limit ?? 100))}" /></label>
      <button type="submit">Filter</button>
      <a class="reset" href="/">Reset</a>
    </form>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Received At</th>
            <th>Channel</th>
            <th>App / Store</th>
            <th>Recipient</th>
            <th>Subject / Topic</th>
            <th>Receipt ID</th>
            <th>Payload</th>
          </tr>
        </thead>
        <tbody>
          ${rows}
        </tbody>
      </table>
    </div>
  </main>
</body>
</html>`;
}
