import { existsSync, mkdirSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { APP_SLUG_RE, sha256Hex } from "./manifest.ts";

export const STARTER_TEMPLATES = ["function", "webhook", "console-studio"] as const;
export type StarterTemplate = (typeof STARTER_TEMPLATES)[number];

export interface ScaffoldOptions {
  template: StarterTemplate;
  slug?: string;
  name?: string;
  developerName?: string;
  force?: boolean;
}

export interface ScaffoldResult {
  dir: string;
  template: StarterTemplate;
  slug: string;
  writtenFiles: string[];
}

// Valid minimal Wasm binary module header (magic + version 1 + empty custom section)
// so newly scaffolded function starters pass binary & SHA-256 verification out of the box
// before the developer compiles their Rust WASI function with cargo build --target wasm32-wasip1.
const MINIMAL_VALID_WASM = Buffer.from([
  0x00,
  0x61,
  0x73,
  0x6d, // \0asm
  0x01,
  0x00,
  0x00,
  0x00, // version 1
  0x00,
  0x08,
  0x04,
  0x6e,
  0x61,
  0x6d,
  0x65,
  0x02,
  0x01,
  0x00,
]);

const DEFAULT_DISCOUNT_GRAPHQL = `query CartLinesDiscountsGenerateRunInput {
  cart {
    lines {
      id
      quantity
      cost {
        subtotalAmount {
          amount
          currencyCode
        }
      }
      merchandise {
        __typename
        ... on ProductVariant {
          id
          title
          product {
            id
            handle
          }
        }
      }
    }
    cost {
      subtotalAmount {
        amount
        currencyCode
      }
    }
  }
  discount {
    discountClasses
  }
}
`;

export function buildStarterFiles(opts: ScaffoldOptions): Map<string, Buffer | string> {
  const template = opts.template;
  const defaultSlug =
    template === "function"
      ? "starter-vip-discount"
      : template === "webhook"
        ? "starter-order-sync"
        : "starter-console-studio";
  const slug = (opts.slug ?? defaultSlug).trim();
  if (!APP_SLUG_RE.test(slug)) {
    throw new Error(`Invalid app slug "${slug}": must match ^[a-z][a-z0-9_-]{1,63}$`);
  }
  const name =
    opts.name?.trim() ||
    (template === "function"
      ? "VIP Tier Discount"
      : template === "webhook"
        ? "Order Sync & Campaigns Bridge"
        : "Loyalty Console Studio");
  const developerName = opts.developerName?.trim() || "Example Labs";

  const files = new Map<string, Buffer | string>();
  files.set(
    ".gitignore",
    template === "function"
      ? "node_modules/\ndist/*\n!dist/*.wasm\n.env\n.env.local\n"
      : "node_modules/\ndist/\n.env\n.env.local\n",
  );

  if (template === "function") {
    const pixelSrc = `// Zero-host checkout attribution pixel (${slug})
analytics.subscribe("checkout_completed", (event) => {
  const orderId = event?.data?.checkout?.order?.id ?? null;
  if (orderId) {
    void orderId;
  }
});
`;
    const wasmSha = sha256Hex(MINIMAL_VALID_WASM);
    const pixelSha = sha256Hex(pixelSrc);
    const blockJson = {
      id: `${slug}-callout`,
      slot: "after_order_summary",
      order: 10,
      enabled: true,
      type: "callout_banner",
      tone: "info",
      title: `${name} Member Benefit`,
      body: "Eligible cart lines receive automatic tier pricing at checkout.",
    };
    const manifest = {
      schema: "archway.app.v1",
      slug,
      name,
      version: "1.0.0",
      description:
        "Zero-host Archway Commerce extension with a Wasm discount function, checkout callout block, customer pixel, and app-namespaced metafield.",
      developer: { name: developerName, url: "https://example.com" },
      extends: {
        commerce: {
          required: true,
          functions: [
            {
              handle: `${slug}-fn`,
              title: `${name} Function`,
              target: "cart.lines.discounts.generate.run",
              discountClasses: ["PRODUCT", "ORDER"],
              wasm: "dist/discount.wasm",
              sha256: wasmSha,
              inputQuery: "functions/input.graphql",
              defaultConfiguration: { percentOff: 10 },
            },
          ],
          checkoutBlocks: ["blocks/vip-callout.json"],
          pixels: [
            {
              handle: `${slug}-pixel`,
              title: `${name} Attribution Pixel`,
              source: "pixels/vip-pixel.js",
              sha256: pixelSha,
            },
          ],
          metafields: [
            {
              ownerType: "CUSTOMER",
              key: "vip_tier",
              type: "single_line_text_field",
              name: "VIP Tier",
            },
          ],
        },
      },
    };
    files.set("archway-app.json", `${JSON.stringify(manifest, null, 2)}\n`);
    files.set("dist/discount.wasm", MINIMAL_VALID_WASM);
    files.set("functions/input.graphql", DEFAULT_DISCOUNT_GRAPHQL);
    files.set("blocks/vip-callout.json", `${JSON.stringify(blockJson, null, 2)}\n`);
    files.set("pixels/vip-pixel.js", pixelSrc);
    files.set(
      "README.md",
      `# ${name}

Zero-host \`archway.app.v1\` GitHub-repo app for Archway Commerce (no server required).

## Included

- \`archway-app.json\`: SHA-pinned \`archway.app.v1\` manifest
- \`dist/discount.wasm\` + \`functions/input.graphql\`: WASI discount function (\`cart.lines.discounts.generate.run\`)
- \`blocks/vip-callout.json\`: Checkout callout block
- \`pixels/vip-pixel.js\`: Sandboxed checkout pixel
- \`$app:${slug}\` customer \`vip_tier\` metafield definition

## Local validation and Shadow sync

\`@archwayai/app-cli\` is workspace-only until published to npm. Build it once from the \`archway-growth-kit\` repository root (\`pnpm --filter @archwayai/app-cli... build\`), then run the compiled CLI from this directory. Once published to npm, \`npx @archwayai/app-cli\` will work directly.

\`\`\`bash
node <path-to-archway-growth-kit>/packages/app-cli/dist/cli.js validate .
node <path-to-archway-growth-kit>/packages/app-cli/dist/cli.js dev . --target http://127.0.0.1:4318 --org-id <shadow-org-uuid>
\`\`\`

## Install in Production

Push this repository to GitHub and paste \`<owner>/<repo>@v1.0.0\` into **Settings -> Apps -> Install from GitHub** in Archway Commerce or Archway Console.
`,
    );
    return files;
  }

  if (template === "webhook") {
    const convertFrag = {
      blocks: [
        {
          key: `${slug}-thankyou-banner`,
          surface: "thank_you",
          slot: "thank_you_after_details",
          blockType: "callout_banner",
          tone: "info",
          displayOrder: 5,
          title: `${name} Order Tracking`,
          body: "Your order has been synced with fulfillment tracking.",
          enabled: true,
        },
      ],
    };
    const campaignsFrag = {
      templates: [
        {
          name: `${slug}-order-synced-email`,
          document: {
            schemaVersion: "archway-email-block/1",
            isMarketing: true,
            subject: "Your order is confirmed and synced",
            previewText: "We are preparing your shipment.",
            documentTheme: {
              backgroundColor: "#ffffff",
              textColor: "#111827",
              accentColor: "#111827",
              fontFamily: "Instrument Sans, Arial, sans-serif",
            },
            sections: [
              {
                sectionId: "sec_1",
                showOn: "all",
                blocks: [
                  {
                    blockId: "b_body",
                    type: "text",
                    showOn: "all",
                    variants: [],
                    content: { text: "Thanks for your order. We are preparing your shipment." },
                  },
                  {
                    blockId: "b_footer",
                    type: "text",
                    showOn: "all",
                    variants: [],
                    content: { text: "Unsubscribe: {{ unsubscribe_url }}" },
                  },
                ],
              },
            ],
          },
        },
      ],
      flows: [
        {
          name: `${slug}-vip-trigger-flow`,
          graphJson: {
            entryNodeId: "n_trigger",
            nodes: [
              {
                id: "n_trigger",
                type: "trigger",
                eventName: `${slug}/order_synced`,
                next: "n_email_1",
              },
              {
                id: "n_email_1",
                type: "send_email",
                stream: "marketing",
                templateName: `${slug}-order-synced-email`,
                subject: "Your order is confirmed and synced",
                fromName: "Store Operations",
                fromEmail: "orders@example.com",
                next: "n_exit",
              },
              { id: "n_exit", type: "exit" },
            ],
          },
        },
      ],
    };
    const manifest = {
      schema: "archway.app.v1",
      slug,
      name,
      version: "1.0.0",
      description:
        "Signed OAuth + webhook receiver for Archway Commerce with optional Convert thank-you block and Campaigns draft flow extensions.",
      developer: { name: developerName, url: "https://example.com" },
      homepage: "https://hooks.example.com",
      extends: {
        commerce: {
          required: true,
          oauth: {
            appUrl: "https://hooks.example.com",
            redirectUrls: ["https://hooks.example.com/auth/commerce/callback"],
            complianceUrls: {
              customersDataRequest: "https://hooks.example.com/webhooks/customers-data-request",
              customersRedact: "https://hooks.example.com/webhooks/customers-redact",
              shopRedact: "https://hooks.example.com/webhooks/shop-redact",
            },
            scopes: ["read_orders", "read_customers"],
          },
          webhooks: [
            { topic: "orders/paid", path: "/webhooks/orders-paid" },
            { topic: "orders/cancelled", path: "/webhooks/orders-cancelled" },
          ],
        },
        convert: {
          required: false,
          configFragments: ["extensions/convert-thankyou.json"],
        },
        campaigns: {
          required: false,
          events: [`${slug}/order_synced`],
          configFragments: ["extensions/campaigns-playbook.json"],
        },
      },
    };
    const serverSrc = `import { createHmac, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";

const SECRET = process.env.ARCHWAY_APP_CLIENT_SECRET ?? "";
const PORT = Number(process.env.PORT ?? 4510);

function verifyHmac(rawBody, headerSig) {
  if (!SECRET || !headerSig) return false;
  const expected = createHmac("sha256", SECRET).update(rawBody).digest("base64");
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(String(headerSig), "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
}

const server = createServer(async (req, res) => {
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  const raw = Buffer.concat(chunks);

  if (req.url === "/health") {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ ok: true }));
    return;
  }

  if (req.method === "POST" && req.url?.startsWith("/webhooks/")) {
    const sig = req.headers["x-shopify-hmac-sha256"];
    if (!verifyHmac(raw, sig)) {
      res.writeHead(401, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "Invalid HMAC signature" }));
      return;
    }
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ ok: true, topic: req.headers["x-shopify-topic"] ?? null }));
    return;
  }

  res.writeHead(404, { "content-type": "application/json" });
  res.end(JSON.stringify({ error: "Not found" }));
});

server.listen(PORT, "127.0.0.1", () => {
  console.log(\`Webhook receiver listening on http://127.0.0.1:\${PORT}\`);
});
`;
    files.set("archway-app.json", `${JSON.stringify(manifest, null, 2)}\n`);
    files.set("extensions/convert-thankyou.json", `${JSON.stringify(convertFrag, null, 2)}\n`);
    files.set("extensions/campaigns-playbook.json", `${JSON.stringify(campaignsFrag, null, 2)}\n`);
    files.set("src/server.mjs", serverSrc);
    files.set(
      "package.json",
      `${JSON.stringify(
        {
          name: slug,
          version: "1.0.0",
          private: true,
          type: "module",
          scripts: { start: "node src/server.mjs" },
        },
        null,
        2,
      )}\n`,
    );
    files.set(
      "README.md",
      `# ${name}

HMAC-SHA256 verified webhook receiver + optional Convert & Campaigns extensions using \`archway.app.v1\`.

## Quick start

\`@archwayai/app-cli\` is workspace-only until published to npm. Build it once from the \`archway-growth-kit\` repository root (\`pnpm --filter @archwayai/app-cli... build\`), then run the compiled CLI from this directory. Once published to npm, \`npx @archwayai/app-cli\` will work directly.

\`\`\`bash
node <path-to-archway-growth-kit>/packages/app-cli/dist/cli.js validate .
node <path-to-archway-growth-kit>/packages/app-cli/dist/cli.js plan . --hosts commerce,convert,campaigns --console
\`\`\`
`,
    );
    return files;
  }

  // console-studio starter
  const subsFrag = {
    portalLinks: [
      {
        handle: `${slug}-rewards-link`,
        title: `${name} Rewards`,
        slot: "portal.cycle.after_actions",
        url: "https://studio.example.com/rewards",
      },
    ],
  };
  const manifest = {
    schema: "archway.app.v1",
    slug,
    name,
    version: "1.0.0",
    description:
      "Console-wide Studio app using PKCE OIDC SSO, shared Console frame navigation, optional Subscriptions portal link extension, and an agent skill.",
    developer: { name: developerName, url: "https://example.com" },
    homepage: "https://studio.example.com",
    console: {
      group: "engage",
      storeScope: "optional",
      studioUrl: "https://studio.example.com",
      redirectUris: ["https://studio.example.com/api/auth/console/callback"],
      allowedRoles: ["owner", "admin"],
      deepLinks: {
        overview: "/",
        settings: "/settings",
      },
    },
    extends: {
      subscriptions: {
        required: false,
        configFragments: ["extensions/subscriptions-portal.json"],
      },
      agent: {
        required: false,
        mcpUrl: "https://studio.example.com/mcp",
        skills: ["skills/studio-ops/SKILL.md"],
      },
    },
  };
  const studioServerSrc = `import { createServer } from "node:http";

const CONSOLE_ORIGIN = process.env.CONSOLE_ORIGIN ?? "https://console.archwayai.com";
const PORT = Number(process.env.PORT ?? 4520);

const server = createServer(async (req, res) => {
  if (req.url === "/health") {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ ok: true }));
    return;
  }
  if (req.url === "/api/frame-proxy") {
    const auth = req.headers.authorization;
    if (!auth?.startsWith("Bearer ")) {
      res.writeHead(401, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "Missing Bearer token" }));
      return;
    }
    const upstream = await fetch(\`\${CONSOLE_ORIGIN}/api/apps/v1/frame\`, {
      headers: { authorization: auth, accept: "application/json" },
    });
    const body = await upstream.text();
    res.writeHead(upstream.status, {
      "content-type": "application/json",
      "cache-control": "private, no-store",
    });
    res.end(body);
    return;
  }
  res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
  res.end("<!doctype html><html><body><h1>${name}</h1><p>Connected to Archway Console via PKCE OIDC.</p></body></html>");
});

server.listen(PORT, "127.0.0.1", () => {
  console.log(\`Console Studio listening on http://127.0.0.1:\${PORT}\`);
});
`;
  const skillMd = `---
name: ${slug}-ops
description: Operate ${name} settings and monitor connected Archway Estate extensions.
---

# ${name} Operations Skill

1. Verify the app is active in Archway Console under **Settings -> Custom apps**.
2. Inspect connected Subscriptions portal extensions via \`GET /v1/extensions\`.
`;
  files.set("archway-app.json", `${JSON.stringify(manifest, null, 2)}\n`);
  files.set("extensions/subscriptions-portal.json", `${JSON.stringify(subsFrag, null, 2)}\n`);
  files.set("skills/studio-ops/SKILL.md", skillMd);
  files.set("src/server.mjs", studioServerSrc);
  files.set(
    "package.json",
    `${JSON.stringify(
      {
        name: slug,
        version: "1.0.0",
        private: true,
        type: "module",
        scripts: { start: "node src/server.mjs" },
      },
      null,
      2,
    )}\n`,
  );
  files.set(
    "README.md",
    `# ${name}

Console-wide \`archway.app.v1\` Studio app with PKCE OIDC SSO, shared Archway Console frame (\`/api/apps/v1/frame\`), optional Subscriptions portal link extension, and an Agent Skill.

## Quick start

\`@archwayai/app-cli\` is workspace-only until published to npm. Build it once from the \`archway-growth-kit\` repository root (\`pnpm --filter @archwayai/app-cli... build\`), then run the compiled CLI from this directory. Once published to npm, \`npx @archwayai/app-cli\` will work directly.

\`\`\`bash
node <path-to-archway-growth-kit>/packages/app-cli/dist/cli.js validate .
node <path-to-archway-growth-kit>/packages/app-cli/dist/cli.js plan . --hosts subscriptions --console
\`\`\`
`,
  );
  return files;
}

export function scaffoldStarterApp(targetDir: string, opts: ScaffoldOptions): ScaffoldResult {
  const root = resolve(targetDir);
  if (existsSync(root) && readdirSync(root).length > 0 && !opts.force) {
    throw new Error(`Target directory "${root}" is not empty (pass --force to overwrite)`);
  }
  const files = buildStarterFiles(opts);
  const writtenFiles: string[] = [];
  for (const [rel, content] of files.entries()) {
    const dest = join(root, rel);
    mkdirSync(dirname(dest), { recursive: true });
    if (typeof content === "string") {
      writeFileSync(dest, content, "utf8");
    } else {
      writeFileSync(dest, content);
    }
    writtenFiles.push(rel);
  }
  const manifestObj = JSON.parse(String(files.get("archway-app.json") ?? "{}")) as {
    slug?: string;
  };
  return {
    dir: root,
    template: opts.template,
    slug: manifestObj.slug ?? opts.slug ?? opts.template,
    writtenFiles: writtenFiles.toSorted(),
  };
}
