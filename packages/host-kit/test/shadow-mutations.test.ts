import { afterEach, describe, expect, it } from "vitest";
import { Secret } from "../src/secret.ts";
import {
  adminGraphql,
  classifyGraphqlOperation,
  createFetchRouter,
  isGraphqlMutation,
  parseShopDomain,
  probeInstall,
  resolveShadowMutationsFromEnv,
  shopifyHost,
  subscribeWebhooks,
  uninstallApp,
  type ShadowMutationRecord,
  type ShopDomain,
} from "../src/hosts/index.ts";
import { createFakeHost } from "../src/testing/fake-host.ts";
import { createShadowSinkServer, type ShadowSinkServer } from "../../shadow-sink/src/index.ts";

const domain = (text: string): ShopDomain => {
  const parsed = parseShopDomain(text);
  if (!parsed.ok) throw new Error(`invalid fixture domain: ${text}`);
  return parsed.value;
};

describe("isGraphqlMutation & classifyGraphqlOperation (fail-closed)", () => {
  it("treats unambiguous read queries and anonymous shorthand queries as non-mutating", () => {
    expect(isGraphqlMutation("{ shop { id } }")).toBe(false);
    expect(isGraphqlMutation("query { shop { id } }")).toBe(false);
    expect(isGraphqlMutation("query GetShop($id: ID!) { node(id: $id) { id } }")).toBe(false);
    expect(
      isGraphqlMutation(
        `# mutation FakeComment { deleteAll }
         query GetShop @cached(ttl: 60) {
           shop {
             name
             note(filter: "mutation { productDelete }")
             bio(text: """mutation { orderCancel }""")
           }
         }`,
      ),
    ).toBe(false);
    expect(
      isGraphqlMutation(
        `fragment ShopFields on Shop { id myshopifyDomain }
         query ReadShop { shop { ...ShopFields } }`,
      ),
    ).toBe(false);
  });

  it("treats mutations (including commented/fragment-prefixed ones) and subscriptions as mutating", () => {
    expect(isGraphqlMutation("mutation { productUpdate { product { id } } }")).toBe(true);
    expect(
      isGraphqlMutation(
        `# query PretendRead { shop { id } }
         mutation UpdatePrice($input: ProductInput!) {
           productUpdate(input: $input) { product { id } }
         }`,
      ),
    ).toBe(true);
    expect(
      isGraphqlMutation(
        `fragment P on Product { id }
         mutation DeleteIt { productDelete { deletedProductId } }`,
      ),
    ).toBe(true);
    expect(isGraphqlMutation("subscription OnOrder { orderCreated { id } }")).toBe(true);
    expect(classifyGraphqlOperation("subscription OnOrder { orderCreated { id } }")).toEqual({
      kind: "subscription",
      isMutation: true,
      operationName: "OnOrder",
    });
  });

  it("handles multi-operation documents using operationName and fails closed when ambiguous", () => {
    const multiDoc = `
      query ReadShop { shop { id } }
      mutation UpdateShop($name: String!) { shopUpdate(name: $name) { id } }
    `;
    expect(isGraphqlMutation(multiDoc, "ReadShop")).toBe(false);
    expect(isGraphqlMutation(multiDoc, "UpdateShop")).toBe(true);
    // Missing or unknown operationName fails closed!
    expect(isGraphqlMutation(multiDoc)).toBe(true);
    expect(isGraphqlMutation(multiDoc, "")).toBe(true);
    expect(isGraphqlMutation(multiDoc, "DoesNotExist")).toBe(true);

    // Anonymous + named operation in same document is invalid/ambiguous -> fail-closed
    expect(isGraphqlMutation("{ shop { id } } query Named { shop { id } }", "Named")).toBe(true);
    // Duplicate operation names -> fail-closed
    expect(isGraphqlMutation("query Dup { shop { id } } query Dup { shop { name } }", "Dup")).toBe(
      true,
    );
  });

  it.each([
    "",
    "   # just a comment",
    "not valid graphql",
    "query Broken { shop { id }",
    'query Unterminated { shop { note(x: "unclosed) } }',
    'query RawNewline { shop { note(x: "line1\nline2") } }',
    'query UnclosedBlock { shop { note(x: """unclosed) } }',
    "fragment OnlyFragment on Shop { id }",
    "type Shop { id: ID! }",
    "query BadBrace { shop { id ] }",
  ])("fails closed on malformed or ambiguous input: %j", (badDoc) => {
    expect(isGraphqlMutation(badDoc)).toBe(true);
    expect(classifyGraphqlOperation(badDoc).kind).toBe("ambiguous_or_unparseable");
  });
});

describe("resolveShadowMutationsFromEnv", () => {
  it("parses ARCHWAY_HOST_SHADOW_MUTATIONS and ARCHWAY_SHADOW_SINK_URL cleanly", () => {
    expect(resolveShadowMutationsFromEnv({})).toEqual({ enabled: false });
    expect(resolveShadowMutationsFromEnv({ ARCHWAY_HOST_SHADOW_MUTATIONS: "0" })).toEqual({
      enabled: false,
    });
    expect(resolveShadowMutationsFromEnv({ ARCHWAY_HOST_SHADOW_MUTATIONS: "false" })).toEqual({
      enabled: false,
    });
    expect(
      resolveShadowMutationsFromEnv({
        ARCHWAY_HOST_SHADOW_MUTATIONS: "1",
        ARCHWAY_SHADOW_SINK_URL: "http://127.0.0.1:4190/",
        ARCHWAY_SHADOW_SINK_APP: "reviews",
        ARCHWAY_SHADOW_SINK_STORE: "acme.myshopify.com",
        ARCHWAY_SHADOW_SINK_AUTH_TOKEN: "tok_123",
      }),
    ).toEqual({
      enabled: true,
      sinkUrl: "http://127.0.0.1:4190",
      app: "reviews",
      store: "acme.myshopify.com",
      authToken: "tok_123",
    });
    expect(resolveShadowMutationsFromEnv({ ARCHWAY_HOST_SHADOW_MUTATIONS: "TRUE" })).toEqual({
      enabled: true,
    });
    expect(() =>
      resolveShadowMutationsFromEnv({
        ARCHWAY_HOST_SHADOW_MUTATIONS: "1",
        ARCHWAY_SHADOW_SINK_URL: "not-a-url",
      }),
    ).toThrow(/Invalid shadowMutations sinkUrl/);
  });
});

describe("FetchRouter & adminGraphql shadowMutations fence", () => {
  const activeServers: ShadowSinkServer[] = [];

  afterEach(async () => {
    while (activeServers.length > 0) {
      const srv = activeServers.pop();
      await srv?.close();
    }
  });

  async function startSink() {
    const sink = createShadowSinkServer();
    activeServers.push(sink);
    const bound = await sink.listen(0, "127.0.0.1");
    return { sink, url: bound.url };
  }

  it("forwards read queries to live upstream while intercepting every mutation to the shadow sink", async () => {
    const { sink, url } = await startSink();
    const intercepted: ShadowMutationRecord[] = [];
    const fake = createFakeHost({ kind: "shopify", shops: 1 });
    const router = createFetchRouter({
      fetch: fake.fetch,
      shadowMutations: {
        enabled: true,
        sinkUrl: url,
        app: "reviews",
        onIntercept: (rec) => {
          intercepted.push(rec);
        },
      },
    });
    router.allowShopifyShops();
    const app = fake.apps[0]!;
    const host = shopifyHost({
      clientId: app.clientId,
      clientSecret: new Secret(app.clientSecret),
      appOrigin: "https://app.example",
      scopes: ["read_products", "write_products"],
      router,
    });
    router.install();

    const shop = domain(fake.shops[0]!.domain);
    const grant = await fake.directGrant(shop, true);
    const token = new Secret(grant.accessToken!);

    // 1. Read query (probeInstall) MUST reach upstream Shopify normally!
    const probe = await probeInstall(host, shop, token);
    expect(probe.ok).toBe(true);
    expect(fake.requests.filter((r) => r.path.endsWith("graphql.json"))).toHaveLength(1);

    // 2. Mutation via adminGraphql MUST NEVER reach upstream Shopify!
    const updateQuery = `# query FakeRead { shop { id } }
mutation UpdateProductTitle($id: ID!, $title: String!) {
  productUpdate(input: { id: $id, title: $title }) {
    product { id }
    userErrors { message }
  }
}`;
    const mutRes = await adminGraphql(host, shop, token, updateQuery, {
      id: "gid://shopify/Product/42",
      title: "Shadow Title",
    });
    expect(mutRes.ok).toBe(true);
    if (mutRes.ok) {
      expect(mutRes.value.data).toEqual({});
      expect(mutRes.value.extensions?.["shadowSink"]).toBe(true);
      expect(mutRes.value.extensions?.["intercepted"]).toBe(true);
      expect(mutRes.value.extensions?.["receiptId"]).toMatch(/^shdw_gql_/);
    }

    // 3. subscribeWebhooks & uninstallApp are mutations too -> NEVER hit upstream!
    await subscribeWebhooks(host, shop, token, {
      uri: "https://app.example/webhooks",
      topics: ["PRODUCTS_UPDATE"],
    });
    await uninstallApp(host, shop, token);
    expect(fake.isInstalled(shop)).toBe(true);
    expect(fake.subscriptions(shop).size).toBe(0);
    // Upstream GraphQL count is STILL 1 (only the initial read probe!).
    expect(fake.requests.filter((r) => r.path.endsWith("graphql.json"))).toHaveLength(1);

    // 4. Shadow sink captured exact shop + operationName + variables!
    expect(intercepted).toHaveLength(3);
    expect(intercepted[0]).toMatchObject({
      shop,
      app: "reviews",
      operationName: "UpdateProductTitle",
      variables: { id: "gid://shopify/Product/42", title: "Shadow Title" },
      reason: "mutation",
    });

    const sinkEvents = await sink.store.list({ channel: "shopify_mutation" });
    expect(sinkEvents).toHaveLength(3);
    const updateEvent = sinkEvents.find((e) => e.topic === "UpdateProductTitle");
    expect(updateEvent).toBeDefined();
    expect(updateEvent?.recipient).toBe(shop);
    expect(updateEvent?.payload).toMatchObject({
      shop,
      app: "reviews",
      operationName: "UpdateProductTitle",
      variables: { id: "gid://shopify/Product/42", title: "Shadow Title" },
    });
  });

  it("handles multi-op documents and malformed bodies fail-closed on FetchRouter without touching upstream", async () => {
    const upstreamCalls: string[] = [];
    const upstreamFetch = ((input: string | URL | Request) => {
      upstreamCalls.push(String(input instanceof Request ? input.url : input));
      return Promise.resolve(
        new Response(JSON.stringify({ data: { shop: { id: "gid://shopify/Shop/1" } } }), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
      );
    }) as typeof fetch;

    const intercepted: ShadowMutationRecord[] = [];
    const router = createFetchRouter({
      fetch: upstreamFetch,
      shadowMutations: {
        enabled: true,
        app: "campaigns",
        onIntercept: (rec) => {
          intercepted.push(rec);
        },
      },
    });
    router.allowShopifyShops();

    const gqlUrl = "https://demo.myshopify.com/admin/api/2026-10/graphql.json";
    const multiDoc = `
      query ReadShop { shop { id } }
      mutation WriteShop { shopUpdate { id } }
    `;

    // Read op with explicit operationName hits upstream
    const readRes = await router.run({ kind: "shopify" }, () =>
      router.fetch(gqlUrl, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ query: multiDoc, operationName: "ReadShop" }),
      }),
    );
    expect(readRes.status).toBe(200);
    expect(upstreamCalls).toHaveLength(1);

    // Mutating op with explicit operationName is intercepted locally (no sinkUrl)
    const writeRes = await router.run({ kind: "shopify" }, () =>
      router.fetch(gqlUrl, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          query: multiDoc,
          operationName: "WriteShop",
          variables: { flag: true },
        }),
      }),
    );
    expect(writeRes.status).toBe(200);
    expect(await writeRes.json()).toEqual({
      data: {},
      extensions: { shadowSink: true, intercepted: true },
    });

    // Multi-op WITHOUT operationName -> fail-closed!
    const ambiguousRes = await router.run({ kind: "shopify" }, () =>
      router.fetch(gqlUrl, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ query: multiDoc }),
      }),
    );
    expect(ambiguousRes.status).toBe(200);
    expect(await ambiguousRes.json()).toMatchObject({
      extensions: { shadowSink: true, intercepted: true },
    });

    // Malformed JSON body -> fail-closed!
    const badJsonRes = await router.run({ kind: "shopify" }, () =>
      router.fetch(gqlUrl, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: "{not valid json",
      }),
    );
    expect(badJsonRes.status).toBe(200);
    expect(await badJsonRes.json()).toMatchObject({
      extensions: { shadowSink: true, intercepted: true },
    });

    // Upstream was ONLY called once (for ReadShop)!
    expect(upstreamCalls).toHaveLength(1);
    expect(intercepted.map((r) => r.reason)).toEqual([
      "mutation",
      "ambiguous_or_unparseable",
      "ambiguous_or_unparseable",
    ]);
  });

  it("supports direct per-call shadowMutations option on adminGraphql even without router config", async () => {
    const fake = createFakeHost({ kind: "shopify", shops: 1 });
    const router = createFetchRouter({ fetch: fake.fetch });
    router.allowShopifyShops();
    const app = fake.apps[0]!;
    const host = shopifyHost({
      clientId: app.clientId,
      clientSecret: new Secret(app.clientSecret),
      appOrigin: "https://app.example",
      scopes: ["read_products", "write_products"],
      router,
    });
    router.install();

    const shop = domain(fake.shops[0]!.domain);
    const grant = await fake.directGrant(shop, true);
    const token = new Secret(grant.accessToken!);
    const records: ShadowMutationRecord[] = [];

    const mut = await adminGraphql(
      host,
      shop,
      token,
      "mutation CreateDiscount($code: String!) { discountCodeBasicCreate(code: $code) { id } }",
      { code: "SHADOW10" },
      {
        shadowMutations: {
          enabled: true,
          app: "convert",
          onIntercept: (rec) => {
            records.push(rec);
          },
        },
      },
    );
    expect(mut.ok).toBe(true);
    if (mut.ok) {
      expect(mut.value).toEqual({
        data: {},
        extensions: { shadowSink: true, intercepted: true },
      });
    }
    expect(records).toHaveLength(1);
    expect(records[0]).toMatchObject({
      shop,
      app: "convert",
      operationName: "CreateDiscount",
      variables: { code: "SHADOW10" },
    });
    expect(fake.requests.filter((r) => r.path.endsWith("graphql.json"))).toHaveLength(0);
  });
});
