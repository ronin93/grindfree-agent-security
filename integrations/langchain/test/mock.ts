/** Network-free fetch mock: never pays, never talks to GrindFree. Routes match on URL substring. */
export type Route = { urlIncludes: string; body: unknown; status?: number };
export function mockFetch(routes: Route[], calls: Array<{ url: string; body: any }> = []) {
  return (async (input: any, init?: any) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    calls.push({ url, body: init?.body ? JSON.parse(init.body) : undefined });
    const r = routes.find((x) => url.includes(x.urlIncludes));
    return new Response(JSON.stringify(r ? r.body : { error: "unmocked " + url }), { status: r ? r.status ?? 200 : 500, headers: { "content-type": "application/json" } });
  }) as typeof fetch;
}
