// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  ApiError,
  TOKEN_KEY,
  USER_KEY,
  apiBase,
  asList,
  checkHealth,
  collect,
  exportReportBlob,
  getGraph,
  getInFlightCount,
  getMe,
  getOidcStatus,
  getStoredUser,
  getToken,
  listEntities,
  listInvestigations,
  login,
  logout,
  oidcLoginUrl,
  pick,
  register,
  searchEntities,
  setToken,
  subscribeInFlight,
  totalOf,
  uploadEvidence,
} from "./api";

type FetchMock = ReturnType<typeof vi.fn>;

function fakeResponse(
  body: unknown,
  init: { status?: number; statusText?: string } = {}
): Response {
  const status = init.status ?? 200;
  const text =
    body === undefined
      ? ""
      : typeof body === "string"
        ? body
        : JSON.stringify(body);
  return {
    ok: status >= 200 && status < 300,
    status,
    statusText: init.statusText ?? "",
    text: vi.fn().mockResolvedValue(text),
    blob: vi.fn().mockResolvedValue(new Blob(["binary"], { type: "text/csv" })),
  } as unknown as Response;
}

function stubFetch(...responses: Array<Response | Error>): FetchMock {
  const fn = vi.fn();
  for (const r of responses) {
    if (r instanceof Error) fn.mockRejectedValueOnce(r);
    else fn.mockResolvedValueOnce(r);
  }
  vi.stubGlobal("fetch", fn);
  return fn;
}

function callOf(fn: FetchMock, i = 0): [string, RequestInit] {
  return fn.mock.calls[i] as [string, RequestInit];
}

beforeEach(() => {
  vi.stubEnv("NEXT_PUBLIC_API_URL", "https://api.example.test/");
  setToken(null, null);
  window.localStorage.clear();
});

afterEach(() => {
  setToken(null, null);
  window.localStorage.clear();
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

describe("apiBase", () => {
  it("defaults to http://localhost:8000 when the env var is empty", () => {
    vi.stubEnv("NEXT_PUBLIC_API_URL", "");
    expect(apiBase()).toBe("http://localhost:8000");
  });

  it("strips one or more trailing slashes", () => {
    vi.stubEnv("NEXT_PUBLIC_API_URL", "https://api.example.test/");
    expect(apiBase()).toBe("https://api.example.test");
    vi.stubEnv("NEXT_PUBLIC_API_URL", "https://api.example.test///");
    expect(apiBase()).toBe("https://api.example.test");
    vi.stubEnv("NEXT_PUBLIC_API_URL", "http://localhost:9000/api/");
    expect(apiBase()).toBe("http://localhost:9000/api");
  });
});

describe("ApiError", () => {
  it("is an Error carrying the HTTP status", () => {
    const err = new ApiError("Nope", 418);
    expect(err).toBeInstanceOf(Error);
    expect(err).toBeInstanceOf(ApiError);
    expect(err.message).toBe("Nope");
    expect(err.status).toBe(418);
  });
});

describe("token and user storage", () => {
  it("returns null when nothing is stored", () => {
    expect(getToken()).toBeNull();
    expect(getStoredUser()).toBeNull();
  });

  it("keeps a set token in memory and never persists it in localStorage", () => {
    window.localStorage.setItem(TOKEN_KEY, "legacy-token");
    window.localStorage.setItem(USER_KEY, JSON.stringify({ email: "old@example.test" }));

    setToken("fresh-token");

    expect(getToken()).toBe("fresh-token");
    expect(window.localStorage.getItem(TOKEN_KEY)).toBeNull();
    // Omitting the user argument leaves any cached user record untouched.
    expect(window.localStorage.getItem(USER_KEY)).toBe(JSON.stringify({ email: "old@example.test" }));
  });

  it("reads legacy localStorage tokens only as a fallback", () => {
    window.localStorage.setItem(TOKEN_KEY, "legacy-token");
    expect(getToken()).toBe("legacy-token");

    setToken("mem-token");
    expect(getToken()).toBe("mem-token");
    expect(window.localStorage.getItem(TOKEN_KEY)).toBeNull();

    setToken(null);
    expect(getToken()).toBeNull();
  });

  it("treats the sentinel token 'cookie' as no bearer token", () => {
    setToken("mem-token");
    window.localStorage.setItem(TOKEN_KEY, "legacy-token");

    setToken("cookie");

    expect(getToken()).toBeNull();
    expect(window.localStorage.getItem(TOKEN_KEY)).toBeNull();
  });

  it("caches and clears the user record alongside the token", () => {
    setToken("mem-token", { email: "a@example.test", display_name: "A" });
    expect(getStoredUser()).toEqual({ email: "a@example.test", display_name: "A" });

    setToken("mem-token", { email: "b@example.test" });
    expect(getStoredUser()).toEqual({ email: "b@example.test" });

    setToken(null, null);
    expect(getStoredUser()).toBeNull();
    expect(getToken()).toBeNull();
  });

  it("ignores malformed cached user JSON", () => {
    window.localStorage.setItem(USER_KEY, "{not json");
    expect(getStoredUser()).toBeNull();
  });
});

describe("normalisation helpers", () => {
  it("asList accepts arrays and well-known wrapper keys", () => {
    expect(asList([1, 2])).toEqual([1, 2]);
    expect(asList({ custom: ["a"] }, "custom")).toEqual(["a"]);
    expect(asList({ items: ["i"] })).toEqual(["i"]);
    expect(asList({ entities: ["e"] })).toEqual(["e"]);
    expect(asList({ data: ["d"] })).toEqual(["d"]);
    expect(asList({ custom: ["a"], items: ["i"] }, "custom")).toEqual(["a"]);
    expect(asList({ unknown: ["x"] })).toEqual([]);
    expect(asList(null)).toEqual([]);
    expect(asList("string")).toEqual([]);
  });

  it("totalOf reads numeric totals from object envelopes", () => {
    expect(totalOf({ total: 5 }, [])).toBe(5);
    expect(totalOf({ count: 3 }, [])).toBe(3);
    expect(totalOf({ total_count: 9 }, [])).toBe(9);
    expect(totalOf({ total: "5" }, [])).toBeNull();
    expect(totalOf([1, 2], [1, 2])).toBeNull();
    expect(totalOf(null, [])).toBeNull();
  });

  it("pick returns the first non-empty defined value", () => {
    expect(pick({ a: undefined, b: null, c: "", d: 0, e: "x" }, ["a", "b", "c", "d", "e"])).toBe(0);
    expect(pick({ a: "first", b: "second" }, ["a", "b"])).toBe("first");
    expect(pick(null, ["a"])).toBeUndefined();
    expect(pick("nope", ["a"])).toBeUndefined();
  });
});

describe("request behaviour", () => {
  it("login posts JSON without auth and returns the parsed payload", async () => {
    setToken("should-not-be-sent");
    const payload = { access_token: "t", user: { email: "a@example.test" } };
    const fetchMock = stubFetch(fakeResponse(payload));

    const res = await login("a@example.test", "secret");

    expect(res).toEqual(payload);
    const [url, init] = callOf(fetchMock);
    expect(url).toBe("https://api.example.test/api/v1/auth/login");
    expect(init.method).toBe("POST");
    expect(init.credentials).toBe("include");
    expect(init.headers).toEqual({
      Accept: "application/json",
      "Content-Type": "application/json",
    });
    expect(init.body).toBe(JSON.stringify({ email: "a@example.test", password: "secret" }));
  });

  it("register includes display_name only when supplied", async () => {
    const fetchMock = stubFetch(fakeResponse({ access_token: "a", user: {} }), fakeResponse({ access_token: "b", user: {} }));

    await register("a@example.test", "pw");
    expect(JSON.parse(callOf(fetchMock, 0)[1].body as string)).toEqual({ email: "a@example.test", password: "pw" });

    await register("b@example.test", "pw", "Bee");
    expect(callOf(fetchMock, 1)[0]).toBe("https://api.example.test/api/v1/auth/register");
    expect(JSON.parse(callOf(fetchMock, 1)[1].body as string)).toEqual({
      email: "b@example.test",
      password: "pw",
      display_name: "Bee",
    });
  });

  it("getMe sends the in-memory bearer token and cookie credentials", async () => {
    setToken("mem-token");
    const fetchMock = stubFetch(fakeResponse({ email: "a@example.test" }));

    const me = await getMe();

    expect(me).toEqual({ email: "a@example.test" });
    const [url, init] = callOf(fetchMock);
    expect(url).toBe("https://api.example.test/api/v1/auth/me");
    expect(init.method).toBe("GET");
    expect(init.credentials).toBe("include");
    expect(init.headers).toEqual({
      Accept: "application/json",
      Authorization: "Bearer mem-token",
    });
    expect(init.body).toBeUndefined();
  });

  it("omits the Authorization header when no token is set", async () => {
    const fetchMock = stubFetch(fakeResponse({ ok: true }));
    await logout();
    const [, init] = callOf(fetchMock);
    expect(init.headers).toEqual({ Accept: "application/json" });
    expect(init.method).toBe("POST");
  });

  it("tracks in-flight requests and notifies subscribers", async () => {
    const counts: number[] = [];
    const unsubscribe = subscribeInFlight(() => counts.push(getInFlightCount()));
    const fetchMock = stubFetch(fakeResponse({ ok: true }), fakeResponse({ ok: true }));

    const first = logout();
    expect(getInFlightCount()).toBe(1);
    await first;
    expect(getInFlightCount()).toBe(0);

    const second = logout();
    expect(getInFlightCount()).toBe(1);
    await second;
    expect(getInFlightCount()).toBe(0);
    expect(fetchMock).toHaveBeenCalledTimes(2);

    unsubscribe();
    expect(counts).toEqual([1, 0, 1, 0]);
  });

  it("adds query parameters only for non-empty values", async () => {
    const fetchMock = stubFetch(fakeResponse({ investigations: [] }));
    await listInvestigations("ws 1");
    expect(callOf(fetchMock)[0]).toBe("https://api.example.test/api/v1/investigations?workspace_id=ws+1");

    const noParamMock = stubFetch(fakeResponse({ investigations: [] }));
    await listInvestigations(null);
    expect(callOf(noParamMock)[0]).toBe("https://api.example.test/api/v1/investigations");
  });

  it("collect omits empty optional fields and includes them when set", async () => {
    const fetchMock = stubFetch(fakeResponse({ run_id: "r1" }), fakeResponse({ run_id: "r2" }));

    await collect({ workspace_id: "w1", target: "example.test" });
    expect(callOf(fetchMock, 0)[0]).toBe("https://api.example.test/api/v1/collect");
    expect(JSON.parse(callOf(fetchMock, 0)[1].body as string)).toEqual({
      workspace_id: "w1",
      target: "example.test",
    });

    await collect({ workspace_id: "w1", target: "example.test", investigation_id: "inv1", sources: ["web"] });
    expect(JSON.parse(callOf(fetchMock, 1)[1].body as string)).toEqual({
      workspace_id: "w1",
      target: "example.test",
      investigation_id: "inv1",
      sources: ["web"],
    });
  });

  it("searchEntities encodes the query and applies the default limit", async () => {
    const fetchMock = stubFetch(fakeResponse({ results: [{ id: "e1" }] }));
    const results = await searchEntities({ q: "acme corp", workspace_id: "w 1" });
    expect(results).toEqual([{ id: "e1" }]);
    expect(callOf(fetchMock)[0]).toBe(
      "https://api.example.test/api/v1/search?q=acme+corp&workspace_id=w+1&limit=50"
    );
  });

  it("listEntities returns the list plus envelope total", async () => {
    const fetchMock = stubFetch(fakeResponse({ entities: [{ id: "e1" }, { id: "e2" }], total: 12 }));
    const res = await listEntities({ workspace_id: "w1", type: "domain", q: "", limit: 10 });
    expect(res).toEqual({ list: [{ id: "e1" }, { id: "e2" }], total: 12 });
    expect(callOf(fetchMock)[0]).toBe(
      "https://api.example.test/api/v1/entities?workspace_id=w1&type=domain&limit=10"
    );
  });

  it("getGraph normalises nodes/edges and drops incomplete records", async () => {
    const fetchMock = stubFetch(
      fakeResponse({
        nodes: [
          { id: "n1", name: "Alpha", entity_type: "domain", confidence: 0.9, meta: { a: 1 } },
          { entity_id: "n2", label: "Beta", kind: "person", confidence: "high", verification: "verified" },
          { label: "No id" },
        ],
        edges: [
          { source: "n1", target: "n2", relationship: "resolves_to", confidence: 0.5, evidence_ids: [1, 2] },
          { from: "n2", to: "n1" },
          { source: "n1" },
        ],
        truncated: 1,
      })
    );

    const graph = await getGraph({ workspace_id: "w1" });

    expect(callOf(fetchMock)[0]).toBe(
      "https://api.example.test/api/v1/graph?workspace_id=w1&limit=500"
    );
    expect(graph.nodes.map((n) => n.id)).toEqual(["n1", "n2"]);
    expect(graph.nodes[0]).toMatchObject({
      id: "n1",
      label: "Alpha",
      type: "domain",
      confidence: 0.9,
      verification: null,
      meta: { a: 1 },
    });
    expect(graph.nodes[1]).toMatchObject({
      id: "n2",
      label: "Beta",
      type: "person",
      confidence: null,
      verification: "verified",
      meta: {},
    });
    expect(graph.edges).toHaveLength(2);
    expect(graph.edges[0]).toMatchObject({
      id: "n1->n2#0",
      source: "n1",
      target: "n2",
      type: "resolves_to",
      confidence: 0.5,
      evidence_ids: ["1", "2"],
      meta: {},
    });
    expect(graph.edges[1]).toMatchObject({
      id: "n2->n1#1",
      source: "n2",
      target: "n1",
      type: "related_to",
      confidence: null,
      evidence_ids: [],
    });
    expect(graph.truncated).toBe(true);
  });

  it("checkHealth reports ok, HTTP failures and network errors", async () => {
    const okMock = stubFetch(fakeResponse({ ok: true }));
    await expect(checkHealth()).resolves.toEqual({ ok: true });
    const [url, init] = callOf(okMock);
    expect(url).toBe("https://api.example.test/health");
    expect(init).toEqual({ headers: { Accept: "application/json" } });

    stubFetch(fakeResponse("", { status: 503 }));
    await expect(checkHealth()).resolves.toEqual({ ok: false, detail: "Health check returned 503" });

    stubFetch(new Error("connection refused"));
    await expect(checkHealth()).resolves.toEqual({ ok: false, detail: "connection refused" });

    vi.stubGlobal("fetch", vi.fn().mockRejectedValueOnce("not an error"));
    await expect(checkHealth()).resolves.toEqual({ ok: false, detail: "unreachable" });
  });

  it("oidcLoginUrl and getOidcStatus use the configured base without auth", async () => {
    expect(oidcLoginUrl()).toBe("https://api.example.test/api/v1/auth/oidc/login");

    setToken("mem-token");
    const fetchMock = stubFetch(fakeResponse({ configured: true }));
    await expect(getOidcStatus()).resolves.toEqual({ configured: true });
    const [url, init] = callOf(fetchMock);
    expect(url).toBe("https://api.example.test/api/v1/auth/oidc/status");
    expect(init.headers).toEqual({ Accept: "application/json" });
    expect(getToken()).toBe("mem-token");
  });
});

describe("error handling", () => {
  it("extracts FastAPI detail strings", async () => {
    stubFetch(fakeResponse({ detail: "Invalid credentials" }, { status: 401 }));
    await expect(login("a", "b")).rejects.toMatchObject({
      name: "Error",
      message: "Invalid credentials",
      status: 401,
    });
  });

  it("joins validation detail arrays", async () => {
    stubFetch(
      fakeResponse(
        { detail: ["bad email", { msg: "weak password" }, { code: 1 }] },
        { status: 422 }
      )
    );
    await expect(register("x", "y")).rejects.toMatchObject({
      message: 'bad email; weak password; {"code":1}',
      status: 422,
    });
  });

  it("falls back across message, error, nested detail and plain text", async () => {
    stubFetch(fakeResponse({ message: "from message" }, { status: 400 }));
    await expect(login("a", "b")).rejects.toThrow("from message");

    stubFetch(fakeResponse({ error: "from error" }, { status: 400 }));
    await expect(login("a", "b")).rejects.toThrow("from error");

    stubFetch(fakeResponse({ detail: { message: "nested message" } }, { status: 400 }));
    await expect(login("a", "b")).rejects.toThrow("nested message");

    stubFetch(fakeResponse({ detail: { code: "x" } }, { status: 400 }));
    await expect(login("a", "b")).rejects.toThrow('{"code":"x"}');

    stubFetch(fakeResponse("  plain text failure  ", { status: 400 }));
    await expect(login("a", "b")).rejects.toThrow("plain text failure");
  });

  it("uses the status fallback when the error body carries no message", async () => {
    stubFetch(fakeResponse({}, { status: 503, statusText: "Service Unavailable" }));
    const err = await login("a", "b").catch((e) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err.status).toBe(503);
    expect(err.message).toBe("Request failed (503 Service Unavailable)");

    stubFetch(fakeResponse("", { status: 502, statusText: "" }));
    const err2 = await login("a", "b").catch((e) => e);
    expect(err2.message).toBe("Request failed (502 )");
  });

  it("wraps network failures in ApiError with status 0", async () => {
    stubFetch(new Error("ECONNREFUSED"));
    const err = await login("a", "b").catch((e) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err.status).toBe(0);
    expect(err.message).toContain("Cannot reach the API at https://api.example.test");
    expect(err.message).toContain("ECONNREFUSED");
  });

  it("clears auth state and emits trace:unauthorized on authenticated 401", async () => {
    const events: Event[] = [];
    const listener = (e: Event) => events.push(e);
    window.addEventListener("trace:unauthorized", listener);
    try {
      setToken("mem-token", { email: "a@example.test" });
      stubFetch(fakeResponse({ detail: "expired" }, { status: 401 }));

      await expect(getMe()).rejects.toMatchObject({ message: "expired", status: 401 });

      expect(events).toHaveLength(1);
      expect(events[0].type).toBe("trace:unauthorized");
      expect(getToken()).toBeNull();
      expect(getStoredUser()).toBeNull();
    } finally {
      window.removeEventListener("trace:unauthorized", listener);
    }
  });

  it("does not clear auth or emit events for unauthenticated 401s", async () => {
    const listener = vi.fn();
    window.addEventListener("trace:unauthorized", listener);
    try {
      setToken("mem-token");
      stubFetch(fakeResponse({ detail: "bad credentials" }, { status: 401 }));

      await expect(login("a", "b")).rejects.toMatchObject({ message: "bad credentials", status: 401 });

      expect(listener).not.toHaveBeenCalled();
      expect(getToken()).toBe("mem-token");
    } finally {
      window.removeEventListener("trace:unauthorized", listener);
    }
  });
});

describe("raw and multipart endpoints", () => {
  it("exportReportBlob requests a raw file and returns the blob", async () => {
    const fetchMock = stubFetch(fakeResponse({}));
    const blob = await exportReportBlob("id/with space", "csv");
    expect(blob).toBeInstanceOf(Blob);
    expect(blob.type).toBe("text/csv");
    const [url] = callOf(fetchMock);
    expect(url).toBe(
      "https://api.example.test/api/v1/reports/id%2Fwith%20space/export?format=csv"
    );
  });

  it("raw endpoints parse error bodies and handle 401", async () => {
    stubFetch(fakeResponse({ detail: "report missing" }, { status: 404 }));
    await expect(exportReportBlob("r1", "json")).rejects.toMatchObject({
      message: "report missing",
      status: 404,
    });

    const listener = vi.fn();
    window.addEventListener("trace:unauthorized", listener);
    try {
      setToken("mem-token");
      stubFetch(fakeResponse("unauthorized", { status: 401 }));
      await expect(exportReportBlob("r1", "json")).rejects.toMatchObject({
        message: "unauthorized",
        status: 401,
      });
      expect(listener).toHaveBeenCalledTimes(1);
      expect(getToken()).toBeNull();
    } finally {
      window.removeEventListener("trace:unauthorized", listener);
    }
  });

  it("uploadEvidence sends multipart form data with bearer auth and no JSON content type", async () => {
    setToken("mem-token");
    const fetchMock = stubFetch(fakeResponse({ id: "ev1" }));
    const file = new File(["hello"], "note.txt", { type: "text/plain" });

    const res = await uploadEvidence("ws1", file);

    expect(res).toEqual({ id: "ev1" });
    const [url, init] = callOf(fetchMock);
    expect(url).toBe("https://api.example.test/api/v1/evidence/upload");
    expect(init.method).toBe("POST");
    expect(init.credentials).toBe("include");
    expect(init.headers).toEqual({ Authorization: "Bearer mem-token" });
    expect(init.body).toBeInstanceOf(FormData);
    const fd = init.body as FormData;
    expect(fd.get("workspace_id")).toBe("ws1");
    expect((fd.get("file") as File).name).toBe("note.txt");
  });

  it("uploadEvidence omits auth when no token is set and surfaces errors", async () => {
    const fetchMock = stubFetch(fakeResponse({ id: "ev1" }));
    await uploadEvidence("ws1", new File(["x"], "a.txt"));
    expect(callOf(fetchMock)[1].headers).toEqual({});

    stubFetch(fakeResponse({ detail: "too large" }, { status: 413 }));
    await expect(uploadEvidence("ws1", new File(["x"], "a.txt"))).rejects.toMatchObject({
      message: "too large",
      status: 413,
    });
  });
});


