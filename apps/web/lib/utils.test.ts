// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  conf01,
  confLabel,
  downloadFile,
  escapeHtml,
  evEntityIds,
  evExcerpt,
  evHash,
  evId,
  evInvestigation,
  evSource,
  evTime,
  evTimeRaw,
  fmtConf,
  fmtDate,
  fmtDateShort,
  nodeFirstSeen,
  nodeLastSeen,
  nodeTime,
  prettyKey,
  shortHash,
  stringifyVal,
  toDate,
  trunc,
  typeColor,
} from "./utils";

describe("confidence helpers", () => {
  it("conf01 normalises 0..1, percentages and invalid values", () => {
    expect(conf01(0)).toBe(0);
    expect(conf01(0.42)).toBe(0.42);
    expect(conf01(1)).toBe(1);
    expect(conf01(50)).toBe(0.5);
    expect(conf01(100)).toBe(1);
    expect(conf01(150)).toBe(1);
    expect(conf01(-0.5)).toBe(0);
    expect(conf01(-20)).toBe(0);
    expect(conf01(Number.NaN)).toBeNull();
    expect(conf01("0.5")).toBeNull();
    expect(conf01(null)).toBeNull();
    expect(conf01(undefined)).toBeNull();
    expect(conf01(Number.POSITIVE_INFINITY)).toBe(1);
  });

  it("fmtConf renders percentages or an em dash", () => {
    expect(fmtConf(0.876)).toBe("88%");
    expect(fmtConf(42)).toBe("42%");
    expect(fmtConf(2)).toBe("2%");
    expect(fmtConf(1)).toBe("100%");
    expect(fmtConf("nope")).toBe("—");
    expect(fmtConf(null)).toBe("—");
  });

  it("confLabel buckets confidence into labels", () => {
    expect(confLabel(0.8)).toBe("high");
    expect(confLabel(0.99)).toBe("high");
    expect(confLabel(0.79)).toBe("moderate");
    expect(confLabel(0.5)).toBe("moderate");
    expect(confLabel(0.49)).toBe("low");
    expect(confLabel(0.25)).toBe("low");
    expect(confLabel(0.24)).toBe("very low");
    expect(confLabel(0)).toBe("very low");
    expect(confLabel(undefined)).toBe("not reported");
    expect(confLabel("x")).toBe("not reported");
  });
});

describe("date and text helpers", () => {
  it("toDate handles valid, invalid and falsy inputs", () => {
    const d = new Date("2024-05-06T07:08:09Z");
    expect(toDate(d)).toBe(d);
    expect(toDate("2024-05-06T07:08:09Z")?.getTime()).toBe(d.getTime());
    expect(toDate(0)).toBeNull();
    expect(toDate("")).toBeNull();
    expect(toDate(null)).toBeNull();
    expect(toDate("not-a-date")).toBeNull();
    expect(toDate(new Date("nope"))).toBeNull();
  });

  it("fmtDate formats dates with locale options and falls back sensibly", () => {
    const d = new Date(2024, 0, 2, 3, 4);
    const expected = d.toLocaleString(undefined, {
      year: "numeric",
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    });
    expect(fmtDate(d)).toBe(expected);
    expect(fmtDate(d.toISOString())).toBe(d.toLocaleString(undefined, {
      year: "numeric",
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    }));
    expect(fmtDate(0)).not.toBe("—");
    expect(fmtDate(null)).toBe("—");
    expect(fmtDate(undefined)).toBe("—");
    expect(fmtDate("")).toBe("—");
    expect(fmtDate("garbage")).toBe("garbage");
    expect(fmtDate(new Date("garbage"))).toBe("Invalid Date");
  });

  it("fmtDateShort formats the date part only", () => {
    const d = new Date(2024, 0, 2, 3, 4);
    expect(fmtDateShort(d)).toBe(
      d.toLocaleDateString(undefined, { month: "short", day: "2-digit", year: "numeric" })
    );
    expect(fmtDateShort(0)).not.toBe("—");
    expect(fmtDateShort(null)).toBe("—");
    expect(fmtDateShort(undefined)).toBe("—");
    expect(fmtDateShort("garbage")).toBe("garbage");
  });

  it("trunc cuts long strings and appends an ellipsis", () => {
    expect(trunc("hello", 5)).toBe("hello");
    expect(trunc("hello", 6)).toBe("hello");
    expect(trunc("hello world", 5)).toBe("hell…");
    expect(trunc("", 3)).toBe("");
    expect(trunc(null as unknown as string, 3)).toBe("");
  });

  it("shortHash shortens hashes with a default length of 12", () => {
    expect(shortHash("abcdef0123456789")).toBe("abcdef012345…");
    expect(shortHash("abcdef0123456789", 6)).toBe("abcdef…");
    expect(shortHash("abc")).toBe("abc");
    expect(shortHash("")).toBe("—");
    expect(shortHash(null)).toBe("—");
    expect(shortHash(0)).toBe("—");
    expect(shortHash(123456789012345)).toBe("123456789012…");
  });

  it("stringifyVal renders scalars, JSON objects and catches cycles", () => {
    expect(stringifyVal(null)).toBe("—");
    expect(stringifyVal(undefined)).toBe("—");
    expect(stringifyVal("text")).toBe("text");
    expect(stringifyVal(42)).toBe("42");
    expect(stringifyVal(false)).toBe("false");
    expect(stringifyVal({ a: 1, b: [2] })).toBe('{\n  "a": 1,\n  "b": [\n    2\n  ]\n}');
    const circular: Record<string, unknown> = {};
    circular.self = circular;
    expect(stringifyVal(circular)).toBe("[object Object]");
  });

  it("prettyKey humanises snake_case and camelCase", () => {
    expect(prettyKey("first_seen")).toBe("First seen");
    expect(prettyKey("lastSeen")).toBe("Last Seen");
    expect(prettyKey("investigation_id")).toBe("Investigation id");
    expect(prettyKey("type")).toBe("Type");
  });

  it("escapeHtml escapes the four HTML metacharacters exactly once", () => {
    expect(escapeHtml('<a href="x">&</a>')).toBe("&lt;a href=&quot;x&quot;&gt;&amp;&lt;/a&gt;");
    expect(escapeHtml("plain")).toBe("plain");
    expect(escapeHtml("it's")).toBe("it's");
  });
});

describe("evidence accessors", () => {
  it("evId picks aliases in priority order", () => {
    expect(evId({ id: "e1" })).toBe("e1");
    expect(evId({ id: "", evidence_id: "e2" })).toBe("e2");
    expect(evId({ _id: 7 })).toBe("7");
    expect(evId({})).toBe("");
  });

  it("evHash picks content hashes", () => {
    expect(evHash({ hash: "h1" })).toBe("h1");
    expect(evHash({ content_hash: "h2" })).toBe("h2");
    expect(evHash({ sha256: "h3" })).toBe("h3");
    expect(evHash({ digest: "h4" })).toBe("h4");
    expect(evHash({})).toBe("");
  });

  it("evSource picks the source or a dash", () => {
    expect(evSource({ source_id: "s1" })).toBe("s1");
    expect(evSource({ source: "web" })).toBe("web");
    expect(evSource({ source_name: "feed" })).toBe("feed");
    expect(evSource({ provider: "x" })).toBe("x");
    expect(evSource({ collector: "y" })).toBe("y");
    expect(evSource({})).toBe("—");
  });

  it("evTimeRaw and evTime pick the first timestamp field", () => {
    expect(evTimeRaw({ collected_at: "a", created_at: "b" })).toBe("a");
    expect(evTimeRaw({ timestamp: "b" })).toBe("b");
    expect(evTimeRaw({ fetched_at: "c" })).toBe("c");
    expect(evTimeRaw({ seen_at: "d" })).toBe("d");
    expect(evTimeRaw({ time: "e" })).toBe("e");
    expect(evTimeRaw({})).toBeUndefined();
    const d = evTime({ collected_at: "2024-01-02T03:04:05Z" });
    expect(d?.toISOString()).toBe("2024-01-02T03:04:05.000Z");
    expect(evTime({ timestamp: "bad" })).toBeNull();
    expect(evTime({})).toBeNull();
  });

  it("evExcerpt prefers raw_excerpt and stringifies objects", () => {
    expect(evExcerpt({ raw_excerpt: "raw", excerpt: "alt" })).toBe("raw");
    expect(evExcerpt({ excerpt: "alt" })).toBe("alt");
    expect(evExcerpt({ summary: "sum" })).toBe("sum");
    expect(evExcerpt({ content: { a: 1 } })).toBe('{\n  "a": 1\n}');
    expect(evExcerpt({ data: 5 })).toBe("5");
    expect(evExcerpt({ title: "Title" })).toBe("Title");
    expect(evExcerpt({})).toBe("");
    expect(evExcerpt({ raw_excerpt: null })).toBe("");
  });

  it("evInvestigation reads investigation identifiers", () => {
    expect(evInvestigation({ investigation_id: "inv1" })).toBe("inv1");
    expect(evInvestigation({ investigation: "inv2" })).toBe("inv2");
    expect(evInvestigation({})).toBe("—");
  });

  it("evEntityIds merges single and array fields without duplicates", () => {
    expect(
      evEntityIds({
        entity_id: "e1",
        entity_ids: ["e1", "e2", { id: "e3" }],
        entities: [{ id: "e4" }, "e5"],
        related_entity_ids: ["e2", "e6"],
      })
    ).toEqual(["e1", "e2", "e3", "e4", "e5", "e6"]);
    expect(evEntityIds({ target_entity_id: 12 })).toEqual(["12"]);
    expect(evEntityIds({ node_id: "n1" })).toEqual(["n1"]);
    expect(evEntityIds({ entity_ids: "not-an-array" })).toEqual([]);
    expect(evEntityIds({})).toEqual([]);
  });
});

describe("node helpers", () => {
  it("nodeTime walks meta and top-level timestamp fallbacks", () => {
    expect(nodeTime({ id: "n", label: "N", type: "t", confidence: null, meta: { first_seen: "2024-01-01T00:00:00Z" }, first_seen: "2023-01-01T00:00:00Z" })?.toISOString())
      .toBe("2024-01-01T00:00:00.000Z");
    expect(nodeTime({ id: "n", label: "N", type: "t", confidence: null, meta: { firstSeen: "2023-06-01T00:00:00Z" } })?.toISOString())
      .toBe("2023-06-01T00:00:00.000Z");
    expect(nodeTime({ id: "n", label: "N", type: "t", confidence: null, first_seen: "2022-02-02T00:00:00Z" })?.toISOString())
      .toBe("2022-02-02T00:00:00.000Z");
    expect(nodeTime({ id: "n", label: "N", type: "t", confidence: null, meta: { created_at: "2021-03-03T00:00:00Z" } })?.toISOString())
      .toBe("2021-03-03T00:00:00.000Z");
    expect(nodeTime({ id: "n", label: "N", type: "t", confidence: null, meta: { first_seen: "bad", lastSeen: "2020-04-04T00:00:00Z" } })?.toISOString())
      .toBe("2020-04-04T00:00:00.000Z");
    expect(nodeTime({ id: "n", label: "N", type: "t", confidence: null, last_seen: "2019-05-05T00:00:00Z" })?.toISOString())
      .toBe("2019-05-05T00:00:00.000Z");
    expect(nodeTime({ id: "n", label: "N", type: "t", confidence: null })).toBeNull();
  });

  it("nodeFirstSeen prefers top-level first_seen then meta fallbacks", () => {
    expect(nodeFirstSeen({ id: "n", label: "N", type: "t", confidence: null, first_seen: "top", meta: { first_seen: "meta" } })).toBe("top");
    expect(nodeFirstSeen({ id: "n", label: "N", type: "t", confidence: null, meta: { first_seen: "meta" } })).toBe("meta");
    expect(nodeFirstSeen({ id: "n", label: "N", type: "t", confidence: null, meta: { firstSeen: "meta2" } })).toBe("meta2");
    expect(nodeFirstSeen({ id: "n", label: "N", type: "t", confidence: null, meta: { created_at: "meta3" } })).toBe("meta3");
    expect(nodeFirstSeen({ id: "n", label: "N", type: "t", confidence: null, created_at: "top2" })).toBe("top2");
    expect(nodeFirstSeen({ id: "n", label: "N", type: "t", confidence: null })).toBeUndefined();
  });

  it("nodeLastSeen prefers top-level last_seen then meta fallbacks", () => {
    expect(nodeLastSeen({ id: "n", label: "N", type: "t", confidence: null, last_seen: "top", meta: { last_seen: "meta" } })).toBe("top");
    expect(nodeLastSeen({ id: "n", label: "N", type: "t", confidence: null, meta: { last_seen: "meta" } })).toBe("meta");
    expect(nodeLastSeen({ id: "n", label: "N", type: "t", confidence: null, meta: { lastSeen: "meta2" } })).toBe("meta2");
    expect(nodeLastSeen({ id: "n", label: "N", type: "t", confidence: null, meta: { updated_at: "meta3" } })).toBe("meta3");
    expect(nodeLastSeen({ id: "n", label: "N", type: "t", confidence: null, updated_at: "top2" })).toBe("top2");
    expect(nodeLastSeen({ id: "n", label: "N", type: "t", confidence: null })).toBeUndefined();
  });
});

describe("typeColor", () => {
  it("maps entity types case-insensitively to palette colours", () => {
    expect(typeColor("Vulnerability")).toBe("#CD5C5C");
    expect(typeColor("cve")).toBe("#CD5C5C");
    expect(typeColor("threat_actor")).toBe("#CD5C5C");
    expect(typeColor("event")).toBe("#C9B458");
    expect(typeColor("Document")).toBe("#C9B458");
    expect(typeColor("evidence")).toBe("#D8D5CC");
    expect(typeColor("certificate")).toBe("#C9B458");
    expect(typeColor("person")).toBe("#A8A29E");
    expect(typeColor("individual")).toBe("#A8A29E");
    expect(typeColor("Organization")).toBe("#2D9CDB");
    expect(typeColor("company")).toBe("#2D9CDB");
    expect(typeColor("domain")).toBe("#4895EF");
    expect(typeColor("url")).toBe("#7FB069");
    expect(typeColor("website")).toBe("#7FB069");
    expect(typeColor("phone")).toBe("#4ECDC4");
    expect(typeColor("telephone")).toBe("#4ECDC4");
    expect(typeColor("crypto_wallet")).toBe("#F7931A");
    expect(typeColor("bitcoin")).toBe("#F7931A");
    expect(typeColor("service")).toBe("#9B7EBD");
    expect(typeColor("port")).toBe("#9B7EBD");
    expect(typeColor("email")).toBe("#E56B6F");
    expect(typeColor("mailbox")).toBe("#E56B6F");
    expect(typeColor("location")).toBe("#7FC4F5");
    expect(typeColor("geo")).toBe("#7FC4F5");
    expect(typeColor("identifier")).toBe("#B8B5AC");
    expect(typeColor("tracking_id")).toBe("#B8B5AC");
    expect(typeColor("ip_address")).toBe("#8A94A6");
    expect(typeColor("host")).toBe("#8A94A6");
    expect(typeColor("unknown-type")).toBe("#8A94A6");
    expect(typeColor("")).toBe("#8A94A6");
  });
});

describe("downloadFile", () => {
  const origCreate = URL.createObjectURL;
  const origRevoke = URL.revokeObjectURL;

  beforeEach(() => {
    URL.createObjectURL = vi.fn(() => "blob:mock-url") as unknown as typeof URL.createObjectURL;
    URL.revokeObjectURL = vi.fn() as unknown as typeof URL.revokeObjectURL;
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
    URL.createObjectURL = origCreate;
    URL.revokeObjectURL = origRevoke;
    document.body.innerHTML = "";
  });

  it("downloads string content as a Blob and revokes the URL later", () => {
    let clicked: HTMLAnchorElement | null = null;
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
      clicked = this;
    });

    downloadFile("report.html", "<h1>hi</h1>", "text/html");

    expect(URL.createObjectURL).toHaveBeenCalledTimes(1);
    const blobArg = (URL.createObjectURL as unknown as ReturnType<typeof vi.fn>).mock.calls[0][0] as Blob;
    expect(blobArg).toBeInstanceOf(Blob);
    expect(blobArg.type).toBe("text/html");
    expect(clicked).not.toBeNull();
    expect(clicked!.getAttribute("href")).toBe("blob:mock-url");
    expect(clicked!.getAttribute("download")).toBe("report.html");
    expect(document.querySelector("a")).toBeNull();
    expect(URL.revokeObjectURL).not.toHaveBeenCalled();

    vi.advanceTimersByTime(799);
    expect(URL.revokeObjectURL).not.toHaveBeenCalled();
    vi.advanceTimersByTime(1);
    expect(URL.revokeObjectURL).toHaveBeenCalledWith("blob:mock-url");
  });

  it("passes an existing Blob through unchanged", () => {
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    const blob = new Blob(["data"], { type: "application/json" });
    downloadFile("data.json", blob, "text/plain");
    expect((URL.createObjectURL as unknown as ReturnType<typeof vi.fn>).mock.calls[0][0]).toBe(blob);
  });
});

