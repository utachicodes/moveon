import { afterEach, describe, expect, it, vi } from "vitest";
import { checkSbom, parseSbom } from "../src/lib/sbom";

const cdx = (components: unknown) => JSON.stringify({ bomFormat: "CycloneDX", components });
const spdx = (packages: unknown) => JSON.stringify({ spdxVersion: "SPDX-2.3", packages });
const NO_PACKAGES = /No packages were found in this SBOM/;
const NOT_JSON = /The SBOM is not valid JSON/;

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("SBOM parsing: malformed JSON", () => {
  it.each(["", "not json", '{"bomFormat":"CycloneDX","components":[', '{"a":1} trailing'])(
    "rejects malformed JSON %j with a structured error",
    (text) => {
      expect(() => parseSbom(text)).toThrow(NOT_JSON);
    },
  );

  it.each(["null", "42", '"hello"', "true"])(
    "rejects non-object JSON root %s with a structured error",
    (text) => {
      expect(() => parseSbom(text)).toThrow(NO_PACKAGES);
    },
  );
});

describe("SBOM parsing: missing or empty package fields", () => {
  it("rejects a CycloneDX doc with no components field", () => {
    expect(() => parseSbom(JSON.stringify({ bomFormat: "CycloneDX" }))).toThrow(NO_PACKAGES);
  });

  it.each([null, {}, "jsonwebtoken"])(
    "rejects CycloneDX components that is not an array (%j)",
    (components) => {
      expect(() => parseSbom(cdx(components))).toThrow(NO_PACKAGES);
    },
  );

  it("rejects CycloneDX with an empty components array", () => {
    expect(() => parseSbom(cdx([]))).toThrow(NO_PACKAGES);
  });

  it("rejects a CycloneDX-shaped doc without the bomFormat marker", () => {
    expect(() => parseSbom(JSON.stringify({ components: [{ name: "jsonwebtoken" }] }))).toThrow(NO_PACKAGES);
  });

  it("rejects an SPDX doc with no packages field", () => {
    expect(() => parseSbom(JSON.stringify({ spdxVersion: "SPDX-2.3" }))).toThrow(NO_PACKAGES);
  });

  it.each([null, {}, "pyjwt"])("rejects SPDX packages that is not an array (%j)", (packages) => {
    expect(() => parseSbom(spdx(packages))).toThrow(NO_PACKAGES);
  });

  it("rejects SPDX with an empty packages array", () => {
    expect(() => parseSbom(spdx([]))).toThrow(NO_PACKAGES);
  });

  it("rejects an SPDX-shaped doc without the spdxVersion marker", () => {
    expect(() => parseSbom(JSON.stringify({ packages: [{ name: "pyjwt" }] }))).toThrow(NO_PACKAGES);
  });

  it("rejects an empty top-level package array", () => {
    expect(() => parseSbom("[]")).toThrow(NO_PACKAGES);
  });

  it("rejects entries that carry no usable name", () => {
    expect(() => parseSbom(cdx([{ version: "1.0.0", purl: "pkg:npm/x@1.0.0" }]))).toThrow(NO_PACKAGES);
  });
});

describe("SBOM parsing: supported shapes", () => {
  it("reads a simple top-level package array with purl ecosystems", () => {
    expect(parseSbom(JSON.stringify([{ name: "jose", version: "5.0.0", purl: "pkg:npm/jose@5.0.0" }]))).toEqual([
      { name: "jose", version: "5.0.0", ecosystem: "npm" },
    ]);
  });

  it("reads SPDX packages and derives the ecosystem from a purl externalRef", () => {
    const packages = parseSbom(spdx([
      { name: "pyjwt", versionInfo: "2.8.0", externalRefs: [{ referenceLocator: "pkg:pypi/pyjwt@2.8.0" }] },
    ]));
    expect(packages).toEqual([{ name: "pyjwt", version: "2.8.0", ecosystem: "PyPI" }]);
  });

  it("accepts an SPDX purl externalRef regardless of locator casing", () => {
    const packages = parseSbom(spdx([
      { name: "pyjwt", versionInfo: "2.8.0", externalRefs: [{ referenceLocator: "PKG:pypi/pyjwt@2.8.0" }] },
    ]));
    expect(packages).toEqual([{ name: "pyjwt", version: "2.8.0", ecosystem: "PyPI" }]);
  });

  it("tolerates non-string versions and purls, and unknown purl types", () => {
    const packages = parseSbom(cdx([
      { name: "a" },
      { name: "b", version: 123, purl: 42 },
      { name: "c", version: "1.0.0", purl: "pkg:deb/openssl@3.0" },
    ]));
    expect(packages).toEqual([
      { name: "a", version: null, ecosystem: null },
      { name: "b", version: null, ecosystem: null },
      { name: "c", version: "1.0.0", ecosystem: null },
    ]);
  });

  it("tolerates SPDX entries with missing or malformed externalRefs", () => {
    const packages = parseSbom(spdx([
      { name: "a", versionInfo: 7, externalRefs: "pkg:npm/a@1" },
      { name: "b", externalRefs: [{}, { referenceLocator: 42 }] },
    ]));
    expect(packages).toEqual([
      { name: "a", version: null, ecosystem: null },
      { name: "b", version: null, ecosystem: null },
    ]);
  });
});

describe("SBOM parsing: non-object entries never crash the parser", () => {
  const jwt = { name: "jsonwebtoken", version: "9.0.0", purl: "pkg:npm/jsonwebtoken@9.0.0" };
  const expected = [{ name: "jsonwebtoken", version: "9.0.0", ecosystem: "npm" }];

  it("skips null and primitive entries in a top-level array", () => {
    expect(parseSbom(JSON.stringify([null, 42, "x", true, ["y"], jwt]))).toEqual(expected);
  });

  it("skips null and primitive CycloneDX components", () => {
    expect(parseSbom(cdx([null, "jsonwebtoken", 42, jwt]))).toEqual(expected);
  });

  it("skips null and primitive SPDX packages", () => {
    expect(parseSbom(spdx([null, 42, { name: "jsonwebtoken", versionInfo: "9.0.0" }]))).toEqual([
      { name: "jsonwebtoken", version: "9.0.0", ecosystem: null },
    ]);
  });

  it("skips null externalRefs and still finds a later purl ref", () => {
    const packages = parseSbom(spdx([
      {
        name: "pyjwt",
        versionInfo: "2.8.0",
        externalRefs: [null, 42, "pkg:pypi/pyjwt@2.8.0", { referenceLocator: "pkg:pypi/pyjwt@2.8.0" }],
      },
    ]));
    expect(packages).toEqual([{ name: "pyjwt", version: "2.8.0", ecosystem: "PyPI" }]);
  });

  it("rejects an SBOM of only null entries with a structured error, not a TypeError", () => {
    expect(() => parseSbom(JSON.stringify([null, null]))).toThrow(NO_PACKAGES);
    expect(() => parseSbom(cdx([null]))).toThrow(NO_PACKAGES);
    expect(() => parseSbom(spdx([null]))).toThrow(NO_PACKAGES);
  });

  it("skips blank-name entries and keeps valid ones", () => {
    expect(parseSbom(cdx([{ name: "" }, { name: "   " }, jwt]))).toEqual(expected);
  });

  it("rejects an SBOM whose entries all have blank names", () => {
    expect(() => parseSbom(spdx([{ name: "" }, { name: "  " }]))).toThrow(NO_PACKAGES);
  });
});

describe("SBOM parsing: duplicate packages", () => {
  it("collapses duplicate CycloneDX components with the same purl", () => {
    const pkg = { name: "jsonwebtoken", version: "9.0.0", purl: "pkg:npm/jsonwebtoken@9.0.0" };
    expect(parseSbom(cdx([pkg, pkg, pkg]))).toEqual([
      { name: "jsonwebtoken", version: "9.0.0", ecosystem: "npm" },
    ]);
  });

  it("collapses duplicate array and SPDX entries, preserving first-seen order", () => {
    const arrayPkg = { name: "jose", version: "5.0.0", purl: "pkg:npm/jose@5.0.0" };
    expect(parseSbom(JSON.stringify([arrayPkg, { name: "other" }, arrayPkg]))).toEqual([
      { name: "jose", version: "5.0.0", ecosystem: "npm" },
      { name: "other", version: null, ecosystem: null },
    ]);
    const spdxPkg = { name: "pyjwt", versionInfo: "2.8.0" };
    expect(parseSbom(spdx([spdxPkg, spdxPkg]))).toEqual([{ name: "pyjwt", version: "2.8.0", ecosystem: null }]);
  });

  it("keeps the same name at different versions or in different ecosystems", () => {
    const packages = parseSbom(cdx([
      { name: "jsonwebtoken", version: "9.0.0", purl: "pkg:npm/jsonwebtoken@9.0.0" },
      { name: "jsonwebtoken", version: "8.0.0", purl: "pkg:npm/jsonwebtoken@8.0.0" },
      { name: "jsonwebtoken", version: "9.0.0", purl: "pkg:pypi/jsonwebtoken@9.0.0" },
    ]));
    expect(packages).toHaveLength(3);
  });

  it("produces no duplicate findings for a duplicated crypto package", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ results: [] }), { status: 200 })));
    const pkg = { name: "jsonwebtoken", version: "9.0.0", purl: "pkg:npm/jsonwebtoken@9.0.0" };
    const project = await checkSbom(cdx([pkg, pkg]));
    const findings = project.findings.filter((f) => f.ruleId === "sbom-crypto-package");
    expect(findings).toHaveLength(1);
    expect(new Set(project.findings.map((f) => f.id)).size).toBe(project.findings.length);
  });
});

describe("SBOM checking: structured errors", () => {
  it("rejects malformed JSON before any lookup", async () => {
    await expect(checkSbom("not json")).rejects.toThrow(NOT_JSON);
  });
});
