import { describe, expect, it } from "vitest";
import { severityName, stageName, typeName } from "../i18n";

describe("i18n", () => {
  it("translates known keys and passes unknown ones through", () => {
    expect(stageName("Discovery")).toBe("Обнаружение");
    expect(stageName("Custom")).toBe("Custom");
    expect(stageName(null)).toBe("");
    expect(typeName("subdomain")).toBe("поддомен");
    expect(typeName("bucket")).toBe("бакет");
    expect(severityName("HIGH")).toBe("высокая");
    expect(severityName(undefined)).toBe("");
  });
});
