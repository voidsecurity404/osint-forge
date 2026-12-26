import { expect, it } from "vitest";
import { runningLabel } from "../progress";

it("shows just the running source when it reports no sub-progress", () => {
  expect(runningLabel({ running: "crawl", subDone: 0, subTotal: 0 })).toBe("crawl");
});

it("appends the sub-fraction when the source reports its own progress", () => {
  expect(runningLabel({ running: "fuzz", subDone: 1240, subTotal: 4751 })).toBe("fuzz 1240/4751");
});

it("is empty when nothing is running", () => {
  expect(runningLabel({ running: "", subDone: 0, subTotal: 0 })).toBe("");
  expect(runningLabel(null)).toBe("");
});
