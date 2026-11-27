import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { Distribution, SignalRows, State } from "./ui";
import type { Signal } from "./api";

describe("evidence presentation", () => {
  it("keeps an empty capture set visibly empty", () => {
    expect(renderToStaticMarkup(<Distribution values={{}} />)).toContain(
      "No observations yet",
    );
    expect(renderToStaticMarkup(<SignalRows rows={[]} />)).toContain(
      "No alerts match",
    );
  });

  it("computes protocol shares from supplied counts", () => {
    const html = renderToStaticMarkup(
      <Distribution values={{ TCP: 3, DNS: 1 }} />,
    );
    expect(html).toContain("75%");
    expect(html).toContain("25%");
  });

  it("exposes API failures to assistive technology", () => {
    const html = renderToStaticMarkup(<State error="Analysis failed" />);
    expect(html).toContain('role="alert"');
    expect(html).toContain("Analysis failed");
  });

  it("renders untrusted address strings as text", () => {
    const row = {
      id: 17,
      rule: "syn_burst",
      subject: "<bad>",
      severity: "medium",
      status: "open",
    } as Signal;
    const html = renderToStaticMarkup(<SignalRows rows={[row]} />);
    expect(html).toContain("&lt;bad&gt;");
    expect(html).toContain("NS-0017");
    expect(html).toContain("Connection attempt burst");
  });
});
