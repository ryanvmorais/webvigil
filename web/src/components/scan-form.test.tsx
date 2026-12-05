/**
 * The new-scan form: validation, the request body it sends, and the redirect to the new scan. The
 * API answers through MSW and each test reads the body it posted; `next/navigation` is a hoisted
 * stand-in that records the redirect; the Radix-based `FieldSelect` is swapped for a native
 * `<select>`, which jsdom can drive with one change event.
 */
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import type { ComponentProps } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import type { FieldSelect } from "@/components/field-select";
import { ScanForm } from "@/components/scan-form";
import { makeCheck } from "@/test/fixtures";
import { server } from "@/test/msw/server";
import { renderWithClient } from "@/test/render";

const { router } = vi.hoisted(() => ({
  router: {
    push: vi.fn(),
    replace: vi.fn(),
    prefetch: vi.fn(),
    refresh: vi.fn(),
    back: vi.fn(),
    forward: vi.fn(),
  },
}));
vi.mock("next/navigation", () => ({
  useRouter: () => router,
  usePathname: () => "/scans/new",
  useSearchParams: () => new URLSearchParams(),
}));
vi.mock("@/components/field-select", () => ({
  FieldSelect: ({
    label,
    value,
    onValueChange,
    options,
    id,
  }: ComponentProps<typeof FieldSelect>) => (
    <select
      aria-label={label}
      id={id}
      value={value}
      onChange={(e) => onValueChange(e.target.value)}
    >
      {options.map((o: { value: string; label: string }) => (
        <option key={o.value} value={o.value}>
          {o.label}
        </option>
      ))}
    </select>
  ),
}));

const defaults = {
  mode: "passive",
  scope: "host",
  max_pages: 25,
  delay_ms: 300,
  follow_robots: true,
  fail_on: "medium",
};

beforeEach(() => {
  server.use(
    http.get("*/api/config/defaults", () => HttpResponse.json(defaults)),
    http.get("*/api/checks", () =>
      HttpResponse.json([
        makeCheck({ id: "headers.csp", name: "CSP" }),
        makeCheck({ id: "tls.version", name: "TLS version" }),
      ]),
    ),
  );
});

describe("ScanForm", () => {
  it("pre-fills from /api/config/defaults", async () => {
    renderWithClient(<ScanForm />);
    await waitFor(() => expect(screen.getByLabelText("Max pages")).toHaveValue(25));
    expect(screen.getByLabelText("Delay between requests (ms)")).toHaveValue(300);
  });

  it("asks a phone for the URL keyboard on Target, without the browser's URL validation", () => {
    renderWithClient(<ScanForm />);
    const target = screen.getByLabelText("Target");
    expect(target).toHaveAttribute("inputmode", "url");
    expect(target).not.toHaveAttribute("type", "url");
  });

  it("blocks an active scan with no authorization and shows the warning", async () => {
    const user = userEvent.setup();
    const posted = vi.fn();
    server.use(
      http.post("*/api/scans", () => {
        posted();
        return HttpResponse.json({}, { status: 201 });
      }),
    );

    renderWithClient(<ScanForm />);
    await screen.findByLabelText("Max pages");
    await user.type(screen.getByLabelText("Target"), "https://example.com");
    await user.selectOptions(screen.getByLabelText("Mode"), "active");

    expect(screen.getByRole("alert")).toHaveTextContent(/potentially intrusive traffic/i);
    const guidance = screen.getByRole("link", { name: "Read the guidance" });
    expect(guidance).toHaveAttribute(
      "href",
      "https://github.com/ryanvmorais/webvigil/blob/main/SECURITY.md",
    );
    expect(guidance).toHaveAttribute("target", "_blank");
    expect(guidance).toHaveAttribute("rel", "noreferrer noopener");

    await user.click(screen.getByRole("button", { name: "Start scan" }));
    expect(
      await screen.findByText("Active scans require an authorization attestation."),
    ).toBeInTheDocument();
    expect(posted).not.toHaveBeenCalled();
  });

  it("lists the check catalogue in the disabled-checks control", async () => {
    const user = userEvent.setup();
    renderWithClient(<ScanForm />);
    await screen.findByLabelText("Max pages");
    await user.click(screen.getByRole("button", { name: /disabled checks/i }));
    expect(await screen.findByText("headers.csp")).toBeInTheDocument();
    expect(screen.getByText("tls.version")).toBeInTheDocument();
  });

  it("maps a server 422 back onto the target field", async () => {
    const user = userEvent.setup();
    server.use(
      http.post("*/api/scans", () =>
        HttpResponse.json(
          { detail: [{ loc: ["body", "target"], msg: "unsupported scheme", type: "value_error" }] },
          { status: 422 },
        ),
      ),
    );
    renderWithClient(<ScanForm />);
    await screen.findByLabelText("Max pages");
    await user.type(screen.getByLabelText("Target"), "https://example.com");
    await user.click(screen.getByRole("button", { name: "Start scan" }));
    expect(await screen.findByText("unsupported scheme")).toBeInTheDocument();
  });

  it("submits a valid passive scan and routes to its detail view", async () => {
    const user = userEvent.setup();
    let body: unknown;
    server.use(
      http.post("*/api/scans", async ({ request }) => {
        body = await request.json();
        return HttpResponse.json({ id: 42 }, { status: 201 });
      }),
    );
    renderWithClient(<ScanForm />);
    await screen.findByLabelText("Max pages");
    await user.type(screen.getByLabelText("Target"), "https://example.com");
    await user.click(screen.getByRole("button", { name: "Start scan" }));

    await waitFor(() => expect(router.push).toHaveBeenCalledWith("/scans/42"));
    expect(body).toMatchObject({
      target: "https://example.com",
      mode: "passive",
      scope: "host",
      max_pages: 25,
    });
    expect(body).not.toHaveProperty("authorized_by");
  });

  it("sends every field the visitor set, not only the defaults", async () => {
    const user = userEvent.setup();
    let body: unknown;
    server.use(
      http.post("*/api/scans", async ({ request }) => {
        body = await request.json();
        return HttpResponse.json({ id: 43 }, { status: 201 });
      }),
    );
    renderWithClient(<ScanForm />);
    await screen.findByLabelText("Max pages");
    await user.type(screen.getByLabelText("Target"), "https://example.com");
    await user.selectOptions(screen.getByLabelText("Scope"), "subdomains");
    await user.clear(screen.getByLabelText("Max pages"));
    await user.type(screen.getByLabelText("Max pages"), "7");
    await user.clear(screen.getByLabelText("Delay between requests (ms)"));
    await user.type(screen.getByLabelText("Delay between requests (ms)"), "900");
    await user.click(screen.getByRole("checkbox", { name: "Follow robots.txt" }));
    await user.click(screen.getByRole("button", { name: /disabled checks/i }));
    await user.click(await screen.findByRole("checkbox", { name: /tls\.version/ }));
    await user.click(screen.getByRole("button", { name: "Start scan" }));

    await waitFor(() => expect(router.push).toHaveBeenCalledWith("/scans/43"));
    expect(body).toEqual({
      target: "https://example.com",
      mode: "passive",
      scope: "subdomains",
      max_pages: 7,
      delay_ms: 900,
      follow_robots: false,
      disabled_checks: ["tls.version"],
    });
  });

  it("sends the attestation with an active scan", async () => {
    const user = userEvent.setup();
    let body: unknown;
    server.use(
      http.post("*/api/scans", async ({ request }) => {
        body = await request.json();
        return HttpResponse.json({ id: 44 }, { status: 201 });
      }),
    );
    renderWithClient(<ScanForm />);
    await screen.findByLabelText("Max pages");
    await user.type(screen.getByLabelText("Target"), "https://example.com");
    await user.selectOptions(screen.getByLabelText("Mode"), "active");
    await user.type(screen.getByLabelText("Authorized by"), "ticket SEC-12");
    await user.click(screen.getByRole("button", { name: "Start scan" }));

    await waitFor(() => expect(router.push).toHaveBeenCalledWith("/scans/44"));
    expect(body).toMatchObject({ mode: "active", authorized_by: "ticket SEC-12" });
  });

  it("starts from the server's defaults, active mode and subdomain scope included", async () => {
    server.use(
      http.get("*/api/config/defaults", () =>
        HttpResponse.json({
          ...defaults,
          mode: "active",
          scope: "subdomains",
          follow_robots: false,
          fail_on: "high",
        }),
      ),
    );
    renderWithClient(<ScanForm />);
    await waitFor(() => expect(screen.getByLabelText("Mode")).toHaveValue("active"));
    expect(screen.getByLabelText("Scope")).toHaveValue("subdomains");
    expect(screen.getByRole("checkbox", { name: "Follow robots.txt" })).not.toBeChecked();
    expect(screen.getByLabelText("Authorized by")).toBeInTheDocument();
    expect(screen.getByText("high")).toBeInTheDocument();
  });

  it("shows a generic error when the server refuses without naming a field", async () => {
    const user = userEvent.setup();
    server.use(
      http.post("*/api/scans", () => HttpResponse.json({ detail: "queue full" }, { status: 503 })),
    );
    renderWithClient(<ScanForm />);
    await screen.findByLabelText("Max pages");
    await user.type(screen.getByLabelText("Target"), "https://example.com");
    await user.click(screen.getByRole("button", { name: "Start scan" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Could not start the scan.");
  });

  it("shows no generic error when the server's 422 names the field", async () => {
    // the positive control is the test above: same flow, the alert appears
    const user = userEvent.setup();
    server.use(
      http.post("*/api/scans", () =>
        HttpResponse.json(
          { detail: [{ loc: ["body", "target"], msg: "unsupported scheme", type: "value_error" }] },
          { status: 422 },
        ),
      ),
    );
    renderWithClient(<ScanForm />);
    await screen.findByLabelText("Max pages");
    await user.type(screen.getByLabelText("Target"), "https://example.com");
    await user.click(screen.getByRole("button", { name: "Start scan" }));
    await screen.findByText("unsupported scheme");
    expect(screen.queryByText(/could not start the scan/i)).not.toBeInTheDocument();
  });
});
