/**
 * The app shell's navigation: the links, the logo, the logout control, and the active route
 * marked with `aria-current` in both the desktop and the mobile menu. `usePathname` is a
 * hoisted stand-in each test sets.
 */
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import { AppShell } from "@/components/app-shell";
import { makeTestClient, withClient } from "@/test/render";

const { pathname } = vi.hoisted(() => ({ pathname: { value: "/scans" } }));
vi.mock("next/navigation", () => ({
  useRouter: () => ({ replace: vi.fn(), push: vi.fn(), prefetch: vi.fn(), refresh: vi.fn() }),
  usePathname: () => pathname.value,
}));

function renderShell() {
  return render(
    <AppShell>
      <p>page body</p>
    </AppShell>,
    { wrapper: withClient(makeTestClient()) },
  );
}

describe("AppShell", () => {
  it("renders the primary nav, a logout control, and a mobile menu trigger", () => {
    pathname.value = "/scans";
    renderShell();

    expect(screen.getByRole("navigation", { name: "Primary" })).toBeInTheDocument();
    for (const label of ["Scans", "Checks", "Settings"]) {
      expect(screen.getAllByRole("link", { name: label }).length).toBeGreaterThan(0);
    }
    expect(screen.getByRole("button", { name: "Open menu" })).toBeInTheDocument();
    expect(screen.getAllByRole("button", { name: /log out/i }).length).toBeGreaterThan(0);
    expect(screen.getByRole("main")).toHaveTextContent("page body");
  });

  it("shows the logo before the name, hidden from screen readers", () => {
    pathname.value = "/scans";
    renderShell();

    const brand = screen.getByRole("link", { name: "WebVigil" });
    expect(brand.querySelector("svg")).toHaveAttribute("aria-hidden", "true");
    expect(brand.firstElementChild?.tagName.toLowerCase()).toBe("svg");
  });

  it("keeps the section marked on a page inside it", () => {
    pathname.value = "/scans/12";
    renderShell();
    expect(screen.getByRole("link", { current: "page" })).toHaveTextContent("Scans");
  });

  it("marks the active route with aria-current", () => {
    pathname.value = "/checks";
    renderShell();
    expect(screen.getByRole("link", { current: "page" })).toHaveTextContent("Checks");
  });

  it("marks the active route in the mobile menu too, and only that one", async () => {
    pathname.value = "/settings";
    const user = userEvent.setup();
    renderShell();
    await user.click(screen.getByRole("button", { name: "Open menu" }));

    const menu = screen.getByRole("menu");
    const current = within(menu).getAllByRole("menuitem", { current: "page" });
    expect(current.map((item) => item.textContent)).toEqual(["Settings"]);
    expect(within(menu).getByRole("menuitem", { name: "Scans" })).not.toHaveAttribute(
      "aria-current",
    );
  });
});
