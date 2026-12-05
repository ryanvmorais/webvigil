/**
 * The scan-list status filter and its URL parameter. `next/navigation` is a hoisted stand-in that
 * records each `replace`; the Radix-based `FieldSelect` is swapped for a native `<select>`, which
 * jsdom can drive with one change event.
 */
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ComponentProps } from "react";
import { describe, expect, it, vi } from "vitest";

import type { FieldSelect } from "@/components/field-select";
import { StatusFilter } from "@/components/status-filter";

const { router, searchParams } = vi.hoisted(() => ({
  router: {
    replace: vi.fn(),
    push: vi.fn(),
    prefetch: vi.fn(),
    refresh: vi.fn(),
    back: vi.fn(),
    forward: vi.fn(),
  },
  searchParams: new URLSearchParams(),
}));
vi.mock("next/navigation", () => ({
  useRouter: () => router,
  usePathname: () => "/scans",
  useSearchParams: () => searchParams,
}));
vi.mock("@/components/field-select", () => ({
  FieldSelect: ({ label, value, onValueChange, options }: ComponentProps<typeof FieldSelect>) => (
    <select aria-label={label} value={value} onChange={(e) => onValueChange(e.target.value)}>
      {options.map((o: { value: string; label: string }) => (
        <option key={o.value} value={o.value}>
          {o.label}
        </option>
      ))}
    </select>
  ),
}));

describe("StatusFilter", () => {
  it("shows the status from the URL, and every status in words", () => {
    searchParams.set("status", "failed");
    render(<StatusFilter />);
    const select = screen.getByRole("combobox", { name: "Filter by status" });
    expect(select).toHaveValue("failed");
    expect([...select.querySelectorAll("option")].map((o) => o.textContent)).toEqual([
      "All statuses",
      "Queued",
      "Running",
      "Completed",
      "Failed",
      "Cancelled",
      "Interrupted",
    ]);
    searchParams.delete("status");
  });

  it("writes the chosen status into the URL and clears it for 'all'", async () => {
    const user = userEvent.setup();
    const { unmount } = render(<StatusFilter />);
    await user.selectOptions(screen.getByRole("combobox", { name: "Filter by status" }), "running");
    expect(router.replace).toHaveBeenCalledWith("/scans?status=running");
    unmount();

    searchParams.set("status", "running");
    router.replace.mockClear();
    render(<StatusFilter />);
    await user.selectOptions(screen.getByRole("combobox", { name: "Filter by status" }), "all");
    expect(router.replace).toHaveBeenCalledWith("/scans");
    searchParams.delete("status");
  });
});
