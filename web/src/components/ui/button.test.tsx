/** The local edits of the vendored shadcn button that a later `shadcn add --overwrite` would undo. */
import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { Button } from "@/components/ui/button";

describe("Button", () => {
  it("keeps the small size at the dashboard's 14 px text and its 32 px height", () => {
    render(<Button size="sm">Report</Button>);
    const button = screen.getByRole("button", { name: "Report" });
    expect(button).toHaveClass("text-sm", "h-8");
    expect(button).not.toHaveClass("text-xs");
  });
});
