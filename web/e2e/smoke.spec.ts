/**
 * One real-browser flow through the dashboard: first-run setup, login, a scan of the fixture, the
 * report, a password change and logout. Nothing is mocked: the built dashboard, the real API
 * on a throwaway SQLite file, and the bundled fixture app (spec 001) as the target, on loopback
 * (`playwright.config.ts` starts them). Any Content-Security-Policy violation fails the test.
 */
import { readFileSync } from "node:fs";

import { expect, test } from "@playwright/test";

import { TARGETS } from "../playwright.config";

const USERNAME = "e2e-admin";
const PASSWORD = "e2e-password-1";
const NEW_PASSWORD = "e2e-password-2";

test("setup → login → scan → report → password → logout", async ({ page }) => {
  // The Content-Security-Policy is enforced (spec 022): any page of the flow that breaks it fails
  // the test. Only violations and uncaught errors count; a plain network line (the 401 after the
  // logout) is not one, and Lighthouse's console-error assertion covers the pages it audits.
  const problems: string[] = [];
  page.on("console", (message) => {
    if (/content security policy/i.test(message.text())) problems.push(message.text());
  });
  page.on("pageerror", (error) => problems.push(`uncaught: ${error.message}`));

  // First run: the app sends us to /setup.
  await page.goto("/");
  await expect(page).toHaveURL(/\/setup$/);
  await page.getByLabel("Username").fill(USERNAME);
  await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await page.getByLabel("Confirm password").fill(PASSWORD);
  await page.getByRole("button", { name: "Create account" }).click();

  // Then to /login with a success notice.
  await expect(page).toHaveURL(/\/login/);
  await page.getByLabel("Username").fill(USERNAME);
  await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();

  await expect(page).toHaveURL(/\/scans$/);

  // New passive scan of the local fixture app.
  await page.getByRole("link", { name: "New scan" }).first().click();
  await expect(page).toHaveURL(/\/scans\/new$/);
  await page.getByLabel("Target").fill(TARGETS.fixture);
  await page.getByRole("button", { name: "Start scan" }).click();

  // Land on the detail view and wait for it to finish.
  await expect(page).toHaveURL(/\/scans\/\d+$/);
  await expect(page.getByText("Completed")).toBeVisible({ timeout: 60_000 });

  // Findings are listed.
  await expect(page.getByRole("heading", { name: "Findings" })).toBeVisible();
  await expect(page.getByRole("table").first()).toBeVisible();

  // Every finding open, an open detail fits the visible part of the table (issue #416): a long
  // evidence line used to widen the whole table, so the detail ran off the screen. On a phone the
  // table itself still scrolls sideways; the detail stays inside the visible part.
  await page.evaluate(() => {
    for (const button of document.querySelectorAll<HTMLButtonElement>(
      'button[aria-expanded="false"][aria-label^="Expand finding:"]',
    )) {
      button.click();
    }
  });
  await expect(page.getByRole("button", { name: /^Expand finding:/ })).toHaveCount(0);
  for (const [width, tableScrolls] of [
    [1280, false],
    [390, true],
  ] as const) {
    await page.setViewportSize({ width, height: 720 });
    const layout = await page.getByRole("region", { name: "Findings" }).evaluate((region) => {
      const right = region.getBoundingClientRect().right;
      const details = [...region.querySelectorAll("tr[id^=finding-detail] td > div")];
      const pres = [...region.querySelectorAll("tr[id^=finding-detail] pre")];
      return {
        details: details.length,
        pastTheEdge: details.filter((el) => el.getBoundingClientRect().right > right + 1).length,
        preScrolls: pres.filter((el) => el.scrollWidth > el.clientWidth + 1).length,
        tableScrolls: region.scrollWidth > region.clientWidth + 1,
      };
    });
    expect(layout.details).toBeGreaterThan(0);
    expect(layout.pastTheEdge).toBe(0);
    expect(layout.preScrolls).toBe(0);
    expect(layout.tableScrolls).toBe(tableScrolls);
  }
  await page.setViewportSize({ width: 1280, height: 720 });

  // The dependency fingerprint pass detected the vulnerable jQuery the fixture ships (spec 004).
  await expect(page.getByRole("heading", { name: "Detected technologies" })).toBeVisible();
  await expect(page.getByRole("button", { name: /^Vulnerable · \d+ advisor/ })).toBeVisible();

  // Download the JSON report and confirm it parses.
  await page.getByRole("button", { name: "Report", exact: true }).click();
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    page.getByRole("menuitem", { name: "JSON" }).click(),
  ]);
  expect(download.suggestedFilename()).toMatch(/^webvigil-\d+\.json$/);
  const path = await download.path();
  const parsed = JSON.parse(readFileSync(path, "utf-8"));
  expect(parsed).toHaveProperty("findings");

  // The inline preview (spec 022 RF-05): a sandboxed `blob:` frame that inherits the page's policy,
  // so it renders only because of `frame-src blob:` and the policy's inline styles.
  await page.getByRole("button", { name: "Preview report" }).click();
  await expect(page.locator('iframe[title="HTML report preview"]')).toHaveAttribute("sandbox", "");
  const preview = page.frameLocator('iframe[title="HTML report preview"]');
  await expect(preview.getByRole("heading", { level: 1 })).toBeVisible();
  // The report sets `body { font: 15px ... }`; an unstyled frame would show the browser's 16px.
  expect(await preview.locator("body").evaluate((el) => getComputedStyle(el).fontSize)).toBe(
    "15px",
  );
  await page.keyboard.press("Escape");
  await expect(page.locator('iframe[title="HTML report preview"]')).toHaveCount(0);

  // The HTML report opened inline in its own tab (issue #163): it arrives with the sandbox policy
  // and nosniff, and still renders, because its inline <style> is the one thing the policy allows.
  const scanId = new URL(page.url()).pathname.split("/").pop();
  const reportTab = await page.context().newPage();
  const violations: string[] = [];
  reportTab.on("console", (message) => {
    if (/content security policy/i.test(message.text())) violations.push(message.text());
  });
  const reportResponse = await reportTab.goto(
    `/api/scans/${scanId}/report?format=html&download=false`,
  );
  expect(reportResponse?.headers()["x-content-type-options"]).toBe("nosniff");
  expect(reportResponse?.headers()["content-security-policy"]).toBe(
    "sandbox; default-src 'none'; style-src 'unsafe-inline'",
  );
  await expect(reportTab.getByRole("heading", { level: 1 })).toBeVisible();
  // The report sets `body { font: 15px ... }`; the browser default would be 16px.
  expect(await reportTab.evaluate(() => getComputedStyle(document.body).fontSize)).toBe("15px");
  expect(violations).toEqual([]);
  await reportTab.close();

  // Change the password.
  await page.goto("/settings");
  await page.getByLabel("Current password").fill(PASSWORD);
  await page.getByLabel("New password", { exact: true }).fill(NEW_PASSWORD);
  await page.getByLabel("Confirm new password").fill(NEW_PASSWORD);
  await page.getByRole("button", { name: "Change password" }).click();
  await expect(page.getByText("Password changed.")).toBeVisible();

  // Log out.
  await page
    .getByRole("button", { name: /log out/i })
    .first()
    .click();
  await expect(page).toHaveURL(/\/login$/);
  // The dashboard goes to /login whether or not the API ended the session: only a page that
  // needs one tells them apart.
  await page.goto("/scans");
  await expect(page).toHaveURL(/\/login\?next=%2Fscans$/);

  expect(problems).toEqual([]);
});
