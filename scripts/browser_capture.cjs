const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const path = require("node:path");
const { chromium } = require(process.env.SDT_PLAYWRIGHT_MODULE || "playwright");

async function capture() {
  const origin = new URL(process.env.SDT_CAPTURE_ORIGIN);
  assert.equal(origin.hostname, "127.0.0.1");
  const output = process.env.SDT_CAPTURE_DIRECTORY;
  const browser = await chromium.launch({ executablePath: process.env.SDT_CHROME, headless: true });
  const errors = [];
  const checks = [];
  function recorded(check, status, detail) {
    checks.push({ check, status, detail });
  }
  async function newPage(viewport) {
    const context = await browser.newContext({ viewport });
    await context.route("**/*", (route) => {
      if (new URL(route.request().url()).origin === origin.origin) {
        return route.continue();
      }
      return route.abort();
    });
    const page = await context.newPage();
    page.on("pageerror", (error) => errors.push(error.message));
    return page;
  }
  async function login(page, username, password) {
    const response = await page.goto(new URL("/login", origin).href);
    assert.equal(response.status(), 200);
    const css = await page.locator("body").evaluate((body) => getComputedStyle(body).backgroundColor);
    assert.equal(css, "rgb(7, 17, 31)");
    if (username === "demo-admin") await page.screenshot({ path: path.join(output, "v5-login.png") });
    await page.getByLabel("Username").fill(username);
    await page.getByLabel("Password").fill(password);
    const result = page.waitForResponse((item) =>
      new URL(item.url()).pathname === "/login" && item.request().method() === "POST");
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    assert.equal((await result).status(), 303);
    await page.getByRole("heading", { name: "Workspace overview" }).waitFor();
  }

  try {
    const desktop = await newPage({ width: 1200, height: 920 });
    await login(desktop, "demo-admin", process.env.SDT_CAPTURE_ADMIN);
    const run = JSON.parse(await fs.readFile(path.join(output, "retest.json"), "utf8"));
    const metric = desktop.getByRole("link", { name: /Documented control checks/ }).locator("strong");
    assert.equal(await metric.innerText(), String(run.checks.length));
    await desktop.screenshot({ path: path.join(output, "v5-dashboard.png") });
    recorded("Desktop sign-in and dashboard", "Verified", "Authenticated Chrome loaded CSS and the packaged control summary.");

    await desktop.getByRole("link", { name: "Evidence graph", exact: true }).click();
    assert.equal(await desktop.locator(".graph li").count(), 14);
    assert.equal(await desktop.getByRole("link", { name: "Download EV-27 for Verdict" }).count(), 1);
    const download = desktop.waitForEvent("download");
    await desktop.getByRole("link", { name: "Download EV-27 for Verdict" }).click();
    assert.equal((await download).suggestedFilename(), "independent-review.json");
    await desktop.evaluate(() => window.scrollTo(0, 0));
    await desktop.screenshot({ path: path.join(output, "v5-evidence-graph.png") });
    recorded("Evidence graph and vault", "Verified", "Fourteen stages rendered. Verified verdict download name.");
    for (const finding of ["FND-02", "FND-03"]) {
      await desktop.getByRole("link", { name: finding, exact: true }).click();
      assert.equal(await desktop.locator(".graph li").count(), 14);
      assert.equal(await desktop.locator(".graph .warn").count(), finding === "FND-03" ? 3 : 0);
    }
    recorded("Finding navigation", "Verified", "Three paths. No Host event, rule or incident link.");
    await desktop.getByRole("link", { name: "Comparison", exact: true }).click();
    assert.equal(await desktop.locator("table").first().locator("tbody tr").count(), 3);
    await desktop.screenshot({ path: path.join(output, "v5-comparison.png") });
    await desktop.getByRole("link", { name: /Detection coverage/ }).click();
    assert.equal(await desktop.locator("#coverage tbody tr").count(), 3);
    await desktop.locator("#coverage").evaluate(el => el.scrollIntoView());
    await desktop.screenshot({ path: path.join(output, "v5-coverage.png") });
    recorded("Lab comparison", "Verified", "Three findings and three rule rows visible.");

    await desktop.getByRole("link", { name: "Security activity", exact: true }).click();
    await desktop.getByRole("heading", { name: "Incident timeline" }).waitFor();
    await desktop.getByText("Request integrity enforced", { exact: true }).waitFor();
    await desktop.getByText("Reviewed", { exact: true }).first().waitFor();
    await desktop.screenshot({ path: path.join(output, "v5-activity.png") });
    recorded("Activity timeline", "Verified", "Local incident timeline showed a reviewed request-integrity event.");

    const mobile = await newPage({ width: 390, height: 844 });
    await login(mobile, "demo-analyst", process.env.SDT_CAPTURE_ANALYST);
    await mobile.getByRole("link", { name: "Records", exact: true }).click();
    await mobile.getByRole("heading", { name: "Records", exact: true }).waitFor();
    assert.equal(await mobile.getByRole("link", { name: "Accounts", exact: true }).count(), 0);
    assert.equal(await mobile.getByText("Service access review", { exact: true }).count(), 0);
    const fits = await mobile.locator("body").evaluate((body) => body.scrollWidth <= window.innerWidth);
    assert.equal(fits, true);
    await mobile.screenshot({ path: path.join(output, "v5-mobile-records.png") });
    recorded("Mobile analyst records", "Verified", "At 390 pixels the page stayed within the viewport and showed only permitted records.");
    await mobile.getByRole("link", { name: "Comparison", exact: true }).click();
    await mobile.getByRole("heading", { name: "Lab comparison" }).waitFor();
    assert.ok(await mobile.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    recorded("Mobile comparison", "Verified", "No document overflow at 390px.");
    assert.deepEqual(errors, []);
    await fs.writeFile(path.join(output, "v5-browser-checks.json"), JSON.stringify({
      timestamp: new Date().toISOString(), browser: browser.version(), checks,
    }, null, 2) + "\n");
  } finally {
    await browser.close();
  }
}

capture().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
