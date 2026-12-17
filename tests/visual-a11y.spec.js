import { test, expect } from "@playwright/test";
import { AxeBuilder } from "@axe-core/playwright";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";

const root = new URL("../", import.meta.url);
const mime = { html: "text/html", js: "text/javascript", css: "text/css", json: "application/json", svg: "image/svg+xml" };

async function startServer() {
  const server = createServer(async (req, res) => {
    const pathname = new URL(req.url, "http://localhost").pathname;
    if (pathname === "/api/findings") { res.writeHead(200, { "Content-Type": "application/json" }); res.end(JSON.stringify({ findings: [], storage_configured: false })); return; }
    if (pathname === "/api/source-status") { res.writeHead(200, { "Content-Type": "application/json" }); res.end(JSON.stringify({ schedule: { runner: "github-actions" }, intel_sources: [], intel_schedule: { runner: "github-actions" } })); return; }
    if (pathname === "/data/latest.json") { res.writeHead(404).end(); return; }
    const name = (pathname.slice(1) || "index.html");
    try { res.writeHead(200, { "Content-Type": mime[name.split(".").pop()] || "text/plain" }).end(await readFile(new URL(name, root))); }
    catch { res.writeHead(404).end(); }
  });
  await new Promise(r => server.listen(0, "127.0.0.1", r));
  return { server, url: `http://127.0.0.1:${server.address().port}` };
}

test("dashboard has no serious/critical a11y violations", async ({ page }) => {
  const { server, url } = await startServer();
  try {
    await page.goto(url, { waitUntil: "networkidle" });
    await page.waitForTimeout(500);
    // Accessibility (WCAG 2.1 AA target); fail on serious/critical.
    const { violations } = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
    const blocking = violations.filter(v => v.impact === "serious" || v.impact === "critical");
    expect(blocking, JSON.stringify(blocking, null, 2)).toEqual([]);
    // Visual regression snapshot (fixture serves a stable empty feed).
    await expect(page).toHaveScreenshot("dashboard.png", { fullPage: true, maxDiffPixelRatio: 0.02 });
  } finally { await new Promise(r => server.close(r)); }
});
