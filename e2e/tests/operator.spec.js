// EG-15: operator console against the persistent /v2 service, emailed-code sign-in only.
const { test, expect } = require("@playwright/test");
const fs = require("fs");
const path = require("path");

function latestCode() {
  const dir = path.join(process.env.EG_E2E_DIR, "outbox");
  const files = fs.readdirSync(dir).map((f) => path.join(dir, f)).sort((a, b) => fs.statSync(a).mtimeMs - fs.statSync(b).mtimeMs);
  const text = fs.readFileSync(files[files.length - 1], "utf8");
  return /code: (\d{6})/.exec(text)[1];
}

test("operator signs in with an emailed code, issues an app credential, sees keys and audit", async ({ page, request }) => {
  await page.goto("/");
  await page.getByRole("button", { name: "Operator", exact: true }).click();
  await expect(page.locator("#view-operator")).toContainText("Authenticator apps are never used");
  await expect(page.locator("#op-panels")).toBeHidden();
  await page.locator("#op-email").fill("ops@example.test");
  await page.getByRole("button", { name: "Email me a code" }).click();
  await expect(page.getByTestId("op-login-status")).toContainText("6-digit code");
  await page.locator("#op-code").fill("000000");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByTestId("op-login-status")).toContainText("invalid");
  await page.getByRole("button", { name: "Email me a code" }).click();
  await expect(page.getByTestId("op-login-status")).toContainText("6-digit code");
  await page.locator("#op-code").fill(latestCode());
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.locator("#op-panels")).toBeVisible();
  await expect(page.getByTestId("op-who")).toContainText("ops@example.test");

  await page.locator("#op-app").fill("e2eapp");
  await page.locator("#op-prefix").fill("e2eapp/");
  await page.getByRole("button", { name: "Issue credential" }).click();
  await expect(page.getByTestId("op-token")).toContainText("egs_");
  await expect(page.getByTestId("op-principals")).toContainText("e2eapp [e2eapp/] enabled");
  const token = /(egs_\S+)/.exec(await page.getByTestId("op-token").textContent())[1];

  // The app creates its own key; the operator sees it under its namespace and rotates it.
  const created = await request.post("/v2/keys", {
    headers: { authorization: `Bearer ${token}` },
    data: { key_id: "e2eapp/secrets", tenant: "e2eapp", purpose: "secrets", rotation_days: 90 },
  });
  expect(created.status()).toBe(201);
  await page.getByRole("button", { name: "Refresh" }).click();
  await expect(page.getByTestId("op-keys")).toContainText("e2eapp/secrets v1");
  await page.getByTestId("op-keys").getByRole("button", { name: "Rotate" }).first().click();
  await expect(page.getByTestId("op-keys-status")).toContainText("to v2");
  await expect(page.getByTestId("op-audit-head")).toContainText("Head #");
  await expect(page.getByTestId("op-audit")).toContainText("keys:rotate");

  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.locator("#op-login-form")).toBeVisible();
});
