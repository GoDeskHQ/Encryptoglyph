const { defineConfig } = require("@playwright/test");
const fs = require("fs");
const os = require("os");
const path = require("path");

// EG-15: a real /v2 key store for the operator console (SQLite + local KEK, test only).
// Set once in the main process; workers inherit it.
process.env.EG_E2E_DIR ??= fs.mkdtempSync(path.join(os.tmpdir(), "eg-e2e-"));
const e2eDir = process.env.EG_E2E_DIR;
// Host-mode CI passes a free port; never reuse a server in CI (it may be a stale one).
const port = process.env.EG_E2E_PORT || "8765";

module.exports = defineConfig({
  testDir: "./tests",
  timeout: 30000,
  fullyParallel: false,
  workers: 1,
  use: {
    baseURL: `http://127.0.0.1:${port}`,
    trace: "off",
  },
  webServer: {
    command: `python3 -m uvicorn main:app --host 127.0.0.1 --port ${port}`,
    cwd: "../api",
    url: `http://127.0.0.1:${port}/healthz`,
    reuseExistingServer: !process.env.CI,
    env: {
      BUILD_SHA: "0123456789abcdef",
      EG_DEMO_SESSIONS: "1",
      EG_DATABASE_URL: `sqlite:///${path.join(e2eDir, "eg.db")}`,
      EG_KEK_PROVIDER: "local",
      EG_ALLOW_LOCAL_KEK: "1",
      EG_LOCAL_KEK_FILE: path.join(e2eDir, "kek"),
      EG_OPERATOR_EMAILS: "ops@example.test,second@example.test",
      EG_MAIL_OUTBOX_DIR: path.join(e2eDir, "outbox"),
    },
  },
});
