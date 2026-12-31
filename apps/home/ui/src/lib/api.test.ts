import { beforeEach, describe, expect, it, vi } from "vitest";

const invokeMock = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({ invoke: (...args: unknown[]) => invokeMock(...args) }));

const { bootstrap, call, errorText } = await import("./api");

const bootstrapInfo = {
  token: "launch-token-123",
  version: "0.1.0",
  os: "windows",
  dataDir: "C:/data",
  dbPath: "C:/data/guardpilot.db",
  reportsDir: "C:/data/reports",
  quarantineDir: "C:/data/quarantine",
  capabilities: [],
  recoveryNotice: null,
  publicKeyFingerprint: "not configured",
  rulesetVersion: "2026.12.1",
  rulesetHash: "abc",
};

describe("IPC client", () => {
  beforeEach(() => {
    invokeMock.mockReset();
  });

  it("refuses privileged commands before bootstrap provides a session token", async () => {
    // This test runs first in this file's fresh module instance only if bootstrap has not run;
    // other tests call bootstrap first, so reset modules for an isolated check.
    vi.resetModules();
    invokeMock.mockReset();
    const fresh: typeof import("./api") = await import("./api");
    await expect(fresh.call("get_dashboard")).rejects.toThrow(/has not finished starting/i);
    expect(invokeMock).not.toHaveBeenCalled();
  });

  it("bootstrap takes no arguments and stores the launch token", async () => {
    invokeMock.mockResolvedValueOnce(bootstrapInfo);
    const info = await bootstrap();
    expect(invokeMock).toHaveBeenCalledWith("bootstrap");
    expect(invokeMock.mock.calls[0]).toHaveLength(1);
    expect(info.token).toBe("launch-token-123");
  });

  it("adds the session token to every privileged command", async () => {
    invokeMock.mockResolvedValueOnce(bootstrapInfo);
    await bootstrap();
    invokeMock.mockResolvedValueOnce({ ok: true });
    await call("get_dashboard");
    expect(invokeMock).toHaveBeenLastCalledWith("get_dashboard", { session: "launch-token-123" });
  });

  it("converts command argument names to camelCase but keeps the opaque action params payload exact", async () => {
    invokeMock.mockResolvedValueOnce({});
    await call("execute_action", {
      action_type: "block_destination",
      params: { ip: "203.0.113.5", some_key: { inner_value: 1 } },
      confirmation: "BLOCK",
    });
    expect(invokeMock).toHaveBeenLastCalledWith("execute_action", {
      session: "launch-token-123",
      actionType: "block_destination",
      params: { ip: "203.0.113.5", some_key: { inner_value: 1 } },
      confirmation: "BLOCK",
    });
  });

  it("converts nested settings fields to camelCase, which Rust SettingsData expects", async () => {
    invokeMock.mockResolvedValueOnce({});
    await call("update_settings", {
      settings: { ui_mode: "advanced", theme: "dark", monitoring_profile: "balanced", retention_days: 30, notify_desktop: false, intel_public_key: "", intel_public_key_fingerprint: "x" },
    });
    expect(invokeMock).toHaveBeenLastCalledWith("update_settings", {
      session: "launch-token-123",
      settings: { uiMode: "advanced", theme: "dark", monitoringProfile: "balanced", retentionDays: 30, notifyDesktop: false, intelPublicKey: "", intelPublicKeyFingerprint: "x" },
    });
  });

  it("keeps nested params exactly as given, including raw feed JSON strings", async () => {
    const raw = "{\"format\":\"guardpilot-feed-v1\",\"payload\":{\"items\":[]}}";
    invokeMock.mockResolvedValueOnce({});
    await call("import_feed", { kind: "threat-intel", raw_json: raw });
    expect(invokeMock).toHaveBeenLastCalledWith("import_feed", { session: "launch-token-123", kind: "threat-intel", rawJson: raw });
  });

  it("surfaces backend errors as readable messages", async () => {
    invokeMock.mockRejectedValueOnce("Type CLEAR HISTORY exactly to confirm. Nothing was deleted.");
    await expect(call("clear_history", { confirmation: "x" })).rejects.toThrow("Type CLEAR HISTORY exactly to confirm. Nothing was deleted.");
  });

  it("extracts text from errors, strings and unknown objects", () => {
    expect(errorText(new Error("boom"))).toBe("boom");
    expect(errorText("plain")).toBe("plain");
    expect(errorText({ reason: "no" })).toBe("{\"reason\":\"no\"}");
  });
});
