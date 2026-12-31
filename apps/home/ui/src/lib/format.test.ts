import { describe, expect, it } from "vitest";
import {
  capabilityClass, capabilityStateLabel, classificationClass, classificationLabel, cx, destinationLabel, directionClass,
  directionLabel, formatBytes, relativeTime, scoreColor, scoreClass, severityClass, shortHash, signatureClass, signatureLabel, titleCase,
} from "./format";

describe("classification helpers", () => {
  it("maps every classification to a plain label and tone", () => {
    expect(classificationLabel("NORMAL")).toBe("Normal");
    expect(classificationLabel("SUSPICIOUS")).toBe("Suspicious");
    expect(classificationLabel("MALICIOUS")).toBe("Malicious");
    expect(classificationLabel("UNKNOWN")).toBe("Unknown");
    expect(classificationLabel("anything-else")).toBe("Unknown");
    expect(classificationClass("MALICIOUS")).toBe("badge-red");
    expect(classificationClass("SUSPICIOUS")).toBe("badge-amber");
    expect(classificationClass("NORMAL")).toBe("badge-green");
    expect(classificationClass("UNKNOWN")).toBe("badge-grey");
  });

  it("separates severity tones from classification tones", () => {
    expect(severityClass("critical")).toBe("badge-red");
    expect(severityClass("high")).toBe("badge-red");
    expect(severityClass("medium")).toBe("badge-amber");
    expect(severityClass("low")).toBe("badge-blue");
    expect(severityClass("info")).toBe("badge-grey");
  });

  it("shows confidence and risk as distinct numbers, never merged", () => {
    expect(scoreColor(100)).toBe("var(--accent)");
    expect(scoreColor(70)).toBe("#7ed6a7");
    expect(scoreColor(50)).toBe("var(--amber)");
    expect(scoreColor(10)).toBe("var(--red)");
    expect(scoreClass(90)).toBe("badge-green");
    expect(scoreClass(75)).toBe("badge-blue");
    expect(scoreClass(60)).toBe("badge-amber");
    expect(scoreClass(20)).toBe("badge-red");
  });
});

describe("signature and capability wording", () => {
  it("never calls an unknown signature valid", () => {
    expect(signatureLabel("valid")).toBe("Valid signature");
    expect(signatureLabel("unsigned")).toBe("Unsigned");
    expect(signatureLabel("invalid")).toBe("Invalid signature");
    expect(signatureLabel("untrusted")).toBe("Untrusted signer");
    expect(signatureLabel("unknown")).toBe("Not checked");
    expect(signatureClass("unknown")).toBe("badge-grey");
    expect(signatureClass("unsigned")).toBe("badge-amber");
    expect(signatureClass("invalid")).toBe("badge-red");
  });

  it("labels partial or missing capabilities without showing green", () => {
    expect(capabilityStateLabel("active")).toBe("Active");
    expect(capabilityStateLabel("partial")).toBe("Partially supported");
    expect(capabilityStateLabel("permission_required")).toBe("Permission required");
    expect(capabilityStateLabel("unavailable")).toBe("Unavailable");
    expect(capabilityClass("active")).toBe("badge-green");
    expect(capabilityClass("partial")).toBe("badge-amber");
    expect(capabilityClass("permission_required")).toBe("badge-amber");
    expect(capabilityClass("unavailable")).toBe("badge-grey");
  });
});

describe("formatting", () => {
  it("formats byte counts and handles missing counters honestly", () => {
    expect(formatBytes(null)).toBe("Not available");
    expect(formatBytes(undefined)).toBe("Not available");
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(2048)).toBe("2.0 KB");
    expect(formatBytes(5 * 1024 * 1024)).toBe("5.0 MB");
  });

  it("shortens hashes with an ellipsis only when cut", () => {
    expect(shortHash(null)).toBe("—");
    expect(shortHash("abcdef", 16)).toBe("abcdef");
    expect(shortHash("0123456789abcdef0123", 10)).toBe("0123456789…");
  });

  it("formats relative times for recent and old timestamps", () => {
    const now = Date.now();
    expect(relativeTime(now)).toBe("just now");
    expect(relativeTime(now - 5_000)).toBe("just now");
    expect(relativeTime(now - 30_000)).toBe("30s ago");
    expect(relativeTime(now - 5 * 60_000)).toBe("5m ago");
    expect(relativeTime(now - 3 * 3_600_000)).toBe("3h ago");
    expect(relativeTime(now - 2 * 86_400_000)).toBe("2d ago");
    expect(relativeTime(null)).toBe("never");
  });

  it("never invents a destination hostname from a missing address", () => {
    expect(destinationLabel("1.1.1.1", null, 443)).toBe("1.1.1.1:443");
    expect(destinationLabel("1.1.1.1", "example.com", 443)).toBe("example.com:443");
    expect(destinationLabel(null, null, null)).toBe("Unknown destination");
  });

  it("labels directions and titles", () => {
    expect(directionLabel("outbound")).toBe("Outgoing");
    expect(directionLabel("inbound")).toBe("Incoming");
    expect(directionLabel("listening")).toBe("Listening");
    expect(directionClass("outbound")).toBe("badge-blue");
    expect(titleCase("needs_investigation")).toBe("Needs Investigation");
    expect(cx("a", false, null, "b")).toBe("a b");
  });
});
