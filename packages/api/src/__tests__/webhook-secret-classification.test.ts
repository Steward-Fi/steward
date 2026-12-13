import { describe, expect, it } from "bun:test";
import {
  encryptWebhookSecret,
  WebhookSecretAuthenticationError,
  WebhookSecretFormatError,
} from "@stwd/webhooks";

process.env.STEWARD_MASTER_PASSWORD ??= "webhook-secret-classification-master-password";
const { sealedDeliverySecret, UnusableWebhookConfigError } = await import(
  "../services/webhook-dispatch"
);

// The outbox may skip a config only for a per-record condition. Anything else
// raised while checking the stored secret is a deployment or runtime fault.
describe("delivery secret classification", () => {
  const sealed = encryptWebhookSecret("classification-secret");

  it("keeps a usable sealed secret and seals a legacy plaintext one", () => {
    expect(sealedDeliverySecret(sealed)).toBe(sealed);
    expect(sealedDeliverySecret("legacy-plaintext")).toMatch(/^stwd_whsec_v1:/);
  });

  it("wraps only the typed format and authentication errors", () => {
    expect(() => sealedDeliverySecret("stwd_whsec_v1:not-json")).toThrow(
      UnusableWebhookConfigError,
    );
    for (const typed of [
      new WebhookSecretFormatError("injected"),
      new WebhookSecretAuthenticationError(),
    ]) {
      expect(() =>
        sealedDeliverySecret(sealed, () => {
          throw typed;
        }),
      ).toThrow(UnusableWebhookConfigError);
    }
  });

  it("propagates an injected non-format exception unchanged", () => {
    for (const fault of [
      new RangeError("Invalid scrypt params: memory limit exceeded"),
      new TypeError("crypto runtime unavailable"),
      new Error("key derivation failed"),
    ]) {
      let thrown: unknown;
      try {
        sealedDeliverySecret(sealed, () => {
          throw fault;
        });
      } catch (error) {
        thrown = error;
      }
      expect(thrown).toBe(fault);
      expect(thrown).not.toBeInstanceOf(UnusableWebhookConfigError);
    }
  });
});
