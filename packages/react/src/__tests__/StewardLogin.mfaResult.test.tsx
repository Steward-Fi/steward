/**
 * A first factor that returns a second-factor challenge ends that attempt
 * without a session. The form forwards the challenge to `onSuccess` and
 * clears its own loading state, so it is usable again if the host abandons
 * the challenge (for example after it expires).
 */

import { afterAll, describe, expect, mock, test } from "bun:test";
import { Window } from "happy-dom";
import * as React from "react";
import { createRoot } from "react-dom/client";
import { Simulate } from "react-dom/test-utils";

const window = new Window();
Object.assign(globalThis, {
  window,
  document: window.document,
  navigator: window.navigator,
  HTMLElement: window.HTMLElement,
  HTMLInputElement: window.HTMLInputElement,
  HTMLButtonElement: window.HTMLButtonElement,
  Event: window.Event,
  MouseEvent: window.MouseEvent,
  IS_REACT_ACT_ENVIRONMENT: true,
});

const { StewardLogin } = await import("../components/StewardLogin.js");
const { StewardAuthContext } = await import("../provider.js");

const challenge = {
  ok: true,
  mfaRequired: true,
  mfa: { type: "totp", challengeId: "challenge-1", expiresAt: "2099-01-01" },
  user: { id: "u", email: "a@example.test" },
};
const signInWithPasskey = mock(async (_email: string) => challenge);

afterAll(() => window.close());

describe("StewardLogin second-factor result", () => {
  test("forwards the challenge and leaves the form usable", async () => {
    const container = window.document.createElement("div");
    window.document.body.replaceChildren(container as unknown as Node);
    const root = createRoot(container as unknown as HTMLElement);
    const onSuccess = mock((_result: unknown) => {});
    const ctx = {
      isAuthenticated: false,
      isLoading: false,
      session: null,
      providers: {},
      guestState: { isGuest: false, isExpired: false, expiryMessage: null },
      signInWithPasskey,
    };
    await React.act(async () => {
      root.render(
        <StewardAuthContext.Provider
          value={ctx as unknown as React.ContextType<typeof StewardAuthContext>}
        >
          <StewardLogin showGuest={false} onSuccess={onSuccess} />
        </StewardAuthContext.Provider>,
      );
    });
    const input = container.querySelector('input[aria-label="email"]') as unknown as {
      value: string;
    };
    await React.act(async () => {
      input.value = "a@example.test";
      Simulate.change(input as unknown as Element);
    });
    const passkey = () =>
      [...container.querySelectorAll("button")].find(
        (b) => b.textContent?.trim() === "passkey",
      ) as unknown as HTMLButtonElement;
    await React.act(async () => {
      passkey().dispatchEvent(new window.MouseEvent("click", { bubbles: true }) as never);
    });

    expect(onSuccess).toHaveBeenCalledWith(challenge);
    expect(passkey().disabled).toBe(false);
    expect(container.querySelector(".stwd-login__spinner")).toBeNull();

    await React.act(async () => root.unmount());
  });
});
