/**
 * A wallet panel chunk that fails to load must not leave a permanent loading
 * placeholder or an unhandled rejection: the failed column is removed and the
 * failure is reported through `onPanelLoadError`.
 */

import { afterAll, describe, expect, mock, test } from "bun:test";
import { Window } from "happy-dom";
import * as React from "react";
import { createRoot } from "react-dom/client";

const window = new Window();
Object.assign(globalThis, {
  window,
  document: window.document,
  navigator: window.navigator,
  HTMLElement: window.HTMLElement,
  IS_REACT_ACT_ENVIRONMENT: true,
});

// The EVM panel module throws while evaluating, like a chunk that failed to
// load. The Solana panel loads normally.
mock.module("../components/WalletLogin.EVM.js", () => {
  throw new Error("evm panel chunk failed");
});
mock.module("../components/WalletLogin.Solana.js", () => ({
  default: ({ label }: { label: string }) => <div data-testid="solana-panel">{label}</div>,
}));

const { WalletLogin } = await import("../components/WalletLogin.js");

const unhandled: unknown[] = [];
const onUnhandled = (reason: unknown) => unhandled.push(reason);
process.on("unhandledRejection", onUnhandled);

afterAll(() => {
  process.off("unhandledRejection", onUnhandled);
  window.close();
});

describe("WalletLogin panel load failure", () => {
  test("removes the failed column, reports it, and keeps the other chain", async () => {
    const container = window.document.createElement("div");
    window.document.body.appendChild(container);
    const root = createRoot(container as unknown as HTMLElement);
    const onPanelLoadError = mock((_error: Error, _kind: "evm" | "solana") => {});

    await React.act(async () => {
      root.render(<WalletLogin chains="both" onPanelLoadError={onPanelLoadError} />);
    });
    for (let i = 0; i < 5; i += 1) {
      await React.act(async () => {
        await new Promise((resolve) => setTimeout(resolve, 0));
      });
    }

    expect(onPanelLoadError).toHaveBeenCalledTimes(1);
    expect(onPanelLoadError.mock.calls[0]?.[1]).toBe("evm");
    expect(container.querySelector('[data-testid="wallet-loading-evm"]')).toBeNull();
    expect(container.querySelector('[data-testid="solana-panel"]')).not.toBeNull();
    expect(unhandled).toEqual([]);

    await React.act(async () => root.unmount());
  });
});
