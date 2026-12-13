import { afterAll, beforeEach, describe, expect, mock, test } from "bun:test";
import { Window } from "happy-dom";
import * as React from "react";
import { createRoot, type Root } from "react-dom/client";

const window = new Window({ url: "https://steward.test/login" });
Object.assign(globalThis, {
  window,
  document: window.document,
  navigator: window.navigator,
  HTMLElement: window.HTMLElement,
  IS_REACT_ACT_ENVIRONMENT: true,
});

type Providers = { siwe: boolean; siws: boolean } | null;
let providers: Providers;
const formMounts = mock(() => {});
const formProps: Array<Record<string, unknown>> = [];
let setFormEmail: (value: string) => void = () => {};

type Challenge = { type: string; challengeId: string; expiresAt: string };

// Fake SDK: every first-factor call returns a deferred promise the test
// settles. Like the real SDK, a successful exchange writes the session
// *before* resolving, so `sessions` records every session ever established.
type Deferred = {
  method: string;
  resolve: (value: unknown) => void;
  reject: (error: Error) => void;
};
const pending: Deferred[] = [];
const sessions: string[] = [];
const mfaCompletions: string[] = [];
function deferredCall(method: string) {
  return () =>
    new Promise<unknown>((resolve, reject) => {
      pending.push({
        method,
        resolve: (value) => {
          const token = (value as { token?: string } | null)?.token;
          if (token) sessions.push(token);
          resolve(value);
        },
        reject,
      });
    });
}
// MFA completion: accepts `acceptedCode`; `mfaFailure` forces an error.
let mfaFailure: Error | null = null;
function completeMfa(challengeId: unknown, code: unknown) {
  mfaCompletions.push(`${String(challengeId)}:${String(code)}`);
  if (mfaFailure) return Promise.reject(mfaFailure);
  if (code !== acceptedCode) return Promise.reject(new Error("Invalid code"));
  const token = `session-after-${String(challengeId)}`;
  sessions.push(token);
  return Promise.resolve({ token, user: { id: "user-1" } });
}
const AuthContext = React.createContext<Record<string, unknown> | null>(null);
function authValue(): Record<string, unknown> {
  return {
    providers,
    isLoading: false,
    signInWithPasskey: deferredCall("passkey"),
    signInWithSIWE: deferredCall("siwe"),
    signInWithSolana: deferredCall("siws"),
    completeTotpMfa: completeMfa,
    completeRecoveryCodeMfa: completeMfa,
    completeSmsMfa: completeMfa,
    completePasskeyMfa: () => completeMfa("passkey", acceptedCode),
  };
}
const routerPushes: string[] = [];
const challengeMounts: Challenge[] = [];
// Mirrors StewardMfaChallenge: a rejected code stays retryable; an accepted
// one completes the session and calls onSuccess.
let acceptedCode = "123456";

mock.module("@stwd/react", () => ({
  StewardAuthContext: AuthContext,
  StewardProvider: ({ children }: React.PropsWithChildren) => children,
  // Mirrors StewardMfaChallenge: completes through the auth context; errors
  // are shown and reported, and a rejected code stays retryable.
  StewardMfaChallenge: ({
    challenge,
    onSuccess,
    onError,
  }: {
    challenge: Challenge;
    onSuccess?: (result: unknown) => void;
    onError?: (error: Error) => void;
  }) => {
    const auth = React.useContext(AuthContext) as Record<
      string,
      (...args: unknown[]) => Promise<unknown>
    >;
    React.useEffect(() => {
      challengeMounts.push(challenge);
    }, [challenge]);
    const [message, setMessage] = React.useState<string | null>(null);
    return (
      <form data-testid="mfa-challenge" data-challenge-id={challenge.challengeId}>
        {["000000", "123456"].map((code) => (
          <button
            key={code}
            type="button"
            data-testid={`mfa-submit-${code}`}
            onClick={() => {
              auth.completeTotpMfa(challenge.challengeId, code).then(
                (result) => onSuccess?.(result),
                (error: Error) => {
                  setMessage(error.message);
                  onError?.(error);
                },
              );
            }}
          />
        ))}
        {message && <p data-testid="mfa-error">{message}</p>}
      </form>
    );
  },
  // The login page reads the auth context through useAuth; the wallet slot
  // reads discovery from it too.
  useAuth: () => React.useContext(AuthContext) ?? { providers },
  StewardLogin: (props: Record<string, unknown>) => {
    formProps.push(props);
    React.useEffect(formMounts, []);
    const auth = React.useContext(AuthContext) as Record<string, unknown> | null;
    const [email, setEmail] = React.useState("");
    const [error, setError] = React.useState<string | null>(null);
    // Typed input lives in React state, so a remount or reset would lose it.
    setFormEmail = setEmail;
    if (props.showWallets) {
      // The real form would render registered wallet panels here, outside
      // any wallet provider, and their hooks would throw.
      throw new Error("wallet panels rendered inside the login form");
    }
    const onSuccess = props.onSuccess as (result: unknown) => void;
    // Mirror the form's independent authenticated-state callback.
    const didFireSuccess = React.useRef(false);
    React.useEffect(() => {
      if (auth?.isAuthenticated && auth.session && onSuccess && !didFireSuccess.current) {
        didFireSuccess.current = true;
        onSuccess(auth.session);
      }
    }, [auth?.isAuthenticated, auth?.session, onSuccess]);
    if (auth?.isAuthenticated) return null;
    return (
      <>
        <input
          aria-label="email"
          data-testid="email"
          value={email}
          onChange={(event) => setEmail(event.currentTarget.value)}
        />
        <button
          type="button"
          data-testid="form-passkey"
          data-disabled={String(Boolean(auth?.isLoading))}
          onClick={() => {
            setError(null);
            (auth?.signInWithPasskey as (e: string) => Promise<unknown>)(email).then(
              onSuccess,
              (err: Error) => setError(err.message),
            );
          }}
        />
        {error && <p data-testid="form-error">{error}</p>}
      </>
    );
  },
}));
// Bun module mocks are process-wide; keep exports other suites import.
mock.module("next/navigation", () => ({
  useParams: () => ({}),
  usePathname: () => "/login",
  useRouter: () => ({ push: (href: string) => routerPushes.push(href) }),
}));
mock.module("next/image", () => ({ default: () => null }));
mock.module("@/lib/api-reachability", () => ({
  useApiReachability: () => ({ status: "reachable", refresh: () => {} }),
}));
mock.module("@/components/self-host-prompt", () => ({ SelfHostPrompt: () => null }));

// Wallet hooks throw unless both providers wrap them, like wagmi and the
// Solana wallet adapter.
const WalletProviders = React.createContext<string[]>([]);
function MockWalletProvider(name: string) {
  return ({ children }: React.PropsWithChildren) => {
    const outer = React.useContext(WalletProviders);
    return <WalletProviders.Provider value={[...outer, name]}>{children}</WalletProviders.Provider>;
  };
}
const walletErrors: string[] = [];
// When set, the mock reports a failed panel chunk instead of rendering.
let failPanelChunk: "evm" | "solana" | null = null;
function MockWalletLogin({
  chains,
  onSuccess,
  onPanelLoadError,
}: {
  chains: string;
  onSuccess?: (result: unknown, kind: "evm" | "solana") => void;
  onPanelLoadError?: (error: Error, kind: "evm" | "solana") => void;
}) {
  const mounted = React.useContext(WalletProviders);
  if (mounted.join(">") !== "evm>solana") throw new Error("wallet hook outside its provider");
  const auth = React.useContext(AuthContext) as Record<string, () => Promise<unknown>> | null;
  React.useEffect(() => {
    if (failPanelChunk) onPanelLoadError?.(new Error("panel chunk failed"), failPanelChunk);
  }, [onPanelLoadError]);
  return (
    <div data-testid="wallet-panels" data-chains={chains}>
      {(["evm", "solana"] as const).map((kind) => (
        <button
          key={kind}
          type="button"
          data-testid={`wallet-sign-in-${kind}`}
          onClick={() => {
            const signIn = kind === "evm" ? auth?.signInWithSIWE : auth?.signInWithSolana;
            signIn?.().then(
              (result) => onSuccess?.(result, kind),
              (error: Error) => walletErrors.push(error.message),
            );
          }}
        />
      ))}
    </div>
  );
}
const walletExports = {
  EVMWalletProvider: MockWalletProvider("evm"),
  SolanaWalletProvider: MockWalletProvider("solana"),
  WalletLogin: MockWalletLogin,
};
const walletModule = walletExports;
let getWagmiConfig: () => unknown;
mock.module("@stwd/react/wallet", () => walletModule);
mock.module("@/lib/wagmi", () => ({
  getWagmiConfig: () => getWagmiConfig(),
  SOLANA_RPC_URL: "",
}));

const { default: LoginPage } = await import("./page");
const { LoginWallets, resolveWalletRuntime } = await import("@/components/login-wallets");

let container: HTMLDivElement;
let root: Root | null = null;
const pageErrors: unknown[] = [];

class Boundary extends React.Component<React.PropsWithChildren, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() {
    return { failed: true };
  }
  componentDidCatch(error: unknown) {
    pageErrors.push(error);
  }
  render() {
    return this.state.failed ? null : this.props.children;
  }
}

async function render(node: React.ReactNode, value = authValue()): Promise<void> {
  await React.act(async () =>
    root?.render(
      <AuthContext.Provider value={value}>
        <Boundary>{node}</Boundary>
      </AuthContext.Provider>,
    ),
  );
}

async function settle(index: number, value: unknown): Promise<void> {
  const call = pending[index];
  if (!call) throw new Error(`no pending call ${index}`);
  await React.act(async () => {
    call.resolve(value);
  });
  await flush(2);
}

const challengeResult = (challengeId: string) => ({
  ok: true,
  mfaRequired: true,
  mfa: { type: "totp" as const, challengeId, expiresAt: "2099-01-01" },
  user: { id: "u" },
});

async function flush(times = 5): Promise<void> {
  for (let i = 0; i < times; i += 1) {
    await React.act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
  }
}

const query = (id: string) => container.querySelector(`[data-testid="${id}"]`);

async function typeEmail(value: string): Promise<void> {
  await React.act(async () => setFormEmail(value));
}

async function click(testId: string): Promise<void> {
  const element = query(testId) as unknown as HTMLElement | null;
  if (!element) throw new Error(`missing ${testId}`);
  await React.act(async () => {
    element.click();
  });
}

function expectSingleUsableForm(email: string): void {
  expect(pageErrors).toEqual([]);
  expect(formMounts).toHaveBeenCalledTimes(1);
  expect(formProps.every((props) => props.showWallets === false)).toBe(true);
  expect((query("email") as unknown as HTMLInputElement | null)?.value).toBe(email);
}

beforeEach(async () => {
  if (root) await React.act(async () => root?.unmount());
  container = window.document.createElement("div") as unknown as HTMLDivElement;
  window.document.body.replaceChildren(container as never);
  root = createRoot(container);
  providers = { siwe: true, siws: true };
  formMounts.mockClear();
  formProps.length = 0;
  pageErrors.length = 0;
  getWagmiConfig = () => ({});
  routerPushes.length = 0;
  challengeMounts.length = 0;
  acceptedCode = "123456";
  failPanelChunk = null;
  pending.length = 0;
  sessions.length = 0;
  mfaCompletions.length = 0;
  walletErrors.length = 0;
  mfaFailure = null;
});

afterAll(async () => {
  if (root) await React.act(async () => root?.unmount());
  window.close();
});

describe("login wallet sign-in", () => {
  test("the form is usable before wallets load and survives the late load", async () => {
    let releaseWallets: () => void = () => {};
    const walletsReleased = new Promise<void>((resolve) => {
      releaseWallets = resolve;
    });
    const loadRuntime = () =>
      resolveWalletRuntime(async () => {
        await walletsReleased;
        return [walletModule, { getWagmiConfig: () => ({}), SOLANA_RPC_URL: "" }] as never;
      });

    const { StewardLogin } = await import("@stwd/react");

    await render(
      <>
        <StewardLogin showWallets={false} />
        <LoginWallets loadRuntime={loadRuntime} />
      </>,
    );
    await typeEmail("operator@example.test");
    await flush();
    expect(query("stwd-login-wallets-loading")).not.toBeNull();
    expect(query("wallet-panels")).toBeNull();

    releaseWallets();
    await flush();

    expectSingleUsableForm("operator@example.test");
    expect(query("wallet-panels")).not.toBeNull();
  });

  test("the login page renders wallet panels inside their providers on success", async () => {
    await render(<LoginPage />);
    await flush();

    expectSingleUsableForm("");
    expect(query("wallet-panels")?.getAttribute("data-chains")).toBe("both");
  });

  test("the login page keeps one usable form and no panels when the wagmi config throws", async () => {
    // `@stwd/react/wallet` evaluated (registering its panels globally), then
    // config creation failed.
    getWagmiConfig = () => {
      throw new Error("indexedDB unavailable");
    };
    const consoleError = console.error;
    console.error = () => {};
    try {
      await render(<LoginPage />);
      await typeEmail("operator@example.test");
      await flush();
    } finally {
      console.error = consoleError;
    }

    expectSingleUsableForm("operator@example.test");
    expect(query("wallet-panels")).toBeNull();
    expect(query("stwd-login-wallets-loading")).toBeNull();
  });

  test("one usable form and no panels when the wallet import fails", async () => {
    const { StewardLogin } = await import("@stwd/react");
    const loadRuntime = () =>
      resolveWalletRuntime(async () => {
        throw new Error("wallet chunk failed to load");
      });
    const consoleError = console.error;
    console.error = () => {};
    try {
      await render(
        <>
          <StewardLogin showWallets={false} />
          <LoginWallets loadRuntime={loadRuntime} />
        </>,
      );
      await typeEmail("operator@example.test");
      await flush();
    } finally {
      console.error = consoleError;
    }

    expectSingleUsableForm("operator@example.test");
    expect(query("wallet-panels")).toBeNull();
    expect(query("stwd-login-wallets-loading")).toBeNull();
  });

  test("a timeout followed by a late successful load never shows panels", async () => {
    // The page's own slot uses the production deadline, so compose the same
    // form and slot with a short deadline here.
    const { StewardLogin } = await import("@stwd/react");
    let releaseLate: () => void = () => {};
    const late = new Promise<void>((resolve) => {
      releaseLate = resolve;
    });
    let lateLoadFinished = false;
    const loadRuntime = () =>
      resolveWalletRuntime(async () => {
        await late;
        lateLoadFinished = true;
        return [walletModule, { getWagmiConfig: () => ({}), SOLANA_RPC_URL: "" }] as never;
      }, 5);
    const consoleError = console.error;
    console.error = () => {};
    try {
      await render(
        <>
          <StewardLogin showWallets={false} />
          <LoginWallets loadRuntime={loadRuntime} />
        </>,
      );
      await typeEmail("operator@example.test");
      await React.act(async () => {
        await new Promise((resolve) => setTimeout(resolve, 20));
      });
      releaseLate();
      await flush();
    } finally {
      console.error = consoleError;
    }

    expect(lateLoadFinished).toBe(true);
    expectSingleUsableForm("operator@example.test");
    expect(query("wallet-panels")).toBeNull();
    expect(query("stwd-login-wallets-loading")).toBeNull();
  });

  test("a panel chunk failing after the runtime resolved clears the slot", async () => {
    failPanelChunk = "solana";
    const consoleError = console.error;
    console.error = () => {};
    try {
      await render(<LoginPage />);
      await typeEmail("operator@example.test");
      await flush();
    } finally {
      console.error = consoleError;
    }

    expectSingleUsableForm("operator@example.test");
    expect(query("wallet-panels")).toBeNull();
    expect(query("stwd-login-wallets-loading")).toBeNull();
  });

  test.each([
    ["evm", "siwe"],
    ["solana", "siws"],
  ] as const)("a %s wallet MFA challenge is completed on the login page, then redirects once", async (kind) => {
    await render(<LoginPage />);
    await typeEmail("operator@example.test");
    await flush();
    await click(`wallet-sign-in-${kind}`);
    await settle(0, challengeResult(`mfa-${kind}`));

    // The exact server challenge is shown; no session, no navigation yet.
    expect(query("mfa-challenge")?.getAttribute("data-challenge-id")).toBe(`mfa-${kind}`);
    expect(challengeMounts.map((c) => c.challengeId)).toEqual([`mfa-${kind}`]);
    expect(routerPushes).toEqual([]);
    expect(sessions).toEqual([]);

    // A rejected code is retryable and still does not navigate.
    const consoleError = console.error;
    console.error = () => {};
    try {
      await click("mfa-submit-000000");
      await flush(2);
    } finally {
      console.error = consoleError;
    }
    expect(query("mfa-error")?.textContent).toBe("Invalid code");
    expect(query("mfa-challenge")).not.toBeNull();
    expect(routerPushes).toEqual([]);

    await click("mfa-submit-123456");
    await flush(2);

    expect(sessions).toEqual([`session-after-mfa-${kind}`]);
    expect(routerPushes).toEqual(["/dashboard"]);
    // The form was hidden, not unmounted, and kept its input.
    expectSingleUsableForm("operator@example.test");
  });

  test("once authenticated, no wallet controls remain and no second exchange can start", async () => {
    await render(<LoginPage />);
    await flush();
    const secondWallet = query("wallet-sign-in-solana") as unknown as HTMLButtonElement;
    await click("wallet-sign-in-evm");
    const slot = query("stwd-login-wallets") as unknown as HTMLFieldSetElement;
    expect(slot.disabled).toBe(true);
    expect(slot.getAttribute("aria-busy")).toBe("true");
    expect(query("wallet-panels")).not.toBeNull();

    // Publish the SDK session before resolving the exchange. The form also
    // reports success, but navigation must still happen exactly once.
    const session = { token: "session-siwe", user: { id: "user-1" } };
    await render(<LoginPage />, { ...authValue(), isAuthenticated: true, session });
    expect(query("stwd-login-wallets")).toBeNull();
    expect(query("wallet-panels")).toBeNull();
    await settle(0, session);
    await React.act(async () => secondWallet.click());
    expect(pending.map((call) => call.method)).toEqual(["siwe"]);
    expect(sessions).toEqual(["session-siwe"]);
    expect(formMounts).toHaveBeenCalledTimes(1);
    expect(routerPushes).toEqual(["/dashboard"]);
  });

  test("an authenticated visit never loads the wallet runtime", async () => {
    const loadRuntime = mock(async () => ({ status: "failed" as const }));
    await render(<LoginWallets loadRuntime={loadRuntime} />, {
      ...authValue(),
      isAuthenticated: true,
      session: { token: "existing" },
    });
    await flush();
    expect(loadRuntime).not.toHaveBeenCalled();
    expect(container.innerHTML).toBe("");
  });

  test("an ordinary wallet sign-in redirects once", async () => {
    await render(<LoginPage />);
    await flush();
    await click("wallet-sign-in-evm");
    await settle(0, { token: "session-evm", user: { id: "user-1" } });

    expect(query("mfa-challenge")).toBeNull();
    expect(sessions).toEqual(["session-evm"]);
    expect(routerPushes).toEqual(["/dashboard"]);
  });

  test("the form's own MFA result uses the same challenge flow", async () => {
    await render(<LoginPage />);
    await flush();
    await click("form-passkey");
    await settle(0, challengeResult("mfa-form"));

    expect(query("mfa-challenge")?.getAttribute("data-challenge-id")).toBe("mfa-form");
    expect(routerPushes).toEqual([]);
    await click("mfa-submit-123456");
    await flush(2);
    expect(routerPushes).toEqual(["/dashboard"]);
  });

  describe("attempt identity", () => {
    test("a token closes admission while dashboard navigation is pending", async () => {
      await render(<LoginPage />);
      await flush();
      await click("wallet-sign-in-evm");
      await settle(0, { token: "first" });
      await click("wallet-sign-in-solana");
      await click("form-passkey");
      expect(pending.map((call) => call.method)).toEqual(["siwe"]);
      expect(walletErrors).toEqual(["already signed in"]);
      expect(query("form-error")?.textContent).toBe("already signed in");
      expect(sessions).toEqual(["first"]);
      expect(routerPushes).toEqual(["/dashboard"]);
    });

    test("an authenticated visitor never gets wallet controls", async () => {
      await render(<LoginPage />, {
        ...authValue(),
        isAuthenticated: true,
        session: { token: "existing" },
      });
      await flush();
      expect(query("wallet-panels")).toBeNull();
      expect(routerPushes).toEqual(["/dashboard"]);
    });

    test("MFA success refuses verification, restart and another wallet during navigation", async () => {
      await render(<LoginPage />);
      await flush();
      await click("wallet-sign-in-evm");
      await settle(0, challengeResult("a"));
      await click("mfa-submit-123456");
      const consoleError = console.error;
      console.error = () => {};
      try {
        await click("mfa-submit-123456");
        await click("login-restart");
        await click("wallet-sign-in-solana");
      } finally {
        console.error = consoleError;
      }
      expect(query("mfa-error")?.textContent).toBe("already signed in");
      expect(mfaCompletions).toEqual(["a:123456"]);
      expect(query("mfa-challenge")).not.toBeNull();
      expect(pending).toHaveLength(1);
      expect(sessions).toEqual(["session-after-a"]);
      expect(routerPushes).toEqual(["/dashboard"]);
    });

    // Hold just the cancel timer. The rest of the page (including wallet
    // discovery) runs on real timers.
    async function cancelAfterDelay(testId: string) {
      const schedule = window.setTimeout.bind(window);
      let release: (() => void) | undefined;
      window.setTimeout = (callback, delay, ...args) => {
        if (delay === 15_000) release = () => callback(...args);
        return schedule(callback, delay, ...args);
      };
      try {
        await click(testId);
      } finally {
        window.setTimeout = schedule;
      }
      expect(query("login-cancel")).toBeNull();
      if (!release) throw new Error("cancel timer not scheduled");
      await React.act(async () => release?.());
      await click("login-cancel");
    }

    test("a stalled wallet call offers a full reload to retry, not a competing SDK call", async () => {
      await render(<LoginPage />);
      await flush();
      await cancelAfterDelay("wallet-sign-in-evm");
      expect(container.querySelector('[role="alert"]')?.textContent).toContain("try again");
      expect(query("wallet-panels")).toBeNull();
      const reload = window.location.reload;
      const retry = mock(() => {});
      window.location.reload = retry;
      try {
        await click("login-retry");
        expect(retry).toHaveBeenCalledTimes(1);
      } finally {
        window.location.reload = reload;
      }
      expect(pending).toHaveLength(1);
      expect(routerPushes).toEqual([]);
    });

    test("a challenge arriving after cancellation is ignored", async () => {
      await render(<LoginPage />);
      await flush();
      await cancelAfterDelay("wallet-sign-in-evm");
      await settle(0, challengeResult("late"));
      expect(challengeMounts).toEqual([]);
      expect(routerPushes).toEqual([]);
      expect(query("login-retry")).not.toBeNull();
    });

    test("a late session notification after cancellation wins once, before the SDK resolves", async () => {
      await render(<LoginPage />);
      await flush();
      await cancelAfterDelay("wallet-sign-in-evm");
      await render(<LoginPage />, {
        ...authValue(),
        isAuthenticated: true,
        session: { token: "late" },
      });
      expect(routerPushes).toEqual(["/dashboard"]);
      expect(query("login-retry")).toBeNull();
      await settle(0, { token: "late" });
      expect(sessions).toEqual(["late"]);
      expect(routerPushes).toEqual(["/dashboard"]);
    });

    test("a stalled verification also allows cancellation and retry", async () => {
      await render(<LoginPage />, { ...authValue(), completeTotpMfa: deferredCall("totp") });
      await flush();
      await click("wallet-sign-in-evm");
      await settle(0, challengeResult("stuck"));
      await cancelAfterDelay("mfa-submit-123456");
      expect(pending[1]?.method).toBe("totp");
      expect(query("login-mfa")).toBeNull();
      expect(query("login-retry")).not.toBeNull();
      expect(routerPushes).toEqual([]);
    });

    test("rapid competing attempts never reach the SDK; only the first counts", async () => {
      await render(<LoginPage />);
      await flush();
      await click("wallet-sign-in-evm");
      // Second wallet kind and the form while the first is pending.
      await click("wallet-sign-in-solana");
      await click("form-passkey");
      await flush(2);

      expect(pending.map((call) => call.method)).toEqual(["siwe"]);
      expect(walletErrors).toEqual(["another sign-in is already in progress"]);
      expect(query("form-error")?.textContent).toBe("another sign-in is already in progress");
      // The form's controls report busy while the attempt is in flight.
      expect(query("form-passkey")?.getAttribute("data-disabled")).toBe("true");

      await settle(0, challengeResult("mfa-evm"));
      expect(query("mfa-challenge")?.getAttribute("data-challenge-id")).toBe("mfa-evm");
      expect(sessions).toEqual([]);
      expect(routerPushes).toEqual([]);
    });

    test("no new first factor can start while a challenge is active", async () => {
      await render(<LoginPage />);
      await flush();
      await click("form-passkey");
      await settle(0, challengeResult("mfa-form"));

      // A wallet click (the controls are hidden, but a late or scripted
      // click must still be refused) does not reach the SDK.
      await click("wallet-sign-in-evm");
      await click("wallet-sign-in-solana");
      await flush(2);

      expect(pending).toHaveLength(1);
      expect(walletErrors).toEqual([
        "another sign-in is already in progress",
        "another sign-in is already in progress",
      ]);
      expect(query("mfa-challenge")?.getAttribute("data-challenge-id")).toBe("mfa-form");
      expect(challengeMounts.map((c) => c.challengeId)).toEqual(["mfa-form"]);
      expect(sessions).toEqual([]);
      expect(routerPushes).toEqual([]);
    });

    test("a late wallet success after restart cannot navigate or replace the next challenge", async () => {
      await render(<LoginPage />);
      await flush();
      await click("form-passkey");
      await settle(0, challengeResult("mfa-form-1"));
      // Restart, then a stale result for the old attempt is delivered again.
      await click("login-restart");
      const stale = challengeResult("mfa-form-1");
      await click("form-passkey");
      await settle(1, challengeResult("mfa-form-2"));
      expect(query("mfa-challenge")?.getAttribute("data-challenge-id")).toBe("mfa-form-2");

      // A late success or challenge object from an earlier attempt that the
      // page sees again (e.g. a duplicated callback) is ignored.
      const onSuccess = formProps.at(-1)?.onSuccess as (result: unknown) => void;
      await React.act(async () => {
        onSuccess(stale);
        onSuccess({ token: "late-session", user: { id: "other" } });
      });

      expect(query("mfa-challenge")?.getAttribute("data-challenge-id")).toBe("mfa-form-2");
      expect(routerPushes).toEqual([]);
    });

    async function renderFence(upstream = authValue()) {
      const { useLoginAttemptFence } = await import("@/components/login-attempts");
      let fence: ReturnType<typeof useLoginAttemptFence> | null = null;
      function Probe() {
        fence = useLoginAttemptFence(React.useContext(AuthContext) as never, 0);
        return null;
      }
      await render(<Probe />, upstream);
      const api = () => fence as unknown as ReturnType<typeof useLoginAttemptFence>;
      const ctx = () =>
        api().fenced as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;

      return { api, ctx, Probe };
    }

    test.each([
      "first",
      "mfa",
    ])("cancel closes stale SDK handles and rejects a late %s result", async (kind) => {
      const { api, ctx } = await renderFence({
        ...authValue(),
        completeTotpMfa: deferredCall("totp"),
      });
      const stale = ctx();
      let exchange: Promise<unknown> = Promise.resolve();
      await React.act(async () => {
        exchange = stale.signInWithSIWE();
      });
      if (kind === "mfa") {
        const challenge = challengeResult("delayed");
        await settle(0, challenge);
        await React.act(async () => {
          expect(api().claimChallenge(challenge, challenge.mfa)).toBe(true);
          exchange = ctx().completeTotpMfa("delayed", "123456");
        });
      }
      await flush();
      expect(api().canCancel).toBe(true);
      await React.act(async () => api().cancel());
      expect(api().canCancel).toBe(false);
      const count = pending.length;
      const refused = stale.signInWithSolana();
      expect(pending).toHaveLength(count);
      await expect(refused).rejects.toThrow("cancelled");
      await React.act(async () => {
        pending[count - 1]?.resolve({ token: "late" });
        await expect(exchange).rejects.toThrow("Sign-in cancelled");
      });
      // Only an actual session notification may override cancellation.
      expect(api().succeeded).toBe(false);
    });

    test("a session notification before the result callback blocks even an owned challenge", async () => {
      const { api, ctx, Probe } = await renderFence();
      const challenge = challengeResult("unclaimed");
      await React.act(async () => {
        const exchange = ctx().signInWithSIWE();
        pending[0]?.resolve(challenge);
        expect(await exchange).toBe(challenge);
      });
      await render(<Probe />, {
        ...authValue(),
        isAuthenticated: true,
        session: { token: "existing" },
      });
      expect(api().succeeded).toBe(true);
      expect(api().claimChallenge(challenge, challenge.mfa)).toBe(false);
      expect(api().activeChallenge).toBeNull();
    });

    test("the fence pins the owning attempt and refuses foreign completions and busy restarts", async () => {
      const { api, ctx } = await renderFence();
      // Attempt 1 in flight: a restart is refused, a second attempt too.
      let first: Promise<unknown> = Promise.resolve();
      await React.act(async () => {
        first = ctx().signInWithSIWE();
      });
      expect(api().restart()).toBe(false);
      await expect(ctx().signInWithSolana()).rejects.toThrow("already in progress");

      const resultA = challengeResult("mfa-a");
      await React.act(async () => {
        pending[0]?.resolve(resultA);
        await first;
      });
      await React.act(async () => {
        expect(api().claimChallenge(resultA, resultA.mfa)).toBe(true);
      });
      // A different result object (not produced by the fenced SDK call, or
      // from an older attempt) can never take over the active challenge.
      const foreign = challengeResult("mfa-b");
      expect(api().claimChallenge(foreign, foreign.mfa)).toBe(false);
      expect(api().activeChallenge?.challenge.challengeId).toBe("mfa-a");

      // Only the active challenge id may be completed.
      await expect(ctx().completeTotpMfa("mfa-b", "123456")).rejects.toThrow("no longer active");
      expect(mfaCompletions).toEqual([]);

      // After a restart, the old attempt's result is stale and cannot be
      // claimed, and the old challenge cannot be completed.
      await React.act(async () => {
        expect(api().restart()).toBe(true);
      });
      expect(api().claimChallenge(resultA, resultA.mfa)).toBe(false);
      await expect(ctx().completeTotpMfa("mfa-a", "123456")).rejects.toThrow("no longer active");
      expect(mfaCompletions).toEqual([]);
      expect(sessions).toEqual([]);
    });
  });

  describe("challenge restart", () => {
    async function startChallenge(challengeId: string): Promise<void> {
      await render(<LoginPage />);
      await typeEmail("operator@example.test");
      await flush();
      await click("wallet-sign-in-evm");
      await settle(pending.length - 1, challengeResult(challengeId));
      expect(query("mfa-challenge")?.getAttribute("data-challenge-id")).toBe(challengeId);
    }

    function expectFormRestored(): void {
      expect(query("login-mfa")).toBeNull();
      const formContainer = (query("email") as unknown as HTMLElement).closest("[hidden]");
      expect(formContainer).toBeNull();
      expectSingleUsableForm("operator@example.test");
    }

    test("the back action restores the form and a new attempt gets a new challenge", async () => {
      await startChallenge("mfa-1");
      await click("login-restart");
      expectFormRestored();

      await click("wallet-sign-in-evm");
      expect(pending).toHaveLength(2);
      await settle(1, challengeResult("mfa-2"));
      expect(query("mfa-challenge")?.getAttribute("data-challenge-id")).toBe("mfa-2");
      expect(challengeMounts.map((c) => c.challengeId)).toEqual(["mfa-1", "mfa-2"]);

      await click("mfa-submit-123456");
      await flush(2);
      expect(mfaCompletions).toEqual(["mfa-2:123456"]);
      expect(routerPushes).toEqual(["/dashboard"]);
    });

    test.each([
      ["expired", Object.assign(new Error("Invalid or expired MFA challenge"), { status: 401 })],
      [
        "exhausted",
        Object.assign(new Error("Too many invalid codes. Start a new MFA challenge."), {
          status: 429,
        }),
      ],
      [
        "exhausted SMS",
        Object.assign(
          new Error("Too many invalid codes. Request a new code and try again later."),
          {
            status: 429,
          },
        ),
      ],
    ])("an %s challenge returns to the first factors", async (_name, failure) => {
      await startChallenge("mfa-dead");
      mfaFailure = failure;
      const consoleError = console.error;
      console.error = () => {};
      try {
        await click("mfa-submit-123456");
        await flush(2);
      } finally {
        console.error = consoleError;
      }

      expectFormRestored();
      expect(routerPushes).toEqual([]);
      expect(sessions).toEqual([]);

      mfaFailure = null;
      await click("wallet-sign-in-evm");
      expect(pending).toHaveLength(2);
    });

    test.each([
      "Too many requests. Please try again later.",
      "Rate limited",
      "Request no longer active. Please try again later.",
    ])("a temporary 429 keeps the same challenge retryable: %s", async (message) => {
      await startChallenge("mfa-retry");
      mfaFailure = Object.assign(new Error(message), { status: 429 });
      const consoleError = console.error;
      console.error = () => {};
      try {
        await click("mfa-submit-123456");
      } finally {
        console.error = consoleError;
      }
      expect(query("mfa-error")?.textContent).toBe(message);
      expect(routerPushes).toEqual([]);
      mfaFailure = null;
      await click("mfa-submit-123456");
      expect(mfaCompletions).toEqual(["mfa-retry:123456", "mfa-retry:123456"]);
      expect(sessions).toEqual(["session-after-mfa-retry"]);
      expect(routerPushes).toEqual(["/dashboard"]);
    });

    test("an ordinary wrong code does not restart the challenge", async () => {
      await startChallenge("mfa-keep");
      const consoleError = console.error;
      console.error = () => {};
      try {
        await click("mfa-submit-000000");
        await flush(2);
      } finally {
        console.error = consoleError;
      }
      expect(query("mfa-challenge")?.getAttribute("data-challenge-id")).toBe("mfa-keep");
    });
  });

  test("wallet runtime is not requested when discovery reports no wallet sign-in", async () => {
    providers = { siwe: false, siws: false };
    const loadRuntime = mock(async () => ({ status: "failed" as const }));
    await render(<LoginWallets loadRuntime={loadRuntime} />);
    await flush();

    expect(loadRuntime).not.toHaveBeenCalled();
    expect(container.innerHTML).toBe("");
  });
});
