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
const routerPushes: string[] = [];

// Reactive auth store standing in for the StewardProvider context. Like the
// real SDK, a successful exchange writes the session (and notifies) before
// the sign-in promise resolves.
type AuthState = { isAuthenticated: boolean; isLoading: boolean; token: string | null };
let authState: AuthState = { isAuthenticated: false, isLoading: false, token: null };
const authListeners = new Set<() => void>();
function setAuthState(next: Partial<AuthState>): void {
  authState = { ...authState, ...next };
  for (const listener of authListeners) listener();
}
const sdkCalls: string[] = [];
let walletExchange: (kind: string) => Promise<unknown>;
async function signIn(kind: string): Promise<unknown> {
  sdkCalls.push(kind);
  setAuthState({ isLoading: true });
  try {
    const result = await walletExchange(kind);
    const token = (result as { token?: string } | null)?.token;
    if (token) setAuthState({ isAuthenticated: true, token });
    return result;
  } finally {
    setAuthState({ isLoading: false });
  }
}
function useMockAuth() {
  const state = React.useSyncExternalStore(
    (listener) => {
      authListeners.add(listener);
      return () => authListeners.delete(listener);
    },
    () => authState,
  );
  return {
    providers,
    isAuthenticated: state.isAuthenticated,
    isLoading: state.isLoading,
    session: state.token ? { token: state.token, user: { id: "user-1" } } : null,
    signInWithSIWE: () => signIn("siwe"),
    signInWithSolana: () => signIn("siws"),
  };
}

let setFormEmail: (value: string) => void = () => {};

mock.module("@stwd/react", () => ({
  StewardProvider: ({ children }: React.PropsWithChildren) => children,
  useAuth: useMockAuth,
  StewardMfaChallenge: () => null,
  StewardAuthContext: React.createContext(null),
  // Mirrors StewardLogin: fires onSuccess once from its authenticated-state
  // effect, and renders nothing for an authenticated user.
  StewardLogin: (props: Record<string, unknown>) => {
    formProps.push(props);
    React.useEffect(formMounts, []);
    const auth = useMockAuth();
    const [email, setEmail] = React.useState("");
    // Typed input lives in React state, so a remount or reset would lose it.
    setFormEmail = setEmail;
    const didFireSuccess = React.useRef(false);
    const onSuccess = props.onSuccess as ((result: unknown) => void) | undefined;
    React.useEffect(() => {
      if (auth.isAuthenticated && auth.session && onSuccess && !didFireSuccess.current) {
        didFireSuccess.current = true;
        onSuccess(auth.session);
      }
    }, [auth.isAuthenticated, auth.session, onSuccess]);
    if (props.showWallets) {
      // The real form would render registered wallet panels here, outside
      // any wallet provider, and their hooks would throw.
      throw new Error("wallet panels rendered inside the login form");
    }
    if (auth.isAuthenticated) return null;
    return (
      <input
        aria-label="email"
        data-testid="email"
        value={email}
        onChange={(event) => setEmail(event.currentTarget.value)}
      />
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
  const auth = useMockAuth();
  React.useEffect(() => {
    if (failPanelChunk) onPanelLoadError?.(new Error("panel chunk failed"), failPanelChunk);
  }, [onPanelLoadError]);
  // Like the real panels: a button that runs the SDK exchange, then reports.
  return (
    <div data-testid="wallet-panels" data-chains={chains}>
      {(["evm", "solana"] as const).map((kind) => (
        <button
          key={kind}
          type="button"
          data-testid={`wallet-sign-in-${kind}`}
          onClick={() => {
            const run = kind === "evm" ? auth.signInWithSIWE : auth.signInWithSolana;
            void run().then((result) => onSuccess?.(result, kind));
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

async function render(node: React.ReactNode): Promise<void> {
  await React.act(async () => root?.render(<Boundary>{node}</Boundary>));
}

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
  const element = query(testId) as unknown as HTMLButtonElement | null;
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
  sdkCalls.length = 0;
  failPanelChunk = null;
  authState = { isAuthenticated: false, isLoading: false, token: null };
  walletExchange = async (kind) => ({ token: `session-${kind}`, user: { id: "user-1" } });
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

    // One controlled slot next to the form (the page's own slot would load
    // immediately and could satisfy the final assertion on its own).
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

  test("a successful wallet sign-in navigates exactly once", async () => {
    await render(<LoginPage />);
    await flush();
    await click("wallet-sign-in-evm");
    await flush();

    // Both the slot's result callback and the form's authenticated-state
    // effect saw this exchange; only one navigation happens.
    expect(sdkCalls).toEqual(["siwe"]);
    expect(routerPushes).toEqual(["/dashboard"]);
  });

  test("once authenticated, no wallet controls remain and no second exchange can start", async () => {
    await render(<LoginPage />);
    await flush();
    const secondWallet = query("wallet-sign-in-solana") as unknown as HTMLButtonElement;
    await click("wallet-sign-in-evm");
    await flush();

    // Navigation is pending (the mock router never leaves the page), the
    // session for the first wallet is installed, and the slot is gone.
    expect(authState.token).toBe("session-siwe");
    expect(query("stwd-login-wallets")).toBeNull();
    expect(query("wallet-panels")).toBeNull();

    // A stale reference to the other wallet's button cannot start an
    // exchange: it is detached along with its providers.
    await React.act(async () => {
      secondWallet.click();
    });
    await flush();
    expect(sdkCalls).toEqual(["siwe"]);
    expect(authState.token).toBe("session-siwe");
    expect(routerPushes).toEqual(["/dashboard"]);
  });

  test("an authenticated visit never loads the wallet runtime", async () => {
    authState = { isAuthenticated: true, isLoading: false, token: "existing" };
    const loadRuntime = mock(async () => ({ status: "failed" as const }));
    await render(<LoginWallets loadRuntime={loadRuntime} />);
    await flush();

    expect(loadRuntime).not.toHaveBeenCalled();
    expect(container.innerHTML).toBe("");
  });

  test("wallet controls are disabled while any first-factor exchange is in flight", async () => {
    let release: (value: unknown) => void = () => {};
    walletExchange = () =>
      new Promise((resolve) => {
        release = resolve;
      });
    await render(<LoginPage />);
    await flush();
    await click("wallet-sign-in-evm");

    const slot = query("stwd-login-wallets") as unknown as HTMLFieldSetElement;
    expect(slot.disabled).toBe(true);
    expect(slot.getAttribute("aria-busy")).toBe("true");
    // Disabled in place: the panels (and a pending wallet signature's
    // providers) stay mounted.
    expect(query("wallet-panels")).not.toBeNull();

    await React.act(async () => {
      release({ token: "session-siwe", user: { id: "user-1" } });
    });
    await flush();
    expect(sdkCalls).toEqual(["siwe"]);
    expect(routerPushes).toEqual(["/dashboard"]);
  });

  test("a wallet result without a session keeps the existing redirect", async () => {
    walletExchange = async () => ({
      ok: true,
      mfaRequired: true,
      mfa: { type: "totp", challengeId: "c1", expiresAt: "2099-01-01" },
      user: { id: "user-1" },
    });
    await render(<LoginPage />);
    await flush();
    await click("wallet-sign-in-evm");
    await flush();

    expect(authState.isAuthenticated).toBe(false);
    expect(routerPushes).toEqual(["/dashboard"]);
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
