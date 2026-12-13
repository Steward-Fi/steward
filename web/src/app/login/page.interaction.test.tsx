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
const routerPushes: string[] = [];
const challengeMounts: Challenge[] = [];
// Mirrors StewardMfaChallenge: a rejected code stays retryable; an accepted
// one completes the session and calls onSuccess.
let acceptedCode = "123456";

mock.module("@stwd/react", () => ({
  StewardProvider: ({ children }: React.PropsWithChildren) => children,
  StewardMfaChallenge: ({
    challenge,
    onSuccess,
    onError,
  }: {
    challenge: Challenge;
    onSuccess?: (result: unknown) => void;
    onError?: (error: Error) => void;
  }) => {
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
              if (code !== acceptedCode) {
                const error = new Error("invalid code");
                setMessage(error.message);
                onError?.(error);
                return;
              }
              onSuccess?.({ token: "session-after-mfa", user: { id: "user-1" } });
            }}
          />
        ))}
        {message && <p data-testid="mfa-error">{message}</p>}
      </form>
    );
  },
  useAuth: () => ({ providers }),
  StewardLogin: (props: Record<string, unknown>) => {
    formProps.push(props);
    React.useEffect(formMounts, []);
    const [email, setEmail] = React.useState("");
    // Typed input lives in React state, so a remount or reset would lose it.
    setFormEmail = setEmail;
    if (props.showWallets) {
      // The real form would render registered wallet panels here, outside
      // any wallet provider, and their hooks would throw.
      throw new Error("wallet panels rendered inside the login form");
    }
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
// Result each wallet kind's sign-in returns when its button is clicked.
let walletResults: Record<"evm" | "solana", unknown>;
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
          onClick={() => onSuccess?.(walletResults[kind], kind)}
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
  walletResults = {
    evm: { token: "session-evm", user: { id: "user-1" } },
    solana: { token: "session-solana", user: { id: "user-1" } },
  };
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
    ["evm"],
    ["solana"],
  ] as const)("a %s wallet MFA challenge is completed on the login page, then redirects once", async (kind) => {
    const challenge = { type: "totp", challengeId: `mfa-${kind}`, expiresAt: "2099-01-01" };
    walletResults[kind] = { ok: true, mfaRequired: true, mfa: challenge, user: { id: "u" } };
    const consoleError = console.error;
    console.error = () => {};
    try {
      await render(<LoginPage />);
      await typeEmail("operator@example.test");
      await flush();
      await click(`wallet-sign-in-${kind}`);

      // The challenge is shown with the exact server challenge; no
      // navigation happens before a session exists.
      expect(query("mfa-challenge")?.getAttribute("data-challenge-id")).toBe(`mfa-${kind}`);
      expect(challengeMounts).toEqual([challenge]);
      expect(routerPushes).toEqual([]);

      // A rejected code is retryable and still does not navigate.
      await click("mfa-submit-000000");
      expect(query("mfa-error")?.textContent).toBe("invalid code");
      expect(query("mfa-challenge")).not.toBeNull();
      expect(routerPushes).toEqual([]);

      await click("mfa-submit-123456");
    } finally {
      console.error = consoleError;
    }

    expect(routerPushes).toEqual(["/dashboard"]);
    // The form was hidden, not unmounted, and kept its input.
    expectSingleUsableForm("operator@example.test");
  });

  test("an ordinary wallet sign-in redirects once", async () => {
    await render(<LoginPage />);
    await flush();
    await click("wallet-sign-in-evm");
    await click("wallet-sign-in-evm");

    expect(query("mfa-challenge")).toBeNull();
    expect(routerPushes).toEqual(["/dashboard"]);
  });

  test("the form's own MFA result uses the same challenge flow", async () => {
    await render(<LoginPage />);
    await flush();
    const challenge = { type: "totp", challengeId: "mfa-form", expiresAt: "2099-01-01" };
    await React.act(async () => {
      (formProps.at(-1)?.onSuccess as (result: unknown) => void)({
        ok: true,
        mfaRequired: true,
        mfa: challenge,
        user: { id: "u" },
      });
    });

    expect(query("mfa-challenge")?.getAttribute("data-challenge-id")).toBe("mfa-form");
    expect(routerPushes).toEqual([]);
    await click("mfa-submit-123456");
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
