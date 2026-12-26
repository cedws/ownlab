import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import type { AuthState } from "../lib/types";
import { passkeysSupported, registerPasskey, signIn } from "../lib/passkey";
import { Icon } from "../ui/icons";
import { ErrorNote, Spinner } from "../ui/kit";

function friendly(e: unknown): unknown {
  if (e instanceof DOMException && e.name === "NotAllowedError") {
    return new Error("The passkey prompt was cancelled or timed out.");
  }
  if (e instanceof DOMException && e.name === "InvalidStateError") {
    return new Error("This authenticator already holds a passkey for this ownlab: sign in instead.");
  }
  return e;
}

export function AuthScreen({ state }: { state: AuthState }) {
  const qc = useQueryClient();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const first = !state.registered;

  const go = async () => {
    setBusy(true);
    setError(null);
    try {
      if (first) await registerPasskey();
      else await signIn();
      await qc.invalidateQueries({ queryKey: ["auth"] });
    } catch (e) {
      setError(friendly(e));
      if (first) qc.invalidateQueries({ queryKey: ["auth"] });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="relative grid h-full place-items-center overflow-hidden px-4">
      {/* A faint grid, like a rack diagram. */}
      <div
        className="pointer-events-none absolute inset-0 opacity-[0.35]"
        style={{
          backgroundImage:
            "linear-gradient(var(--color-line) 1px, transparent 1px), linear-gradient(90deg, var(--color-line) 1px, transparent 1px)",
          backgroundSize: "48px 48px",
          maskImage: "radial-gradient(ellipse at center, black 20%, transparent 70%)",
        }}
      />
      <div className="relative w-full max-w-[400px]">
        <div className="mb-6 flex items-center gap-2.5">
          <Icon.Logo size={22} />
          <span className="text-[17px] font-semibold tracking-[-0.01em]">ownlab</span>
        </div>
        <div className="card overflow-hidden">
          <div className="border-b border-line px-6 py-5">
            <div className="label mb-1">{first ? "First sign-in" : "Sign in"}</div>
            <h1 className="text-[18px] font-medium tracking-[-0.01em]">
              {first ? "Register a passkey" : "Welcome back"}
            </h1>
            <p className="mt-2 text-fg-3">
              {first
                ? "This console has no passkey yet. The one you register now is what signs in to it from here on; you can add more later."
                : "Sign in with a passkey registered for this ownlab."}
            </p>
          </div>
          <div className="px-6 py-5">
            {state.user && (
              <div className="mb-4 flex items-center justify-between rounded-[3px] border border-line bg-base px-3 py-2">
                <span className="label">Tailnet user</span>
                <span className="truncate font-mono text-[12px] text-fg-2">{state.user}</span>
              </div>
            )}
            {!passkeysSupported() ? (
              <ErrorNote error={new Error("This browser can't use passkeys here (it needs WebAuthn over HTTPS).")} />
            ) : (
              <button className="btn-primary h-10 w-full text-[11.5px]" onClick={go} disabled={busy}>
                {busy ? <Spinner className="text-on-accent" /> : <Icon.Key size={14} />}
                {first ? "Create passkey" : "Sign in with passkey"}
              </button>
            )}
            {error != null && (
              <div className="mt-4">
                <ErrorNote error={error} />
              </div>
            )}
          </div>
        </div>
        <p className="mt-4 px-1 text-[12px] text-fg-4">
          {first ? "Lost every passkey? Run " : "Lost your passkey? Run "}
          <span className="font-mono">ownlab web reset</span>
          {first ? " on the host to start over." : " on the host, then register a new one."}
        </p>
      </div>
    </div>
  );
}
