import { request } from "./api";

function b64urlToBytes(s: string): ArrayBuffer {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(s.length / 4) * 4, "=");
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}

function bytesToB64url(b: ArrayBuffer | null | undefined): string | undefined {
  if (!b) return undefined;
  const u = new Uint8Array(b);
  let s = "";
  for (let i = 0; i < u.length; i++) s += String.fromCharCode(u[i]);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any

const PKC = () => window.PublicKeyCredential as unknown as Json | undefined;

function creationOptions(o: Json): CredentialCreationOptions {
  const parse = PKC()?.parseCreationOptionsFromJSON;
  if (parse) return { publicKey: parse(o) };
  return {
    publicKey: {
      ...o,
      challenge: b64urlToBytes(o.challenge),
      user: { ...o.user, id: b64urlToBytes(o.user.id) },
      excludeCredentials: (o.excludeCredentials ?? []).map((c: Json) => ({
        ...c,
        id: b64urlToBytes(c.id),
      })),
    } as PublicKeyCredentialCreationOptions,
  };
}

function requestOptions(o: Json): CredentialRequestOptions {
  const parse = PKC()?.parseRequestOptionsFromJSON;
  if (parse) return { publicKey: parse(o) };
  return {
    publicKey: {
      ...o,
      challenge: b64urlToBytes(o.challenge),
      allowCredentials: (o.allowCredentials ?? []).map((c: Json) => ({
        ...c,
        id: b64urlToBytes(c.id),
      })),
    } as PublicKeyCredentialRequestOptions,
  };
}

function toJSON(cred: PublicKeyCredential): Json {
  const anyCred = cred as unknown as Json;
  if (typeof anyCred.toJSON === "function") {
    try {
      return anyCred.toJSON();
    } catch {
      /* fall back */
    }
  }
  const r = cred.response as unknown as Json;
  const response: Json = { clientDataJSON: bytesToB64url(r.clientDataJSON) };
  if (r.attestationObject) {
    response.attestationObject = bytesToB64url(r.attestationObject);
    response.transports = r.getTransports?.() ?? [];
    response.authenticatorData = bytesToB64url(r.getAuthenticatorData?.());
    response.publicKey = bytesToB64url(r.getPublicKey?.());
    response.publicKeyAlgorithm = r.getPublicKeyAlgorithm?.();
  } else {
    response.authenticatorData = bytesToB64url(r.authenticatorData);
    response.signature = bytesToB64url(r.signature);
    response.userHandle = bytesToB64url(r.userHandle);
  }
  return {
    id: cred.id,
    rawId: bytesToB64url(cred.rawId),
    type: cred.type,
    authenticatorAttachment: cred.authenticatorAttachment ?? null,
    clientExtensionResults: cred.getClientExtensionResults(),
    response,
  };
}

export function passkeysSupported(): boolean {
  return !!window.PublicKeyCredential && window.isSecureContext;
}

/** Register a passkey (the first, or another while signed in). */
export async function registerPasskey(): Promise<void> {
  const options = await request<Json>("POST", "/auth/register/options", {});
  const cred = (await navigator.credentials.create(creationOptions(options))) as PublicKeyCredential | null;
  if (!cred) throw new Error("no passkey was created");
  await request("POST", "/auth/register", toJSON(cred));
}

/** Sign in with a passkey. */
export async function signIn(): Promise<void> {
  const options = await request<Json>("POST", "/auth/login/options", {});
  const cred = (await navigator.credentials.get(requestOptions(options))) as PublicKeyCredential | null;
  if (!cred) throw new Error("no passkey was chosen");
  await request("POST", "/auth/login", toJSON(cred));
}

export async function signOut(): Promise<void> {
  await request("POST", "/auth/logout", {});
}
