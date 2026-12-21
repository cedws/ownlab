// The daemon's API types, and the few that only the console uses.

import type { Event, GrantView, Group, RegistryTokenView, Rule, Target } from "./api.gen";

export * from "./api.gen";

export type OwnlabEvent = Event;
export type RegistryToken = RegistryTokenView;
export type PolicyGroup = Group;
export type PolicyRule = Rule;
export type PolicyTarget = Target;
/** What a client may do. */
export type Scope = Pick<GrantView, "level" | "projects">;

// The console's own sign-in (`/auth`), which isn't part of the API.

export interface Passkey {
  id: string;
  label: string;
  created_at: string | null;
  last_used: string | null;
}

export interface AuthState {
  registered: boolean;
  signed_in: boolean;
  user: string | null;
}
