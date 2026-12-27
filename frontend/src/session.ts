type Session = Readonly<{ organization: number; token: string; expiresAt: number }>;
export type SessionView = Readonly<{
  organization: number | null;
  signedIn: boolean;
  pending: boolean;
  notice: string;
}>;

export class ApiError extends Error {
  constructor(readonly status: number) {
    super(status === 403 ? "This action is unavailable for the current session." :
      status === 429 ? "Too many requests. Wait and try again." : "The service is unavailable. Try again.");
  }
}

const HINT = "faceaccess-organization";
const LOCK = "faceaccess-admin-session";

async function sessionLock<T>(operation: () => Promise<T>): Promise<T> {
  return await navigator.locks.request(LOCK, operation);
}

export async function post<T>(path: string, body: object, token?: string, signal?: AbortSignal, operator=false): Promise<T> {
  const headers: Record<string, string> = {"Content-Type":"application/json", "X-FaceAccess-Activation":"1"};
  if (token) headers.Authorization = `Bearer ${token}`;
  let response: Response;
  try {
    response = await fetch(`/${operator?"operator":"admin"}/${path}`, {method:"POST", body:JSON.stringify(body), headers,
      credentials:operator?"omit":"same-origin", redirect:"error", cache:"no-store", signal});
  } catch (error) {
    if (signal?.aborted) throw error;
    throw new ApiError(503);
  }
  if (!response.ok) throw new ApiError(response.status);
  return response.status === 204 ? undefined as T : await response.json() as T;
}

export function claims(organization: number, response: {access_token: string}): Session {
  const encoded = response.access_token.split(".")[1];
  const payload = JSON.parse(atob(encoded.replace(/-/g,"+").replace(/_/g,"/"))) as {org:number; exp:number};
  if (payload.org !== organization || !Number.isSafeInteger(payload.exp) || payload.exp * 1000 <= Date.now()) {
    throw new ApiError(403);
  }
  // The gateway verifies signatures and all live authority. The browser uses these fields for timing and scope only.
  return {organization, token:response.access_token, expiresAt:payload.exp * 1000};
}

function hint(): number | null {
  const value = Number(sessionStorage.getItem(HINT));
  return Number.isSafeInteger(value) && value > 0 ? value : null;
}

class AdministratorSession {
  private session: Session | null = null;
  private generation = 0;
  private refreshing: Promise<Session | null> | null = null;
  private timer: number | undefined;
  private readonly channel = new BroadcastChannel(LOCK);
  private readonly listeners = new Set<() => void>();
  private view: SessionView = {organization:hint(), signedIn:false, pending:false, notice:""};

  constructor() {
    this.channel.onmessage = () => {
      this.clear();
      this.publish({organization:null, signedIn:false, pending:false, notice:"The session changed in another tab. Sign in again."});
    };
  }

  snapshot = () => this.view;

  subscribe = (listener: () => void) => {
    this.listeners.add(listener);
    return () => { this.listeners.delete(listener); };
  };

  private publish(view: SessionView) {
    this.view = view;
    for (const listener of this.listeners) listener();
  }

  private clear() {
    const generation = ++this.generation;
    this.session = null;
    this.refreshing = null;
    window.clearTimeout(this.timer);
    sessionStorage.removeItem(HINT);
    return generation;
  }

  private install(session: Session) {
    this.session = session;
    sessionStorage.setItem(HINT, String(session.organization));
    this.publish({organization:session.organization,signedIn:true,pending:false,notice:""});
    window.clearTimeout(this.timer);
    this.timer = window.setTimeout(() => { void this.refresh(session.organization); },
      Math.max(0, session.expiresAt - Date.now() - 10_000));
  }

  restore = async () => {
    const organization = this.view.organization;
    if (organization !== null && !this.session) {
      this.publish({...this.view,pending:true});
      await this.refresh(organization);
    }
  };

  private refresh(organization: number): Promise<Session | null> {
    if (this.refreshing) return this.refreshing;
    const generation = this.generation;
    const pending = sessionLock(async () => {
      if (generation !== this.generation) return null;
      try {
        const session = claims(organization, await post("refresh", {organization}, undefined, AbortSignal.timeout(8000)));
        if (generation !== this.generation) return null;
        this.install(session);
        return session;
      } catch (error) {
        if (generation === this.generation) {
          this.clear();
          this.publish({organization,signedIn:false,pending:false,notice:error instanceof ApiError && error.status === 403
            ? "Your session ended. Sign in again." : "Session verification is unavailable. Sign in again when the service returns."});
        }
        return null;
      }
    });
    this.refreshing = pending;
    void pending.finally(() => { if (this.refreshing === pending) this.refreshing = null; });
    return pending;
  }

  login = async (organization: number, username: string, password: string, code: string) => {
    const prior = this.view.organization;
    const generation = this.clear();
    this.publish({organization,signedIn:false,pending:true,notice:""});
    await sessionLock(async () => {
      if (generation !== this.generation) return;
      try {
        if (prior !== null && prior !== organization) {
          await post("logout", {organization:prior});
          this.channel.postMessage("session-changed");
        }
        if (generation !== this.generation) return;
        const session = claims(organization, await post("login", {organization,username,password,code}));
        if (generation !== this.generation) return;
        this.install(session);
        this.channel.postMessage("session-changed");
      } catch (error) {
        if (generation === this.generation) this.publish({organization,signedIn:false,pending:false,
          notice:error instanceof ApiError && error.status === 403 ? "Sign-in was denied. Check your organization and credentials." :
            error instanceof ApiError ? error.message : "Sign-in is unavailable. Try again."});
      }
    });
  };

  logout = async () => {
    const organization = this.view.organization;
    if (organization === null) return;
    const generation = this.clear();
    this.publish({organization,signedIn:false,pending:true,notice:"Signing out…"});
    this.channel.postMessage("session-changed");
    await sessionLock(async () => {
      if (generation !== this.generation) return;
      try {
        await post("logout", {organization});
        if (generation === this.generation) this.publish({organization,signedIn:false,pending:false,notice:"Signed out."});
      } catch {
        if (generation === this.generation) this.publish({organization,signedIn:false,pending:false,
          notice:"Local session cleared. Server sign-out could not be confirmed."});
      }
    });
  };

  async request<T>(path: string, body: object, signal?: AbortSignal): Promise<T> {
    const session = this.session;
    const generation = this.generation;
    if (!session) throw new ApiError(403);
    const current = session.expiresAt - Date.now() <= 10_000 ? await this.refresh(session.organization) : session;
    if (!current || generation !== this.generation || signal?.aborted) throw new ApiError(403);
    const result = await post<T>(path, {...body,organization:current.organization}, current.token, signal);
    if (generation !== this.generation || signal?.aborted) throw new ApiError(403);
    return result;
  }
}

export const administrator = new AdministratorSession();
