import {useEffect, useLayoutEffect, useRef, useState, useSyncExternalStore} from "react";
import type {FormEvent} from "react";
import {createRoot} from "react-dom/client";
import {administrator} from "./session";
import {HistoryView, StatisticsView} from "./dashboard";
import type {HistoryKind} from "./dashboard";
import {GateConsole} from "./gate-console";
import {People} from "./people";
import {Roles} from "./roles";
import {Facilities} from "./facilities";
import {Devices} from "./devices";
import {Biometrics} from "./biometrics";
import {NotificationHistory} from "./notification-history";
import {Entitlements} from "./entitlements";
import "./style.css";

function SignIn({organization, pending}: {organization: number | null; pending: boolean}) {
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const fields = new FormData(form);
    const organization = Number(fields.get("organization"));
    if (pending) return;
    if (!Number.isSafeInteger(organization) || organization <= 0) {
      const field=form.elements.namedItem("organization") as HTMLInputElement;
      field.setCustomValidity("Enter a valid organization ID.");
      field.reportValidity();
      return;
    }
    const username = String(fields.get("username"));
    const password = String(fields.get("password"));
    const code = String(fields.get("code"));
    (form.elements.namedItem("password") as HTMLInputElement).value = "";
    (form.elements.namedItem("code") as HTMLInputElement).value = "";
    void administrator.login(organization,username,password,code);
  }

  return <form className="panel sign-in" aria-labelledby="sign-in-title" aria-describedby="session-status" aria-busy={pending} onSubmit={submit}>
    <h1 id="sign-in-title">Administrator sign-in</h1>
    <label>Organization ID<input name="organization" onInput={event=>event.currentTarget.setCustomValidity("")} inputMode="numeric" pattern="[1-9][0-9]{0,15}"
      defaultValue={organization ?? ""} required /></label>
    <label>Username<input name="username" autoComplete="username" maxLength={100} required /></label>
    <label>Password<input name="password" type="password" autoComplete="current-password" maxLength={128} required /></label>
    <label>Authenticator code<input name="code" inputMode="numeric" pattern="[0-9]{6}" maxLength={6}
      autoComplete="one-time-code" aria-describedby="code-help" required /></label>
    <small className="muted" id="code-help">Enter the six-digit code from your authenticator app.</small>
    <button className="primary" disabled={pending}>{pending ? "Please wait…" : "Sign in"}</button>
  </form>;
}

function Workspace({organization}: {organization:number|null}) {
  const [view,setView] = useState<"overview"|HistoryKind|"console"|"people"|"roles"|"facilities"|"devices"|"entitlements"|"biometrics"|"notifications">("overview");
  const [consoleEnabled,setConsoleEnabled] = useState(false);
  useEffect(() => {
    const controller = new AbortController();
    void fetch("/configuration.json",{cache:"no-store",signal:controller.signal}).then(async response => {
      if (response.ok && (await response.json()).gate_console === true && !controller.signal.aborted) setConsoleEnabled(true);
    }).catch(() => {});
    return () => controller.abort();
  },[]);
  const workspace=useRef<HTMLElement>(null);
  useLayoutEffect(()=>{
    const title=workspace.current?.querySelector<HTMLElement>(".report:not([hidden]) h2");
    if (title) {
      title.tabIndex=-1;
      title.focus();
    }
  },[view]);
  const tabs = [["overview","Overview"],["people","People"],["roles","Roles"],["facilities","Facilities"],["devices","Devices"],
    ["entitlements","Entitlements"],["biometrics","Biometrics"],["notifications","Notifications"],["access","Access decisions"],
    ["commands","Gate commands"],["events","Gate events"]] as const;
  return <section className="workspace" ref={workspace}>
    <h1>Administration</h1>
    <p className="muted">Organization {organization}</p>
    <nav className="workspace-nav" aria-label="Administration sections">
      {tabs.map(([id,label]) => <button key={id} type="button" onClick={() => setView(id)} aria-current={view === id ? "page" : undefined}>{label}</button>)}
      {consoleEnabled && <button type="button" onClick={() => setView("console")} aria-current={view === "console" ? "page" : undefined}>Manual gate console</button>}
    </nav>
    {view === "overview" && <StatisticsView/>}
    {view === "people" && <People/>}
    {view === "roles" && <Roles/>}
    {view === "facilities" && <Facilities/>}
    {view === "devices" && <Devices/>}
    {view === "biometrics" && <Biometrics/>}
    {view === "notifications" && <NotificationHistory/>}
    {view === "entitlements" && <Entitlements/>}
    {(view === "access" || view === "commands" || view === "events") && <HistoryView key={view} kind={view}/>}
    {consoleEnabled && <GateConsole active={view === "console"}/>}
  </section>;
}

function App() {
  const session = useSyncExternalStore(administrator.subscribe,administrator.snapshot);
  useEffect(() => { void administrator.restore(); }, []);

  return <>
    <a className="skip" href="#content">Skip to content</a>
    <header className="topbar">
      <div className="identity"><span className="brand-mark" aria-hidden="true">F</span><span>FaceAccess</span></div>
      {session.signedIn && <button type="button" onClick={() => void administrator.logout()}>Sign out</button>}
    </header>
    <main id="content" tabIndex={-1} className="layout">
      <p role="status" id="session-status" aria-atomic="true" className={session.notice ? "notice" : "sr-only"}>{session.notice}</p>
      {session.signedIn ? <Workspace key={session.organization} organization={session.organization}/>
        : <SignIn key={session.organization} organization={session.organization} pending={session.pending} />}
    </main>
  </>;
}

createRoot(document.getElementById("root")!).render(<App />);
