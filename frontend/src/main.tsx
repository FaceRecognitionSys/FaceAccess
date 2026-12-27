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
  const [capabilities,setCapabilities]=useState<Set<string>>();
  const [expanded,setExpanded]=useState(false);
  const [limited,setLimited]=useState(false);
  const [consoleEnabled,setConsoleEnabled] = useState(false);
  useEffect(() => {
    const controller = new AbortController();
    // Migration 0011 confines this shell to the seeded system Administrator.
    // The role projection is only a display hint. Every operation is checked live.
    type RolesPage={roles:{system:boolean;name:string;capabilities:string[]}[]};
    const signal=AbortSignal.any([controller.signal,AbortSignal.timeout(8000)]);
    void Promise.all([
      administrator.request<RolesPage>("roles/list",{after:0},signal).catch(()=>null),
      administrator.request<void>("probe",{},signal).then(()=>true,()=>false)
    ]).then(([page,audit])=>{
      if(controller.signal.aborted) return;
      const role=page?.roles?.find(item=>item.system && item.name==="Administrator");
      const allowed=new Set(role?.capabilities??["manage_users"]);
      if(audit) allowed.add("view_audit_logs");
      else allowed.delete("view_audit_logs");
      setLimited(!role);
      setCapabilities(allowed);
      if(!allowed.has("view_access_logs")) setView("people");
    });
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
  },[view,capabilities]);
  if(!capabilities) return <p role="status">Loading workspaces…</p>;
  const can=(code:string)=>capabilities.has(code);
  const showConsole=consoleEnabled && can("manual_gate_control") && can("manage_locations") && can("view_access_logs");
  const sections=[
    ["Overview",[["overview","Overview","view_access_logs"]]],
    ["Administration",[["people","People","manage_users"],["roles","Roles","manage_roles"]]],
    ["Resources",[["facilities","Facilities","manage_locations"],["devices","Devices","manage_devices"]]],
    ["Access",[["entitlements","Entitlements","manage_access_plans manage_subscriptions manage_access_permissions"],
      ["biometrics","Biometrics","manage_biometrics"]]],
    ["Reports",[["access","Access decisions","view_access_logs"],["commands","Gate commands","view_access_logs"],
      ["events","Gate events","view_access_logs"],["notifications","Notifications","view_notification_history"],
      ["audit","Administrative audit","view_audit_logs"]]],
    ["Simulation",[["console","Manual gate console","manual_gate_control"]]]
  ] as const;
  return <section className="workspace" ref={workspace}>
    <div className="workspace-header">
      <div><h1>Administration</h1><p className="muted">Organization {organization}</p></div>
      <button className="menu-toggle" aria-controls="workspace-menu" aria-expanded={expanded}
        onClick={()=>setExpanded(!expanded)}>Menu</button>
    </div>
    {limited && <p role="status">Limited navigation. Role information is unavailable. Reload to check again.</p>}
    <nav id="workspace-menu" className="workspace-nav" data-open={expanded} aria-label="Administration sections">
      {sections.map(([group,items])=>{
        const visible=items.filter(([id,,codes])=>id==="console"?showConsole:codes.split(" ").some(can));
        return visible.length>0 && <div key={group} role="group" aria-label={group}>
          <span aria-hidden="true">{group}</span>
          {visible.map(([id,label])=><button type="button" key={id} aria-current={view===id?"page":undefined}
            onClick={()=>{setView(id);setExpanded(false);
              if(view===id) workspace.current?.querySelector<HTMLElement>(".report:not([hidden]) h2")?.focus();
            }}>{label}</button>)}
        </div>;
      })}
    </nav>
    {view === "overview" && <StatisticsView/>}
    {view === "people" && <People canAssign={can("manage_roles")}/>}
    {view === "roles" && <Roles/>}
    {view === "facilities" && <Facilities/>}
    {view === "devices" && <Devices/>}
    {view === "biometrics" && <Biometrics/>}
    {view === "notifications" && <NotificationHistory/>}
    {view === "entitlements" && <Entitlements capabilities={capabilities}/>}
    {(view === "audit" || view === "access" || view === "commands" || view === "events") && <HistoryView key={view} kind={view}/>}
    {showConsole && <GateConsole active={view === "console"}/>}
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
