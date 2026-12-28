import {useEffect, useLayoutEffect, useRef, useState, useSyncExternalStore} from "react";
import type {FormEvent} from "react";
import {createRoot} from "react-dom/client";
import {administrator, ApiError, claims, post} from "./session";
import {DataTable, displayEnum, FilterForm, HistoryView, operatorFilters, StatisticsView} from "./dashboard";
import {Organization} from "./organization";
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

function SignIn({organization, pending, operatorLogin}: {organization: number | null; pending: boolean;
  operatorLogin?:(org:number,username:string,password:string,code:string)=>void}) {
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
    if(operatorLogin) operatorLogin(organization,username,password,code);
    else void administrator.login(organization,username,password,code);
  }

  return <form className="panel sign-in" aria-labelledby="sign-in-title" aria-describedby="session-status" aria-busy={pending} onSubmit={submit}>
    <h1 id="sign-in-title">{operatorLogin?"Receptionist":"Administrator"} sign-in</h1>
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
  const [view,setView] = useState<"profile"|"overview"|HistoryKind|"console"|"people"|"roles"|"facilities"|"devices"|"entitlements"|"biometrics"|"notifications">("overview");
  const [capabilities,setCapabilities]=useState<Set<string>>();
  const [expanded,setExpanded]=useState(false);
  const menuButton=useRef<HTMLButtonElement>(null);
  function closeMenu(event: React.KeyboardEvent) {
    if(event.key==="Escape" && expanded && menuButton.current?.getClientRects().length) {
      event.preventDefault();
      setExpanded(false);
      menuButton.current.focus();
    }
  }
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
    ["Administration",[["profile","Organization profile",""],["people","People","manage_users"],["roles","Roles","manage_roles"]]],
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
      <button ref={menuButton} onKeyDown={closeMenu} className="menu-toggle" aria-controls="workspace-menu" aria-expanded={expanded}
        onClick={()=>setExpanded(!expanded)}>Menu</button>
    </div>
    {limited && <p role="status">Limited navigation. Role information is unavailable. Reload to check again.</p>}
    <nav onKeyDown={closeMenu} id="workspace-menu" className="workspace-nav" data-open={expanded} aria-label="Administration sections">
      {sections.map(([group,items])=>{
        const visible=items.filter(([id,,codes])=>id==="console"?showConsole:id==="profile"||codes.split(" ").some(can));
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
    {view === "profile" && <Organization/>}
    {view === "facilities" && <Facilities/>}
    {view === "devices" && <Devices/>}
    {view === "biometrics" && <Biometrics/>}
    {view === "notifications" && <NotificationHistory/>}
    {view === "entitlements" && <Entitlements capabilities={capabilities}/>}
    {(view === "audit" || view === "access" || view === "commands" || view === "events") && <HistoryView key={view} kind={view}/>}
    {showConsole && <GateConsole active={view === "console"}/>}
  </section>;
}

type OperatorPage={items:{occurred_at:string;access_point_id:number;authentication_method:string;result:string}[];next_cursor:string|null};

function Reception() {
  const [session,setSession]=useState<ReturnType<typeof claims>>();
  const [message,setMessage]=useState("");
  const [pending,setPending]=useState(false);
  const [page,setPage]=useState<OperatorPage>();
  const scope=useRef<object>({});
  const active=useRef<AbortController|null>(null);
  const heading=useRef<HTMLHeadingElement>(null);

  function clear() {
    active.current?.abort();
    setPage(undefined);
    setPending(false);
  }
  function end(message:string) {
    clear();
    setSession(undefined);
    setMessage(message);
  }
  useEffect(()=>{
    heading.current?.focus();
    if(!session) return;
    const timer=setTimeout(()=>end("Session expired. Sign in again."), Math.max(0,session.expiresAt-Date.now()));
    return ()=>clearTimeout(timer);
  },[session]);

  async function login(organization:number,username:string,password:string,code:string) {
    setPending(true);
    setMessage("Signing in…");
    try {
      const result=await post<{access_token:string}>("login",{organization,username,password,code},undefined,AbortSignal.timeout(8000),true);
      setSession(claims(organization,result));
      setMessage("Choose filters and load the report.");
    } catch {setMessage("Sign-in was denied or unavailable.");}
    finally {setPending(false);}
  }
  async function read(cursor?:string) {
    if(!session) return;
    clear();
    const request=new AbortController();
    active.current=request;
    setMessage("Loading…");
    try {
      const data=await post<OperatorPage>("access-history/list",{...scope.current,organization:session.organization,cursor},
        session.token,AbortSignal.any([request.signal,AbortSignal.timeout(8000)]),true);
      if(request.signal.aborted) return;
      if(Date.now()>=session.expiresAt) return end("Session expired. Sign in again.");
      setPage(data);
      setMessage(data.items.length?"":"No matching records.");
    } catch(error) {
      if(request.signal.aborted) return;
      if(error instanceof ApiError && error.status===403) return end("Session unavailable. Sign in again.");
      setMessage(error instanceof ApiError && error.status===422?"Choose a UTC interval of up to 24 hours.":"Report unavailable.");
    }
  }
  async function logout() {
    if(!session) return;
    end("Signing out…");
    setPending(true);
    try {
      await post("logout",{organization:session.organization},session.token,AbortSignal.timeout(8000),true);
      setMessage("Signed out.");
    } catch {setMessage("Local session cleared. Server sign-out could not be confirmed.");}
    finally {setPending(false);}
  }
  return <main className="layout">
    <p id="session-status" role="status">{message}</p>
    {!session ? <SignIn organization={null} pending={pending} operatorLogin={login}/> :
      <section className="report">
        <h1 tabIndex={-1} ref={heading}>Reception · Organization {session.organization}</h1>
        <button type="button" onClick={logout}>Sign out</button>
        <p>Authorization decisions only. Use a UTC interval of up to 24 hours. Sign in again after five minutes.</p>
        <FilterForm filters={operatorFilters} change={()=>{clear();setMessage("Filters changed.");}}
          submit={values=>{scope.current=values;void read();}}/>
        {page && page.items.length>0 && <DataTable caption="Recent decisions" headers={["UTC","Point","Method","Decision"]}
          rows={page.items.map(r=>[r.occurred_at,r.access_point_id,displayEnum(r.authentication_method),displayEnum(r.result)])}/>}
        {page?.next_cursor && <button type="button" onClick={()=>void read(page.next_cursor!)}>Next page</button>}
      </section>}
  </main>;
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

createRoot(document.getElementById("root")!).render(location.pathname==="/operator"?<Reception/>:<App/>);
