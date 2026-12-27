import {useEffect,useRef,useState} from "react";
import type {FormEvent} from "react";
import {createRoot} from "react-dom/client";
import "./style.css";

type Flow="consent"|"enrollment"|"terminal-password";
type Action="grant"|"renew"|"withdraw"|"enroll"|"revoke";
type Intent={action:Action;consent_id:number|null;policy_version:"isolated-v1"|null};
type Presentation={challenge:string;purpose:string;policy_version:string|null;policy:string|null;term_days:number|null;authorization:string|null};
type Receipt={consent_id:number;state?:string;expires_at?:string|null;template_id?:number;model_name?:string};
const titles={grant:"Grant consent",renew:"Renew consent",withdraw:"Withdraw consent",enroll:"Authorize synthetic enrollment",revoke:"Revoke access password"};
const captureMessages:Record<string,string>={
  INVALID_INPUT:"The synthetic frame is invalid.",NO_FRAME:"No synthetic frame was available.",
  NO_FACE:"No face was detected in the synthetic frame.",MULTIPLE_FACES:"The synthetic frame contained multiple faces.",
  POOR_QUALITY:"The synthetic face did not meet the quality requirements.",
};

class SubjectError extends Error {
  constructor(readonly status:number,message:string) {super(message);}
}

async function post<T>(path:string,body:object,signal:AbortSignal,token?:string):Promise<T> {
  const headers:Record<string,string>={"Content-Type":"application/json","X-FaceAccess-Activation":"1"};
  if(token) headers.Authorization=`Bearer ${token}`;
  const reply=await fetch(path,{method:"POST",headers,body:JSON.stringify(body),signal,credentials:"omit",cache:"no-store",redirect:"error"});
  if(!reply.ok) {
    const error=reply.status===422 ? await reply.json().catch(()=>null) : null;
    throw new SubjectError(reply.status,typeof error?.capture==="string" && Object.hasOwn(captureMessages,error.capture) ?
      captureMessages[error.capture] : reply.status===429 ? "The service is busy. Review the action before trying again." :
        reply.status===422 ? "Check the form values." : "The request was denied. Check your sign-in and the selected consent.");
  }
  return reply.status===204 ? undefined as T : reply.json() as Promise<T>;
}

function Subject() {
  const [flow,setFlow]=useState<Flow>("consent");
  const [action,setAction]=useState<Action>("grant");
  const [passwordAction,setPasswordAction]=useState<"enroll"|"revoke">("enroll");
  const [features,setFeatures]=useState({terminal_password:false,consent:true,enrollment:true});
  const [token,setToken]=useState<string>();
  const [current,setCurrent]=useState<{intent:Intent;policy:Presentation}>();
  const [receipt,setReceipt]=useState<Receipt>();
  const [message,setMessage]=useState("");
  const [busy,setBusy]=useState(false);
  const [locked,setLocked]=useState(false);
  const active=useRef<AbortController|null>(null);
  const terminal=flow==="terminal-password";

  function end() {
    active.current?.abort();
    active.current=null;
    setToken(undefined);setCurrent(undefined);setReceipt(undefined);setBusy(false);
  }
  useEffect(()=>{
    window.addEventListener("pagehide",end);
    return ()=>{window.removeEventListener("pagehide",end);active.current?.abort();};
  },[]);
  useEffect(()=>{
    const controller=new AbortController();
    void fetch("/subject-configuration.json",{cache:"no-store",signal:controller.signal}).then(async reply=>{
      if(!reply.ok) return;
      const config=await reply.json();
      if(controller.signal.aborted) return;
      setFeatures({terminal_password:config.terminal_password===true,consent:config.consent===true,enrollment:config.enrollment===true});
      if(config.consent!==true && config.terminal_password===true) setFlow("terminal-password");
    }).catch(()=>{});
    return ()=>controller.abort();
  },[]);
  useEffect(()=>{
    if(!token) return;
    const timer=window.setTimeout(()=>{end();setMessage("Subject sign-in expired. Sign in again to continue.");},300_000);
    return ()=>window.clearTimeout(timer);
  },[token]);

  async function operation(run:(signal:AbortSignal)=>Promise<void>,mutating=false) {
    if(active.current || locked) return;
    const controller=new AbortController();
    active.current=controller;
    const signal=AbortSignal.any([controller.signal,AbortSignal.timeout(12_000)]);
    setBusy(true);setMessage("");
    try {await run(signal);}
    catch(error) {
      if(controller.signal.aborted) return;
      if(mutating && (!(error instanceof SubjectError) || error.status>=500)) {
        end();setLocked(true);
        setMessage("The result is unknown. Ask an authorized administrator to verify the current record and audit receipt before starting another subject session.");
      } else setMessage(error instanceof SubjectError && error.status<500 ? error.message : "The verification service is unavailable.");
    } finally {
      if(active.current===controller) {active.current=null;setBusy(false);}
    }
  }
  function login(event:FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data=new FormData(event.currentTarget);
    event.currentTarget.reset();
    void operation(async signal=>{
      const result=await post<{token:string}>(`/subject/${flow}/authenticate`,{account:data.get("account"),password:data.get("password")},signal);
      if(!signal.aborted) {setToken(result.token);setMessage("Subject signed in.");}
    });
  }
  function review(event:FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if(!token) return;
    const data=new FormData(event.currentTarget);
    const selected=terminal?passwordAction:flow==="enrollment"?"enroll":action;
    const consent_id=terminal || selected==="grant"?null:Number(data.get("consent_id"));
    if(consent_id!==null && (!Number.isSafeInteger(consent_id) || consent_id<1)) {setMessage("Enter a valid consent ID.");return;}
    const intent:Intent={action:selected,consent_id,policy_version:selected==="grant" || selected==="renew"?"isolated-v1":null};
    setCurrent(undefined);
    void operation(async signal=>{
      const policy=await post<Presentation>(`/subject/${flow}/view`,intent,signal,token);
      if(!signal.aborted) setCurrent({intent,policy});
    });
  }
  function confirm(event:FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if(!token || !current || active.current || locked) return;
    const {intent,policy}=current;
    const password=terminal && intent.action==="enroll" ? new FormData(event.currentTarget).get("password") : undefined;
    event.currentTarget.reset();
    setCurrent(undefined);
    void operation(async signal=>{
      const evidence=await post<{evidence_id:string;request_id:string|null}>(`/subject/${flow}/confirm`,
        {...intent,challenge:policy.challenge,confirmed:true},signal,token);
      const request_id=!terminal && intent.action==="enroll"?evidence.request_id:crypto.randomUUID();
      const body={request_id,evidence_id:evidence.evidence_id,
        ...(intent.consent_id===null?{}:{consent_id:intent.consent_id}),
        ...(intent.policy_version===null?{}:{policy_version:intent.policy_version})};
      const path=terminal?`/subjects/terminal-password/${intent.action}`:
        intent.action==="enroll"?"/biometrics/templates/enroll":`/biometrics/consents/${intent.action}`;
      if(signal.aborted) return;
      if(!terminal && intent.action==="enroll") setMessage("Processing synthetic capture…");
      const result=await post<Receipt>(path,password===undefined?body:{...body,password},signal,token);
      if(!signal.aborted) {
        setReceipt(result);
        setMessage(terminal?(intent.action==="enroll"?"Access password enrolled.":"Access password revoked."):
          intent.action==="enroll"?"Synthetic enrollment recorded.":"Consent action recorded.");
      }
    },true);
  }

  return <>
    <header className="topbar"><div className="identity"><span className="brand-mark" aria-hidden="true">F</span>FaceAccess</div>
      {token && <button type="button" onClick={()=>{end();setMessage("Subject signed out.");}} disabled={busy}>Sign out</button>}
    </header>
    <main className="layout report">
      <div><h1>Biometric consent and enrollment</h1><p>Isolated subject workspace for synthetic testing. Password entry remains available.</p></div>
      <p role="status" className={message?"notice compact-notice":"sr-only"}>{message}</p>
      {!locked && <div className="button-row" aria-label="Subject workflows">
        {features.consent && <button type="button" aria-pressed={flow==="consent"} disabled={busy} onClick={()=>{end();setMessage("");setFlow("consent");}}>Consent</button>}
        {features.enrollment && <button type="button" aria-pressed={flow==="enrollment"} disabled={busy} onClick={()=>{end();setMessage("");setFlow("enrollment");}}>Synthetic capture</button>}
        {features.terminal_password && <button type="button" aria-pressed={terminal} disabled={busy}
          onClick={()=>{end();setMessage("");setFlow("terminal-password");}}>Access password</button>}
      </div>}
      {!token && !locked && <form className="panel sign-in" onSubmit={login}>
        <h2>{flow==="consent"?"Consent sign-in":terminal?"Access password sign-in":"Enrollment sign-in"}</h2>
        <label>Subject account<input name="account" required maxLength={100} autoComplete="off"/></label>
        <label>Subject password<input name="password" type="password" required maxLength={128} autoComplete="off"/></label>
        <button type="submit" className="primary" disabled={busy}>Sign in as subject</button>
      </form>}
      {token && <form className="panel editor-grid" onSubmit={review}>
        {flow==="consent" && <div className="field"><label htmlFor="consent-action">Consent action</label>
          <select id="consent-action" value={action} disabled={busy} onChange={event=>{
          setAction(event.target.value as Action);setCurrent(undefined);
        }}><option value="grant">Grant consent</option><option value="renew">Renew consent</option><option value="withdraw">Withdraw consent</option></select></div>}
        {terminal && <div className="field"><label htmlFor="password-action">Password action</label>
          <select id="password-action" value={passwordAction} disabled={busy} onChange={event=>{
            setPasswordAction(event.target.value as "enroll"|"revoke");setCurrent(undefined);
          }}><option value="enroll">Enroll access password</option><option value="revoke">Revoke access password</option></select></div>}
        {!terminal && (flow==="enrollment" || action!=="grant") && <label>Consent ID<input name="consent_id" inputMode="numeric"
          maxLength={16} pattern="[1-9][0-9]{0,15}" required onChange={()=>setCurrent(undefined)}/></label>}
        <button type="submit" disabled={busy}>Review action</button>
      </form>}
      {current && <section className="panel management-section" aria-labelledby="subject-confirmation">
        <h2 id="subject-confirmation">{terminal && current.intent.action==="enroll"?"Enroll access password":titles[current.intent.action]}</h2>
        {current.policy.policy && <p>{current.policy.policy}</p>}
        {terminal ? <p>{current.intent.action==="enroll"?"Authorize an access password for the isolated terminal.":
          "Revoke the current access password and its outstanding terminal proofs."}</p> :
          <p>Purpose: Face entry ({current.policy.purpose}){current.policy.policy_version && ` · Policy version ${current.policy.policy_version}`}
            {current.policy.term_days && ` · Term ${current.policy.term_days} days`}</p>}
        {current.policy.authorization && <p>{current.policy.authorization}</p>}
        {current.intent.consent_id && <p>Consent #{current.intent.consent_id}</p>}
        {current.intent.action==="withdraw" && <p>Withdrawal makes the associated templates unavailable. Password entry remains available.</p>}
        <form className="management-section" onSubmit={confirm}>
          {terminal && current.intent.action==="enroll" && <label>New access password
            <input name="password" type="password" autoComplete="new-password" minLength={15} maxLength={128} required/></label>}
          <div className="button-row"><button type="submit" className="primary" disabled={busy}>Confirm and apply</button>
            <button type="button" onClick={()=>setCurrent(undefined)} disabled={busy}>Cancel</button></div>
        </form>
      </section>}
      {receipt && <section className="panel management-section" aria-label="Recorded result">
        <p>Consent #{receipt.consent_id}{receipt.state && ` · ${receipt.state}`}{receipt.expires_at && ` · Expires ${receipt.expires_at}`}</p>
        {receipt.template_id && <p>Template #{receipt.template_id} · {receipt.model_name}</p>}
      </section>}
    </main>
  </>;
}

createRoot(document.getElementById("root")!).render(<Subject/>);
