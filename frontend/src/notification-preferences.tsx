import {useEffect,useRef,useState} from "react";
import type {FormEvent} from "react";
import {createRoot} from "react-dom/client";
import "./style.css";

type Channel="EMAIL"|"WHATSAPP";
type Preference={channel:Channel;event_type:string;enabled:boolean;revision:number;verified:boolean;eligible:boolean;channel_enabled:boolean};
type Challenge={channel:Channel;challenge_id:string;expires_at:string};
const channels:Channel[]=["EMAIL","WHATSAPP"];
const label=(channel:Channel)=>channel==="EMAIL"?"Email":"WhatsApp";
const eventName=(code:string)=>code.toLowerCase().replaceAll("_"," ");

function Preferences() {
  const [token,setToken]=useState("");
  const [values,setValues]=useState<Preference[]>([]);
  const [challenge,setChallenge]=useState<Challenge>();
  const [message,setMessage]=useState("");
  const [busy,setBusy]=useState(false);
  const [review,setReview]=useState<Preference>();
  const working=useRef<AbortController|null>(null);

  async function request<T>(operation:string,body:object,signal:AbortSignal,bearer=token):Promise<T> {
    const headers:Record<string,string>={"Content-Type":"application/json","X-FaceAccess-Activation":"1"};
    if(bearer) headers.Authorization=`Bearer ${bearer}`;
    const reply=await fetch(`/notifications/${operation}`,{method:"POST",headers,body:JSON.stringify(body),
      credentials:"omit",cache:"no-store",redirect:"error",signal});
    if(!reply.ok) throw reply.status;
    return reply.json() as Promise<T>;
  }
  async function load(signal:AbortSignal,bearer=token) {
    const result=await request<{items:Preference[]}>("read",{},signal,bearer);
    if(!signal.aborted) setValues(result.items);
  }
  function clear() {
    working.current?.abort();working.current=null;
    setToken("");setValues([]);setChallenge(undefined);setReview(undefined);setBusy(false);
  }
  useEffect(()=>{
    window.addEventListener("pagehide",clear);
    return ()=>{window.removeEventListener("pagehide",clear);working.current?.abort();};
  },[]);
  useEffect(()=>{
    if(!challenge) return;
    const expiry=window.setTimeout(()=>setChallenge(undefined),Math.max(0,Date.parse(challenge.expires_at)-Date.now()));
    return ()=>window.clearTimeout(expiry);
  },[challenge]);
  useEffect(()=>{
    if(!token) return;
    const expiry=window.setTimeout(()=>{clear();setMessage("Subject sign-in expired.");},300_000);
    return ()=>window.clearTimeout(expiry);
  },[token]);

  async function run(work:(signal:AbortSignal)=>Promise<void>,reconcile=false) {
    if(working.current) return;
    const control=new AbortController();
    working.current=control;
    setBusy(true);setMessage("");
    try {await work(AbortSignal.any([control.signal,AbortSignal.timeout(10_000)]));}
    catch(error) {
      if(control.signal.aborted) return;
      if(reconcile) setValues([]);
      setMessage(typeof error==="number" && error<500 ?
        "Request denied. Check the verification or reload current preferences." :
        "The service could not confirm the result. Reload current preferences before submitting another change.");
    } finally {
      if(working.current===control) {working.current=null;setBusy(false);}
    }
  }
  function signIn(event:FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form=new FormData(event.currentTarget);
    event.currentTarget.reset();
    void run(async signal=>{
      const result=await request<{token:string}>("authenticate",{account:form.get("account"),password:form.get("password")},signal,"");
      await load(signal,result.token);
      if(!signal.aborted) {setToken(result.token);setMessage("Subject signed in.");}
    });
  }
  function verify(event:FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if(!challenge) return;
    const code=new FormData(event.currentTarget).get("code");
    event.currentTarget.reset();
    void run(async signal=>{
      await request("confirm",{channel:challenge.channel,challenge_id:challenge.challenge_id,code},signal);
      setChallenge(undefined);
      await load(signal);
      setMessage("Destination verified.");
    },true);
  }
  function apply() {
    if(!review) return;
    setReview(undefined);
    void run(async signal=>{
      await request("change",{channel:review.channel,event_type:review.event_type,request_id:crypto.randomUUID(),
        enabled:!review.enabled,expected_revision:review.revision,policy_version:"notifications-isolated-v1"},signal);
      await load(signal);
      setMessage("Preference saved.");
    },true);
  }
  return <>
    <header className="topbar"><div className="identity"><span className="brand-mark" aria-hidden="true">F</span>FaceAccess</div>
      {token && <button type="button" disabled={busy} onClick={()=>{clear();setMessage("Signed out.");}}>Sign out</button>}
    </header>
    <main className="layout report">
      <div><h1>Notification preferences</h1><p>Choose email, WhatsApp, both or neither for each event. This isolated workspace uses a synthetic inbox.</p></div>
      <p role="status" className={message?"notice compact-notice":"sr-only"}>{message}</p>
      {!token ? <form className="panel sign-in" onSubmit={signIn}>
        <label>Subject account<input name="account" maxLength={100} required autoComplete="off"/></label>
        <label>Subject password<input name="password" type="password" maxLength={128} required autoComplete="off"/></label>
        <button className="primary" type="submit" disabled={busy}>Sign in as subject</button>
      </form> : <>
        <div className="button-row"><button type="button" disabled={busy} onClick={()=>void run(signal=>load(signal))}>Reload preferences</button></div>
        <div className="panel management-section" aria-label="Verify notification destinations">
          {channels.map(channel=>{
            const item=values.find(value=>value.channel===channel);
            return <div key={channel} className="button-row">
              <p>{label(channel)} destination {item?.verified?"verified":"unverified"}</p>
              {item?.channel_enabled && !item.verified && <button type="button" disabled={busy} onClick={()=>void run(async signal=>{
                setChallenge(undefined);
                const result=await request<Omit<Challenge,"channel">>("issue",{channel},signal);
                setChallenge({...result,channel});setMessage("Challenge sent to the isolated inbox.");
              })}>Verify {label(channel)}</button>}
            </div>;
          })}
          {challenge && <form className="editor-grid" onSubmit={verify}>
            <label>{label(challenge.channel)} verification code<input name="code" required maxLength={43} autoComplete="off" pattern="[A-Za-z0-9_\-]{43}"/></label>
            <button type="submit" disabled={busy}>Confirm destination</button>
          </form>}
        </div>
        {[...new Set(values.map(item=>item.event_type))].map(event=><fieldset key={event} className="panel management-section">
          <legend>{eventName(event)}</legend>
          <div className="button-row">{values.filter(item=>item.event_type===event).map(item=><button type="button" key={item.channel}
            aria-pressed={item.enabled} disabled={busy || Boolean(review) || (!item.enabled && (!item.verified || !item.channel_enabled || !item.eligible))}
            aria-label={`${label(item.channel)} for ${eventName(event)}`} onClick={()=>setReview(item)}>
            {label(item.channel)} {item.enabled?"on":"off"}
          </button>)}</div>
        </fieldset>)}
        {review && <section className="confirm-action" aria-label="Confirm notification preference">
          <p>{review.enabled?"Withdraw":"Opt in to"} {label(review.channel)} for {eventName(review.event_type)}.</p>
          <p>Policy notifications-isolated-v1. Withdrawal cancels affected queued notifications.</p>
          <div className="button-row"><button type="button" onClick={apply} disabled={busy}>Confirm preference</button>
            <button type="button" onClick={()=>setReview(undefined)}>Cancel</button></div>
        </section>}
      </>}
    </main>
  </>;
}

createRoot(document.getElementById("root")!).render(<Preferences/>);
