import {useEffect,useRef,useState} from "react";
import type {FormEvent} from "react";
import {createRoot} from "react-dom/client";
import "./style.css";

function Terminal() {
  const pending=useRef<AbortController|null>(null);
  const [busy,setBusy]=useState(false);
  const [unknown,setUnknown]=useState(false);
  const [message,setMessage]=useState("");
  useEffect(()=>()=>pending.current?.abort(),[]);

  async function submit(event:FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if(pending.current || unknown) return;
    const values=new FormData(event.currentTarget);
    event.currentTarget.reset();
    const controller=new AbortController();
    pending.current=controller;setBusy(true);setMessage("");
    try {
      const reply=await fetch("/terminal/check",{method:"POST",cache:"no-store",redirect:"error",credentials:"omit",
        headers:{"Content-Type":"application/json","X-FaceAccess-Activation":"1"},
        body:JSON.stringify({request_id:crypto.randomUUID(),username:values.get("username"),password:values.get("password")}),
        signal:AbortSignal.any([controller.signal,AbortSignal.timeout(12_000)])});
      if(controller.signal.aborted) return;
      if(reply.status===403) {setMessage("Authentication could not be verified.");return;}
      if(reply.status===429) {setMessage("The terminal is busy. Wait before starting a new request.");return;}
      if(reply.status===422) {setMessage("Check your username and password.");return;}
      if(!reply.ok) throw new Error("Terminal unavailable");
      const outcome=(await reply.json()).result;
      if(controller.signal.aborted) return;
      if(outcome!=="GRANTED" && outcome!=="DENIED") throw new Error("Unknown decision");
      setMessage(outcome==="GRANTED"?"Access decision: granted.":"Access decision: denied.");
    } catch {
      if(!controller.signal.aborted) {
        setUnknown(true);
        setMessage("The result is unknown. Check with an authorized operator before starting a new request.");
      }
    } finally {
      pending.current=null;
      if(!controller.signal.aborted) setBusy(false);
    }
  }
  return <>
    <header className="topbar"><div className="identity"><span className="brand-mark" aria-hidden="true">F</span>FaceAccess</div></header>
    <main className="layout report">
      <div><h1>Terminal password access</h1><p>Isolated access decision. This terminal does not control a physical gate.</p></div>
      <form className="panel sign-in" onSubmit={submit}>
        <label>Username<input name="username" required maxLength={100} autoComplete="off"/></label>
        <label>Access password<input name="password" type="password" required maxLength={128} autoComplete="off"/></label>
        <button className="primary" type="submit" disabled={busy || unknown}>Check access</button>
      </form>
      <p role="status" className={message?"notice compact-notice":"sr-only"}>{message}</p>
      {unknown && <button type="button" onClick={()=>{setUnknown(false);setMessage("");}}>Start a new request</button>}
    </main>
  </>;
}

createRoot(document.getElementById("root")!).render(<Terminal/>);
