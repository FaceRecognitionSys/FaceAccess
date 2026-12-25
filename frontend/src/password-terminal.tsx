import {useEffect,useRef,useState} from "react";
import type {FormEvent} from "react";
import {createRoot} from "react-dom/client";
import "./style.css";

function Terminal() {
  const pending=useRef<AbortController|null>(null);
  const [busy,setBusy]=useState(false);
  const [unknown,setUnknown]=useState(false);
  const [message,setMessage]=useState("");
  const [faceEnabled,setFaceEnabled]=useState(false);
  const [facePending,setFacePending]=useState(false);
  useEffect(()=>{
    const controller=new AbortController();
    void fetch("/configuration.json",{cache:"no-store",redirect:"error",signal:controller.signal})
      .then(reply=>reply.ok?reply.json():null).then(config=>setFaceEnabled(config?.synthetic_face===true)).catch(()=>{});
    return ()=>{controller.abort();pending.current?.abort();};
  },[]);

  async function checkFace() {
    if(pending.current || unknown) return;
    const controller=new AbortController();
    pending.current=controller;setBusy(true);setFacePending(true);setMessage("Checking synthetic face access…");
    try {
      const reply=await fetch("/terminal/face",{method:"POST",cache:"no-store",redirect:"error",credentials:"omit",
        headers:{"Content-Type":"application/json","X-FaceAccess-Activation":"1"},
        body:JSON.stringify({request_id:crypto.randomUUID()}),
        signal:AbortSignal.any([controller.signal,AbortSignal.timeout(8_000)])});
      if(controller.signal.aborted) return;
      if(reply.status===403) {setMessage("Face access could not be verified. Try your access password.");return;}
      if(reply.status===429) {setMessage("The terminal is busy. Wait before starting a new request.");return;}
      if(!reply.ok) throw new Error("Terminal unavailable");
      const outcome=(await reply.json()).result;
      if(controller.signal.aborted) return;
      if(outcome!=="GRANTED" && outcome!=="DENIED") throw new Error("Unknown decision");
      setMessage(outcome==="GRANTED"?"Access decision: granted.":"Access decision: denied. Try your access password.");
    } catch {
      if(!controller.signal.aborted) {
        setUnknown(true);
        setMessage("Face access is unavailable. The result is unknown. Check with an authorized operator.");
      }
    } finally {
      pending.current=null;
      if(!controller.signal.aborted) {setBusy(false);setFacePending(false);}
    }
  }

  function cancelFace() {
    pending.current?.abort();
    setUnknown(true);setFacePending(false);setBusy(false);
    setMessage("Face check cancelled. Check with an authorized operator if a decision was already recorded.");
  }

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
      <div><h1>{faceEnabled?"Access terminal":"Terminal password access"}</h1><p>Isolated access decision. This terminal does not control a physical gate.</p></div>
      {faceEnabled && <section className="panel sign-in" aria-label="Synthetic facial access">
        <button className="primary" type="button" disabled={busy || unknown} onClick={()=>void checkFace()}>Check synthetic face access</button>
        {facePending && <button type="button" onClick={cancelFace}>Cancel face check</button>}
      </section>}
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
