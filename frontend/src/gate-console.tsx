import {useEffect, useRef, useState} from "react";
import type {FormEvent} from "react";
import {administrator, ApiError} from "./session";
import {displayEnum} from "./dashboard";
import type {CommandRow} from "./dashboard";

const reasons = {
  OPEN:["AUTHORIZED_VISITOR","SERVICE_ACCESS"],
  CLOSE:["SECURE_AREA","END_OF_SERVICE"],
  STOP:["UNEXPECTED_MOVEMENT","OPERATOR_SAFETY_CHECK"],
} as const;
type Operation = keyof typeof reasons;
type Point = {access_point_id:number;name:string;effective_active:boolean;type:string};
type PointPage = {items:Point[];next_after:number|null};
type Receipt = {command_id:string;status:string;expires_at:string};
type Intent = {request_id:string;access_point_id:number;operation:Operation;reason:string};
type Outcome = Receipt & {provenance?:string; acknowledged_at?:string|null; completed_at?:string|null};
type Phase = "idle"|"confirm"|"sending"|"unknown"|"reconfirm"|"recorded"|"denied";

function validReceipt(receipt:Receipt): boolean {
  return typeof receipt?.command_id === "string" && Number.isFinite(Date.parse(receipt.expires_at)) &&
    ["PENDING","ACKNOWLEDGED","COMPLETED","FAILED","CANCELLED","EXPIRED"].includes(receipt.status);
}

export function GateConsole({active}: {active:boolean}) {
  const pointsRequest = useRef<AbortController|null>(null);
  const mutation = useRef<AbortController|null>(null);
  const history = useRef<AbortController|null>(null);
  const returnFocus = useRef(false);
  const review = useRef<HTMLButtonElement>(null);
  const reconcile = useRef<HTMLButtonElement>(null);
  const busy = useRef(false);
  const [points,setPoints] = useState<Point[]>([]);
  const [cursor,setCursor] = useState<number|null>(null);
  const [prefix,setPrefix] = useState("");
  const [pointMessage,setPointMessage] = useState("");
  const [selection,setSelection] = useState<Point|null>(null);
  const [operation,setOperation] = useState<Operation>("OPEN");
  const [reason,setReason] = useState("");
  const [phase,setPhase] = useState<Phase>("idle");
  const [intent,setIntent] = useState<Intent|null>(null);
  const [outcome,setOutcome] = useState<Outcome|null>(null);
  const [statusMessage,setStatusMessage] = useState("");
  const [clock,setClock] = useState(Date.now());

  async function loadPoints(after=0) {
    pointsRequest.current?.abort();
    const controller = new AbortController();
    pointsRequest.current = controller;
    setPointMessage("Loading access points…");
    try {
      const page = await administrator.request<PointPage>("facilities/access-points/list", {
        after,prefix:prefix.trim() || null,effective_active:true,
      },controller.signal);
      if (controller.signal.aborted) return;
      setPoints(page.items);
      setCursor(page.next_after);
      setSelection(null);
      setPointMessage(page.items.length ? "" : "No eligible access points in this page.");
    } catch (error) {
      if (!controller.signal.aborted) setPointMessage(error instanceof ApiError ? error.message : "Access points are unavailable.");
    }
  }

  useEffect(() => () => {
    pointsRequest.current?.abort();
    mutation.current?.abort();
    history.current?.abort();
  },[]);
  useEffect(() => {
    if (!active || outcome?.status !== "PENDING") return;
    const timer = window.setTimeout(() => setClock(Date.now()),Math.max(0,Date.parse(outcome.expires_at)-Date.now()+5));
    return () => window.clearTimeout(timer);
  },[active,outcome]);

  useEffect(() => {
    if (!active || !returnFocus.current) return;
    if (phase === "idle") review.current?.focus();
    if (phase === "unknown") reconcile.current?.focus();
    returnFocus.current = false;
  },[phase,active]);

  function cancelReview() {
    returnFocus.current = true;
    if (phase === "reconfirm") setPhase("unknown");
    else { setIntent(null); setPhase("idle"); }
  }

  function prepare(event:FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selection || !reasons[operation].some(value => value === reason) || phase !== "idle") return;
    setIntent({request_id:crypto.randomUUID(),access_point_id:selection.access_point_id,operation,reason});
    setPhase("confirm");
  }

  async function submit() {
    if (!intent || busy.current || (phase !== "confirm" && phase !== "reconfirm")) return;
    busy.current = true;
    mutation.current = new AbortController();
    const controller = mutation.current;
    const timeout = AbortSignal.timeout(5000);
    setPhase("sending");
    setStatusMessage("Submitting the simulated command…");
    try {
      const receipt = await administrator.request<Receipt>("gate-commands/manual",intent,AbortSignal.any([controller.signal,timeout]));
      if (!validReceipt(receipt)) throw new Error("Unconfirmed command result");
      setOutcome(receipt);
      setClock(Date.now());
      setPhase("recorded");
      setStatusMessage("Command recorded by the server.");
    } catch (error) {
      if (controller.signal.aborted) return;
      if (!timeout.aborted && error instanceof ApiError && [403,422,429].includes(error.status)) {
        setPhase("denied");
        setStatusMessage(error.status === 403 ? "Command denied. Check your permission and sign in again for fresh MFA." : error.message);
      } else {
        setPhase("unknown");
        setStatusMessage("Command status is unknown. No automatic retry was sent.");
      }
    } finally {
      busy.current = false;
    }
  }

  async function checkStatus() {
    if (!outcome || !intent) return;
    history.current?.abort();
    const controller = new AbortController();
    history.current = controller;
    setStatusMessage("Checking command history…");
    try {
      const epoch = Date.parse(outcome.expires_at);
      const scope = {access_point_id:intent.access_point_id,source:"MANUAL",command_type:intent.operation,
        from_at:new Date(epoch-120000).toISOString(),to_at:new Date(epoch+1000).toISOString()};
      let next: string|null = null;
      for (let page=0; page<5; page++) {
        const result: {items:CommandRow[];next_cursor:string|null} = await administrator.request(
          "gate-history/commands/list",{...scope,cursor:next},controller.signal);
        if (controller.signal.aborted || controller !== history.current) return;
        const updated = result.items.find(row => row.command_id === outcome.command_id);
        if (updated) {
          setClock(Date.now());
          setOutcome(updated);
          setStatusMessage("Command status updated from history.");
          return;
        }
        next = result.next_cursor;
        if (!next) break;
      }
      setStatusMessage("Command was not found in the recent history page range.");
    } catch (error) {
      if (!controller.signal.aborted) setStatusMessage(error instanceof ApiError ? error.message : "Command history is unavailable.");
    }
  }

  function reset() {
    setPhase("idle");setIntent(null);setOutcome(null);setStatusMessage("");setReason("");
    history.current?.abort();
  }
  const locked = phase !== "idle";
  const visibleStatus = outcome?.status === "PENDING" && clock >= Date.parse(outcome.expires_at)
    ? "Expired before a recorded acknowledgement" : outcome ? displayEnum(outcome.status) : "";

  return <section className="report" aria-labelledby="console-title" hidden={!active}>
    <div><h2 id="console-title">Manual gate console</h2><p className="simulation-note">Simulation only. Commands cannot move physical hardware.</p></div>
    <form className="filters panel" onSubmit={event => {event.preventDefault();void loadPoints();}}>
      <label>Find access points<input value={prefix} maxLength={100} disabled={locked} onChange={event => {
        pointsRequest.current?.abort();setPrefix(event.target.value);setPoints([]);setCursor(null);setSelection(null);
      }}/></label>
      <button type="submit" disabled={locked}>Load access points</button>
      {cursor !== null && <button type="button" disabled={locked} onClick={() => void loadPoints(cursor)}>More access points</button>}
      <p role="status" className={pointMessage ? "" : "sr-only"}>{pointMessage}</p>
    </form>
    <form className="panel command-form" onSubmit={prepare}>
      <div className="field"><label htmlFor="gate-target">Access point</label><select id="gate-target" required disabled={locked}
        value={selection?.access_point_id ?? ""} onChange={event => setSelection(points.find(point => point.access_point_id === Number(event.target.value)) ?? null)}>
        <option value="">Choose an access point</option>
        {points.filter(point => point.effective_active).map(point => <option key={point.access_point_id} value={point.access_point_id}>
          {point.name} (#{point.access_point_id})
        </option>)}
      </select></div>
      <div className="field"><label htmlFor="gate-operation">Operation</label><select id="gate-operation" value={operation} disabled={locked}
        onChange={event => {setOperation(event.target.value as Operation);setReason("");}}>
        {Object.keys(reasons).map(value => <option key={value} value={value}>{value}</option>)}
      </select></div>
      <div className="field"><label htmlFor="gate-reason">Reason</label><select id="gate-reason" value={reason} disabled={locked} required
        onChange={event => setReason(event.target.value)}>
        <option value="">Choose a reason</option>
        {reasons[operation].map(value => <option key={value} value={value}>{displayEnum(value)}</option>)}
      </select></div>
      <button ref={review} type="submit" className="primary" disabled={locked || !selection || !reason}>Review command</button>
    </form>
    {intent && (phase === "confirm" || phase === "reconfirm") && <section className="panel command-confirm" aria-labelledby="confirm-title">
      {phase === "reconfirm" && <p role="alert">An unrecorded command may be accepted now. Confirm only if the operation is still safe.</p>}
      <h3 id="confirm-title">Confirm simulated {intent.operation}</h3>
      <p>{selection?.name} (#{intent.access_point_id}) · {displayEnum(intent.reason)}</p>
      <div className="button-row"><button type="button" className="primary" onClick={() => void submit()}>Confirm command</button>
        <button type="button" autoFocus onClick={cancelReview}>Cancel</button></div>
    </section>}
    <p role="status" className={statusMessage ? "" : "sr-only"}>{statusMessage}</p>
    {phase === "unknown" && <div className="panel command-confirm"><p>Reconciliation uses the original request. If it was never recorded, the server may accept it now.</p>
      <button ref={reconcile} type="button" onClick={() => setPhase("reconfirm")}>Reconcile original request</button></div>}
    {phase === "denied" && <button type="button" onClick={reset}>Clear denied command</button>}
    {outcome && <section className="panel command-confirm" aria-labelledby="command-result">
      <h3 id="command-result">{visibleStatus}</h3><p className="muted">Command {outcome.command_id}</p>
      {outcome.acknowledged_at && <p>Simulator acknowledged at {outcome.acknowledged_at}.</p>}
      {outcome.completed_at && <p>Simulated outcome recorded at {outcome.completed_at}.</p>}
      <div className="button-row"><button type="button" onClick={() => void checkStatus()}>Check command status</button>
        <button type="button" onClick={reset}>New command</button></div>
    </section>}
  </section>;
}
