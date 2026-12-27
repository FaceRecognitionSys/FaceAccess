import {useEffect, useId, useRef, useState} from "react";
import type {FormEvent, ReactNode} from "react";
import {administrator, ApiError} from "./session";

type Filter = {name:string; label:string; kind:"date"|"date-time"|"number"|"text"|"choice"; options?:readonly string[]};
type Values = Record<string,string|number|null>;
type Cursor = string | {occurred_at:string;record_id:number} | null;
type AuditRow = {audit_log_id:number; occurred_at:string; actor_type:string; actor_user_id:number|null;
  action:string; target_type:string; outcome:string};
type AccessRow = {access_log_id:number; occurred_at:string; access_point_id:number; device_id:number|null;
  user_id:number|null; anonymized:boolean; result:string; authentication_method:string; location_time_zone:string};
export type CommandRow = {gate_command_id:number; command_id:string; access_point_id:number; device_id:number; requested_at:string;
  source:string; command_type:string; status:string; expires_at:string; acknowledged_at:string|null; completed_at:string|null; provenance:string};
type EventRow = {gate_event_id:number; occurred_at:string; access_point_id:number; device_id:number|null;
  event_type:string; severity:string; gate_command_id:number|null; provenance:string};
type Page<T> = {items:T[]; next_cursor:Cursor};
type Counts = {total:number; granted:number; denied:number};
type Statistics = {totals:Counts; daily:({date:string}&Counts)[]; scope:{time_zone:string};
  breakdown:null|{kind:string; items:(Counts&{access_point_id?:number;authentication_method?:string})[]; other?:Counts}};

const dates = (kind:Filter["kind"], suffix:string): Filter[] => [
  {name:`from_${suffix}`,label:"From (inclusive)",kind}, {name:`to_${suffix}`,label:"To (exclusive)",kind},
];
const point: Filter = {name:"access_point_id",label:"Access point ID",kind:"number"};
const device: Filter = {name:"device_id",label:"Device ID",kind:"number"};
const choice = (name:string,label:string,options:readonly string[]):Filter => ({name,label,kind:"choice",options});
const method = choice("authentication_method","Authentication method",["FACE","PASSWORD","MANUAL","NONE"]);
const formatTime = (value:string|null) => value ? `${value.replace("T"," ").replace(/(?:Z|\+00:00)$/,"")} UTC` : "—";

export function displayEnum(value:string) {
  return value.replaceAll("_"," ").toLowerCase().replace(/^./,letter => letter.toUpperCase());
}

function initial(filters:Filter[]) {
  const today = new Date();
  today.setUTCHours(0,0,0,0);
  const end = new Date(today.getTime()+86400000);
  return Object.fromEntries(filters.map(({name,kind}) => [name, name === "time_zone" ? "UTC" :
    kind === "date" || kind === "date-time" ? (name.startsWith("from_") ? today : end).toISOString().slice(0,kind === "date" ? 10 : 16) : ""]));
}

function parse(filters:Filter[], form:FormData):Values {
  return Object.fromEntries(filters.map(({name,kind}) => {
    const raw = String(form.get(name) ?? "").trim();
    if (!raw) return [name,name === "breakdown" ? "none" : null];
    if (kind === "number") {
      const number = Number(raw);
      if (!Number.isSafeInteger(number) || number <= 0) throw new Error("Use a positive whole number for IDs.");
      return [name,number];
    }
    return [name,kind === "date-time" ? new Date(`${raw}Z`).toISOString() : raw];
  }));
}

function errorMessage(error:unknown) {
  if (error instanceof ApiError && error.status === 403) return "Access denied. Check permissions or sign in again for fresh MFA.";
  if (error instanceof ApiError && error.status === 422) return "Check the date range and filters. The maximum range is 31 days.";
  return error instanceof ApiError ? error.message : "The report is unavailable. Try again.";
}

function useReport<T>(path:string) {
  const incoming = useRef<AbortController | null>(null);
  const [value,setValue] = useState<T>();
  const [status,setStatus] = useState("Choose filters and load a report.");
  const [pending,setPending] = useState(false);

  function invalidate() {
    incoming.current?.abort();
    incoming.current = null;
    setValue(undefined);
    setPending(false);
    setStatus("Filters changed. Load the report to view results.");
  }

  async function load(body:object) {
    incoming.current?.abort();
    const controller = new AbortController();
    incoming.current = controller;
    setValue(undefined);
    setPending(true);
    setStatus("Loading…");
    try {
      const result = await administrator.request<T>(path,body,controller.signal);
      if (!controller.signal.aborted) {setValue(result);setStatus("");}
    } catch (error) {
      if (!controller.signal.aborted) setStatus(errorMessage(error));
    } finally {
      if (!controller.signal.aborted) setPending(false);
    }
  }
  useEffect(() => () => incoming.current?.abort(),[]);
  return {value,status,setStatus,pending,invalidate,load};
}

export function FilterForm({filters,change,submit}: {filters:Filter[];change:()=>void;submit:(values:Values)=>void}) {
  const formId = useId();
  const [defaults] = useState(() => initial(filters));
  const [invalid,setInvalid] = useState("");
  function onSubmit(event:FormEvent<HTMLFormElement>) {
    event.preventDefault();
    try {submit(parse(filters,new FormData(event.currentTarget)));setInvalid("");}
    catch {setInvalid("Enter valid dates and positive whole-number IDs.");}
  }
  return <form onSubmit={onSubmit} onChange={change} className="filters panel">
    {filters.map(filter => <div className="field" key={filter.name}>
      <label htmlFor={`${formId}-${filter.name}`}>{filter.label}</label>
      {filter.kind === "choice" ? <select id={`${formId}-${filter.name}`} name={filter.name} defaultValue={defaults[filter.name]}>
        <option value="">{filter.name === "breakdown" ? "None" : "Any"}</option>
        {filter.options!.map(value => <option value={value} key={value}>{displayEnum(value)}</option>)}
      </select> : <input id={`${formId}-${filter.name}`} name={filter.name} type={filter.kind === "date-time" ? "datetime-local" : filter.kind}
        min={filter.kind === "number" ? 1 : undefined} step={filter.kind === "number" ? 1 : undefined}
        defaultValue={defaults[filter.name]} required={filter.kind.startsWith("date") || filter.name === "time_zone"}/>}
    </div>)}
    <button type="submit" className="primary">Load report</button>
    {invalid && <p role="alert">{invalid}</p>}
  </form>;
}

export function DataTable({caption, headers, rows}: {caption:string;headers:string[];rows:ReactNode[][]}) {
  return <div className="table-scroll" tabIndex={0} role="region" aria-label={caption}>
    <table><caption>{caption}</caption><thead><tr>{headers.map(heading => <th scope="col" key={heading}>{heading}</th>)}</tr></thead>
      <tbody>{rows.map((row,index) => <tr key={index}>{row.map((value,cell) => <td key={cell}>{value ?? "—"}</td>)}</tr>)}</tbody>
    </table>
  </div>;
}

const statisticsFilters = [...dates("date","date"),{name:"time_zone",label:"Reporting time zone",kind:"text"} as Filter,
  point,method,choice("breakdown","Breakdown",["access_point","authentication_method"])];

function DailyChart({stats}:{stats:Statistics}) {
  const peak=Math.max(1,...stats.daily.map(day=>day.total));
  return <figure className="panel daily-chart">
    <figcaption>Daily decisions · {stats.scope.time_zone}</figcaption>
    <p className="muted">Granted first, then denied. Each bar uses the same scale.</p>
    <ul>{stats.daily.map(day=><li key={day.date}>
      <time dateTime={day.date}>{day.date}</time>
      <svg width="100%" height="14" aria-hidden="true">
        <rect width="100%" height="14" fill="#e1e9ed"/>
        <rect width={100*day.granted/peak+"%"} height="14" fill="#00665e"/>
        <rect x={100*day.granted/peak+"%"} width={100*day.denied/peak+"%"} height="14" fill="#973d16"/>
      </svg>
      <span>{day.total} total · {day.granted} granted · {day.denied} denied</span>
    </li>)}</ul>
  </figure>;
}

export function StatisticsView() {
  const report = useReport<Statistics>("access-statistics/summary");
  const stats = report.value;
  return <section aria-labelledby="report-title" className="report">
    <div><h2 id="report-title">Authorization overview</h2><p className="muted">Daily authorization decisions in the reporting time zone.</p></div>
    <FilterForm filters={statisticsFilters} change={report.invalidate} submit={report.load}/>
    <p role="status" className={report.status ? "" : "sr-only"}>{report.status}</p>
    {stats && <div className="report" aria-busy={report.pending}>
      <div className="metrics" aria-label="Authorization totals">
        {(["total","granted","denied"] as const).map(label => <dl className="panel metric" key={label}><dt>{displayEnum(label)}</dt><dd>{stats.totals[label]}</dd></dl>)}
      </div>
      {stats.totals.total === 0 && <p>No authorization decisions in this range.</p>}
      <DailyChart stats={stats}/>
      <DataTable caption={`Daily authorization decisions · ${stats.scope.time_zone}`} headers={["Date","Total","Granted","Denied"]}
        rows={stats.daily.map(row => [row.date,row.total,row.granted,row.denied])}/>
      {stats.breakdown && <DataTable caption="Authorization breakdown" headers={["Group","Total","Granted","Denied"]}
        rows={[...stats.breakdown.items.map(row => [row.access_point_id ?? displayEnum(row.authentication_method!),row.total,row.granted,row.denied]),
          ...(stats.breakdown.other ? [["Other",stats.breakdown.other.total,stats.breakdown.other.granted,stats.breakdown.other.denied]] : [])]}/>}
    </div>}
  </section>;
}

const historyDates = dates("date-time","at");
export const operatorFilters = [...historyDates,point,choice("result","Decision",["GRANTED","DENIED"])];
export type HistoryKind = "audit"|"access"|"commands"|"events";

const history = {
  audit: {path:"audit-history/list",title:"Administrative audit",description:"Approved administrative actions and their outcomes.",
    filters:[...historyDates,{name:"actor_user_id",label:"Actor user ID",kind:"number"} as Filter,
      choice("actor_type","Actor type",["USER","SYSTEM","DEVICE"]),choice("outcome","Outcome",["SUCCESS","DENIED","FAILURE"]),
      {name:"action",label:"Exact action code",kind:"text"} as Filter],
    headers:["Audit ID","Occurred (UTC)","Actor type","Actor ID","Action code","Target","Outcome"],
    cells:(row:AuditRow)=>[row.audit_log_id,formatTime(row.occurred_at),displayEnum(row.actor_type),row.actor_user_id,
      row.action,displayEnum(row.target_type),displayEnum(row.outcome)]},
  access: {path:"access-history/list",title:"Access decisions", description:"Authorization decisions are separate from gate outcomes.",
    filters:[...historyDates,{name:"user_id",label:"User ID",kind:"number"} as Filter,point,choice("result","Decision",["GRANTED","DENIED"]),method],
    headers:["Decision ID","Occurred (UTC)","Point","Device","User","Decision","Method","Location time zone"],
    cells:(record:AccessRow) => [record.access_log_id,formatTime(record.occurred_at),record.access_point_id,record.device_id,
      record.anonymized ? "Anonymized" : record.user_id,displayEnum(record.result),displayEnum(record.authentication_method),record.location_time_zone]},
  commands: {path:"gate-history/commands/list",title:"Gate commands",description:"Acknowledgement and completion are separate. Simulated records do not report hardware movement.",
    filters:[...historyDates,point,device,choice("source","Source",["AUTOMATIC","MANUAL"]),choice("command_type","Command",["OPEN","CLOSE","STOP"]),
      choice("status","Command status",["PENDING","ACKNOWLEDGED","COMPLETED","FAILED","CANCELLED","EXPIRED"])],
    headers:["Command ID","Point","Controller","Operation","Source","Status","Requested","Acknowledged","Completed","Expires","Provenance"],
    cells:(record:CommandRow) => [record.command_id,record.access_point_id,record.device_id,record.command_type,displayEnum(record.source),
      displayEnum(record.status),formatTime(record.requested_at),formatTime(record.acknowledged_at),formatTime(record.completed_at),
      formatTime(record.expires_at),displayEnum(record.provenance)]},
  events: {path:"gate-history/events/list",title:"Gate events",description:"Simulated events describe the isolated model.",
    filters:[...historyDates,point,device,choice("event_type","Event type",["GATE_OPENED","GATE_CLOSED","GATE_STOPPED","OBSTACLE_DETECTED",
      "PASSAGE_DETECTED","GATE_FAULT","DEVICE_OFFLINE","DEVICE_ONLINE","EMERGENCY_EGRESS"]),choice("severity","Severity",["INFO","WARNING","CRITICAL"])],
    headers:["Event ID","Occurred (UTC)","Point","Device","Command record","Event","Severity","Provenance"],
    cells:(record:EventRow) => [record.gate_event_id,formatTime(record.occurred_at),record.access_point_id,record.device_id,record.gate_command_id,
      displayEnum(record.event_type),displayEnum(record.severity),displayEnum(record.provenance)]},
};

export function HistoryView({kind}: {kind:HistoryKind}) {
  const config = history[kind];
  const report = useReport<Page<AuditRow|AccessRow|CommandRow|EventRow>>(config.path);
  const scope = useRef<Values|null>(null);
  function submit(values:Values) { scope.current = values;void report.load(values); }
  function change() { scope.current = null;report.invalidate(); }
  function cells(row:AuditRow|AccessRow|CommandRow|EventRow) {
    if ("audit_log_id" in row) return history.audit.cells(row);
    if ("access_log_id" in row) return history.access.cells(row);
    return "gate_event_id" in row ? history.events.cells(row) : history.commands.cells(row);
  }
  return <section className="report" aria-labelledby="report-title">
    <div><h2 id="report-title">{config.title}</h2><p className="muted">{config.description} Time filters use UTC.</p></div>
    <FilterForm filters={config.filters} change={change} submit={submit}/>
    <p role="status" className={report.status ? "" : "sr-only"}>{report.status}</p>
    {report.value && (report.value.items.length ? <>
      <DataTable caption={config.title} headers={config.headers} rows={report.value.items.map(cells)}/>
      {report.value.next_cursor !== null && <button type="button" onClick={() => {
        if (scope.current) void report.load({...scope.current,cursor:report.value!.next_cursor});
      }}>Next page</button>}
    </> : <p>No matching records.</p>)}
  </section>;
}
