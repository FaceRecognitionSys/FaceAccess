import {useEffect,useRef,useState} from "react";
import type {FormEvent} from "react";
import {DataTable,displayEnum} from "./dashboard";
import {FacilityPicker} from "./facilities";
import {AuthorizedPicker,ConfirmAction,idField,QueryNotice,SelectField,stringField,TextField,useAdminMutation,useAdminRead} from "./management";
import type {Fields,Page} from "./management";
import {UserPicker} from "./people";

type Kind = "access-plans"|"subscriptions"|"access-permissions";
type Revision = {updated_at:string};
type Plan = Revision & {plan_id:number;name:string;description:string|null;duration_days:number|null;price:string|null;
  currency_code:string|null;is_active:boolean;retired_at:string|null};
type GrantStatus = "ACTIVE"|"SUSPENDED"|"REVOKED";
type Timed = {start_at:string|null;end_at:string|null};
type Term = Revision & Timed & {user_access_plan_id:number;user_id:number;plan_id:number;status:GrantStatus;derived_state:string};
type Grant = Revision & Timed & {permission_id:number;user_id:number|null;plan_id:number|null;zone_id:number;status:GrantStatus;
  period_state:string;time_zone:string;start_time:string|null;end_time:string|null};
type Entitlement = Plan|Term|Grant;
type Editor = "create"|"record"|"renew";

const kinds = {
  "access-plans":{label:"Plans",single:"plan",id:"plan_id",create:"Create plan"},
  subscriptions:{label:"Subscriptions",single:"subscription",id:"user_access_plan_id",create:"Assign subscription"},
  "access-permissions":{label:"Zone permissions",single:"permission",id:"permission_id",create:"Create permission"},
} as const;
const absolutePattern="[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]{1,6})?(Z|[+\\-][0-9]{2}:[0-9]{2})";
const wallPattern="[0-9]{2}:[0-9]{2}(:[0-9]{2}(\\.[0-9]{1,6})?)?";
const isPlan=(item:Entitlement):item is Plan=>"name" in item;
const isTerm=(item:Entitlement):item is Term=>"user_access_plan_id" in item;
const itemId=(item:Entitlement)=>isPlan(item) ? item.plan_id : isTerm(item) ? item.user_access_plan_id : item.permission_id;
const selectedLabel=(item:Entitlement)=>isPlan(item) ? item.name : `${isTerm(item) ? "Subscription" : "Permission"} #${itemId(item)}`;
const priceLabel=(item:Plan)=>item.price===null ? "Unpriced" : `${item.price} ${item.currency_code}`;
const subjectLabel=(item:Grant)=>item.user_id===null ? `Plan #${item.plan_id}` : `User #${item.user_id}`;
const statusLabel=(item:Entitlement)=>isPlan(item) ? item.is_active ? "Active" : "Retired" :
  displayEnum(isTerm(item) ? item.derived_state : item.period_state);
const scheduleLabel=(item:Grant)=>item.start_time && item.end_time ?
  `${item.start_time}–${item.end_time} · ${item.start_time > item.end_time ? "Overnight" : "Daily"}` : "All day";

function PlanPicker({label,active,required=true}: {label:string;active?:boolean;required?:boolean}) {
  return <AuthorizedPicker<Plan> path="access-plans/list" label={label} name="plan_id" id={item=>item.plan_id}
    text={item=>`${item.name} (#${item.plan_id})`} scope={{active:active ?? null}} required={required} searchable/>;
}

function AbsoluteFields({item,endOnly=false}:{item?:Timed;endOnly?:boolean}) {
  return <>
    {!endOnly && <TextField label="Valid from (inclusive)" name="start_at" required={false} max={32}
      pattern={absolutePattern} value={item?.start_at ?? undefined}/>}
    <TextField label="Valid until (exclusive)" name="end_at" required={false} max={32}
      pattern={absolutePattern} value={item?.end_at ?? undefined}/>
    <p className="muted form-hint">Use a time with its UTC offset, for example 2026-12-25T14:00:00Z.</p>
  </>;
}

function PlanFields({plan}:{plan?:Plan}) {
  return <>
    <TextField label="Plan name" name="name" value={plan?.name}/>
    <TextField label="Description" name="description" value={plan?.description ?? undefined} max={255} required={false}/>
    <TextField label="Duration in days" name="duration_days" value={plan?.duration_days?.toString()} max={10} pattern="[1-9][0-9]*" required={false}/>
    <TextField label="Price" name="price" value={plan?.price ?? undefined} max={11} pattern="[0-9]{1,8}(\.[0-9]{1,2})?" required={false}/>
    <TextField label="Currency code" name="currency_code" value={plan?.currency_code ?? undefined} max={3} pattern="[A-Z]{3}" required={false}/>
    <p className="muted form-hint">Supply both price and currency, or leave both empty. A blank duration allows an explicit or indefinite term.</p>
  </>;
}

type Selection={canListPlans:boolean;users:boolean;zones:boolean};
function GrantFields({grant,users,canListPlans}:Selection & {grant?:Grant}) {
  const [subject,setSubject]=useState(users?"user":"plan");
  return <>
    {!grant && <>
      <SelectField label="Grant subject" name="subject" value={subject} onChange={setSubject} controlled>
        {users && <option value="user">Direct user</option>}{canListPlans && <option value="plan">Access plan</option>}
      </SelectField>
      {subject==="user" ? <UserPicker label="Grant user" name="user_id"/> : <PlanPicker label="Grant plan" active/>}
      <FacilityPicker kind="zones" label="Grant zone" name="zone_id" active/>
    </>}
    <AbsoluteFields item={grant}/>
    <TextField label="Daily start (local time)" name="start_time" max={15} required={false} pattern={wallPattern} value={grant?.start_time ?? undefined}/>
    <TextField label="Daily end (local time)" name="end_time" max={15} required={false} pattern={wallPattern} value={grant?.end_time ?? undefined}/>
    <p className="muted form-hint">Leave both daily times empty for all-day access. An end earlier than the start makes the schedule overnight.</p>
  </>;
}

function StateFilter({name,label,states}:{name:string;label:string;states:string[]}) {
  return <SelectField name={name} label={label} required={false}><option value="">Any</option>
    {states.map(state=><option key={state} value={state}>{displayEnum(state)}</option>)}</SelectField>;
}

const periodStates=["SCHEDULED","CURRENT","EXPIRED","SUSPENDED","REVOKED"];

function EntitlementFilters({kind,canListPlans,users,zones}:Selection & {kind:Kind}) {
  const [grantScope,setGrantScope]=useState("");
  if(kind==="access-plans") return <>
    <TextField name="prefix" label="Search plans" required={false}/>
    <StateFilter name="active" label="Plan status" states={["ACTIVE","RETIRED"]}/>
  </>;
  if(kind==="subscriptions") return <>
    {users && <UserPicker label="Filter by user" name="user_id" required={false}/>}
    {canListPlans && <PlanPicker label="Filter by plan" required={false}/>}
    <StateFilter name="derived_state" label="Subscription period" states={periodStates}/>
  </>;
  return <>
    {zones && <FacilityPicker kind="zones" label="Filter by zone" name="zone_id" required={false}/>}
    <SelectField name="subject_filter" label="Subject filter" value={grantScope} onChange={setGrantScope} required={false} controlled>
      <option value="">Any</option>{users && <option value="user">Direct user</option>}{canListPlans && <option value="plan">Access plan</option>}
    </SelectField>
    {users && grantScope==="user" && <UserPicker label="Filter by user" name="user_id" required={false}/>}
    {canListPlans && grantScope==="plan" && <PlanPicker label="Filter by plan" required={false}/>}
    <StateFilter name="status" label="Permission status" states={["ACTIVE","SUSPENDED","REVOKED"]}/>
    <StateFilter name="period_state" label="Permission period" states={periodStates}/>
  </>;
}

function filterFields(kind:Kind,values:FormData):Fields {
  const state= (name:string)=>stringField(values,name) || null;
  const active=state("active");
  if(kind==="access-plans") return {prefix:state("prefix"),active:active===null ? null : active==="ACTIVE"};
  const subject={user_id:idField(values,"user_id"),plan_id:idField(values,"plan_id")};
  if(kind==="subscriptions") return {...subject,derived_state:state("derived_state")};
  return {...subject,zone_id:idField(values,"zone_id"),status:state("status"),period_state:state("period_state")};
}

function EntitlementRows({items,kind,open,busy}:{items:Entitlement[];kind:Kind;open:(id:number)=>void;busy:boolean}) {
  if(!items.length) return <p>No matching {kinds[kind].label.toLowerCase()}.</p>;
  const middle=kind==="access-plans" ? ["Price","Duration"] : kind==="subscriptions" ? ["User and plan","Validity end"] : ["Subject and zone","Local schedule"];
  return <DataTable caption={kinds[kind].label} headers={["Record",...middle,"Status","Details"]} rows={items.map(item=>[
    selectedLabel(item),... (isPlan(item) ? [priceLabel(item),item.duration_days===null ? "Flexible" : `${item.duration_days} days`] :
      isTerm(item) ? [`User #${item.user_id} · Plan #${item.plan_id}`,item.end_at ?? "Indefinite"] :
        [`${subjectLabel(item)} · Zone #${item.zone_id}`,`${scheduleLabel(item)} · ${item.time_zone}`]),
    statusLabel(item),<button type="button" aria-label={`View ${selectedLabel(item)}`} onClick={()=>open(itemId(item))} disabled={busy}>View</button>,
  ])}/>;
}

function EntitlementFacts({item}:{item:Entitlement}) {
  if(isPlan(item)) return <p>{statusLabel(item)} · {priceLabel(item)}{item.retired_at && ` · Retired ${item.retired_at}`}</p>;
  return <>
    <p>{isTerm(item) ? `User #${item.user_id} · Plan #${item.plan_id}` : `${subjectLabel(item)} · Zone #${item.zone_id}`}</p>
    <p>Stored status: {displayEnum(item.status)} · Period: {statusLabel(item)}</p>
    <p>Valid from: {item.start_at ?? "Unbounded"} · Valid until: {item.end_at ?? (isTerm(item) ? "Indefinite" : "Permanent")}</p>
    {!isTerm(item) && <p>{scheduleLabel(item)} · {item.time_zone}</p>}
  </>;
}

function EntitlementView({kind,canListPlans,users,zones}:Selection & {kind:Kind}) {
  const spec=kinds[kind];
  const list=useAdminRead<Page<Entitlement>>();
  const detail=useAdminRead<Entitlement>();
  const mutation=useAdminMutation();
  const [mode,setMode]=useState<Editor|null>(null);
  const [record,setRecord]=useState<Entitlement>();
  const [error,setError]=useState("");
  const [filterRevision,setFilterRevision]=useState(0);
  const heading=useRef<HTMLHeadingElement|null>(null);
  const filters=useRef<Fields>({});
  const dirty=useRef(false);
  const affected=useRef<{id:number|null;scope:Fields}|null>(null);
  const busy=mutation.pending || mutation.uncertain;

  async function load(after=0) {return list.load(`${kind}/list`,{...filters.current,after});}
  useEffect(()=>{void load();},[]);
  useEffect(()=>{if(mode) heading.current?.focus();},[mode]);
  function search(event:FormEvent<HTMLFormElement>) {
    event.preventDefault();
    filters.current=filterFields(kind,new FormData(event.currentTarget));
    dirty.current=false;
    void load();
  }
  async function open(id:number) {
    setMode("record");setError("");setRecord(undefined);
    const found=await detail.load(`${kind}/get`,{[spec.id]:id});
    if(found) setRecord(found);
    return found;
  }
  async function reconcile() {
    const intent=affected.current;
    if(!intent) return;
    if(intent.id!==null) {if(await open(intent.id)) mutation.refreshed();return;}
    filters.current=intent.scope;
    setFilterRevision(previous=>previous+1);
    dirty.current=false;
    if(await load()) {
      setRecord(undefined);setMode(null);mutation.refreshed();
    }
  }
  const revision=record ? {[spec.id]:itemId(record),expected_updated_at:record.updated_at} : {};
  async function change(verb:string,fields:Fields) {
    const scope=kind==="access-plans" ? {prefix:fields.name} :
      kind==="subscriptions" ? {user_id:record && isTerm(record) ? record.user_id : fields.user_id,
        plan_id:record && isTerm(record) ? record.plan_id : fields.plan_id} :
        {user_id:fields.user_id,plan_id:fields.plan_id,zone_id:fields.zone_id};
    affected.current={id:record && verb!=="renew" ? itemId(record) : null,scope};
    const result=await mutation.send<Entitlement>(`${kind}/${verb}`,fields);
    if(result) {setMode("record");setRecord(result);if(!dirty.current) await load();}
  }
  function save(event:FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const values=new FormData(event.currentTarget);
    const nullable=(name:string)=>stringField(values,name) || null;
    const fields:Fields={...revision};
    setError("");
    if(kind==="access-plans") {
      const price=nullable("price");const currency=nullable("currency_code");const duration=nullable("duration_days");
      if(!nullable("name") || Boolean(price)!==Boolean(currency) || (duration!==null && Number(duration)>2147483647)) {
        setError("Provide a plan name, a valid duration, and both price and currency when priced.");return;
      }
      Object.assign(fields,{name:nullable("name"),description:nullable("description"),duration_days:duration===null ? null : Number(duration),
        price,currency_code:currency});
    } else {
      if(mode!=="renew") fields.start_at=nullable("start_at");
      fields.end_at=nullable("end_at");
      if(kind==="subscriptions" && mode==="renew") fields.close_open_term=values.has("close_open_term");
      if(kind==="access-permissions") {
        fields.start_time=nullable("start_time");fields.end_time=nullable("end_time");
        if(Boolean(fields.start_time)!==Boolean(fields.end_time)) {setError("Provide both daily times or leave both empty.");return;}
      }
      if(mode==="create") {
        fields.user_id=idField(values,"user_id");fields.plan_id=idField(values,"plan_id");
        if(kind==="access-permissions") fields.zone_id=idField(values,"zone_id");
        if(kind==="subscriptions" ? !fields.user_id || !fields.plan_id : !fields.zone_id || Boolean(fields.user_id)===Boolean(fields.plan_id)) {
          setError("Select the required subject and plan or zone.");return;
        }
      }
    }
    void change(mode==="create" ? "create" : mode==="renew" ? "renew" : "update",fields);
  }

  return <>
    <form key={filterRevision} className="filters panel" onSubmit={search} onChange={()=>{dirty.current=true;list.clear();}}>
      <EntitlementFilters users={users} zones={zones} kind={kind} canListPlans={canListPlans}/><button type="submit">Search</button>
      {kind==="subscriptions" && (!canListPlans||!users) || kind==="access-permissions" && (!zones||(!users&&!canListPlans)) ? <p className="muted">Required selection permissions are missing.</p> :
      <button type="button" className="primary" disabled={busy} onClick={()=>{detail.clear();setError("");setRecord(undefined);setMode("create");}}>
        {kind==="subscriptions" ? "Add subscription" : `Add ${spec.single}`}</button>}
    </form>
    <QueryNotice message={list.message}/>
    {list.value && <EntitlementRows items={list.value.items} kind={kind} busy={busy} open={id=>void open(id)}/>}
    {list.value?.next_after!=null && <button type="button" onClick={()=>void load(list.value!.next_after!)}>Next page</button>}
    <QueryNotice message={mutation.message || detail.message}/>
    {mutation.uncertain && <button type="button" onClick={()=>void reconcile()}>Reload affected entitlements</button>}
    {mode && <section className="panel management-section" aria-labelledby="entitlement-editor">
      <h3 id="entitlement-editor" tabIndex={-1} ref={heading}>{mode==="create" ? spec.create : mode==="renew" ? "Renew subscription" :
        record ? selectedLabel(record) : "Record details"}</h3>
      {record && <EntitlementFacts item={record}/>}
      {error && <p role="alert">{error}</p>}
      {(mode==="create" || mode==="renew" || record && !isTerm(record)) &&
        <form className="editor-grid" key={`${mode}-${record?.updated_at ?? "new"}`} onSubmit={save}>
          {kind==="access-plans" && <PlanFields plan={record as Plan|undefined}/>}
          {kind==="access-permissions" && <GrantFields users={users} zones={zones} canListPlans={canListPlans} grant={record as Grant|undefined}/>}
          {kind==="subscriptions" && <>
            {mode==="create" && <><UserPicker label="Subscription user" name="user_id"/><PlanPicker label="Subscription plan" active/></>}
            <AbsoluteFields endOnly={mode==="renew"}/>
            <p className="muted form-hint">Fixed-duration plans set the end on the server. A flexible plan can be indefinite when the end is blank.</p>
            {mode==="renew" && record && isTerm(record) && record.end_at===null && <label className="checkbox-field">
              <input type="checkbox" name="close_open_term"/> Close the indefinite term at renewal</label>}
            {mode==="renew" && <button type="button" onClick={()=>{setMode("record");setError("");}} disabled={busy}>Cancel renewal</button>}
          </>}
          <button type="submit" className="primary" disabled={busy || Boolean(record && (isPlan(record) ? !record.is_active : record.status==="REVOKED"))}>
            {mode==="create" ? spec.create : mode==="renew" ? "Confirm renewal" : "Save changes"}</button>
        </form>}
      {record && mode==="record" && <div className="button-row">
        <button type="button" disabled={busy} onClick={()=>void open(itemId(record))}>Reload {spec.single}</button>
        {isPlan(record) && record.is_active && <ConfirmAction label="Retire plan" description={`Retire ${record.name}? Existing term dependencies are checked on the server.`}
          disabled={busy} run={()=>change("retire",revision)}/>}
        {isTerm(record) && record.status==="ACTIVE" && <button type="button" disabled={busy} onClick={()=>setMode("renew")}>Renew subscription</button>}
        {!isPlan(record) && record.status==="ACTIVE" && (!isTerm(record) || record.derived_state!=="EXPIRED") &&
          <ConfirmAction label={`Suspend ${spec.single}`} description={`Suspend ${selectedLabel(record)}?`} disabled={busy} run={()=>change("suspend",revision)}/>}
        {!isPlan(record) && record.status!=="REVOKED" && (!isTerm(record) || record.derived_state!=="EXPIRED") &&
          <ConfirmAction label={`Revoke ${spec.single}`} description={`Revoke ${selectedLabel(record)}? Historical records are retained.`}
            disabled={busy} run={()=>change("revoke",revision)}/>}
      </div>}
    </section>}
  </>;
}

export function Entitlements({capabilities}:{capabilities:ReadonlySet<string>}) {
  const available=(Object.keys(kinds) as Kind[]).filter(key=>capabilities.has("manage_"+key.replaceAll("-","_")));
  const [kind,setKind]=useState<Kind>(available[0]);
  return <section className="report" aria-labelledby="entitlements-title">
    <h2 id="entitlements-title">Entitlements</h2>
    <p className="muted">A subscription needs an eligible zone permission before it can contribute to entry authorization.</p>
    <nav className="workspace-nav management-tabs" aria-label="Entitlement sections">
      {available.map(key=><button key={key} type="button" aria-current={kind===key ? "page" : undefined}
        onClick={()=>setKind(key)}>{kinds[key].label}</button>)}
    </nav>
    <EntitlementView users={capabilities.has("manage_users")} zones={capabilities.has("manage_locations")} key={kind} kind={kind} canListPlans={capabilities.has("manage_access_plans")}/>
  </section>;
}
