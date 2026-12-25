import {useEffect,useRef,useState} from "react";
import type {FormEvent} from "react";
import {DataTable,displayEnum} from "./dashboard";
import {FacilityPicker} from "./facilities";
import {ConfirmAction,idField,QueryNotice,SelectField,stringField,TextField,useAdminMutation,useAdminRead} from "./management";
import type {Fields,Page} from "./management";

const types=["TERMINAL","CAMERA","GATE_CONTROLLER","OBSTACLE_SENSOR","PASSAGE_SENSOR"] as const;
const states=["PENDING","ENROLLED","RETIRED"] as const;
type Device={
  device_id:number; access_point_id:number; device_type:typeof types[number]; lifecycle:typeof states[number];
  name:string; serial_number:string|null; firmware_version:string|null; status:string; facility_active:boolean;
  registered_at:string; revoked_at:string|null; revision:number;
};
type Authorization={enrollment_secret:string;expires_at:string;revision:number};
type Enrollment={device_id:number;secret:string;expires:string};

function Options({name,label,choices,optional=false}:{name:string;label:string;choices:readonly string[];optional?:boolean}) {
  return <SelectField name={name} label={label} required={!optional} value="">
    <option value="">{optional?"Any":"Choose…"}</option>
    {choices.map(code=><option key={code} value={code}>{displayEnum(code)}</option>)}
  </SelectField>;
}

export function Devices() {
  const list=useAdminRead<Page<Device>>();
  const detail=useAdminRead<Device>();
  const mutation=useAdminMutation(true);
  const [record,setRecord]=useState<Device>();
  const [mode,setMode]=useState<"register"|"detail"|null>(null);
  const [grant,setGrant]=useState<Enrollment>();
  const [formError,setFormError]=useState("");
  const heading=useRef<HTMLHeadingElement|null>(null);
  const filters=useRef<Fields>({});
  const dirty=useRef(false);
  const affected=useRef<number|null>(null);
  const busy=mutation.pending || mutation.uncertain;
  const usable=record?.facility_active && record.lifecycle!=="RETIRED";
  const revision=record ? {device_id:record.device_id,expected_revision:record.revision} : {};

  async function load(after=0) {return list.load("devices/list",{...filters.current,after});}
  useEffect(()=>{void load();},[]);
  useEffect(()=>{if(mode) heading.current?.focus();},[mode]);
  useEffect(()=>{
    if(!grant) return;
    const clear=()=>setGrant(undefined);
    const timer=window.setTimeout(clear,Math.max(0,Date.parse(grant.expires)-Date.now()));
    window.addEventListener("pagehide",clear);
    return ()=>{window.clearTimeout(timer);window.removeEventListener("pagehide",clear);};
  },[grant]);

  function search(event:FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const values=new FormData(event.currentTarget);
    filters.current={access_point_id:idField(values,"access_point_id"),device_type:stringField(values,"device_type")||null,
      lifecycle:stringField(values,"lifecycle")||null};
    dirty.current=false;
    void load();
  }
  async function open(id:number) {
    setGrant(undefined);setRecord(undefined);setFormError("");setMode("detail");
    const current=await detail.load("devices/get",{device_id:id});
    if(current) setRecord(current);
    return current;
  }
  async function reconcile() {
    if(affected.current!==null) {if(await open(affected.current)) mutation.refreshed();return;}
    if(await load()) {setMode(null);mutation.refreshed();}
  }
  async function change(path:string,fields:Fields) {
    setGrant(undefined);
    affected.current=record?.device_id ?? null;
    const next=await mutation.send<Device>(`devices/${path}`,fields);
    if(next) {setMode("detail");setRecord(next);if(!dirty.current) await load();}
  }
  function save(event:FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const values=new FormData(event.currentTarget);
    const name=stringField(values,"name");
    const fields={name,serial_number:stringField(values,"serial_number")||null,firmware_version:stringField(values,"firmware_version")||null};
    if(!name) {setFormError("Enter a device name.");return;}
    setFormError("");
    if(mode==="register") {
      const access_point_id=idField(values,"access_point_id");
      const device_type=stringField(values,"device_type");
      if(!access_point_id || !device_type) {setFormError("Select an active access point and a device type.");return;}
      void change("register",{...fields,access_point_id,device_type});
    } else if(record && usable) void change("update",{...fields,...revision});
  }
  async function authorize(event:FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if(!record || !usable || busy || record.lifecycle!=="PENDING") return;
    const input=event.currentTarget.elements.namedItem("fingerprint") as HTMLInputElement;
    const fingerprint=input.value.trim().toLowerCase();
    input.value="";
    affected.current=record.device_id;
    const result=await mutation.send<Authorization>("devices/authorize-enrollment",{...revision,fingerprint});
    if(result) {
      setRecord({...record,revision:result.revision});
      if(Date.parse(result.expires_at)>Date.now())
        setGrant({device_id:record.device_id,secret:result.enrollment_secret,expires:result.expires_at});
    }
  }
  return <section className="report" aria-labelledby="devices-title">
    <h2 id="devices-title">Devices</h2>
    <form className="filters panel" onSubmit={search} onChange={()=>{dirty.current=true;list.clear();}}>
      <FacilityPicker kind="access-points" label="Filter access point" name="access_point_id" required={false}/>
      <Options label="Filter device type" name="device_type" choices={types} optional/>
      <Options label="Filter lifecycle" name="lifecycle" choices={states} optional/>
      <button type="submit">Search devices</button>
      <button type="button" className="primary" disabled={busy || Boolean(grant)} onClick={()=>{
        setRecord(undefined);setFormError("");setMode("register");
      }}>Add device</button>
    </form>
    <QueryNotice message={list.message}/>
    {list.value && (list.value.items.length ? <DataTable caption="Devices" headers={["Name","Access point","Type","Lifecycle","Hardware status","Facility","Details"]}
      rows={list.value.items.map(device=>[device.name,`#${device.access_point_id}`,displayEnum(device.device_type),displayEnum(device.lifecycle),
        displayEnum(device.status),device.facility_active?"Active":"Inactive",
        <button type="button" aria-label={`View ${device.name}`} disabled={busy || Boolean(grant)} onClick={()=>void open(device.device_id)}>View</button>])}/>
      : <p>No matching devices.</p>)}
    {list.value?.next_after!=null && <button type="button" onClick={()=>void load(list.value!.next_after!)}>Next devices page</button>}
    <QueryNotice message={mutation.message || detail.message}/>
    {mutation.uncertain && <button type="button" onClick={()=>void reconcile()}>Reload affected device records</button>}
    {mode && <section className="panel management-section" aria-labelledby="device-details">
      <h3 tabIndex={-1} ref={heading} id="device-details">{mode==="register"?"Register device":record?.name ?? "Device details"}</h3>
      {record && <p>Device #{record.device_id} · Access point #{record.access_point_id} · {displayEnum(record.device_type)} ·
        {" "}{displayEnum(record.lifecycle)} · Facility {record.facility_active?"active":"inactive"} · Hardware {displayEnum(record.status)}</p>}
      {record && <p>Registered {record.registered_at}{record.revoked_at && ` · Revoked ${record.revoked_at}`}</p>}
      {formError && <p role="alert">{formError}</p>}
      {(mode==="register" || record) && <form className="editor-grid" key={record ? `${record.device_id}-${record.revision}` : "new"} onSubmit={save}>
        {mode==="register" && <>
          <FacilityPicker kind="access-points" label="Device access point" name="access_point_id" active/>
          <Options label="Device type" name="device_type" choices={types}/>
        </>}
        <TextField name="name" label="Device name" value={record?.name}/>
        <TextField name="serial_number" label="Serial number" value={record?.serial_number ?? undefined} required={false}/>
        <TextField name="firmware_version" label="Firmware version" max={50} value={record?.firmware_version ?? undefined} required={false}/>
        <button className="primary" type="submit" disabled={busy || Boolean(grant) || (mode==="detail" && !usable)}>
          {mode==="register"?"Register device":"Save device"}</button>
      </form>}
      {record && <div className="button-row">
        <button type="button" disabled={busy || Boolean(grant)} onClick={()=>void open(record.device_id)}>Reload device</button>
        {record.lifecycle!=="RETIRED" && <ConfirmAction label="Retire device" description={`Retire ${record.name} and revoke its trusted identity?`}
          disabled={busy || Boolean(grant)} run={()=>change("retire",revision)}/>}
      </div>}
      {usable && record?.lifecycle==="PENDING" && !grant && <form className="editor-grid" onSubmit={authorize}>
        <TextField name="fingerprint" label="Provisioning certificate SHA-256 fingerprint" pattern="[0-9A-Fa-f]{64}" max={64}/>
        <button type="submit" disabled={busy}>Authorize enrollment</button>
      </form>}
      {grant && <section className="confirm-action" aria-labelledby="device-handoff">
        <h4 id="device-handoff">One-time enrollment for device #{grant.device_id}</h4>
        <p>Deliver this secret through the isolated provisioning handoff. The device redeems it using mutual TLS.</p>
        <p>Expires <time dateTime={grant.expires}>{grant.expires}</time></p>
        <p><code aria-label="One-time enrollment secret">{grant.secret}</code></p>
        <button type="button" onClick={()=>setGrant(undefined)}>Dismiss enrollment secret</button>
      </section>}
    </section>}
  </section>;
}
