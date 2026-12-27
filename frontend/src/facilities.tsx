import {useEffect,useRef,useState} from "react";
import type {FormEvent} from "react";
import {DataTable,displayEnum} from "./dashboard";
import {AuthorizedPicker,ConfirmAction,idField,QueryNotice,SelectField,stringField,TextField,useAdminMutation,useAdminRead} from "./management";
import type {Fields,Page} from "./management";

type Kind = "locations"|"zones"|"access-points";
type Common = {name:string;is_active:boolean;effective_active:boolean;updated_at:string};
type Location = Common & {location_id:number;address:string;time_zone:string};
type Zone = Common & {zone_id:number;location_id:number;description:string|null};
type Point = Common & {access_point_id:number;zone_id:number;type:string;status:string};
type Facility = Location|Zone|Point;

const resources = {
  locations:{label:"Locations",singular:"location",id:"location_id"},
  zones:{label:"Zones",singular:"zone",id:"zone_id"},
  "access-points":{label:"Access points",singular:"access point",id:"access_point_id"},
} as const;
const facilityId=(item:Facility)=>"access_point_id" in item ? item.access_point_id : "zone_id" in item ? item.zone_id : item.location_id;
const association=(item:Facility)=>"access_point_id" in item ? `Zone #${item.zone_id}` :
  "zone_id" in item ? `Location #${item.location_id}` : item.time_zone;
const localStatus=(item:Facility)=>item.is_active ? "Active" : "Inactive";
const effectiveStatus=(item:Facility)=>item.effective_active ? "Active" : item.is_active ? "Inactive via parent" : "Inactive";

export function FacilityPicker({kind,label,name,active,required=true}: {
  kind:Kind;label:string;name:string;active?:boolean;required?:boolean;
}) {
  return <AuthorizedPicker<Facility> path={`facilities/${kind}/list`} label={label} name={name} required={required}
    id={item=>facilityId(item)} text={item=>`${item.name} (#${facilityId(item)})`} scope={{effective_active:active ?? null}} searchable/>;
}

function FacilityParents({item}:{item:Facility}) {
  const zone=useAdminRead<Zone>();
  const location=useAdminRead<Location>();
  const zoneId="access_point_id" in item ? item.zone_id : null;
  const locationId="access_point_id" in item ? zone.value?.location_id : item.location_id;
  useEffect(()=>{if(zoneId) void zone.load("facilities/zones/get",{zone_id:zoneId});},[zoneId]);
  useEffect(()=>{if(locationId && "zone_id" in item) void location.load("facilities/locations/get",{location_id:locationId});},[locationId]);
  if (!("zone_id" in item)) return <p>Location time zone: {item.time_zone}</p>;
  return <>
    {zone.value && <p>Zone: {zone.value.name} (#{zone.value.zone_id})</p>}
    {location.value && <p>Location: {location.value.name} (#{location.value.location_id}) · {location.value.time_zone}</p>}
    <QueryNotice message={zone.message || location.message}/>
  </>;
}

function FacilityFields({kind,item}:{kind:Kind;item?:Facility}) {
  return <>
    <TextField name="name" label="Name" value={item?.name}/>
    {kind==="locations" && <>
      <TextField name="address" label="Address" max={255} value={item && "address" in item ? item.address : undefined}/>
      <TextField name="time_zone" label="IANA time zone" value={item && "time_zone" in item ? item.time_zone : "UTC"}/>
    </>}
    {kind==="zones" && <>
      {!item && <FacilityPicker kind="locations" label="Parent location" name="location_id" active/>}
      <TextField name="description" label="Description" value={item && "description" in item ? item.description ?? "" : undefined}
        max={255} required={false}/>
    </>}
    {kind==="access-points" && !item && <>
      <FacilityPicker kind="zones" label="Parent zone" name="zone_id" active/>
      <SelectField label="Access point type" name="type" value="DOOR"><option value="DOOR">Door</option><option value="GATE">Gate</option>
        <option value="TURNSTILE">Turnstile</option></SelectField>
    </>}
  </>;
}

function FacilityView({kind}:{kind:Kind}) {
  const resource=resources[kind];
  const endpoint=`facilities/${kind}`;
  const list=useAdminRead<Page<Facility>>();
  const detail=useAdminRead<Facility>();
  const mutation=useAdminMutation();
  const [selected,setSelected]=useState<Facility>();
  const [editing,setEditing]=useState(false);
  const [creating,setCreating]=useState(false);
  const [formError,setFormError]=useState("");
  const filter=useRef<HTMLFormElement|null>(null);
  const heading=useRef<HTMLHeadingElement|null>(null);
  const filters=useRef<Fields>({});
  const dirty=useRef(false);
  const attempted=useRef<{id:number|null;name:string}|null>(null);
  const busy=mutation.pending || mutation.uncertain;

  async function load(after=0) {return list.load(`${endpoint}/list`,{...filters.current,after});}
  useEffect(()=>{void load();},[]);
  useEffect(()=>{if (editing) heading.current?.focus();},[editing]);

  function search(event:FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const values=new FormData(event.currentTarget);
    const effective=stringField(values,"effective_active");
    const parent=kind==="zones" ? {location_id:idField(values,"location_id")} : kind==="access-points" ? {zone_id:idField(values,"zone_id")} : {};
    filters.current={prefix:stringField(values,"prefix") || null,effective_active:effective ? effective==="active" : null,...parent};
    dirty.current=false;
    void load();
  }
  async function open(id:number) {
    setCreating(false);setEditing(true);setSelected(undefined);setFormError("");
    const record=await detail.load(`${endpoint}/get`,{[resource.id]:id});
    if (record) setSelected(record);
    return record;
  }
  async function reconcile() {
    const intent=attempted.current;
    if(!intent) return;
    if(intent.id!==null) {if(await open(intent.id)) mutation.refreshed();return;}
    filter.current?.reset();
    const prefix=filter.current?.elements.namedItem("prefix") as HTMLInputElement|null;
    if(prefix) prefix.value=intent.name;
    filters.current={prefix:intent.name};
    dirty.current=false;
    setFilterRevision(previous=>previous+1);
    const page=await load();
    if(page) {
      const exact=page.items.filter(record=>record.name.toLowerCase()===intent.name.toLowerCase());
      if(exact.length===1) await open(facilityId(exact[0]));
      if(page.next_after===null) mutation.refreshed();
    }
  }
  const [filterRevision,setFilterRevision]=useState(0);
  const revision=selected ? {[resource.id]:facilityId(selected),expected_updated_at:selected.updated_at} : {};
  async function change(action:string,fields:Fields,name:string) {
    attempted.current={id:selected ? facilityId(selected) : null,name};
    const record=await mutation.send<Facility>(`${endpoint}/${action}`,fields);
    if(record) {setSelected(record);setCreating(false);if(!dirty.current) await load();}
  }
  function save(event:FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const values=new FormData(event.currentTarget);
    const name=stringField(values,"name");
    const fields:Fields={name,...revision};
    setFormError("");
    if (kind==="locations") Object.assign(fields,{address:stringField(values,"address"),time_zone:stringField(values,"time_zone")});
    if (kind==="zones") fields.description=stringField(values,"description") || null;
    if (creating && kind!=="locations") {
      const key=kind==="zones" ? "location_id" : "zone_id";
      const parent=idField(values,key);
      if(parent===null) {setFormError("Select an active parent.");return;}
      fields[key]=parent;
      if(kind==="access-points") fields.type=stringField(values,"type");
    }
    if(!name) {setFormError("Name is required.");return;}
    void change(creating ? "create" : "update",fields,name);
  }

  return <>
    <form ref={filter} className="filters panel" onSubmit={search} onChange={event=>{
      dirty.current=true;
      list.clear();
      if(!busy && !creating && (event.target as HTMLElement).closest(".picker")) {
        detail.clear();setSelected(undefined);setEditing(false);setFormError("");
      }
    }}>
      <TextField name="prefix" label={`Search ${resource.label.toLowerCase()}`} required={false}/>
      <SelectField name="effective_active" label="Effective status" required={false}><option value="">Any</option>
        <option value="active">Active</option><option value="inactive">Inactive</option></SelectField>
      {kind==="zones" && <FacilityPicker key={filterRevision} kind="locations" label="Filter by location" name="location_id" required={false}/>}
      {kind==="access-points" && <FacilityPicker key={filterRevision} kind="zones" label="Filter by zone" name="zone_id" required={false}/>}
      <button type="submit">Search</button>
      <button type="button" className="primary" disabled={busy} onClick={()=>{
        detail.clear();setSelected(undefined);setCreating(true);setEditing(true);setFormError("");
      }}>Add {resource.singular}</button>
    </form>
    <QueryNotice message={list.message}/>
    {list.value && (list.value.items.length ? <DataTable caption={resource.label} headers={["Name","Parent or time zone","Local status","Effective status","Details"]}
      rows={list.value.items.map(item=>[item.name,association(item),localStatus(item),effectiveStatus(item),
        <button type="button" aria-label={`View ${item.name}`} disabled={busy} onClick={()=>void open(facilityId(item))}>View</button>])}/>
      : <p>No matching {resource.label.toLowerCase()}.</p>)}
    {list.value?.next_after!=null && <button type="button" onClick={()=>void load(list.value!.next_after!)}>Next page</button>}
    <QueryNotice message={mutation.message || detail.message}/>
    {mutation.uncertain && <button type="button" onClick={()=>void reconcile()}>Reload affected facility</button>}
    {editing && <section className="panel management-section" aria-labelledby="facility-editor">
      <h3 id="facility-editor" tabIndex={-1} ref={heading}>{creating ? `Create ${resource.singular}` : selected?.name ?? "Facility details"}</h3>
      {formError && <p role="alert">{formError}</p>}
      {selected && <>
        <p>Local status: {localStatus(selected)} · Effective status: {effectiveStatus(selected)}</p>
        <FacilityParents key={facilityId(selected)} item={selected}/>
        {"access_point_id" in selected && <p>Type: {displayEnum(selected.type)} · Recorded hardware status: {displayEnum(selected.status)}</p>}
      </>}
      {(creating || selected) && <form className="editor-grid" onSubmit={save} key={selected?.updated_at ?? "new"}>
        <FacilityFields kind={kind} item={selected}/>
        <button type="submit" className="primary" disabled={busy || selected?.effective_active===false}>{creating ? "Create" : "Save changes"}</button>
      </form>}
      {selected && <div className="button-row">
        <button type="button" disabled={busy} onClick={()=>void open(facilityId(selected))}>Reload facility</button>
        {selected.is_active && <ConfirmAction label={`Deactivate ${resource.singular}`}
          description={`Deactivate ${selected.name}? Entry eligibility and pending entry commands are checked by the server.`}
          disabled={busy} run={()=>change("deactivate",revision,selected.name)}/>}
      </div>}
    </section>}
  </>;
}

export function Facilities() {
  const [kind,setKind]=useState<Kind>("locations");
  return <section className="report" aria-labelledby="facilities-title">
    <h2 id="facilities-title">Facilities</h2>
    <nav className="workspace-nav management-tabs" aria-label="Facility sections">
      {Object.entries(resources).map(([key,value])=><button key={key} type="button" aria-current={kind===key ? "page" : undefined}
        onClick={()=>setKind(key as Kind)}>{value.label}</button>)}
    </nav>
    <FacilityView key={kind} kind={kind}/>
  </section>;
}
