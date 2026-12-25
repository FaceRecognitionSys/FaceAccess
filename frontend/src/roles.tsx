import {useEffect,useRef,useState} from "react";
import type {FormEvent} from "react";
import {DataTable} from "./dashboard";
import {ConfirmAction,QueryNotice,stringField,TextField,useAdminMutation,useAdminRead} from "./management";

type RoleSpec={name:string;description:string|null;capabilities:string[]};
type Role=RoleSpec & {role_id:number;system:boolean};
type RolePage={roles:Role[];next_after:number|null};
const vocabulary=[
  ["manage_users","Manage users",false],["manage_roles","Manage roles",false],["view_audit_logs","View audit logs",false],
  ["manage_locations","Manage facilities",true],["manage_devices","Manage devices",true],
  ["manage_access_plans","Manage access plans",true],["manage_subscriptions","Manage subscriptions",true],
  ["manage_access_permissions","Manage access permissions",true],["view_access_logs","View access logs",true],
  ["manual_gate_control","Operate gate console",true],["manage_biometrics","Manage biometrics",true],
  ["view_notification_history","View notification history",true],["receive_security_alerts","Receive security alerts",true],
] as const;
const caption=(code:string)=>vocabulary.find(item=>item[0]===code)?.[1] ?? code;
const snapshot=({name,description,capabilities}:Role):RoleSpec=>({name,description,capabilities});

export function Roles() {
  const list=useAdminRead<RolePage>();
  const mutation=useAdminMutation(true);
  const [selected,setSelected]=useState<Role>();
  const [creating,setCreating]=useState(false);
  const [draft,setDraft]=useState<RoleSpec>();
  const [error,setError]=useState("");
  const heading=useRef<HTMLHeadingElement|null>(null);
  const cursor=useRef(0);
  const affected=useRef<number|null>(null);
  const busy=mutation.pending || mutation.uncertain;
  async function load(after=0) {
    cursor.current=after;
    return list.load("roles/list",{after});
  }
  useEffect(()=>{void load();},[]);
  useEffect(()=>{if(selected || creating) heading.current?.focus();},[selected,creating]);
  async function reconcile() {
    const page=await load(cursor.current);
    if(!page) return;
    setDraft(undefined);setCreating(false);
    setSelected(page.roles.find(role=>role.role_id===affected.current));
    mutation.refreshed();
  }
  async function change(action:"create"|"update"|"delete",proposed?:RoleSpec) {
    affected.current=selected?.role_id ?? null;
    const previous=selected ? {role_id:selected.role_id,expected:snapshot(selected)} : {};
    const result=await mutation.send<{target_id:number}>(`roles/${action}`,proposed ? {...previous,proposed} : previous);
    if(!result) return;
    setDraft(undefined);setCreating(false);
    const page=await load(cursor.current);
    setSelected(action==="update" ? page?.roles.find(role=>role.role_id===result.target_id) : undefined);
  }
  function save(event:FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if(busy || draft) return;
    const values=new FormData(event.currentTarget);
    const proposed={name:stringField(values,"name"),description:stringField(values,"description")||null,
      capabilities:values.getAll("capability").map(String)};
    if(!proposed.name) {setError("Enter a role name.");return;}
    setError("");
    if(creating) {void change("create",proposed);return;}
    if(!selected || selected.system) return;
    if(proposed.capabilities.length!==selected.capabilities.length ||
      proposed.capabilities.some(code=>!selected.capabilities.includes(code))) setDraft(proposed);
    else void change("update",proposed);
  }
  return <section className="report" aria-labelledby="roles-title">
    <div><h2 id="roles-title">Roles</h2><p className="muted">Use People to assign an eligible role to a user.</p></div>
    <div className="button-row">
      <button type="button" disabled={busy} className="primary" onClick={()=>{
        setSelected(undefined);setCreating(true);setError("");setDraft(undefined);
      }}>Add role</button>
      <button type="button" disabled={busy} onClick={()=>{setSelected(undefined);void load();}}>First roles page</button>
    </div>
    <QueryNotice message={list.message}/>
    {list.value && (list.value.roles.length ? <DataTable caption="Roles" headers={["Name","Role type","Capabilities","Details"]}
      rows={list.value.roles.map(role=>[role.name,role.system?"System":"Custom",
        role.capabilities.map(caption).join(", ")||"None",
        <button aria-label={`View ${role.name}`} type="button" disabled={busy} onClick={()=>{
          setSelected(role);setCreating(false);setDraft(undefined);setError("");
        }}>View</button>])}/> : <p>No roles on this page.</p>)}
    {list.value?.next_after!=null && <button type="button" disabled={busy} onClick={()=>{
      setSelected(undefined);void load(list.value!.next_after!);
    }}>Next roles page</button>}
    <QueryNotice message={mutation.message}/>
    {mutation.uncertain && <button type="button" onClick={()=>void reconcile()} disabled={mutation.pending}>Reload roles</button>}
    {(selected || creating) && <section className="panel management-section" aria-labelledby="role-details">
      <h3 tabIndex={-1} ref={heading} id="role-details">{selected?.name ?? "Create role"}</h3>
      {error && <p role="alert">{error}</p>}
      {selected?.system ? <><p>System role. Its definition is protected.</p>
        {selected.description && <p>{selected.description}</p>}
        <p>{selected.capabilities.map(caption).join(", ")||"No capabilities"}</p></> :
        <form className="editor-grid" key={selected ? JSON.stringify(selected) : "new"} onSubmit={save}>
          <TextField name="name" label="Role name" value={selected?.name} max={50}/>
          <TextField name="description" label="Role description" value={selected?.description ?? undefined} required={false} max={255}/>
          <fieldset className="form-hint management-section" disabled={busy || Boolean(draft)}>
            <legend>Capabilities</legend>
            {vocabulary.map(([code,label,delegable])=><label className="checkbox-field" key={code}>
              <input type="checkbox" name="capability" value={code} disabled={!delegable}
                defaultChecked={selected?.capabilities.includes(code)}/>{label}{!delegable && " (reserved)"}
            </label>)}
          </fieldset>
          <button type="submit" className="primary" disabled={busy || Boolean(draft)}>{creating?"Create role":"Save role"}</button>
        </form>}
      {draft && <div className="confirm-action" role="group" aria-label="Confirm capability changes">
        <p>Changing capabilities can revoke existing sessions for this role.</p>
        <div className="button-row">
          <button type="button" disabled={busy} onClick={()=>{setDraft(undefined);void change("update",draft);}}>Confirm capability changes</button>
          <button type="button" onClick={()=>setDraft(undefined)}>Cancel changes</button>
        </div>
      </div>}
      {selected && !selected.system && <ConfirmAction label="Delete role" description={`Delete ${selected.name}? The server checks for user references.`}
        disabled={busy || Boolean(draft)} run={()=>change("delete")}/>}
    </section>}
  </section>;
}
