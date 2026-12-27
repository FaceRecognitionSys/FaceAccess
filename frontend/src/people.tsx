import {useEffect,useRef,useState} from "react";
import type {FormEvent} from "react";
import {DataTable} from "./dashboard";
import {AuthorizedPicker, ConfirmAction, idField, QueryNotice, SelectField, stringField, TextField,
  useAdminMutation, useAdminRead} from "./management";
import type {Fields, Page} from "./management";

type Profile = {user_id:number;role_id:number;first_name:string;last_name:string;username:string;is_active:boolean;updated_at:string;
  email_present:boolean;email_verified:boolean;phone_present:boolean;phone_verified:boolean};
type Role = {role_id:number;name:string};
type Channel = "EMAIL"|"WHATSAPP";
type Contact = {channel:Channel;present:boolean;verified:boolean};

export function userPage(value:unknown):Page<Profile> {
  const page = value as {users:Profile[];next_after:number|null};
  return {items:page.users,next_after:page.next_after};
}

export function UserPicker({label,name,required=true}: {label:string;name:string;required?:boolean}) {
  return <AuthorizedPicker<Profile> path="users/list" label={label} name={name} id={user=>user.user_id}
    text={user=>`${user.first_name} ${user.last_name} · ${user.username}`} scope={{active:true}} decode={userPage}
    required={required} searchable/>;
}

function RolePicker({label,value}: {label:string;value?:number}) {
  return <AuthorizedPicker<Role> path="roles/list" label={label} name="role_id" id={item=>item.role_id}
    text={item=>item.name} value={value} decode={value=>{
      const page = value as {roles:Role[];next_after:number|null};
      return {items:page.roles,next_after:page.next_after};
    }}/>;
}

function ProfileFields({user}: {user?:Profile}) {
  return <>
    <TextField name="first_name" label="First name" value={user?.first_name}/>
    <TextField name="last_name" label="Last name" value={user?.last_name}/>
    <TextField name="username" label="Username" value={user?.username}/>
  </>;
}

const profileFields=(values:FormData)=>({first_name:stringField(values,"first_name"),last_name:stringField(values,"last_name"),
  username:stringField(values,"username")});
const contactState=(present:boolean,verified:boolean)=>present ? verified ? "Verified" : "Present · unverified" : "Missing";

export function People({canAssign}:{canAssign:boolean}) {
  const list=useAdminRead<Page<Profile>>();
  const detail=useAdminRead<Profile>();
  const contact=useAdminRead<Contact>();
  const role=useAdminRead<{user_id:number;role_id:number}>();
  const mutation=useAdminMutation();
  const [prefix,setPrefix]=useState("");
  const [active,setActive]=useState(true);
  const [selected,setSelected]=useState<Profile>();
  const [mode,setMode]=useState<"create"|"detail"|null>(null);
  const [channel,setChannel]=useState<Channel>("EMAIL");
  const [fieldNotice,setFieldNotice]=useState("");
  const heading=useRef<HTMLHeadingElement|null>(null);
  const scope=useRef({prefix:"",active:true});
  const reconciliation=useRef<{user:Profile;deleted:boolean}|{username:string} | null>(null);

  async function search(after=0) {
    await list.load("users/list",{...scope.current,prefix:scope.current.prefix || null,after},userPage);
  }
  useEffect(()=>{void search();},[]);
  useEffect(()=>{if(mode) heading.current?.focus();},[mode]);

  function invalidate(nextPrefix:string,nextActive:boolean) {
    setPrefix(nextPrefix);setActive(nextActive);list.clear();
  }
  async function open(id:number) {
    setMode("detail");setSelected(undefined);setFieldNotice("");contact.clear();role.clear();
    const user=await detail.load("users/get",{user_id:id});
    if(user) {
      setSelected(user);
      const intent=reconciliation.current;
      if(intent && "user" in intent && intent.user.user_id===id) mutation.refreshed();
    }
  }
  async function reconcile() {
    const intent=reconciliation.current;
    if(!intent) return;
    if("user" in intent && !intent.deleted) {await open(intent.user.user_id);return;}
    const username="user" in intent ? intent.user.username : intent.username;
    const current={prefix:username,active:"user" in intent ? intent.user.is_active : true};
    setPrefix(username);setActive(current.active);scope.current=current;
    const page=await list.load("users/list",{...current,after:0},userPage);
    if (!page) return;
    const user=page.items.find(item=>item.username===username);
    if (user) await open(user.user_id);
    else if ("user" in intent && page.next_after===null) {setMode(null);setSelected(undefined);}
    if (user || page.next_after===null) mutation.refreshed();
  }
  const revision=selected ? {user_id:selected.user_id,expected_updated_at:selected.updated_at} : {};
  const busy=mutation.pending || mutation.uncertain;
  async function change(path:string,fields:Fields,deleted=false) {
    reconciliation.current=selected ? {user:selected,deleted} : {username:String(fields.username)};
    const result=await mutation.send<Profile>(`users/${path}`,fields);
    if(!result) return;
    contact.clear();role.clear();
    if(deleted) {setMode(null);setSelected(undefined);}
    else {setSelected(result);setMode("detail");}
    await search();
  }
  function saveProfile(event:FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const values=new FormData(event.currentTarget);
    const fields=profileFields(values);
    if(Object.values(fields).some(value=>!value)) {setFieldNotice("Names and username are required.");return;}
    setFieldNotice("");
    if(mode==="create") {
      const role_id=idField(values,"role_id");
      if(role_id===null) {setFieldNotice("Choose an authorized role.");return;}
      void change("create",{...fields,role_id});
    } else void change("profile",{...revision,...fields});
  }
  async function assign(event:FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if(!selected || !role.value || role.value.user_id!==selected.user_id) return;
    const role_id=idField(new FormData(event.currentTarget),"role_id");
    if(role_id===null) return;
    reconciliation.current={user:selected,deleted:false};
    const result=await mutation.send("roles/assign",{user_id:selected.user_id,expected_role_id:role.value.role_id,role_id});
    if(result) {await open(selected.user_id);await search();}
  }
  function saveContact(event:FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const input=event.currentTarget.elements.namedItem("destination") as HTMLInputElement;
    const value=input.value.trim();
    input.value="";
    if(value) void change("contact/write",{...revision,channel,value});
  }

  return <section className="report" aria-labelledby="people-title">
    <div><h2 id="people-title">People</h2><p className="muted">Manage users in the current organization.</p></div>
    <form className="filters panel" onSubmit={event=>{event.preventDefault();scope.current={prefix:prefix.trim(),active};void search();}}>
      <label>Search people<input value={prefix} maxLength={100} onChange={event=>invalidate(event.target.value,active)}/></label>
      <SelectField name="active" label="Account status" value={active ? "active" : "inactive"}
        onChange={value=>invalidate(prefix,value==="active")} controlled><option value="active">Active</option><option value="inactive">Inactive</option></SelectField>
      <button type="submit">Search users</button>
      {canAssign && <button type="button" className="primary" disabled={busy} onClick={()=>{setMode("create");setSelected(undefined);setFieldNotice("");detail.clear();}}>Add user</button>}
    </form>
    <QueryNotice message={list.message}/>
    {list.value && (list.value.items.length ? <DataTable caption="Users" headers={["Name","Username","Status","Role ID","Profile"]}
      rows={list.value.items.map(user=>[`${user.first_name} ${user.last_name}`,user.username,user.is_active?"Active":"Inactive",user.role_id,
        <button type="button" disabled={busy} onClick={()=>void open(user.user_id)} aria-label={`View ${user.username}`}>View</button>])}/>
      : <p>No matching users.</p>)}
    {list.value?.next_after!=null && <button type="button" onClick={()=>void search(list.value!.next_after!)}>Next users page</button>}
    <QueryNotice message={mutation.message}/>
    {mutation.uncertain && <button type="button" onClick={()=>void reconcile()}>Reload affected records</button>}
    <QueryNotice message={detail.message}/>
    {mode && <section className="panel management-section" aria-labelledby="user-editor">
      <h3 id="user-editor" ref={heading} tabIndex={-1}>{mode==="create"?"Create user":selected?`Profile · ${selected.username}`:"User profile"}</h3>
      {fieldNotice && <p role="alert">{fieldNotice}</p>}
      {(mode==="create" || selected) && <form key={selected?.updated_at ?? "new"} className="editor-grid" onSubmit={saveProfile}>
        <ProfileFields user={selected}/>{mode==="create" && <RolePicker label="Initial role"/>}
        <button className="primary" disabled={busy} type="submit">{mode==="create" ? "Create user" : "Save profile"}</button>
      </form>}
      {selected && <>
        <p>{selected.is_active ? "Active" : "Inactive"} · Role #{selected.role_id}</p>
        <div className="button-row">
          <button type="button" disabled={busy} onClick={()=>void open(selected.user_id)}>Reload profile</button>
          <ConfirmAction key={String(selected.is_active)} label={selected.is_active?"Suspend user":"Reactivate user"}
            description={`${selected.is_active?"Suspend":"Reactivate"} ${selected.username}?`} disabled={busy}
            run={()=>change(selected.is_active?"suspend":"reactivate",revision)}/>
          <ConfirmAction label="Delete user" description={`Soft-delete ${selected.username}? Permitted historical records are retained.`}
            disabled={busy} run={()=>change("delete",{...revision,expected_active:selected.is_active},true)}/>
        </div>
        {canAssign && <section className="management-section" aria-label="Role assignment">
          <h3>Role assignment</h3><button type="button" disabled={busy}
            onClick={()=>void role.load("roles/user",{user_id:selected.user_id})}>Load current role</button>
          <QueryNotice message={role.message}/>
          {role.value && <form className="editor-grid" onSubmit={assign}>
            <RolePicker key={role.value.role_id} label="New role" value={role.value.role_id}/><button type="submit" disabled={busy}>Assign role</button>
          </form>}
        </section>}
        <section className="management-section" aria-label="Contact channels">
          <h3>Contact channels</h3><p>Email: {contactState(selected.email_present,selected.email_verified)} · WhatsApp: {contactState(selected.phone_present,selected.phone_verified)}</p>
          <SelectField name="channel" label="Contact channel" value={channel} onChange={value=>{setChannel(value as Channel);contact.clear();}}>
            <option value="EMAIL">Email</option><option value="WHATSAPP">WhatsApp</option>
          </SelectField>
          <button type="button" disabled={busy} onClick={()=>void contact.load("users/contact/read",
            {user_id:selected.user_id,request_id:crypto.randomUUID(),channel})}>Manage selected channel</button>
          <QueryNotice message={contact.message}/>
          {contact.value && <div key={channel} className="management-section">
            <p>{contactState(contact.value.present,contact.value.verified)}</p>
            <form className="editor-grid" onSubmit={saveContact}>
              <TextField name="destination" label={channel==="EMAIL"?"New email":"New WhatsApp number"}
                type={channel==="EMAIL"?"email":"tel"} max={channel==="EMAIL"?254:16}
                pattern={channel==="EMAIL"?undefined:"\\+[1-9][0-9]{1,14}"}/>
              <button disabled={busy} type="submit">Save contact</button>
            </form>
            {contact.value.present && <ConfirmAction label="Remove contact" description={`Remove the selected ${channel} contact?`}
              disabled={busy} run={()=>change("contact/write",{...revision,channel,value:null})}/>}
          </div>}
        </section>
      </>}
    </section>}
  </section>;
}
