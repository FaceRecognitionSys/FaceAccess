import {useRef,useState} from "react";
import type {FormEvent} from "react";
import {DataTable,displayEnum} from "./dashboard";
import {ConfirmAction,idField,QueryNotice,useAdminMutation,useAdminRead} from "./management";
import type {Page} from "./management";
import {UserPicker} from "./people";

type Consent={consent_id:number;purpose:string;policy_version:string;state:string;granted_at:string;
  expires_at:string|null;withdrawn_at:string|null};
type Template={template_id:number;consent_id:number;model_name:string;model_version:string;embedding_dimension:number;
  revision:number;registered_at:string;updated_at:string;available:boolean};

export function Biometrics() {
  const [subject,setSubject]=useState<number>();
  const context=useRef(0);
  const consents=useAdminRead<Page<Consent>>();
  const templates=useAdminRead<Page<Template>>();
  const mutation=useAdminMutation(true);
  const busy=mutation.pending || mutation.uncertain;
  async function load(user_id:number) {
    const [consentPage,templatePage]=await Promise.all([
      consents.load("biometrics/consents/list",{user_id}),templates.load("biometrics/templates/list",{user_id}),
    ]);
    return Boolean(consentPage && templatePage);
  }
  function select(event:FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if(busy) return;
    const user_id=idField(new FormData(event.currentTarget),"user_id");
    if(!user_id) return;
    context.current=user_id;
    setSubject(user_id);
    void load(user_id);
  }
  async function reload() {
    const user_id=context.current;
    if(user_id && await load(user_id) && context.current===user_id) mutation.refreshed();
  }
  async function remove(template:Template) {
    const user_id=context.current;
    if(!user_id || busy) return;
    await mutation.send("biometrics/templates/remove",{user_id,template_id:template.template_id,expected_revision:template.revision});
    if(context.current===user_id) await templates.load("biometrics/templates/list",{user_id});
  }

  return <section className="report" aria-labelledby="biometrics-title">
    <div><h2 id="biometrics-title">Biometrics</h2><p className="muted">Subjects grant consent and enroll through the independently authenticated subject workspace.</p></div>
    <form className="filters panel" onSubmit={select} onChange={()=>{
      if(!busy) {context.current=0;setSubject(undefined);consents.clear();templates.clear();}
    }}>
      <fieldset className="field" disabled={busy}><legend>Subject selection</legend>
        <UserPicker label="Biometric subject" name="user_id"/></fieldset>
      <button type="submit" disabled={busy}>Load biometric records</button>
    </form>
    {subject && <h3>Biometric records for user #{subject}</h3>}
    <QueryNotice message={mutation.message}/>
    {mutation.uncertain && <button type="button" onClick={()=>void reload()}>Reload affected biometric records</button>}
    <QueryNotice message={consents.message}/>
    {consents.value && (consents.value.items.length ? <DataTable caption="Consent history"
      headers={["Consent","Purpose","Policy","State","Granted","Expires","Withdrawn"]}
      rows={consents.value.items.map(item=>[`#${item.consent_id}`,displayEnum(item.purpose),item.policy_version,
        displayEnum(item.state),item.granted_at,item.expires_at ?? "No expiry",item.withdrawn_at ?? "—"])}/>
      : <p>No consent records for this user.</p>)}
    {subject && consents.value?.next_after!=null && <button type="button" disabled={busy}
      onClick={()=>void consents.load("biometrics/consents/list",{user_id:subject,after:consents.value!.next_after})}>Next consent page</button>}
    <QueryNotice message={templates.message}/>
    {templates.value && (templates.value.items.length ? <DataTable caption="Template metadata"
      headers={["Template","Consent","Model","Dimensions","Revision","Registered","Availability","Action"]}
      rows={templates.value.items.map(item=>[`#${item.template_id}`,`#${item.consent_id}`,`${item.model_name} ${item.model_version}`,
        item.embedding_dimension,item.revision,item.registered_at,item.available?"Available":"Unavailable",
        <ConfirmAction key={item.template_id} label={`Remove template #${item.template_id}`} description="Remove this facial template? Password entry remains available."
          disabled={busy} run={()=>remove(item)}/>])}/>
      : <p>No templates for this user.</p>)}
    {subject && templates.value?.next_after!=null && <button type="button" disabled={busy}
      onClick={()=>void templates.load("biometrics/templates/list",{user_id:subject,after:templates.value!.next_after})}>Next template page</button>}
  </section>;
}
