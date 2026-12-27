import {useEffect, useId, useRef, useState} from "react";
import type {ReactNode} from "react";
import {administrator, ApiError} from "./session";

export type Fields = Record<string,unknown>;
export type Page<T> = {items:T[]; next_after:number|null};

export function managementError(error:unknown) {
  if (!(error instanceof ApiError)) return "The service is unavailable. Reload the current record before trying again.";
  if (error.status === 403) return "Request denied. Check access, fresh MFA and the current record or dependencies.";
  if (error.status === 422) return "Check the form values and try again.";
  return error.message;
}

export function useAdminRead<T>() {
  const active = useRef<AbortController|null>(null);
  const [value,setValue] = useState<T>();
  const [message,setMessage] = useState("");
  function clear() {
    active.current?.abort();
    active.current = null;
    setValue(undefined);
    setMessage("");
  }
  async function load(path:string,body:Fields,transform?:(value:unknown)=>T) {
    active.current?.abort();
    const controller = new AbortController();
    active.current = controller;
    setValue(undefined);
    setMessage("Loading…");
    try {
      const result = await administrator.request<unknown>(path,body,controller.signal);
      if (controller.signal.aborted) return undefined;
      const decoded = transform ? transform(result) : result as T;
      setValue(decoded);
      setMessage("");
      return decoded;
    } catch (error) {
      if (!controller.signal.aborted) setMessage(managementError(error));
      return undefined;
    }
  }
  useEffect(() => () => active.current?.abort(),[]);
  return {value,message,load,clear};
}

export function useAdminMutation(reloadOnDenial=false) {
  const active = useRef<AbortController|null>(null);
  const blocked = useRef(false);
  const [uncertain,setUncertain] = useState(false);
  const [pending,setPending] = useState(false);
  const [message,setMessage] = useState("");
  async function send<T>(path:string,fields:Fields) {
    if (blocked.current || active.current) return undefined;
    const controller = new AbortController();
    active.current = controller;
    const timeout = AbortSignal.timeout(8000);
    setPending(true);
    setMessage("Saving…");
    try {
      const response = await administrator.request<T>(path,{...fields,request_id:crypto.randomUUID()},
        AbortSignal.any([controller.signal,timeout]));
      if (controller.signal.aborted) return undefined;
      setMessage("Saved.");
      return response;
    } catch (error) {
      if (controller.signal.aborted) return undefined;
      if (timeout.aborted || !(error instanceof ApiError) || error.status >= 500) {
        blocked.current = true;
        setUncertain(true);
        setMessage("The result is unknown. Reload current records before deciding whether to submit a new change.");
      } else {
        if (reloadOnDenial && error.status===403) {
          blocked.current=true;
          setUncertain(true);
        }
        setMessage(managementError(error));
      }
      return undefined;
    } finally {
      active.current = null;
      if (!controller.signal.aborted) setPending(false);
    }
  }
  function refreshed() {
    if (blocked.current) {
      blocked.current = false;
      setUncertain(false);
      setMessage("Current records loaded. Review the result before making another change.");
    }
  }
  useEffect(() => () => active.current?.abort(),[]);
  return {send,refreshed,pending,uncertain,message};
}

export function QueryNotice({message}: {message:string}) {
  return <p className={message ? "notice compact-notice" : "sr-only"} role="status">{message}</p>;
}

export function TextField({name,label,value,type="text",required=true,max=100,pattern}: {
  name:string;label:string;value?:string;type?:string;required?:boolean;max?:number;pattern?:string;
}) {
  const id=useId();
  return <div className="field"><label htmlFor={id}>{label}</label><input id={id} name={name} type={type}
    defaultValue={value} required={required} maxLength={max} pattern={pattern} autoComplete="off"/></div>;
}

export function SelectField({name,label,value,children,required=true,onChange,controlled=false}: {
  name:string;label:string;value?:string|number;children:ReactNode;required?:boolean;onChange?:(value:string)=>void;
  controlled?:boolean;
}) {
  const id=useId();
  return <div className="field"><label htmlFor={id}>{label}</label><select id={id} name={name}
    {...(controlled ? {value} : {defaultValue:value})} required={required}
    onChange={onChange ? event=>onChange(event.target.value) : undefined}>{children}</select></div>;
}

export function ConfirmAction({label,description,disabled,run}: {label:string;description:string;disabled:boolean;run:()=>unknown}) {
  const [open,setOpen] = useState(false);
  const confirm = useRef<HTMLButtonElement|null>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const restore = useRef(false);
  function cancel() {
    restore.current=true;
    setOpen(false);
  }
  useEffect(() => {
    if(open) confirm.current?.focus();
    else if(restore.current) trigger.current?.focus();
    restore.current=false;
  },[open]);
  return open ? <div className="confirm-action" role="group" onKeyDown={event=>{if(event.key==="Escape") cancel();}} aria-label={`Confirm ${label.toLowerCase()}`}>
    <p>{description}</p><div className="button-row"><button type="button" ref={confirm} disabled={disabled}
      onClick={()=>{setOpen(false);void run();}}>Confirm {label.toLowerCase()}</button>
    <button type="button" onClick={cancel}>Cancel</button></div>
  </div> : <button ref={trigger} type="button" disabled={disabled} onClick={()=>setOpen(true)}>{label}</button>;
}

export const stringField = (values:FormData,name:string) => String(values.get(name) ?? "").trim();

export function idField(values:FormData,name:string):number|null {
  const raw = stringField(values,name);
  const value = Number(raw);
  return /^[1-9][0-9]*$/.test(raw) && Number.isSafeInteger(value) ? value : null;
}

export function AuthorizedPicker<T>({path,label,name,id,text,scope={},decode,required=true,value,searchable=false}: {
  path:string;label:string;name:string;id:(item:T)=>number;text:(item:T)=>string;scope?:Fields;
  decode?:(value:unknown)=>Page<T>;required?:boolean;value?:number;searchable?:boolean;
}) {
  const list = useAdminRead<Page<T>>();
  const [items,setItems] = useState<T[]>([]);
  const [selected,setSelected] = useState(value?.toString() ?? "");
  const [prefix,setPrefix] = useState("");
  const filter = useRef("");
  const request = useRef(0);
  async function load(after=0) {
    const key = ++request.current;
    const parameters=searchable ? {prefix:filter.current || null} : {};
    const page = await list.load(path,{...scope,...parameters,after},decode);
    if (page && key===request.current) setItems(previous=>after ? [...previous,...page.items] : page.items);
  }
  useEffect(()=>{void load();},[]);
  return <div className="field picker">
    {searchable && <>
      <label>Find {label.toLowerCase()}<input value={prefix} maxLength={100} onChange={event=>{
        setPrefix(event.target.value);list.clear();setItems([]);setSelected("");
      }} onKeyDown={event=>{
        if(event.key==="Enter") {event.preventDefault();filter.current=prefix.trim();void load();}
      }}/></label>
      <button type="button" onClick={()=>{filter.current=prefix.trim();void load();}}>Find options for {label.toLowerCase()}</button>
    </>}
    <SelectField label={label} name={name} value={selected} onChange={setSelected} required={required} controlled>
      <option value="">{required ? "Choose…" : "Any"}</option>
      {items.map(item=><option key={id(item)} value={id(item)}>{text(item)}</option>)}
    </SelectField>
    {list.value?.next_after!=null && <button type="button" onClick={()=>void load(list.value!.next_after!)}>More {label.toLowerCase()} options</button>}
    {list.message && <QueryNotice message={list.message}/>}
  </div>;
}
