import {useEffect,useRef} from "react";
import type {FormEvent} from "react";
import {DataTable, displayEnum} from "./dashboard";
import {QueryNotice,SelectField,stringField,useAdminRead} from "./management";

type Entry={notification_id:number;channel:string;event_type:string;status:string;event_at:string;created_at:string;
  sent_at:string|null;delivered_at:string|null;cancelled_at:string|null;attempt_count:number};
type Page={items:Entry[];next_cursor:string|null};

export function NotificationHistory() {
  const history=useAdminRead<Page>();
  const filters=useRef({channel:"",status:""});
  function load(after:string|null=null) {
    const {channel,status}=filters.current;
    return history.load("notifications/list",{after,channel:channel||null,status:status||null});
  }
  useEffect(()=>{void load();},[]);
  function search(event:FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form=new FormData(event.currentTarget);
    filters.current={channel:stringField(form,"channel"),status:stringField(form,"status")};
    void load();
  }
  return <section className="report" aria-labelledby="notification-history">
    <h2 id="notification-history">Notification history</h2>
    <form className="filters panel" onSubmit={search} onChange={history.clear}>
      <SelectField name="channel" label="Channel" required={false}>
        <option value="">Any</option><option value="EMAIL">Email</option><option value="WHATSAPP">WhatsApp</option>
      </SelectField>
      <SelectField name="status" label="Delivery status" required={false}>
        <option value="">Any</option>
        {["PENDING","PROCESSING","RETRY","SENT","DELIVERED","FAILED","CANCELLED"].map(status=>
          <option value={status} key={status}>{displayEnum(status)}</option>)}
      </SelectField>
      <button type="submit">Search notifications</button>
    </form>
    <QueryNotice message={history.message}/>
    {history.value && (history.value.items.length ? <DataTable caption="Notification delivery"
      headers={["Notification","Channel","Event","Status","Event time","Created","Sent","Delivered","Cancelled","Attempts"]}
      rows={history.value.items.map(item=>[item.notification_id,item.channel==="EMAIL"?"Email":"WhatsApp",displayEnum(item.event_type),
        displayEnum(item.status),item.event_at,item.created_at,item.sent_at??"—",item.delivered_at??"—",item.cancelled_at??"—",item.attempt_count])}/>
      : <p>No matching notifications.</p>)}
    {history.value?.next_cursor && <button type="button" onClick={()=>void load(history.value!.next_cursor)}>Next notifications page</button>}
  </section>;
}
