import {useEffect} from "react";
import {useAdminRead, useAdminMutation} from "./management";

type Profile={name:string;address:string;slug:string;updated_at:string};

export function Organization() {
  const read=useAdminRead<Profile>();
  const write=useAdminMutation(true);
  async function load() {
    if(await read.load("organization/get",{})) write.refreshed();
  }
  useEffect(()=>{void load();},[]);
  const profile=read.value;
  return <section className="report panel">
    <h2>Organization profile</h2>
    <p role="status">{read.message||write.message}</p>
    <button disabled={write.pending} onClick={load}>Reload profile</button>
    {profile && <form key={profile.updated_at} onSubmit={async event=>{
      event.preventDefault();
      const data=new FormData(event.currentTarget);
      if(await write.send("organization/update",{name:data.get("name"),address:data.get("address"),
        expected_updated_at:profile.updated_at})) await load();
    }}>
      <p>Organization slug · {profile.slug}</p>
      <fieldset disabled={write.pending||write.uncertain}>
        <label>Organization name<input name="name" defaultValue={profile.name} required maxLength={100}/></label>
        <label>Organization address<input name="address" defaultValue={profile.address} required maxLength={255}/></label>
        <button className="primary">Save profile</button>
      </fieldset>
    </form>}
  </section>;
}
