import assert from "node:assert/strict";
import {existsSync, readFileSync, writeFileSync} from "node:fs";
import {chromium} from "playwright-core";

const config = JSON.parse(readFileSync(0,"utf8"));
const browserPath = process.env.FACEACCESS_TEST_BROWSER ?? [
  "C:/Program Files/Google/Chrome/Application/chrome.exe",
  "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
].find(existsSync);

const browser = await chromium.launch({executablePath:browserPath,headless:true,chromiumSandbox:true,
  args:[`--ignore-certificate-errors-spki-list=${[config.certificate_pin,config.scenario.subject_pin,config.scenario.terminal_pin,
    config.scenario.other_pin,config.scenario.camera_pin].filter(Boolean).join(",")}`]});
const context = await browser.newContext({viewport:{width:390,height:820}});
const page = await context.newPage();
const headers = {Origin:config.origin,"X-FaceAccess-Activation":"1","Content-Type":"application/json"};
const hint = "faceaccess-organization";
const endpoint = name => `${config.origin}/admin/${name}`;
const cookie = async () => (await context.cookies()).find(item => item.name === "__Host-fa-admin-refresh");

async function api(page,name,data,requestHeaders=headers) {
  return page.evaluate(async ({name,data,requestHeaders}) => {
    const response = await fetch(`/admin/${name}`,{method:"POST",headers:requestHeaders,body:JSON.stringify(data)});
    return response.status;
  },{name,data,requestHeaders});
}

// Step 158. Reach the element via actual tab order, without focus injection.
async function byKeyboard(view, target, value) {
  await view.bringToFront();
  await target.waitFor();
  for (let i = 0; i < 60; i++) {
    if (await target.evaluate(el => el === document.activeElement)) {
      if (value === undefined) await view.keyboard.press("Enter");
      else await view.keyboard.type(String(value));
      return;
    }
    await view.keyboard.press("Tab");
  }
  assert.fail("Expected keyboard destination was unreachable");
}

async function signIn(page, organization, {password=config.password,code=config.code}={}) {
  if (config.step === 148) {
    for (const [label,value] of [["Organization ID",organization],["Username","admin"],
      ["Password",password],["Authenticator code",code]]) {
      await byKeyboard(page, page.getByLabel(label), value);
    }
    return byKeyboard(page, page.getByRole("button",{name:"Sign in",exact:true}));
  }
  await page.getByLabel("Organization ID").fill(String(organization));
  await page.getByLabel("Username").fill("admin");
  await page.getByLabel("Password").fill(password);
  await page.getByLabel("Authenticator code").fill(code);
  await page.getByRole("button",{name:"Sign in",exact:true}).click();
}

async function shell(page) {
  await page.getByRole("heading",{name:"Administration",exact:true}).waitFor();
}

async function operatorHistory() {
  let adminCalls=0;
  page.on("request",request=>{if(request.url().startsWith(endpoint(""))) adminCalls++;});
  if(config.scenario.expiry) await page.clock.install();
  await page.goto(config.origin+"/operator");
  await page.getByLabel("Organization ID").fill(String(config.organization));
  await page.getByLabel("Username").fill(config.username);
  await page.getByLabel("Password").fill(config.password);
  await page.getByLabel("Authenticator code").fill(config.code);
  await page.getByRole("button",{name:"Sign in",exact:true}).click();
  const heading=page.getByRole("heading",{name:/Reception ·/});
  await heading.waitFor({timeout:8000});
  assert.ok(await heading.evaluate(h=>h===document.activeElement));
  const load=async label=>{
    const reply=page.waitForResponse(r=>r.url().endsWith("/operator/access-history/list"));
    await byKeyboard(page, page.getByRole("button",{name:label,exact:true}));
    const response=await reply;
    assert.equal(response.status(),200);
    const data=await response.json();
    for(const item of data.items) {
      assert.deepEqual(Object.keys(item).sort(),["access_point_id","authentication_method","occurred_at","result"]);
      assert.equal(item.access_point_id,config.scenario.point);
    }
    return data.items.length;
  };
  await page.route("**/operator/access-history/list",route=>route.abort(),{times:1});
  await page.getByRole("button",{name:"Load report"}).click();
  await page.getByText("Report unavailable.").waitFor();
  assert.equal(await page.getByRole("table").count(),0);
  assert.equal(await load("Load report"),50);
  for(const width of [320,390,768,1440]) {
    await page.setViewportSize({width,height:820});
    await page.getByRole("table",{name:"Recent decisions"}).waitFor();
    assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
  }
  if(config.scenario.expiry) {
    await page.clock.fastForward(300_000);
    await page.getByText("Session expired. Sign in again.",{exact:true}).waitFor();
    assert.equal(await page.getByRole("table").count(),0);
    assert.equal(await cookie(),undefined);
    assert.equal(adminCalls,0);
    return;
  }
  assert.equal(await load("Next page"),1);
  await page.getByLabel("Decision",{exact:true}).selectOption("DENIED");
  assert.equal(await load("Load report"),0);
  await page.getByText("No matching records.").waitFor();
  assert.equal(await cookie(),undefined);
  assert.ok(await page.evaluate(()=>!localStorage.length&&!sessionStorage.length));
  await page.getByRole("button",{name:"Sign out"}).click();
  await page.getByText("Signed out.",{exact:true}).waitFor();
  assert.equal(adminCalls,0);
}

async function receptionistBoundary() {
  if(config.scenario.operator) return operatorHistory();
  await page.goto(config.origin);
  const response=page.waitForResponse(item=>item.url()===endpoint("login"));
  await signIn(page,config.organization);
  assert.equal((await response).status(),403);
  await page.getByRole("status").filter({hasText:"Sign-in was denied"}).waitFor();
  assert.equal(await cookie(),undefined);
  assert.equal(await page.getByLabel("Password").inputValue(),"");
  assert.equal(await page.getByLabel("Authenticator code").inputValue(),"");
  for(const width of [320,390,768,1440]) {
    await page.setViewportSize({width,height:820});
    assert.equal(await page.locator("#workspace-menu, .report").count(),0);
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
    await page.getByRole("form",{name:"Administrator sign-in"}).waitFor();
  }
}

async function authentication() {
  await page.goto(config.origin);
  await page.keyboard.press("Tab");
  assert.equal(await page.evaluate(() => document.activeElement.textContent),"Skip to content");
  await page.keyboard.press("Tab");
  assert.equal(await page.evaluate(() => document.activeElement.getAttribute("name")),"organization");
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),true);

  const form=page.getByRole("form",{name:"Administrator sign-in"});
  await form.waitFor();
  const code=page.getByLabel("Authenticator code");
  assert.match(await form.ariaSnapshot(),/Authenticator code/);
  assert.equal(await code.getAttribute("aria-describedby"),"code-help");
  await code.fill("123");
  assert.equal(await code.evaluate(field=>field.validity.patternMismatch),true);
  await signIn(page,"9999999999999999");
  assert.ok(await page.getByLabel("Organization ID").evaluate(field=>field.validity.customError));
  const loginBody = {organization:config.organization,username:"admin",password:config.password,code:config.code};
  await page.route("**/admin/login",route => route.continue({headers:{...route.request().headers(),origin:"https://invalid.example"}}),{times:1});
  assert.equal(await api(page,"login",loginBody),403);
  assert.equal(await api(page,"login",loginBody,{"Content-Type":"application/json"}),403);

  await signIn(page,config.foreign);
  await page.getByRole("status").filter({hasText:"Sign-in was denied"}).waitFor();
  assert.equal(await page.getByLabel("Password").inputValue(),"");
  assert.equal(await page.getByLabel("Authenticator code").inputValue(),"");
  assert.equal(await cookie(),undefined);

  await page.route("**/admin/login",route => route.fulfill({status:503,contentType:"application/json",body:'{"status":"denied"}'}),{times:1});
  await signIn(page,config.organization);
  await page.getByRole("status").filter({hasText:"service is unavailable"}).waitFor();
  const login = page.waitForResponse(response => response.url() === endpoint("login"));
  await signIn(page,config.organization);
  const access = (await (await login).json()).access_token;
  assert.ok(access);
  await shell(page);
  const feature = await page.evaluate(async () => (await fetch("/configuration.json")).json());
  assert.deepEqual(feature,{gate_console:false});
  assert.equal(await api(page,"gate-commands/manual",{organization:config.organization,
    request_id:crypto.randomUUID(),operation:"OPEN",reason:"AUTHORIZED_VISITOR",access_point_id:1},
    {...headers,Authorization:`Bearer ${access}`}),404);
  assert.equal(await page.getByRole("button",{name:"Manual gate console"}).count(),0);
  const initialCookie = await cookie();
  assert.ok(initialCookie.httpOnly && initialCookie.secure && initialCookie.sameSite === "Strict" && initialCookie.path === "/");
  assert.deepEqual(await page.evaluate(() => ({local:{...localStorage},session:{...sessionStorage},cookies:document.cookie,url:location.href})),
    {local:{},session:{[hint]:String(config.organization)},cookies:"",url:`${config.origin}/`});

  const second = await context.newPage();
  await second.goto(config.origin);
  await second.evaluate(([key,value]) => sessionStorage.setItem(key,value),[hint,String(config.organization)]);
  await Promise.all([page.reload(),second.reload()]);
  await Promise.all([shell(page),shell(second)]);
  assert.notEqual((await cookie()).value,initialCookie.value);

  const substituted = await api(page,"probe",{organization:config.foreign},{...headers,Authorization:`Bearer ${access}`});
  assert.equal(substituted,403);
  // Hold a restore in one tab while the other signs out. A late response cannot restore that UI.
  let release;
  let entered;
  const blocked = new Promise(resolve => {entered = resolve;});
  const hold = new Promise(resolve => {release = resolve;});
  await second.route("**/admin/refresh",async route => {entered();await hold;await route.continue();},{times:1});
  const loading = second.reload();
  await blocked;
  await page.getByRole("button",{name:"Sign out"}).click();
  await second.getByRole("status").filter({hasText:"session changed"}).waitFor();
  release();
  await loading;
  await page.getByRole("status").filter({hasText:"Signed out"}).waitFor();
  assert.equal(await second.getByRole("heading",{name:"Administrator sign-in"}).count(),1);
  assert.equal(await cookie(),undefined);
  const revoked = await api(page,"probe",{organization:config.organization},{...headers,Authorization:`Bearer ${access}`});
  assert.equal(revoked,403);
  for(const view of [page,second]) {
    assert.ok(await view.evaluate(secrets=>{
      const visible=JSON.stringify([location.href,localStorage,sessionStorage,document.body.innerHTML]);
      return secrets.every(value=>!visible.includes(value)) && !document.querySelector("#workspace-menu");
    },[config.password,access,initialCookie.value]));
  }
  for (const lost of [false,true]) {
    let attempts=0;
    await page.route("**/admin/refresh",async route=>{
      attempts++;
      if(lost) await route.abort();
      else await route.continue();
    });
    await page.evaluate(([key,id])=>sessionStorage.setItem(key,String(id)),[hint,config.organization]);
    await page.reload();
    await page.getByRole("status").filter({hasText:lost?"verification is unavailable":"session ended"}).waitFor();
    assert.equal(attempts,1);
    assert.equal(await page.evaluate(()=>sessionStorage.length),0);
    assert.equal(await page.getByRole("navigation").count(),0);
    await page.unroute("**/admin/refresh");
  }
  assert.equal(await page.evaluate(() => performance.getEntriesByType("resource").some(entry => new URL(entry.name).origin !== location.origin)),false);
}

async function frontendFoundation() {
  const entries = [
    [config.origin, "FaceAccess Administration"],
    [config.scenario.subject, "FaceAccess Biometric Consent"],
    [config.scenario.notifications, "FaceAccess Notification Preferences"],
    [config.scenario.terminal, "FaceAccess Password Terminal"],
  ];
  for (const [origin, heading] of entries) {
    const entry = await context.newPage();
    const response = await entry.goto(origin);
    assert.equal(response?.status(), 200);
    assert.equal(await entry.title(),heading);
    const reload = await entry.reload();
    assert.equal(reload?.status(),200);
    assert.equal(await entry.title(),heading);
    await entry.locator("main").waitFor();
    assert.equal(await entry.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
    assert.deepEqual(await entry.evaluate(() => [localStorage.length,sessionStorage.length]), [0,0]);
    assert.equal((await entry.context().cookies(origin)).length, 0);
    await entry.close();
  }

  const admin = await context.newPage();
  await admin.goto(config.origin);
  assert.equal(await api(admin,"users/list",{organization:config.organization,after:0,active:true,prefix:null}),403);
  const login = admin.waitForResponse(response => response.url() === endpoint("login"));
  await signIn(admin,config.organization);
  const access = (await (await login).json()).access_token;
  assert.equal(typeof access,"string");
  const authorized = {...headers,Authorization:`Bearer ${access}`};
  const foreignAdminStatus=await api(admin,"users/get",{organization:config.foreign,user_id:config.scenario.foreign_user},authorized);
  assert.equal(await api(admin,"users/list",{organization:config.organization,after:-1},authorized),422);
  assert.equal(await api(admin,"users/list",{organization:config.organization},{"Content-Type":"application/json",Authorization:`Bearer ${access}`}),403);
  assert.equal(foreignAdminStatus,403);

  const subject = await context.newPage();
  await subject.goto(config.scenario.subject);
  const intent={action:"grant",consent_id:null,policy_version:"isolated-v1"};
  const deniedSubject=await subject.evaluate(async ({intent,access}) => {
    const unauth=await fetch("/subject/consent/view",{method:"POST",headers:{"X-FaceAccess-Activation":"1","Content-Type":"application/json"},body:JSON.stringify(intent)});
    const foreign=await fetch("/subject/consent/view",{method:"POST",headers:{"X-FaceAccess-Activation":"1","Content-Type":"application/json",Authorization:`Bearer ${access}`},body:JSON.stringify(intent)});
    return [unauth.status,foreign.status];
  },{intent,access});
  assert.deepEqual(deniedSubject,[403,403]);

  const notifications=await context.newPage();
  await notifications.goto(config.scenario.notifications);
  const deniedNotifications=await notifications.evaluate(async ({access}) => {
    const unauth=await fetch("/notifications/read",{method:"POST",headers:{"X-FaceAccess-Activation":"1","Content-Type":"application/json"},body:"{}"});
    const foreign=await fetch("/notifications/read",{method:"POST",headers:{"X-FaceAccess-Activation":"1","Content-Type":"application/json",Authorization:`Bearer ${access}`},body:"{}"});
    return [unauth.status,foreign.status];
  },{access});
  assert.deepEqual(deniedNotifications,[403,403]);
  const authenticate = async (entry,path) => entry.evaluate(async ({path,password})=>{
    const response=await fetch(path+"/authenticate",{method:"POST",credentials:"omit",
      headers:{"X-FaceAccess-Activation":"1","Content-Type":"application/json"},
      body:JSON.stringify({account:"reviewer",password})});
    return (await response.json()).token;
  },{path,password:config.scenario.phrase});
  const consent=await authenticate(subject,"/subject/consent");
  const preferences=await authenticate(notifications,"/notifications");
  assert.ok(consent && preferences && consent!==preferences);
  for(const [entry,path,body,own,other] of [
    [subject,"/subject/consent/view",intent,consent,preferences],
    [notifications,"/notifications/read",{},preferences,consent]
  ]) {
    const statuses=await entry.evaluate(async ({path,body,own,other,foreign})=>{
      const post=async (token,fields)=>(await fetch(path,{method:"POST",credentials:"omit",
        headers:{"X-FaceAccess-Activation":"1","Content-Type":"application/json",Authorization:"Bearer "+token},
        body:JSON.stringify(fields)})).status;
      return [await post(own,body),await post(other,body),await post(own,{...body,organization:foreign})];
    },{path,body,own,other,foreign:config.foreign});
    assert.deepEqual(statuses,[200,403,422]);
    assert.deepEqual(await entry.evaluate(()=>[localStorage.length,sessionStorage.length]),[0,0]);
  }

  const terminal=await context.newPage();
  await terminal.goto(config.scenario.terminal);
  const deniedTerminal=await terminal.evaluate(async ({access}) => {
    const body={request_id:crypto.randomUUID(),username:"unprovisioned-browser-user",password:"invalid synthetic value"};
    const unauth=await fetch("/terminal/check",{method:"POST",headers:{"X-FaceAccess-Activation":"1","Content-Type":"application/json"},body:JSON.stringify(body)});
    const foreign=await fetch("/terminal/check",{method:"POST",headers:{"X-FaceAccess-Activation":"1","Content-Type":"application/json",Authorization:`Bearer ${access}`},body:JSON.stringify(body)});
    return [unauth.status,foreign.status];
  },{access});
  assert.deepEqual(deniedTerminal,[403,403]);
  assert.equal(await admin.evaluate(token => JSON.stringify([localStorage,sessionStorage]).includes(token),access),false);
  const refreshCookie=await cookie();
  assert.ok(refreshCookie.httpOnly && refreshCookie.secure && refreshCookie.sameSite==="Strict");
  assert.equal(await api(admin,"users/list",{organization:config.organization},authorized),200);
  for (const view of [admin,subject,notifications,terminal]) {
    assert.equal(await view.evaluate(token => [location.href,document.body.innerText,
      JSON.stringify(localStorage),JSON.stringify(sessionStorage)].some(value => value.includes(token)),access),false);
  }
  console.log("115 passed: one Chromium session loaded all four isolated HTTPS entries; unauthenticated and cross-service/foreign-tenant requests were denied; browser storage remained free of credentials");
}

async function openMenu() {
  const toggle=page.getByRole("button",{name:"Menu",exact:true});
  if(await toggle.isVisible() && await toggle.getAttribute("aria-expanded")==="false") await toggle.click();
}

async function navigateReport(name) {
  await openMenu();
  await page.getByRole("navigation",{name:"Administration sections"}).getByRole("button",{name,exact:true}).click();
}

async function people() {
  page.setDefaultTimeout(12000);
  const button = name => page.getByRole("button",{name,exact:true});
  const field = name => page.getByLabel(name,{exact:true});
  const visible = text => page.getByText(text,{exact:true}).waitFor();
  const notice = text => page.getByRole("status").filter({hasText:text}).waitFor();
  const query = async prefix => {await field("Search people").fill(prefix);await button("Search users").click();};
  const selectRole = async (label,name) => {
    await field(label).locator("option").nth(1).waitFor({state:"attached"});
    const value = String(config.scenario.roles[name]);
    const option=field(label).locator(`option[value="${value}"]`);
    if (!await option.count()) await button(`More ${label.toLowerCase()} options`).click();
    await option.waitFor({state:"attached"});
    await field(label).selectOption(value);
  };
  await page.goto(config.origin);
  const login = page.waitForResponse(response => response.url() === endpoint("login"));
  await signIn(page,config.organization);
  const access = (await (await login).json()).access_token;
  await shell(page);
  await navigateReport("People");
  await page.waitForFunction(()=>document.activeElement.id==="people-title");
  if(config.scenario.restricted) {
    await button("View restricted").click();
    await page.getByRole("heading",{name:"Profile · restricted"}).waitFor();
    assert.equal(await button("Add user").count(),0);
    assert.equal(await button("Load current role").count(),0);
    const auth={...headers,Authorization:"Bearer "+access};
    const body={organization:config.organization,request_id:crypto.randomUUID()};
    assert.equal(await api(page,"users/create",{...body,username:"blocked",first_name:"No",last_name:"Role",
      role_id:config.scenario.roles.Visitor},auth),403);
    assert.equal(await api(page,"roles/assign",{...body,request_id:crypto.randomUUID(),user_id:config.scenario.user_id,
      expected_role_id:config.scenario.roles.Visitor,role_id:config.scenario.roles["Authorized User"]},auth),403);
    console.log("122 passed: no creation or assignment without role authority");
    return;
  }
  await query("browser-list-");
  await button("Next users page").click();
  await visible("browser-list-51");
  assert.equal(await page.getByRole("table",{name:"Users"}).getByRole("row").count(),2);
  if(config.step===122) {
    await query("browser-list-1");
    await visible("browser-list-1");
    assert.equal(await button("Next users page").count(),0);
    await page.setViewportSize({width:1440,height:900});
    assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
  }
  const authorized = {...headers,Authorization:`Bearer ${access}`};
  assert.equal(await api(page,"users/get",{organization:config.foreign,user_id:config.scenario.foreign_user},authorized),403);
  assert.equal(await api(page,"users/get",{organization:config.organization,user_id:config.scenario.foreign_user},authorized),403);
  await button("Add user").click();
  await page.getByRole("heading",{name:"Create user"}).waitFor();
  assert.equal(await page.evaluate(() => document.activeElement.textContent),"Create user");
  await field("First name").fill("Synthetic");
  await field("Last name").fill("Browser");
  await field("Username").fill("browser-person");
  await selectRole("Initial role","Visitor");
  await button("Create user").click();
  await page.getByRole("heading",{name:"Profile · browser-person"}).waitFor();
  await field("Last name").fill("Updated");
  await button("Save profile").click();
  await notice("Saved.");
  await query("browser-person");
  await visible("Synthetic Updated");
  const results = page.waitForResponse(response => response.url() === endpoint("users/list"));
  await query("browser-person");
  const baseline=(await (await results).json()).users[0];
  const profile = {organization:config.organization,user_id:baseline.user_id,request_id:crypto.randomUUID(),
    first_name:"Synthetic",last_name:"Stale",username:"browser-person",expected_updated_at:"2000-01-01T00:00:00Z"};
  assert.equal(await api(page,"users/profile",profile,authorized),403);
  assert.equal(await api(page,"users/get",{organization:config.organization,user_id:config.scenario.operator},authorized),403);
  assert.equal(await api(page,"users/profile",{...profile,user_id:config.scenario.operator,
    expected_updated_at:config.scenario.operator_revision},authorized),403);
  await button("Load current role").click();
  await selectRole("New role","Administrator");
  await button("Assign role").click();
  await notice("Request denied");
  await selectRole("New role","Receptionist/Operator");
  await button("Assign role").click();
  await visible(`Active · Role #${config.scenario.roles["Receptionist/Operator"]}`);
  assert.equal(await api(page,"roles/assign",{organization:config.organization,user_id:baseline.user_id,
    request_id:crypto.randomUUID(),expected_role_id:config.scenario.roles.Visitor,role_id:config.scenario.roles["Authorized User"]},authorized),403);
  for (const [channel,label,value] of [["EMAIL","New email","browser@example.test"],
    ["WHATSAPP","New WhatsApp number","+15550102030"]]) {
    await field("Contact channel").selectOption(channel);
    await button("Manage selected channel").click();
    await field(label).fill(value);
    const write=page.waitForResponse(response=>response.url()===endpoint("users/contact/write"));
    await button("Save contact").click();
    assert.equal((await write).status(),200);
    await notice("Saved.");
    assert.equal(await page.getByText(value,{exact:true}).count(),0);
    assert.equal(await page.evaluate(value => JSON.stringify([localStorage,sessionStorage,location.href]).includes(value),value),false);
  }
  await field("Contact channel").selectOption("EMAIL");
  const contact=page.waitForResponse(response=>response.url()===endpoint("users/contact/read"));
  await button("Manage selected channel").click();
  assert.deepEqual(await (await contact).json(),{channel:"EMAIL",present:true,verified:false});
  await button("Remove contact").click();
  await button("Confirm remove contact").click();
  await visible("Email: Missing · WhatsApp: Present · unverified");
  let attempts=0;
  page.on("request",request=>{if(request.url()===endpoint("users/profile")) attempts++;});
  await field("Last name").fill("Reply Lost");
  await button("Save profile").click();
  await notice("The result is unknown");
  assert.equal(await button("Save profile").isDisabled(),true);
  await button("Reload affected records").click();
  await notice("Current records loaded");
  assert.equal(await field("Last name").inputValue(),"Reply Lost");
  assert.equal(attempts,1);
  await button("Suspend user").click();
  await button("Confirm suspend user").click();
  await visible(`Inactive · Role #${config.scenario.roles["Receptionist/Operator"]}`);
  await field("Account status").selectOption("inactive");
  await button("Search users").click();
  await visible("browser-person");
  await button("Reactivate user").click();
  await button("Confirm reactivate user").click();
  await visible(`Active · Role #${config.scenario.roles["Receptionist/Operator"]}`);
  for(const escape of [false,true]) {
    await button("Delete user").click();
    assert.ok(await button("Confirm delete user").evaluate(el=>el===document.activeElement));
    if(escape) await page.keyboard.press("Escape");
    else await button("Cancel").click();
    await page.waitForFunction(()=>document.activeElement.textContent==="Delete user");
  }
  await button("Delete user").click();
  await button("Confirm delete user").click();
  await page.getByRole("heading",{name:"Profile · browser-person"}).waitFor({state:"detached"});
  await field("Account status").selectOption("active");
  if(config.step===122) {
    await query("browser-person");
    await visible("No matching users.");
    assert.equal(await button("View browser-person").count(),0);
  }
  await query("offline-browser");
  await notice("service is unavailable");
  await query("admin");
  await visible("No matching users.");
  await button("Add user").click();
  await field("First name").fill("Synthetic");
  await field("Last name").fill("Expired");
  await field("Username").fill("expired-browser");
  await selectRole("Initial role","Visitor");
  await button("Create user").click();
  await notice("Request denied");
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),true);
  console.log("69 passed: Chrome People workflows, paging, both contact channels, protected roles, isolation and fresh MFA");
}

async function loadReport() {
  const response = page.waitForResponse(result => result.url().includes("/admin/") && result.request().method() === "POST");
  await page.getByRole("button",{name:"Load report"}).click();
  return response;
}

async function facilities() {
  page.setDefaultTimeout(12000);
  const button=name=>page.getByRole("button",{name,exact:true});
  const field=name=>page.getByLabel(name,{exact:true});
  const cell=name=>page.getByRole("cell",{name,exact:true}).waitFor();
  const notice=text=>page.getByRole("status").filter({hasText:text}).waitFor();
  const section=name=>page.getByRole("navigation",{name:"Facility sections"}).getByRole("button",{name,exact:true}).click();
  const search=async (kind,text)=>{await field(`Search ${kind}`).fill(text);await button("Search").click();};
  const submit=async (name,path,status=200)=>{
    const [reply]=await Promise.all([page.waitForResponse(response=>response.url()===endpoint(`facilities/${path}`)),button(name).click()]);
    if(reply.status()!==status) console.error(`Facilities ${path} returned HTTP ${reply.status()}, expected ${status}`);
    assert.equal(reply.status(),status);
    if(status<400) {
      try {return await reply.json();}
      catch(error) {console.error(`Facilities ${path} response was unreadable (${error.name})`);throw error;}
    }
  };
  const parent=async (label,id,prefix)=>{
    await field(`Find ${label.toLowerCase()}`).fill(prefix);
    await button(`Find options for ${label.toLowerCase()}`).click();
    await field(label).locator(`option[value="${id}"]`).waitFor({state:"attached"});
    await field(label).selectOption(String(id));
  };
  await page.goto(config.origin);
  const login=page.waitForResponse(response=>response.url()===endpoint("login"));
  await signIn(page,config.organization);
  const access=(await (await login).json()).access_token;
  const authorized={...headers,Authorization:`Bearer ${access}`};
  await shell(page);
  if(config.scenario.without_capability) {
    assert.doesNotMatch(await page.locator("#workspace-menu").textContent(),/Facilities/);
    assert.equal(await api(page,"facilities/locations/list",{organization:config.organization,after:0},authorized),403);
    assert.equal(await page.getByRole("table",{name:"Locations"}).count(),0);
    console.log("70 passed: Chrome denies facilities reads without manage_locations");
    return;
  }
  if(config.step===121) {
    const profile=page.waitForResponse(r=>r.url()===endpoint("organization/get"));
    await navigateReport("Organization profile");
    const initial=await (await profile).json();
    assert.deepEqual(Object.keys(initial).sort(),["address","name","slug","updated_at"]);
    assert.equal(await api(page,"organization/update",{organization:config.organization,name:"Rollback test",
      address:"Not persisted",expected_updated_at:initial.updated_at,request_id:crypto.randomUUID()},authorized),503);
    await field("Organization name").fill("Updated synthetic organization");
    const saved=page.waitForResponse(r=>r.url()===endpoint("organization/update"));
    await button("Save profile").click();
    assert.equal((await saved).status(),200);
    await notice("Saved.");
    const stale={organization:config.organization,expected_updated_at:initial.updated_at,name:"Old",address:"Old",
      request_id:crypto.randomUUID()};
    assert.equal(await api(page,"organization/update",stale,authorized),403);
    assert.equal(await api(page,"organization/update",{...stale,is_active:false},authorized),422);
    assert.equal(await api(page,"organization/get",{organization:config.foreign},authorized),403);
    assert.equal(await api(page,"organization/suspend",stale,authorized),404);
  }
  await navigateReport("Facilities");
  if(config.step===121) {
    const [first,second]=config.scenario.sites;
    const visible=async (site,address)=>{
      await page.getByText("Organization "+site.organization_id,{exact:true}).waitFor();
      await search("locations","Shared site");
      await button("View Shared site").click();
      await page.getByRole("heading",{name:"Shared site",exact:true}).waitFor();
      assert.equal(await field("Address").inputValue(),address);
      assert.equal(await page.getByRole("row").count(),2);
      assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
    };
    await visible(first,"First street");
    await button("Add location").click();
    await field("Name").fill("New site");
    await field("Address").fill("Synthetic Street");
    await field("IANA time zone").fill("UTC");
    const site=await submit("Create","locations/create",201);
    await page.getByRole("heading",{name:"New site",exact:true}).waitFor();
    await field("Name").fill("Edited site");
    const edited=await submit("Save changes","locations/update");
    await page.getByRole("heading",{name:"Edited site",exact:true}).waitFor();
    assert.equal(site.location_id,edited.location_id);
    const update={organization:config.organization,request_id:crypto.randomUUID(),location_id:second.location_id,
      expected_updated_at:edited.updated_at,name:"Denied",address:"Synthetic",time_zone:"UTC"};
    assert.equal(await api(page,"facilities/locations/update",update,authorized),403);
    await button("Deactivate location").click();
    assert.equal((await submit("Confirm deactivate location","locations/deactivate")).is_active,false);
    await notice("Saved.");
    // Delay consumption after a real pinned HTTPS response, without forwarding credentials.
    await page.evaluate(()=>{
      const original=Response.prototype.json;
      const hold=new Promise(resolve=>{window.releaseLocations=resolve;});
      Response.prototype.json=async function(){
        const data=await original.call(this);
        if(this.url.endsWith("/facilities/locations/list") && data.items?.[0]?.name==="Edited site") {
          Response.prototype.json=original;
          window.heldSite=data.items[0].location_id;
          await hold;
        }
        return data;
      };
    });
    await search("locations","Edited site");
    await page.waitForFunction(id=>window.heldSite===id,site.location_id);
    await button("Sign out").click();
    await notice("Signed out.");
    await page.setViewportSize({width:1440,height:900});
    await signIn(page,config.foreign,{code:config.second_code});
    await shell(page);
    await navigateReport("Facilities");
    await visible(second,"Second street");
    await page.evaluate(()=>window.releaseLocations());
    await page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve))));
    assert.equal(await page.getByText("Edited site",{exact:true}).count(),0);
    assert.equal(await field("Address").inputValue(),"Second street");
    await search("locations","disable-test");
    await notice("Request denied");
    return;
  }
  await search("locations","Browser page");
  await button("Next page").click();
  await cell("Browser page 51");
  assert.equal(await page.getByRole("table",{name:"Locations"}).getByRole("row").count(),2);
  assert.equal(await api(page,"facilities/locations/list",{organization:config.foreign},authorized),403);
  assert.equal(await api(page,"facilities/locations/get",{organization:config.organization,location_id:config.scenario.foreign_location},authorized),403);
  assert.equal(await api(page,"facilities/zones/create",{organization:config.organization,request_id:crypto.randomUUID(),
    location_id:config.scenario.foreign_location,name:"Foreign parent",description:null},authorized),403);
  await button("Add location").click();
  assert.equal(await page.evaluate(()=>document.activeElement.textContent),"Create location");
  await field("Name").fill("Browser site");
  await field("Address").fill("Synthetic Street");
  await field("IANA time zone").fill("Mars/Olympus");
  await submit("Create","locations/create",422);
  await notice("Check the form values");
  await field("IANA time zone").fill("America/New_York");
  let location=await submit("Create","locations/create",201);
  await page.getByRole("heading",{name:"Browser site",exact:true}).waitFor();
  await field("Name").fill("Browser site edited");
  location=await submit("Save changes","locations/update");
  await notice("Saved.");
  await search("locations","Browser site");
  await cell("Browser site edited");
  await section("Zones");
  await button("Add zone").click();
  await field("Name").fill("Browser zone");
  await parent("Parent location",location.location_id,"Browser site");
  let zone=await submit("Create","zones/create",201);
  await page.getByRole("heading",{name:"Browser zone",exact:true}).waitFor();
  await field("Description").fill("Synthetic zone edit");
  zone=await submit("Save changes","zones/update");
  assert.equal(zone.location_id,location.location_id);
  await parent("Filter by location",location.location_id,"Browser site");
  await search("zones","Browser zone");
  await cell("Browser zone");
  await section("Access points");
  await button("Add access point").click();
  await field("Name").fill("Browser gate");
  await parent("Parent zone",zone.zone_id,"Browser zone");
  await field("Access point type").selectOption("GATE");
  let point=await submit("Create","access-points/create",201);
  await page.getByRole("heading",{name:"Browser gate",exact:true}).waitFor();
  await field("Name").fill("Browser gate edited");
  point=await submit("Save changes","access-points/update");
  assert.equal(point.zone_id,zone.zone_id);
  assert.equal(point.type,"GATE");
  assert.equal(await field("Access point type").count(),0);
  assert.equal(await api(page,"facilities/access-points/update",{organization:config.organization,request_id:crypto.randomUUID(),
    access_point_id:point.access_point_id,expected_updated_at:point.updated_at,name:"Browser gate latest"},authorized),200);
  await field("Name").fill("Stale browser gate");
  await submit("Save changes","access-points/update",403);
  await notice("Request denied");
  await button("Reload facility").click();
  await page.getByRole("heading",{name:"Browser gate latest",exact:true}).waitFor();
  let sibling;
  if(config.step===124) {
    const create=async (path,fields)=>page.evaluate(async ({path,fields,authorized,organization})=>{
      const response=await fetch("/admin/facilities/"+path+"/create",{method:"POST",headers:authorized,
        body:JSON.stringify({organization,request_id:crypto.randomUUID(),...fields})});
      if(response.status!==201) throw new Error("Sibling fixture failed");
      return response.json();
    },{path,fields,authorized,organization:config.organization});
    const site=await create("locations",{name:"Browser site B",address:"Synthetic B",time_zone:"UTC"});
    const area=await create("zones",{location_id:site.location_id,name:"Browser zone B",description:null});
    sibling=await create("access-points",{zone_id:area.zone_id,name:"Browser gate B",type:"GATE"});
    assert.equal(area.location_id,site.location_id);
    assert.equal(sibling.zone_id,area.zone_id);
    assert.equal(await api(page,"facilities/access-points/update",{organization:config.organization,request_id:crypto.randomUUID(),
      access_point_id:sibling.access_point_id,expected_updated_at:sibling.updated_at,name:sibling.name,zone_id:zone.zone_id},authorized),422);
    await parent("Filter by zone",zone.zone_id,"Browser zone");
    await search("access points","Browser gate");
    await button("View Browser gate latest").click();
    await page.getByRole("heading",{name:"Browser gate latest",exact:true}).waitFor();
    await field("Find filter by zone").fill("Browser zone B");
    assert.equal(await field("Filter by zone").inputValue(),"");
    assert.equal(await button("Save changes").count(),0);
    await parent("Filter by zone",area.zone_id,"Browser zone B");
    const next=page.waitForRequest(r=>r.url()===endpoint("facilities/access-points/list"));
    await search("access points","Browser gate");
    assert.equal((await next).postDataJSON().after,0);
    await cell("Browser gate B");
    assert.equal(await button("View Browser gate latest").count(),0);
  }
  await section("Locations");
  await search("locations","Browser site");
  await button("View Browser site edited").click();
  await field("IANA time zone").fill("Europe/London");
  await submit("Save changes","locations/update",403);
  await notice("Request denied");
  await button("Deactivate location").click();
  await button("Cancel").click();
  await button("Deactivate location").click();
  await submit("Confirm deactivate location","locations/deactivate");
  if(config.step===124) {
    await page.setViewportSize({width:1440,height:900});
    await page.reload();
    await shell(page);
    await navigateReport("Facilities");
    await section("Access points");
    await button("View Browser gate B").click();
    await page.getByText("Local status: Active · Effective status: Active",{exact:true}).waitFor();
    assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
    await section("Locations");
  }
  await section("Access points");
  await parent("Filter by zone",zone.zone_id,"Browser zone");
  await field("Effective status").selectOption("inactive");
  await search("access points","Browser gate");
  await cell("Inactive via parent");
  await button("View Browser gate latest").click();
  await page.getByText(/Location: Browser site edited .* America\/New_York/).waitFor();
  assert.equal(await button("Save changes").isDisabled(),true);
  assert.equal(await api(page,"facilities/access-points/create",{organization:config.organization,request_id:crypto.randomUUID(),
    zone_id:zone.zone_id,name:"Inactive parent",type:"DOOR"},authorized),403);
  await button("Deactivate access point").click();
  await submit("Confirm deactivate access point","access-points/deactivate");
  await section("Zones");
  await search("zones","Browser zone");
  await button("View Browser zone").click();
  await button("Deactivate zone").click();
  await submit("Confirm deactivate zone","zones/deactivate");
  await section("Locations");
  await search("locations","offline-browser");
  await notice("service is unavailable");
  await search("locations","Browser site");
  await cell("Browser site edited");
  await button("Add location").click();
  await field("Name").fill("Expired facility");
  await field("Address").fill("Synthetic");
  await submit("Create","locations/create",403);
  await notice("Request denied");
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
  await navigateReport("People");
  await page.getByRole("heading",{name:"People",exact:true}).waitFor();
  console.log("70 passed: Chrome facilities lifecycle, hierarchy, IANA time zones, filters, stale revisions and service denials");
}

async function entitlements() {
  page.setDefaultTimeout(12000);
  const button=name=>page.getByRole("button",{name,exact:true});
  const field=name=>page.getByLabel(name,{exact:true});
  const heading=name=>page.getByRole("heading",{name,exact:true}).waitFor();
  const cell=name=>page.getByRole("cell",{name,exact:true}).waitFor();
  const notice=text=>page.getByRole("status").filter({hasText:text}).waitFor();
  const section=name=>page.getByRole("navigation",{name:"Entitlement sections"}).getByRole("button",{name,exact:true}).click();
  const submit=async (name,path,status=200)=>{
    const [reply]=await Promise.all([page.waitForResponse(response=>response.url()===endpoint(path)),button(name).click()]);
    if(reply.status()!==status) console.error(`Entitlements ${path} returned HTTP ${reply.status()}, expected ${status}`);
    assert.equal(reply.status(),status);
    if(status<400) return reply.json();
  };
  const choose=async (label,id,prefix)=>{
    await field(`Find ${label.toLowerCase()}`).fill(prefix);
    await button(`Find options for ${label.toLowerCase()}`).click();
    await field(label).locator(`option[value="${id}"]`).waitFor({state:"attached"});
    await field(label).selectOption(String(id));
  };
  const planSearch=async text=>{await field("Search plans").fill(text);await button("Search").click();};
  const chooseTerm=async (plan,name)=>{
    await button("Add subscription").click();
    await choose("Subscription user",config.scenario.user,"entitlement-user");
    await choose("Subscription plan",plan,name);
  };
  const confirm=async (action,path,status=200)=>{
    await button(action).click();
    return submit(`Confirm ${action.toLowerCase()}`,path,status);
  };
  await page.goto(config.origin);
  const login=page.waitForResponse(response=>response.url()===endpoint("login"));
  await signIn(page,config.organization);
  const signed=await login;
  if(config.scenario.selector==="manage_users") {
    assert.equal(signed.status(),403);
    assert.equal(await page.locator("#workspace-menu").count(),0);
    assert.equal(await page.evaluate(()=>performance.getEntriesByType("resource").filter(e=>e.name.endsWith("/users/list")).length),0);
    console.log("126 passed: no admin sign-in or selector without manage_users");
    return;
  }
  const access=(await signed.json()).access_token;
  const authorized={...headers,Authorization:`Bearer ${access}`};
  await shell(page);
  let planReads=0;
  page.on("request",request=>{if(request.url()===endpoint("access-plans/list")) planReads++;});
  const missing=config.scenario.selector;
  const path=({manage_users:"users/list",manage_locations:"facilities/zones/list",manage_access_plans:"access-plans/list"})[missing];
  let unauthorized=0;
  page.on("request",r=>{if(path && r.url()===endpoint(path)) unauthorized++;});
  await navigateReport("Entitlements");
  if(missing) {
    await section("Zone permissions");
    await page.getByText("No matching zone permissions.",{exact:true}).waitFor();
    if(missing==="manage_locations") {
      assert.equal(await button("Add permission").count(),0);
      assert.equal(await field("Filter by zone").count(),0);
    } else {
      await button("Add permission").click();
      const value=missing==="manage_users"?"user":"plan";
      for(const label of ["Subject filter","Grant subject"])
        assert.equal(await field(label).locator('option[value="'+value+'"]').count(),0);
    }
    assert.equal(unauthorized,0);
    console.log("126 passed: no requests for "+missing);
    return;
  }
  if(config.scenario.missing) {
    const plans=config.scenario.missing==="manage_access_plans";
    assert.equal(await button(plans?"Plans":"Subscriptions").count(),0);
    await button(plans?"Subscriptions":"Plans").waitFor();
    if(plans) {
      await page.getByText("No matching subscriptions.",{exact:true}).waitFor();
      assert.equal(await field("Filter by plan").count(),0);
      assert.equal(await button("Add subscription").count(),0);
      assert.equal(planReads,0);
    }
    assert.equal(await api(page,plans?"access-plans/list":"subscriptions/list",{organization:config.organization},authorized),403);
    console.log("125 passed: independent denial without "+config.scenario.missing);
    return;
  }
  if(config.scenario.without_capability) {
    assert.equal(await button("Zone permissions").count(),0);
    assert.equal(await api(page,"access-permissions/list",{organization:config.organization,after:0},authorized),403);
    assert.equal(await page.getByRole("table",{name:"Zone permissions"}).count(),0);
    console.log("71 passed: Chrome denies zone permissions without manage_access_permissions");
    return;
  }
  const scope={organization:config.organization};
  await planSearch("Entitlement page");
  await button("Next page").click();
  await cell("Entitlement page 51");
  assert.equal(await page.getByRole("table",{name:"Plans"}).getByRole("row").count(),2);
  assert.equal(await api(page,"access-plans/list",{organization:config.foreign},authorized),403);
  await planSearch("No matching browser plan");
  await page.getByText("No matching plans.",{exact:true}).waitFor();
  await button("Add plan").focus();
  await page.keyboard.press("Enter");
  assert.equal(await page.evaluate(()=>document.activeElement.textContent),"Create plan");
  await field("Plan name").fill("Browser fixed plan");
  await field("Duration in days").fill("1");
  await field("Price").fill("99999999.99");
  await button("Create plan").click();
  await page.getByRole("alert").filter({hasText:"both price and currency"}).waitFor();
  await field("Currency code").fill("usd");
  assert.equal(await field("Currency code").evaluate(input=>input.validity.patternMismatch),true);
  await field("Currency code").fill("USD");
  let fixed=await submit("Create plan","access-plans/create",201);
  assert.equal(fixed.price,"99999999.99");
  await heading("Browser fixed plan");
  await field("Price").fill("0.01");
  await field("Currency code").fill("EUR");
  fixed=await submit("Save changes","access-plans/update");
  assert.equal(fixed.price,"0.01");
  await button("Add plan").click();
  await field("Plan name").fill("Browser flexible plan");
  const flexible=await submit("Create plan","access-plans/create",201);
  await heading("Browser flexible plan");
  let updates=0;
  page.on("request",request=>{if(request.url()===endpoint("access-plans/update")) updates++;});
  await field("Plan name").fill("Browser flexible reconciled");
  await submit("Save changes","access-plans/update",503);
  await notice("result is unknown");
  assert.equal(await button("Save changes").isDisabled(),true);
  await button("Reload affected entitlements").click();
  await heading("Browser flexible reconciled");
  assert.equal(updates,1);

  await section("Subscriptions");
  await chooseTerm(fixed.plan_id,"Browser fixed");
  const term=await submit("Assign subscription","subscriptions/create",201);
  assert.equal(new Date(term.end_at)-new Date(term.start_at),86400000);
  await heading(`Subscription #${term.user_access_plan_id}`);
  await chooseTerm(fixed.plan_id,"Browser fixed");
  await submit("Assign subscription","subscriptions/create",403);
  await notice("Request denied");
  assert.equal(await api(page,"subscriptions/create",{...scope,request_id:crypto.randomUUID(),user_id:config.scenario.foreign_user,
    plan_id:fixed.plan_id},authorized),403);
  await choose("Filter by user",config.scenario.user,"entitlement-user");
  await field("Subscription period").selectOption("CURRENT");
  await button("Search").click();
  await button(`View Subscription #${term.user_access_plan_id}`).click();
  await button("Renew subscription").click();
  let next;
  if(config.step===125) {
    let renewals=0;
    page.on("request",req=>{if(req.url()===endpoint("subscriptions/renew")) renewals++;});
    await submit("Confirm renewal","subscriptions/renew",503);
    await notice("result is unknown");
    assert.ok(await button("Confirm renewal").isDisabled());
    const list=await submit("Reload affected entitlements","subscriptions/list");
    assert.equal(list.items.length,2);
    next=list.items.find(item=>item.user_access_plan_id!==term.user_access_plan_id);
    assert.equal(renewals,1);
    await button(`View Subscription #${next.user_access_plan_id}`).click();
    await page.setViewportSize({width:1440,height:900});
    assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
    await page.getByText("Stored status: Active · Period: Scheduled",{exact:true}).waitFor();
  } else next=await submit("Confirm renewal","subscriptions/renew",201);
  assert.equal(next.start_at,term.end_at);
  assert.equal(next.derived_state,"SCHEDULED");
  await heading(`Subscription #${next.user_access_plan_id}`);
  const suspended=await confirm("Suspend subscription","subscriptions/suspend");
  if(config.step===125) {
    assert.equal(suspended.derived_state,"SUSPENDED");
    await page.getByText("Stored status: Suspended · Period: Suspended",{exact:true}).waitFor();
    assert.equal(await api(page,"subscriptions/revoke",{...scope,user_access_plan_id:next.user_access_plan_id,
      request_id:crypto.randomUUID(),expected_updated_at:next.updated_at},authorized),403);
  }
  await section("Plans");
  await planSearch("Browser fixed");
  await button("View Browser fixed plan").click();
  await confirm("Retire plan","access-plans/retire",403);
  await notice("Request denied");
  await section("Subscriptions");
  await button(`View Subscription #${next.user_access_plan_id}`).click();
  const revoked=await confirm("Revoke subscription","subscriptions/revoke");
  if(config.step===125) {
    assert.equal(revoked.derived_state,"REVOKED");
    await page.getByText("Stored status: Revoked · Period: Revoked",{exact:true}).waitFor();
  }
  await button(`View Subscription #${term.user_access_plan_id}`).click();
  await confirm("Revoke subscription","subscriptions/revoke");
  await chooseTerm(flexible.plan_id,"Browser flexible");
  const open=await submit("Assign subscription","subscriptions/create",201);
  assert.equal(open.end_at,null);
  await heading(`Subscription #${open.user_access_plan_id}`);
  await button("Renew subscription").click();
  const finiteEnd=new Date(Date.now()+24*3600000).toISOString();
  await field("Valid until (exclusive)").fill(finiteEnd);
  await submit("Confirm renewal","subscriptions/renew",403);
  await field("Close the indefinite term at renewal").check();
  const finite=await submit("Confirm renewal","subscriptions/renew",201);
  assert.equal(Date.parse(finite.end_at),Date.parse(finiteEnd));
  await button(`View Subscription #${open.user_access_plan_id}`).click();
  await heading(`Subscription #${open.user_access_plan_id}`);
  await page.getByText(`Valid from: ${open.start_at} · Valid until: ${finite.start_at}`,{exact:true}).waitFor();
  await page.getByText("Stored status: Active · Period: Expired",{exact:true}).waitFor();
  await section("Plans");
  await planSearch("Browser fixed");
  await button("View Browser fixed plan").click();
  const retired=await confirm("Retire plan","access-plans/retire");
  assert.equal(retired.is_active,false);

  await section("Zone permissions");
  await button("Add permission").click();
  await choose("Grant user",config.scenario.user,"entitlement-user");
  await choose("Grant zone",config.scenario.zone,"Entitlement zone");
  const direct=await submit("Create permission","access-permissions/create",201);
  assert.equal(direct.user_id,config.scenario.user);
  assert.equal(direct.plan_id,null);
  await heading(`Permission #${direct.permission_id}`);
  await page.getByText("All day · America/New_York",{exact:true}).waitFor();
  assert.equal(await field("Grant zone").count(),0);
  const validity={start_at:null,end_at:null,start_time:null,end_time:null};
  assert.equal(await api(page,"access-permissions/create",{...scope,...validity,request_id:crypto.randomUUID(),
    user_id:direct.user_id,plan_id:flexible.plan_id,zone_id:direct.zone_id},authorized),422);
  assert.equal(await api(page,"access-permissions/create",{...scope,...validity,request_id:crypto.randomUUID(),
    user_id:config.scenario.foreign_user,zone_id:direct.zone_id},authorized),403);
  assert.equal(await api(page,"access-permissions/update",{...scope,...validity,request_id:crypto.randomUUID(),
    permission_id:direct.permission_id,expected_updated_at:direct.updated_at,zone_id:direct.zone_id},authorized),422);
  if(config.step===126) {
    for(const invalid of [{user_id:null},{start_time:"10:00"},{start_time:"10:00",end_time:"10:00"}])
      assert.equal(await api(page,"access-permissions/create",{...scope,...validity,user_id:direct.user_id,
        zone_id:direct.zone_id,request_id:crypto.randomUUID(),...invalid},authorized),422);
  }
  const year=new Date().getUTCFullYear()+1;
  const march14=new Date(Date.UTC(year,2,14));
  const springDay=String(14-march14.getUTCDay()).padStart(2,"0");
  const spring=`${year}-03-${springDay}`;
  await field("Valid from (inclusive)").fill(`${spring}T01:59:59.123456-05:00`);
  await field("Valid until (exclusive)").fill(`${spring}T03:10:00.654321-04:00`);
  await field("Daily start (local time)").fill("22:00");
  await button("Save changes").click();
  await page.getByRole("alert").filter({hasText:"both daily times"}).waitFor();
  await field("Daily end (local time)").fill("06:00");
  const scheduled=await submit("Save changes","access-permissions/update");
  assert.equal(scheduled.period_state,"SCHEDULED");
  assert.ok(scheduled.start_at.includes(".123456"));
  assert.ok(scheduled.end_at.includes(".654321"));
  await page.locator("[aria-labelledby=entitlement-editor]").getByText(/Overnight · America\/New_York/).waitFor();
  assert.equal(await api(page,"access-permissions/update",{...scope,...validity,request_id:crypto.randomUUID(),
    permission_id:direct.permission_id,expected_updated_at:direct.updated_at},authorized),403);
  await confirm("Revoke permission","access-permissions/revoke");
  await button("Add permission").click();
  await field("Grant subject").selectOption("plan");
  await choose("Grant plan",flexible.plan_id,"Browser flexible");
  await choose("Grant zone",config.scenario.zone,"Entitlement zone");
  await field("Daily start (local time)").fill("09:00");
  await field("Daily end (local time)").fill("17:00");
  const planGrant=await submit("Create permission","access-permissions/create",201);
  assert.equal(planGrant.user_id,null);
  assert.equal(planGrant.plan_id,flexible.plan_id);
  await heading(`Permission #${planGrant.permission_id}`);
  await confirm("Suspend permission","access-permissions/suspend");
  await confirm("Revoke permission","access-permissions/revoke");
  await field("Subject filter").selectOption("plan");
  await choose("Filter by plan",flexible.plan_id,"Browser flexible");
  await field("Permission status").selectOption("REVOKED");
  await button("Search").click();
  await cell(`Permission #${planGrant.permission_id}`);
  assert.equal(await page.getByRole("table",{name:"Zone permissions"}).getByRole("row").count(),2);
  await section("Plans");
  await planSearch("offline-entitlements");
  await notice("service is unavailable");
  await planSearch("Browser fixed");
  await cell("Browser fixed plan");
  await button("Add plan").click();
  await field("Plan name").fill("Expired entitlements");
  await submit("Create plan","access-plans/create",403);
  await notice("Request denied");
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
  console.log("71 passed: Chrome plans, subscriptions, UTC and local validity, direct and plan grants, denial and reconciliation");
}

async function dashboard() {
  await page.goto(config.origin);
  const login = page.waitForResponse(response => response.url() === endpoint("login"));
  await signIn(page,config.organization);
  const access = (await (await login).json()).access_token;
  await shell(page);
  const auth={...headers,Authorization:"Bearer "+access};
  const scope={organization:config.organization,from_at:new Date(Date.now()-3600000).toISOString(),to_at:new Date().toISOString()};
  if(config.step===128 && !config.scenario.without_capability) {
    page.setDefaultTimeout(8000);
    const chart=page.locator(".daily-chart");
    const field=name=>page.getByLabel(name,{exact:true});
    await field("From (inclusive)").fill("2026-03-01");
    await field("To (exclusive)").fill("2026-04-01");
    await field("Authentication method").selectOption("PASSWORD");
    for(const [zone,kind,point] of [["UTC","authentication_method",config.scenario.point],
      ["America/New_York","access_point",config.scenario.point],["UTC","authentication_method",999998]]) {
      await field("Reporting time zone").fill(zone);
      await field("Breakdown").selectOption(kind);
      await field("Access point ID").fill(String(point));
      const data=await (await loadReport()).json();
      await chart.waitFor();
      assert.equal(data.daily.length,31);
      const groups=[...data.breakdown.items,...(data.breakdown.other?[data.breakdown.other]:[])];
      for(const key of ["total","granted","denied"]) {
        for(const rows of [data.daily,groups]) assert.equal(rows.reduce((sum,r)=>sum+r[key],0),data.totals[key]);
      }
      assert.equal(data.daily[zone==="UTC"?7:6].total,point===999998?0:52);
      const values=await chart.locator("li").evaluateAll(rows=>rows.map(row=>row.textContent));
      assert.deepEqual(values,data.daily.map(d=>d.date+d.total+" total · "+d.granted+" granted · "+d.denied+" denied"));
      const table=page.getByRole("table",{name:"Daily authorization decisions · "+zone});
      assert.deepEqual(await table.locator("tbody tr").evaluateAll(rows=>rows.map(r=>Array.from(r.cells,c=>c.textContent))),
        data.daily.map(d=>[d.date,String(d.total),String(d.granted),String(d.denied)]));
      for(const width of [320,390,768,1440]){
        await page.setViewportSize({width,height:860});
        assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
      }
    }
    for(const status of [503,403]) {
      await page.route("**/access-statistics/summary",route=>route.fulfill({status,json:{status:"denied"}}),{times:1});
      assert.equal((await loadReport()).status(),status);
      assert.equal(await chart.count(),0);
      assert.equal((await loadReport()).status(),200);
      await chart.waitFor();
    }
    await field("To (exclusive)").fill("2026-04-02");
    assert.equal((await loadReport()).status(),422);
    assert.equal(await chart.count(),0);
    console.log("128 passed: chart, daily table, breakdowns, 31/32 days, DST date shift, zero days and layouts");
    return;
  }
  if(config.step===127) {
    page.setDefaultTimeout(8000);
    await navigateReport("Access decisions");
    const field=name=>page.getByLabel(name,{exact:true});
    await field("From (inclusive)").fill("2026-03-01T10:00");
    await field("To (exclusive)").fill("2026-03-01T11:00");
    await field("Decision").selectOption("DENIED");
    await field("Authentication method").selectOption("PASSWORD");
    await field("Access point ID").fill(String(config.scenario.point));
    const response=await loadReport();
    const first=await response.json();
    assert.equal(first.items.length,50);
    await page.getByRole("cell",{name:"Anonymized"}).waitFor();
    assert.equal(first.items[0].user_id,null);
    const body={...response.request().postDataJSON(),cursor:first.next_cursor};
    for(const patch of [{result:"GRANTED"},{organization:config.foreign},{cursor:{...body.cursor,record_id:1}}])
      assert.equal(await api(page,"access-history/list",{...body,...patch},auth),403);
    const reply=page.waitForResponse(r=>r.url()===endpoint("access-history/list"));
    await page.getByRole("button",{name:"Next page"}).click();
    const second=await (await reply).json();
    assert.deepEqual([...first.items,...second.items].map(x=>x.access_log_id),config.scenario.ids);
    assert.equal(second.next_cursor,null);
    await field("User ID").fill(String(config.scenario.user));
    assert.equal(await page.getByRole("table").count(),0);
    assert.equal((await (await loadReport()).json()).items.length,50);
    await field("Decision").selectOption("GRANTED");
    assert.equal((await (await loadReport()).json()).items.length,0);
    return;
  }
  const menu=page.locator("#workspace-menu");
  if(config.scenario.no_audit) {
    assert.doesNotMatch(await menu.textContent(),/Administrative audit/);
    assert.equal(await api(page,"audit-history/list",scope,auth),403);
    assert.equal((await loadReport()).status(),200);
    return;
  }
  if (config.scenario.without_capability) {
    assert.doesNotMatch(await menu.textContent(),/Gate events|Gate commands|Access decisions|Overview/);
    assert.equal(await page.evaluate(()=>performance.getEntriesByType("resource").filter(e=>e.name.endsWith("/access-statistics/summary")).length),0);
    assert.equal(await api(page,"access-statistics/summary",{organization:config.organization,from_date:"2026-03-01",to_date:"2026-03-02"},auth),403);
    for(const path of ["access-history/list","gate-history/events/list"]) assert.equal(await api(page,path,scope,auth),403);
    await navigateReport("Administrative audit");
    assert.equal((await loadReport()).status(),200);
    return;
  }
  const {point,day,next_day,command} = config.scenario;
  await page.getByLabel("From (inclusive)").fill(day);
  await page.getByLabel("To (exclusive)").fill(next_day);
  await page.getByLabel("Reporting time zone").fill("America/New_York");
  await page.getByLabel("Access point ID").fill(String(point));
  await page.getByLabel("Authentication method").selectOption("PASSWORD");
  await page.getByLabel("Breakdown").selectOption("authentication_method");
  const stats = await (await loadReport()).json();
  assert.equal(stats.totals.total,52);
  assert.equal(stats.totals.granted,51);
  assert.equal(stats.totals.denied,1);
  await page.getByText("Daily authorization decisions · America/New_York",{exact:true}).waitFor();
  assert.deepEqual(await page.locator(".metric dd").allTextContents(),[String(stats.totals.total),String(stats.totals.granted),String(stats.totals.denied)]);
  await page.getByLabel("Access point ID").fill("999998");
  await loadReport();
  await page.getByText("No authorization decisions in this range.",{exact:true}).waitFor();

  await navigateReport("Access decisions");
  await page.getByLabel("From (inclusive)").fill(`${day}T00:00`);
  await page.getByLabel("To (exclusive)").fill(`${next_day}T00:00`);
  await page.getByLabel("Authentication method").selectOption("PASSWORD");
  const initial = await (await loadReport()).json();
  assert.equal(initial.items.length,50);
  await page.getByRole("button",{name:"Next page"}).click();
  await page.getByRole("table").getByRole("row").nth(2).waitFor();
  assert.equal(await page.getByRole("table").getByRole("row").count(),3);
  assert.equal(await page.getByRole("button",{name:"Next page"}).count(),0);
  await page.getByLabel("Decision",{exact:true}).selectOption("DENIED");
  assert.equal(await page.getByRole("table").count(),0);
  await loadReport();
  await page.getByRole("cell",{name:"Denied",exact:true}).waitFor();

  await navigateReport("Administrative audit");
  await page.getByLabel("Exact action code").fill("admin_access_history_read");
  await page.getByLabel("Outcome",{exact:true}).selectOption("SUCCESS");
  const audit=await (await loadReport()).json();
  assert.ok(audit.items.length>0);
  const auditTable=page.getByRole("table",{name:"Administrative audit"});
  await auditTable.waitFor();
  assert.equal(await auditTable.getByRole("row").count(),audit.items.length+1);
  for(const row of audit.items) {
    assert.equal(row.action,"admin_access_history_read");
    assert.deepEqual(Object.keys(row).sort(),["action","actor_type","actor_user_id","audit_log_id","occurred_at","outcome","target_type"]);
  }
  assert.equal(await api(page,"audit-history/list",{...scope,organization:config.foreign},auth),403);
  await page.getByLabel("Outcome",{exact:true}).selectOption("FAILURE");
  await loadReport();
  await page.getByText("No matching records.").waitFor();
  await navigateReport("Gate commands");
  await page.getByLabel("Command status").selectOption("COMPLETED");
  const commands = await (await loadReport()).json();
  await page.getByRole("cell",{name:command,exact:true}).waitFor();
  await page.getByRole("cell",{name:"Simulated",exact:true}).waitFor();
  const slow = page.waitForRequest(request => request.url() === endpoint("gate-history/commands/list"));
  let release;
  const held = new Promise(resolve => {release = resolve;});
  await page.route("**/admin/gate-history/commands/list",async route => {
    await held;
    await route.fulfill({status:200,json:commands}).catch(() => {});
  },{times:1});
  await page.getByRole("button",{name:"Load report"}).click();
  await slow;
  await page.getByLabel("Command status").selectOption("PENDING");
  release();
  await page.getByRole("status").filter({hasText:"Filters changed"}).waitFor();
  assert.equal(await page.getByRole("table").count(),0);

  await navigateReport("Gate events");
  await page.getByLabel("Event type").selectOption("GATE_OPENED");
  await loadReport();
  await page.getByRole("cell",{name:"Gate opened",exact:true}).waitFor();
  await page.getByRole("cell",{name:"Simulated",exact:true}).waitFor();
  await page.getByLabel("Event type").selectOption("GATE_FAULT");
  const events = await (await loadReport()).json();
  assert.ok(events.next_cursor);
  assert.equal(await api(page,"gate-history/events/list",{organization:config.foreign,from_at:`${day}T00:00:00Z`,
    to_at:`${next_day}T00:00:00Z`,event_type:"GATE_FAULT",cursor:events.next_cursor},{...headers,Authorization:`Bearer ${access}`}),403);
  assert.equal(await api(page,"gate-history/events/list",{organization:config.organization,from_at:`${day}T00:00:00Z`,
    to_at:`${next_day}T00:00:00Z`,event_type:"GATE_OPENED",cursor:events.next_cursor},{...headers,Authorization:`Bearer ${access}`}),403);
  await page.route("**/admin/gate-history/events/list",route => route.fulfill({status:503,contentType:"application/json",body:'{"status":"denied"}'}),{times:1});
  await loadReport();
  await page.getByRole("status").filter({hasText:"service is unavailable"}).waitFor();
  await page.getByLabel("Device ID").fill("999999");
  assert.equal((await loadReport()).status(),403);
  await page.getByRole("status").filter({hasText:"fresh MFA"}).waitFor();
  await navigateReport("Administrative audit");
  assert.equal((await loadReport()).status(),403);
  await page.getByRole("status").filter({hasText:"fresh MFA"}).waitFor();
  console.log("67 passed: protected browser reports, matching API totals, pages, provenance, scoped filters and failure states");
}

async function gateConsole() {
  await page.goto(config.origin);
  await signIn(page,config.organization,{code:config.invalid_code});
  await page.getByRole("status").filter({hasText:"Sign-in was denied"}).waitFor();
  const login = page.waitForResponse(response => response.url() === endpoint("login"));
  await signIn(page,config.organization);
  const access = (await (await login).json()).access_token;
  await shell(page);
  if (config.scenario.no_control) {
    assert.equal(await page.locator("#workspace-menu").getByText("Manual gate console").count(),0);
    assert.equal(await api(page,"gate-commands/manual",{organization:config.organization,request_id:crypto.randomUUID(),
      access_point_id:config.scenario.point,operation:"OPEN",reason:"AUTHORIZED_VISITOR"},
      {...headers,Authorization:`Bearer ${access}`}),403);
    console.log("131 passed: missing manual capability hidden and API denied");
    return;
  }
  await navigateReport("Manual gate console");
  await page.getByText("Simulation only. Commands cannot move physical hardware.",{exact:true}).waitFor();
  await page.getByRole("button",{name:"Load access points"}).click();
  await page.getByLabel("Access point",{exact:true}).selectOption(String(config.scenario.point));
  const submitPath = "gate-commands/manual";
  const commandHeaders = {...headers,Authorization:`Bearer ${access}`};
  const body = {organization:config.organization,request_id:crypto.randomUUID(),access_point_id:config.scenario.point,
    operation:"OPEN",reason:"AUTHORIZED_VISITOR"};
  assert.equal(await api(page,submitPath,{...body,organization:config.foreign},commandHeaders),403);
  assert.equal(await api(page,submitPath,{...body,access_point_id:config.scenario.other_point},commandHeaders),403);
  assert.equal(await api(page,submitPath,{...body,reason:"SECURE_AREA"},commandHeaders),422);
  assert.equal(await api(page,"start_gate_simulation",body,commandHeaders),404);
  assert.equal(await api(page,"finish_gate_simulation",body,commandHeaders),404);

  const posted = [];
  page.on("request",request => {
    if (request.url() === endpoint(submitPath) && request.method() === "POST") posted.push(request.postDataJSON());
  });

  async function review(operation, reason) {
    await page.getByLabel("Operation",{exact:true}).selectOption(operation);
    assert.equal(await page.getByRole("button",{name:"Review command"}).isEnabled(),false);
    await page.getByLabel("Reason",{exact:true}).selectOption(reason);
    await page.getByRole("button",{name:"Review command"}).click();
    await page.getByRole("heading",{name:`Confirm simulated ${operation}`,exact:true}).waitFor();
  }

  async function reconcileUnknown() {
    const count=posted.length;
    const button=page.getByRole("button",{name:"Reconcile original request"});
    await button.click();
    await page.getByText(/An unrecorded command may be accepted now/).waitFor();
    assert.equal(await page.evaluate(()=>document.activeElement.textContent),"Cancel");
    await page.keyboard.press("Enter");
    await button.waitFor();
    assert.ok(await button.evaluate(node=>node===document.activeElement));
    assert.equal(posted.length,count);
    await page.keyboard.press("Enter");
    await page.getByRole("button",{name:"Confirm command",exact:true}).click();
  }

  async function checkCompletion() {
    const button = page.getByRole("button",{name:"Check command status"});
    const expected = page.getByRole("heading",{name:"Completed",exact:true});
    for (let index=0; index<8 && !(await expected.count()); index++) {
      await button.click();
      await page.getByRole("status").filter({hasText:"status updated from history"}).waitFor();
    }
    await expected.waitFor();
    await page.getByText(/Simulated outcome recorded at/).waitFor();
  }

  if (config.step === 99) {
    const confirm = page.getByRole("button",{name:"Confirm command",exact:true});
    const newCommand = page.getByRole("button",{name:"New command",exact:true});
    await review("OPEN","AUTHORIZED_VISITOR");
    await confirm.evaluate(button => {button.click();button.click();});
    await page.getByRole("status").filter({hasText:"Command recorded"}).waitFor();
    assert.equal(posted.length,1);
    await page.getByRole("button",{name:"Check command status"}).click();
    await page.getByRole("heading",{name:"Acknowledged",exact:true}).waitFor();
    assert.equal(await page.getByText(/Simulated outcome recorded at/).count(),0);
    await newCommand.click();

    await review("STOP","UNEXPECTED_MOVEMENT");
    await confirm.click();
    await page.getByRole("status").filter({hasText:"Command recorded"}).waitFor();
    await checkCompletion();
    assert.equal(posted.length,2);
    assert.equal(await api(page,submitPath,posted[1],commandHeaders),200);
    await newCommand.click();

    await review("CLOSE","SECURE_AREA");
    await confirm.click();
    await page.getByRole("status").filter({hasText:"Command recorded"}).waitFor();
    await checkCompletion();
    assert.equal(posted.length,4);
    return;
  }

  await review("OPEN","AUTHORIZED_VISITOR");
  await page.getByRole("button",{name:"Cancel",exact:true}).click();
  assert.equal(posted.length,0);
  assert.equal(await page.evaluate(()=>document.activeElement.textContent),"Review command");
  await review("OPEN","AUTHORIZED_VISITOR");
  await page.getByRole("button",{name:"Confirm command",exact:true}).evaluate(button => {button.click();button.click();});
  await page.getByRole("status").filter({hasText:"Command recorded"}).waitFor();
  assert.equal(posted.length,1);
  await checkCompletion();
  await page.getByRole("button",{name:"New command"}).click();

  await review("CLOSE","END_OF_SERVICE");
  await page.getByRole("button",{name:"Confirm command",exact:true}).click();
  await page.getByRole("status").filter({hasText:"Command status is unknown"}).waitFor();
  assert.equal(posted.length,2);
  await navigateReport("Gate commands");
  await navigateReport("Manual gate console");
  assert.equal(posted.length,2);
  await reconcileUnknown();
  await page.getByRole("status").filter({hasText:"Command recorded"}).waitFor();
  assert.equal(posted.length,3);
  assert.deepEqual(posted[1],posted[2]);
  await checkCompletion();
  await page.getByRole("button",{name:"New command"}).click();

  await review("STOP","UNEXPECTED_MOVEMENT");
  await page.getByRole("button",{name:"Confirm command",exact:true}).click();
  await page.getByRole("status").filter({hasText:"Command recorded"}).waitFor();
  await checkCompletion();
  await page.getByRole("button",{name:"New command"}).click();

  await review("OPEN","SERVICE_ACCESS");
  let releaseTimeout;
  const pause = new Promise(resolve => {releaseTimeout = resolve;});
  await page.route("**/admin/gate-commands/manual",async route => {
    await pause;
    await route.abort().catch(() => {});
  },{times:1});
  await page.getByRole("button",{name:"Confirm command",exact:true}).click();
  await page.getByRole("status").filter({hasText:"Command status is unknown"}).waitFor();
  assert.equal(posted.length,5);
  releaseTimeout();
  await reconcileUnknown();
  await page.getByRole("heading",{name:"Expired before a recorded acknowledgement",exact:true}).waitFor();
  assert.deepEqual(posted[4],posted[5]);
  let unblock, observed;
  const started=new Promise(resolve=>{observed=resolve;});
  const hold=new Promise(resolve=>{unblock=resolve;});
  await page.route("**/admin/gate-history/commands/list",async route=>{
    observed();
    await hold;
    await route.fulfill({json:{items:[],next_cursor:null}}).catch(()=>{});
  },{times:1});
  await page.getByRole("button",{name:"Check command status"}).click();
  await started;
  await page.getByRole("button",{name:"New command"}).click();
  unblock();

  await navigateReport("Gate events");
  await page.getByLabel("Event type",{exact:true}).selectOption("GATE_STOPPED");
  await loadReport();
  await page.getByRole("cell",{name:"Gate stopped",exact:true}).waitFor();
  await page.getByRole("cell",{name:"Simulated",exact:true}).waitFor();
  await navigateReport("Manual gate console");
  assert.equal(await page.locator("#command-result").count(),0);
  await review("STOP","OPERATOR_SAFETY_CHECK");
  await page.getByRole("button",{name:"Confirm command",exact:true}).click();
  await page.getByRole("status").filter({hasText:"fresh MFA"}).waitFor();
  assert.equal(posted.length,7);
  console.log("68 passed: real browser manual OPEN/CLOSE/STOP, simulation-only boundary, timeout reconciliation and expiry");
}

async function roles() {
  page.setDefaultTimeout(12000);
  const button=name=>page.getByRole("button",{name,exact:true});
  const field=name=>page.getByLabel(name,{exact:true});
  const status=text=>page.getByRole("status").filter({hasText:text}).waitFor();
  const heading=name=>page.getByRole("heading",{name,exact:true}).waitFor();
  const call=async (action,path,code=200)=>{
    const [reply]=await Promise.all([page.waitForResponse(response=>response.url()===endpoint(path)),button(action).click()]);
    if (reply.status()!==code) console.error(`Roles ${path}: ${reply.status()} expected ${code}`);
    assert.equal(reply.status(),code);
    if(code<400) return reply.json();
  };
  await page.goto(config.origin);
  const login=page.waitForResponse(response=>response.url()===endpoint("login"));
  await signIn(page,config.organization);
  const access=(await (await login).json()).access_token;
  const authorized={...headers,Authorization:`Bearer ${access}`};
  await shell(page);
  if(config.scenario.without_capability) {
    assert.doesNotMatch(await page.locator("#workspace-menu").textContent(),/Roles/);
    assert.equal(await api(page,"roles/list",{organization:config.organization,after:0},authorized),403);
    assert.equal(await page.getByRole("table",{name:"Roles"}).count(),0);
    console.log("72 passed: missing manage_roles denies the workspace");
    return;
  }
  await navigateReport("Roles");
  await button("View Administrator").click();
  assert.equal(await button("Save role").count(),0);
  await button("Next roles page").click();
  await button("View Visitor").waitFor();
  await button("Add role").click();
  await heading("Create role");
  await field("Role name").fill("Browser custom role");
  await field("View access logs").check();
  assert.equal(await field("Manage roles (reserved)").isDisabled(),true);
  const role=(await call("Create role","roles/create")).target_id;
  let name="Browser custom role";
  await button(`View ${name}`).waitFor();
  const spec={name,description:null,capabilities:["view_access_logs"]};
  const scope={organization:config.organization,role_id:role};
  const direct=(action,fields)=>api(page,"roles/"+action,{...scope,request_id:crypto.randomUUID(),...fields},authorized);
  assert.equal(await direct("update",{role_id:config.scenario.foreign_role,expected:spec,proposed:spec}),403);
  assert.equal(await direct("update",{expected:spec,proposed:{...spec,capabilities:["manage_roles"]}}),403);
  assert.equal(await direct("update",{expected:{...spec,name:"Stale"},proposed:spec}),403);
  const assign=async (roleId)=>{
    await navigateReport("People");
    await button("View role-member").click();
    await button("Load current role").click();
    const picker=field("New role");
    await picker.locator("option").nth(1).waitFor({state:"attached"});
    const target=picker.locator(`option[value="${roleId}"]`);
    if(!await target.count()) await button("More new role options").click();
    await target.waitFor({state:"attached"});
    await picker.selectOption(String(roleId));
    await call("Assign role","roles/assign");
    await page.getByText(`Active · Role #${roleId}`,{exact:true}).waitFor();
  };
  const open=async ()=>{
    await navigateReport("Roles");
    await button("Next roles page").click();
    await button(`View ${name}`).click();
    await heading(name);
  };
  await assign(role);
  await open();
  await button("Delete role").click();
  await call("Confirm delete role","roles/delete",403);
  assert.equal(await button("Save role").isDisabled(),true);
  await button("Reload roles").click();
  await status("Current records loaded");
  await field("Role name").fill("Browser role committed");
  await field("Manage facilities").check();
  await button("Save role").click();
  await call("Confirm capability changes","roles/update",503);
  await status("result is unknown");
  assert.equal(await button("Save role").isDisabled(),true);
  await button("Reload roles").click();
  name="Browser role committed";
  await heading(name);
  await assign(config.scenario.roles.Visitor);
  await open();
  await button("Delete role").click();
  await call("Confirm delete role","roles/delete");
  await button(`View ${name}`).waitFor({state:"detached"});
  await button("Add role").click();
  await field("Role name").fill("Expired browser role");
  await call("Create role","roles/create",403);
  await status("Request denied");
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
  console.log("72 passed: Chrome role paging, protected roles, stale and foreign denial, People assignment and fresh MFA");
}

async function devices() {
  page.setDefaultTimeout(12000);
  const button=name=>page.getByRole("button",{name,exact:true});
  const field=name=>page.getByLabel(name,{exact:true});
  const notice=text=>page.getByRole("status").filter({hasText:text}).waitFor();
  const call=async (action,path,code=200)=>{
    const [reply]=await Promise.all([page.waitForResponse(response=>response.url()===endpoint("devices/"+path)),button(action).click()]);
    if(reply.status()!==code) console.error(`Devices ${path}: ${reply.status()} expected ${code}`);
    assert.equal(reply.status(),code);
    if(code<400) return reply.json();
  };
  await page.goto(config.origin);
  const login=page.waitForResponse(response=>response.url()===endpoint("login"));
  await signIn(page,config.organization);
  const access=(await (await login).json()).access_token;
  const authorized={...headers,Authorization:`Bearer ${access}`};
  await shell(page);
  if(config.scenario.without_capability) {
    assert.doesNotMatch(await page.locator("#workspace-menu").textContent(),/Devices/);
    assert.equal(await api(page,"devices/list",{organization:config.organization,after:0},authorized),403);
    assert.equal(await page.getByRole("table",{name:"Devices"}).count(),0);
    console.log("73 passed: missing manage_devices denies the workspace");
    return;
  }
  await navigateReport("Devices");
  const {point,inactive,foreign_point,device,fingerprint}=config.scenario;
  const direct=(operation,fields)=>api(page,"devices/"+operation,
    {organization:config.organization,request_id:crypto.randomUUID(),...fields},authorized);
  await field("Filter device type").selectOption("CAMERA");
  await button("Search devices").click();
  await button("Next devices page").click();
  await button("View Browser camera page 51").waitFor();
  assert.equal(await page.getByRole("table",{name:"Devices"}).getByRole("row").count(),2);
  for(const access_point_id of [inactive,foreign_point])
    assert.equal(await direct("register",{access_point_id,device_type:"CAMERA",name:"Denied device"}),403);
  await button("Add device").click();
  await field("Device access point").locator(`option[value="${point}"]`).waitFor({state:"attached"});
  await field("Device access point").selectOption(String(point));
  await field("Device type").selectOption("CAMERA");
  await field("Device name").fill("Browser added camera");
  const created=await call("Register device","register",201);
  await page.getByRole("heading",{name:created.name,exact:true}).waitFor();
  assert.equal(created.access_point_id,point);
  assert.equal(await field("Device type").count(),0);
  await field("Firmware version").fill("Synthetic firmware");
  const updated=await call("Save device","update");
  assert.equal(updated.firmware_version,"Synthetic firmware");
  assert.equal(await direct("update",{device_id:created.device_id,expected_revision:created.revision,name:created.name,
    firmware_version:null,serial_number:null}),403);
  await field("Filter device type").selectOption("TERMINAL");
  await field("Filter access point").selectOption(String(point));
  await field("Filter lifecycle").selectOption("PENDING");
  await button("Search devices").click();
  await button("View Browser terminal").click();
  const proof=field("Provisioning certificate SHA-256 fingerprint");
  await proof.fill(fingerprint);
  await call("Authorize enrollment","authorize-enrollment",503);
  await notice("result is unknown");
  assert.equal(await button("Authorize enrollment").isDisabled(),true);
  await button("Reload affected device records").click();
  await notice("Current records loaded");
  await proof.fill(fingerprint);
  const receipt=await call("Authorize enrollment","authorize-enrollment",201);
  const shown=page.getByLabel("One-time enrollment secret");
  await shown.waitFor();
  assert.ok((await shown.textContent())===receipt.enrollment_secret);
  assert.equal(await page.evaluate(secret=>JSON.stringify([location.href,localStorage,sessionStorage]).includes(secret),receipt.enrollment_secret),false);
  await button("Dismiss enrollment secret").click();
  await shown.waitFor({state:"detached"});
  await button("Reload device").click();
  await page.getByText(/Enrolled · Facility active · Hardware/).waitFor();
  assert.equal(await proof.count(),0);
  await button("Retire device").click();
  await button("Cancel").click();
  await button("Retire device").click();
  const retired=await call("Confirm retire device","retire");
  assert.equal(retired.lifecycle,"RETIRED");
  assert.equal(retired.device_id,device);
  await button("Add device").click();
  await field("Device access point").selectOption(String(point));
  await field("Device type").selectOption("CAMERA");
  await field("Device name").fill("Expired device");
  await call("Register device","register",403);
  await notice("Request denied");
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
  console.log("73 passed: Chrome device lifecycle, bound facility, protected one-time handoff, stale revisions and fresh MFA");
}

async function biometrics() {
  page.setDefaultTimeout(15000);
  await page.goto(config.origin);
  const login=page.waitForResponse(response=>response.url()===endpoint("login"));
  await signIn(page,config.organization);
  const access=(await (await login).json()).access_token;
  const authorized={...headers,Authorization:`Bearer ${access}`};
  await shell(page);
  await navigateReport("Biometrics");
  const adminButton=name=>page.getByRole("button",{name,exact:true});
  const picker=page.getByLabel("Biometric subject",{exact:true});
  await picker.locator(`option[value="${config.scenario.user}"]`).waitFor({state:"attached"});
  await picker.selectOption(String(config.scenario.user));
  const compareKeys=(data,keys)=>assert.deepEqual(Object.keys(data).sort(),keys.sort());
  const load=async ()=>{
    const metadata=page.waitForResponse(response=>response.url()===endpoint("biometrics/templates/list"));
    await adminButton("Load biometric records").click();
    const result=await metadata;
    assert.equal(result.status(),200);
    return (await result.json()).items;
  };
  assert.equal((await load()).length,0);
  assert.equal(await api(page,"biometrics/templates/list",{organization:config.foreign,user_id:config.scenario.user},authorized),403);
  assert.equal(await api(page,"biometrics/templates/list",{organization:config.organization,user_id:config.scenario.foreign_user},authorized),403);

  const subjectOrigin=config.scenario.subject_origin;
  const subjectContext=await browser.newContext({viewport:{width:390,height:820}});
  const subject=await subjectContext.newPage();
  subject.setDefaultTimeout(15000);
  const subjectButton=name=>subject.getByRole("button",{name,exact:true});
  const field=name=>subject.getByLabel(name,{exact:true});
  const notice=text=>subject.getByRole("status").filter({hasText:text}).waitFor();
  await subject.goto(subjectOrigin);
  const post=async (path,data,token,csrf=true)=>subject.evaluate(async ({path,data,token,csrf})=>{
    const requestHeaders={"Content-Type":"application/json"};
    if(csrf) requestHeaders["X-FaceAccess-Activation"]="1";
    if(token) requestHeaders.Authorization="Bearer "+token;
    const response=await fetch(path,{method:"POST",headers:requestHeaders,body:JSON.stringify(data),credentials:"omit"});
    return response.status;
  },{path,data,token,csrf});
  const subjectSignIn=async (flow,account="browser-subject",status=200)=>{
    const password=config.scenario.accounts[account] ?? "Synthetic denied password";
    await subjectButton(flow==="consent"?"Consent":"Synthetic capture").click();
    await field("Subject account").fill(account);
    await field("Subject password").fill(password);
    const [response]=await Promise.all([subject.waitForResponse(reply=>reply.url()===subjectOrigin+`/subject/${flow}/authenticate`),
      subjectButton("Sign in as subject").click()]);
    if(response.status()!==status) console.error(`Subject sign-in ${response.status()} expected ${status}`);
    assert.equal(response.status(),status);
    if(status===200) {
      await notice("Subject signed in");
      assert.equal(await field("Subject password").count(),0);
      return (await response.json()).token;
    }
    assert.equal(await field("Subject password").inputValue(),"");
  };
  const review=async (action,consentId)=>{
    if(action!=="enroll") await field("Consent action").selectOption(action);
    if(consentId!==undefined) await field("Consent ID").fill(String(consentId));
    const [view]=await Promise.all([subject.waitForResponse(reply=>reply.url().startsWith(subjectOrigin+"/subject/") && reply.url().endsWith("/view")),
      subjectButton("Review action").click()]);
    if(view.status()!==200) console.error(`Subject ${action} view: ${view.status()} expected 200`);
    assert.equal(view.status(),200);
    await subject.getByText(/Purpose: Face entry/).waitFor();
    assert.equal(await subject.getByText(/Password entry remains available/).first().count(),1);
  };
  const apply=async (action,code,duplicate=false)=>{
    const suffix=action==="enroll"?"/biometrics/templates/enroll":`/biometrics/consents/${action}`;
    const result=subject.waitForResponse(reply=>reply.url()===subjectOrigin+suffix);
    let count=0;
    const submitted=request=>{if(request.url()===subjectOrigin+suffix) count++;};
    subject.on("request",submitted);
    await subjectButton("Confirm and apply").click();
    if(duplicate) {
      await subject.evaluate(()=>[...document.querySelectorAll("button")].find(button=>button.textContent==="Confirm and apply")?.click());
    }
    const reply=await result;
    subject.off("request",submitted);
    assert.equal(count,1);
    if(reply.status()!==code) console.error(`Subject ${action}: ${reply.status()} expected ${code}`);
    assert.equal(reply.status(),code);
    return {data:code<400?await reply.json():undefined,request:reply.request().postDataJSON()};
  };
  assert.equal(await post("/subject/consent/authenticate",{account:"browser-subject",password:"unused"},undefined,false),403);
  assert.equal(await post("/subject/consent/view",{action:"grant",policy_version:"isolated-v1"},access),403);
  assert.equal(await post("/admin/login",{}),404);
  await subjectSignIn("consent","unknown-account",403);
  await subjectSignIn("consent","provider-unavailable",503);
  const consentToken=await subjectSignIn("consent");
  assert.equal(await post("/subject/consent/view",{action:"grant",policy_version:"wrong"},consentToken),422);
  await review("grant");
  await subjectButton("Cancel").click();
  assert.equal(await subjectButton("Confirm and apply").count(),0);
  await review("grant");
  const grant=await apply("grant",201,true);
  assert.equal(grant.data.state,"CURRENT");
  assert.equal(await post("/biometrics/consents/grant",grant.request,consentToken),403);
  const consent=grant.data.consent_id;
  await subjectSignIn("enrollment");
  const firstProof={consent_id:consent,evidence_id:crypto.randomUUID(),request_id:crypto.randomUUID()};
  assert.equal(await post("/biometrics/templates/enroll",firstProof,access),403);
  assert.equal(await post("/biometrics/templates/enroll",firstProof,consentToken),403);
  const enrollmentToken=await subjectSignIn("enrollment");
  await review("enroll",consent);
  if(config.step===123) {
    await subject.evaluate(()=>{
      const status=document.querySelector('[role="status"]');
      new MutationObserver(()=>{if(status.textContent.includes("Processing synthetic capture")) window.captureStatus=true;})
        .observe(status,{childList:true,characterData:true,subtree:true});
    });
  }
  const first=await apply("enroll",201,true);
  if(config.step===123) {
    assert.ok(await subject.evaluate(()=>window.captureStatus));
    const privateValues=[...Object.values(config.scenario.accounts),access,consentToken,enrollmentToken,first.request.evidence_id];
    for(const view of [subject,page]) {
      for(const width of [320,390,768,1440]) {
        await view.setViewportSize({width,height:900});
        assert.ok(await view.evaluate(values=>{
          const surface=JSON.stringify([document.body.innerHTML,localStorage,sessionStorage,location.href]);
          return document.documentElement.scrollWidth<=innerWidth && !values.some(v=>surface.includes(v)) &&
            !document.querySelector("video,canvas,img") && !/data:image|embedding_encrypted|evidence_id/.test(surface);
        },privateValues));
      }
    }
  }
  assert.equal(first.data.consent_id,consent);
  const allowed=["template_id","user_id","consent_id","model_name","model_version","embedding_dimension","revision","registered_at","updated_at","available"];
  compareKeys(first.data,allowed);
  assert.equal(await post("/biometrics/templates/enroll",first.request,enrollmentToken),403);
  const peerToken=await subjectSignIn("enrollment","browser-peer");
  assert.equal(await post("/biometrics/templates/enroll",first.request,peerToken),403);
  const templates=await load();
  assert.equal(templates.length,1);
  compareKeys(templates[0],allowed);
  const template=first.data.template_id;
  assert.equal(await api(page,"biometrics/templates/remove",{organization:config.organization,user_id:config.scenario.user,
    template_id:template,expected_revision:first.data.revision+1,request_id:crypto.randomUUID()},authorized),403);
  await adminButton(`Remove template #${template}`).click();
  await adminButton(`Confirm remove template #${template}`).click();
  await page.getByText("No templates for this user.",{exact:true}).waitFor();
  await subjectSignIn("consent");
  await review("renew",consent);
  const renewal=await apply("renew",201);
  const current=renewal.data.consent_id;
  assert.notEqual(current,consent);

  await subjectSignIn("enrollment");
  await review("enroll",current);
  await apply("enroll",422);
  await notice("No face");
  if(config.step===123) assert.equal((await load()).length,0);
  await review("enroll",current);
  await apply("enroll",503);
  await notice("result is unknown");
  assert.equal(await subjectButton("Confirm and apply").count(),0);
  assert.equal((await load()).length,0);
  await subject.reload();
  await subjectSignIn("enrollment");
  await review("enroll",current);
  await apply("enroll",503);
  await notice("result is unknown");
  assert.equal(await subjectButton("Confirm and apply").count(),0);
  assert.equal((await load()).length,1);
  await subject.reload();
  await subjectSignIn("enrollment");
  await review("enroll",current);
  await apply("enroll",503);
  await notice("result is unknown");
  assert.equal((await load()).length,1);
  await subject.reload();
  await subjectSignIn("consent");
  await review("withdraw",current);
  const withdrawal=await apply("withdraw",200);
  assert.equal(withdrawal.data.state,"CLOSED");
  if(config.step===123) {
    await subject.getByText(/Password entry remains available/).first().waitFor();
    assert.equal(await post("/biometrics/templates/enroll",first.request,enrollmentToken),403);
  }
  assert.equal((await load()).length,0);
  assert.deepEqual(await subject.evaluate(()=>({local:{...localStorage},session:{...sessionStorage},cookies:document.cookie})),
    {local:{},session:{},cookies:""});
  assert.equal(await subject.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
  await subjectContext.close();
  console.log("74 passed: separate subject sign-in, explicit consent and synthetic capture, redacted metadata, failure reconciliation and removal");
}

async function notificationHistory() {
  await page.goto(config.origin);
  await signIn(page, config.organization);
  await shell(page);
  await navigateReport("Notifications");
  const table = page.getByRole("table", {name:"Notification delivery"});
  const response = action => Promise.all([
    page.waitForResponse(reply => reply.url() === endpoint("notifications/list")), action()
  ]).then(async ([reply]) => {
    assert.equal(reply.status(), 200);
    return reply.json();
  });
  await page.getByLabel("Channel",{exact:true}).selectOption("EMAIL");
  const status = page.getByLabel("Delivery status");
  const search = () => page.getByRole("button",{name:"Search notifications"}).click();
  const render = item => [String(item.notification_id), "Email", "Access granted",
    item.status[0]+item.status.slice(1).toLowerCase(), item.event_at, item.created_at,
    item.sent_at??"—", item.delivered_at??"—", item.cancelled_at??"—", String(item.attempt_count)];
  const checkRows = async data => {
    await table.getByRole("cell",{name:String(data.items[0].notification_id),exact:true}).waitFor();
    assert.deepEqual(await table.locator("tbody tr").evaluateAll(rows =>
      rows.map(row=>[...row.cells].map(cell=>cell.textContent))),data.items.map(render));
  };
  await status.selectOption("SENT");
  const first = await response(search);
  assert.equal(first.items.length,50);
  assert.equal(first.items[0].notification_id,config.scenario.newest);
  await checkRows(first);
  const last = await response(()=>page.getByRole("button",{name:"Next notifications page"}).click());
  assert.equal(first.items.length+last.items.length,config.scenario.sent_total);
  assert.equal(last.next_cursor,null);
  assert.equal(last.items.at(-1).notification_id,config.scenario.oldest);
  await checkRows(last);
  for (const value of ["DELIVERED","FAILED","CANCELLED"]) {
    await status.selectOption(value);
    const data = await response(search);
    assert.equal(data.items.length,1);
    await checkRows(data);
  }
  assert.equal(await page.getByText(/private-route-fixture|private-message-/).count(),0);
}

async function frontendLayout() {
  await page.goto(config.origin);
  await page.keyboard.press("Tab");
  assert.equal(await page.evaluate(()=>document.activeElement.textContent),"Skip to content");
  await signIn(page,config.organization);
  await shell(page);
  const views = {
    "Organization profile":"Organization profile", Overview:"Authorization overview", People:"People", Roles:"Roles", Facilities:"Facilities",
    Devices:"Devices", Entitlements:"Entitlements", Biometrics:"Biometrics", Notifications:"Notification history",
    "Access decisions":"Access decisions", "Gate commands":"Gate commands", "Gate events":"Gate events",
    "Administrative audit":"Administrative audit", "Manual gate console":"Manual gate console",
  };
  const labels = {Facilities:["Locations","Zones","Access points"],Entitlements:["Plans","Subscriptions","Zone permissions"]};
  const other = [
    [config.scenario.subject_origin,"Biometric consent and enrollment",["Consent","Synthetic capture","Access password"]],
    [config.scenario.notification_origin,"Notification preferences",["Sign in as subject"]],
    [config.scenario.terminal,"Access terminal",["Check access","Check synthetic face access"]],
  ];
  const samples = await page.evaluate(()=>{
    const css = getComputedStyle(document.documentElement);
    const luminance = color => {
      const channels = color.match(/[0-9a-fA-F]{2}/g).map(hex=>parseInt(hex,16)/255);
      assertChannels(channels);
      const linear = channels.map(value=>value<=.04045 ? value/12.92 : ((value+.055)/1.055)**2.4);
      return linear[0]*.2126+linear[1]*.7152+linear[2]*.0722;
    };
    const assertChannels = channels => {if (channels.length!==3) throw Error("Unexpected CSS palette");};
    const ratio = (a,b) => {
      const vals = [luminance(a),luminance(b)].sort((x,y)=>y-x);
      return Math.round((vals[0]+.05)/(vals[1]+.05)*100)/100;
    };
    const border = getComputedStyle(document.querySelector(".topbar button")).borderTopColor;
    const control = ratio(border.match(/\d+/g).map(n=>Number(n).toString(16).padStart(2,"0")).join(""),"#f1f5f7");
    if (control<3 || ratio("#007aaf","#f1f5f7")<3) throw Error("Control contrast");
    return [ratio(css.getPropertyValue("--ink"),"#ffffff"),ratio(css.getPropertyValue("--muted"),"#ffffff"),
            ratio("#ffffff",css.getPropertyValue("--accent"))];
  });
  assert.ok(samples.every(value=>value>=4.5));
  const evidence = {samples, viewports:[], viewHeadingFocus:false};
  const nav = page.getByRole("navigation",{name:"Administration sections"});
  const measure = async (view,label,record) => {
    record.checked++;
    const overflows=await view.evaluate(()=>{
      const clipped=[...document.querySelectorAll("input,select,button")].filter(el=>{
        const box=el.getBoundingClientRect();
        return box.width && !el.closest(".table-scroll") && (box.x< -1 || box.right>innerWidth+1);
      });
      return document.documentElement.scrollWidth>innerWidth+1 || clipped.length>0;
    });
    for(const table of await view.locator("table:visible").all()) {
      assert.ok(await table.evaluate(el=>!!el.closest('[role=region][aria-label][tabindex="0"]')));
    }
    assert.ok(await view.locator("[role=status],[role=alert],[aria-live]").count());
    if (overflows) {
      console.error("Layout bounds",record.width,label);
      record.overflow.push(label);
    }
  };
  for (const width of [1440,390,320,768,720]) {
    // 1440x900 at 200% browser zoom gives 720x450 CSS pixels.
    const size = {width,height:width===720?450:900};
    await page.setViewportSize(size);
    const record = {width,checked:0,overflow:[]};
    for (const [label,heading] of Object.entries(views)) {
      const tab=nav.getByRole("button",{name:label,exact:true});
      await openMenu();
      await tab.click();
      await page.getByRole("heading",{name:heading,exact:true}).waitFor();
      assert.equal(await page.locator("#workspace-menu [aria-current=page]").textContent(),label);
      assert.equal(await page.evaluate(()=>document.activeElement.tagName),"H2");
      await measure(page,label,record);
      for (const section of labels[label]??[]) {
        await page.getByRole("button",{name:section,exact:true}).click();
        await measure(page,section,record);
      }
    }
    await page.getByText("Simulation only. Commands cannot move physical hardware.",{exact:true}).waitFor();
    const overview=nav.getByRole("button",{name:"Overview",exact:true});
    await openMenu();
    const menu=page.getByRole("button",{name:"Menu",exact:true});
    await overview.focus();
    await page.keyboard.press("Escape");
    if(await menu.isVisible()){
      assert.equal(await menu.getAttribute("aria-expanded"),"false");
      assert.ok(await menu.evaluate(el=>el===document.activeElement));
      assert.ok(await nav.isHidden());
      await page.keyboard.press("Enter");
      await overview.focus();
    } else assert.ok(await nav.isVisible());
    await page.keyboard.press("Tab");
    assert.equal(await page.evaluate(()=>document.activeElement.textContent),"Organization profile");
    await page.keyboard.press("Tab");
    const focused=await page.evaluate(()=>({label:document.activeElement.textContent,width:getComputedStyle(document.activeElement).outlineWidth}));
    assert.equal(focused.label,"People");
    assert.ok(parseFloat(focused.width)>=3);
    await page.keyboard.press("Enter");
    const people=page.getByRole("heading",{name:"People",exact:true});
    await people.waitFor();
    evidence.viewHeadingFocus=await people.evaluate(item=>item===document.activeElement);
    assert.ok(evidence.viewHeadingFocus);
    assert.deepEqual(record.overflow,[]);
    for (const [origin,heading,controls] of other) {
      const view=await context.newPage();
      await view.setViewportSize(size);
      await view.goto(origin);
      await view.getByRole("heading",{name:heading,exact:true}).waitFor();
      for (const control of controls) await view.getByRole("button",{name:control,exact:true}).waitFor();
      await measure(view,heading,record);
      await view.close();
    }
    assert.deepEqual(record.overflow,[]);
    evidence.viewports.push(record);
  }
  await page.setViewportSize({width:1440,height:900});
  await page.evaluate(()=>document.documentElement.style.zoom="200%");
  const zoom={width:1440,zoom:"200% CSS",checked:0,overflow:[]};
  await measure(page,"People",zoom);
  assert.deepEqual(zoom.overflow,[]);
  evidence.viewports.push(zoom);
  await page.getByRole("button",{name:"Sign out",exact:true}).focus();
  await page.keyboard.press("Enter");
  await page.getByLabel("Organization ID").waitFor();
  console.log("114 history "+JSON.stringify(evidence));
}

async function notifications() {
  await page.goto(config.origin);
  await signIn(page,config.organization);
  await shell(page);
  await navigateReport("Notifications");
  await page.getByRole("button",{name:"Next notifications page"}).click();
  await page.getByRole("cell",{name:"Cancelled",exact:true}).waitFor();
  assert.equal(await page.getByRole("table",{name:"Notification delivery"}).getByRole("row").count(),2);
  await page.getByLabel("Channel",{exact:true}).selectOption("WHATSAPP");
  await page.getByRole("button",{name:"Search notifications"}).click();
  await page.getByText("No matching notifications.",{exact:true}).waitFor();
  assert.equal(await page.getByText("subject@example.invalid",{exact:true}).count(),0);
  const separate=await browser.newContext({viewport:{width:390,height:820}});
  const subject=await separate.newPage();
  await subject.goto(config.scenario.subject_origin);
  await subject.getByLabel("Subject account").fill("subject");
  await subject.getByLabel("Subject password").fill(config.scenario.phrase);
  await subject.getByRole("button",{name:"Sign in as subject"}).click();
  const option=subject.getByRole("button",{name:"WhatsApp for subscription expired",exact:true});
  const email=subject.getByRole("button",{name:"Email for subscription expired",exact:true});
  async function toggle(target) {
    await target.click();
    const saved=subject.waitForResponse(r=>r.url().endsWith("/notifications/change"));
    await subject.getByRole("button",{name:"Confirm preference"}).click();
    assert.equal((await saved).status(),200);
    await subject.getByRole("status").filter({hasText:"Preference saved"}).waitFor();
  }
  if(config.step===129) {
    subject.setDefaultTimeout(8000);
    let unchanged;
    for(const [target,e,w] of [[null,0,0],[email,1,0],[option,1,1],[email,2,1],[option,2,2]]) {
      if(target) await toggle(target);
      const read=subject.waitForResponse(r=>r.url().endsWith("/notifications/read"));
      await subject.getByRole("button",{name:"Reload preferences"}).click();
      const {items}=await (await read).json();
      for(const [button,channel,revision] of [[email,"EMAIL",e],[option,"WHATSAPP",w]]) {
        const row=items.find(x=>x.channel===channel && x.event_type==="SUBSCRIPTION_EXPIRED");
        assert.equal(row.revision,revision);
        assert.equal(row.enabled,revision===1);
        assert.equal(await button.getAttribute("aria-pressed"),String(row.enabled));
      }
      const others=items.filter(x=>x.event_type!=="SUBSCRIPTION_EXPIRED");
      unchanged??=others;
      assert.deepEqual(others,unchanged);
    }
    console.log("129 passed: all four preferences, revisions, opt-out and other events unchanged");
  } else {
    await toggle(option);
    assert.equal(await option.getAttribute("aria-pressed"),"true");
  }
  assert.deepEqual(await subject.evaluate(()=>[Object.keys(localStorage),Object.keys(sessionStorage),document.cookie]),[[],[],""]);
  await separate.close();
  console.log("75 passed: Chrome protected, redacted history and independent subject preference update");
}

async function terminalPassword() {
  const context=await browser.newContext({viewport:{width:390,height:820}});
  const subject=await context.newPage();
  const screen=await context.newPage();
  const scenario=config.scenario;
  await subject.goto(scenario.subject_origin);
  const subjectButton=name=>subject.getByRole("button",{name,exact:true});
  const subjectStatus=text=>subject.getByRole("status").filter({hasText:text}).waitFor();
  async function subjectSignIn(account,password) {
    await subjectButton("Access password").click();
    await subject.getByLabel("Subject account").fill(account);
    await subject.getByLabel("Subject password").fill(password);
    await subjectButton("Sign in as subject").click();
    await subjectStatus("Subject signed in.");
  }
  async function review(action) {
    await subject.getByLabel("Password action").selectOption(action);
    await subjectButton("Review action").click();
    await subject.getByRole("heading",{name:action==="enroll"?"Enroll access password":"Revoke access password",exact:true}).waitFor();
  }
  await subjectSignIn("protected-subject",scenario.protected_phrase);
  await review("enroll");
  await subject.getByLabel("New access password").fill(scenario.access_phrase);
  await subjectButton("Confirm and apply").click();
  await subjectStatus("request was denied");
  await subjectSignIn("terminal-subject",scenario.subject_phrase);
  await review("enroll");
  await subjectButton("Cancel").click();
  assert.equal(await subject.getByLabel("New access password").count(),0);
  await review("enroll");
  await subject.getByLabel("New access password").fill(scenario.access_phrase);
  await subjectButton("Confirm and apply").click();
  await subjectStatus("Access password enrolled.");

  const checkButton=screen.getByRole("button",{name:"Check access",exact:true});
  const status=text=>screen.getByRole("status").filter({hasText:text}).waitFor();
  const submit=async (origin,phrase,text,{navigate=true,duplicate=false}={})=>{
    if(navigate) await screen.goto(origin);
    await screen.getByLabel("Username",{exact:true}).fill("terminal-browser");
    await screen.getByLabel("Access password",{exact:true}).fill(phrase);
    if(duplicate) await screen.evaluate(()=>{
      const form=document.querySelector("form");
      form.requestSubmit();
      form.requestSubmit();
    });
    else await checkButton.click();
    await status(text);
    assert.ok((await screen.getByLabel("Access password",{exact:true}).inputValue())==="");
  };
  await screen.goto(scenario.terminal);
  const substituted=await screen.evaluate(async ()=>(
    await fetch("/terminal/check",{method:"POST",headers:{"Content-Type":"application/json","X-FaceAccess-Activation":"1"},
      body:JSON.stringify({request_id:crypto.randomUUID(),username:"terminal-browser",password:"Synthetic",access_point_id:1})})
  ).status);
  assert.equal(substituted,422);
  await submit(scenario.terminal,"Synthetic incorrect password","Authentication could not be verified.",{navigate:false});
  let posts=0;
  screen.on("request",request=>{if(request.url().endsWith("/terminal/check")) posts++;});
  await submit(scenario.terminal,scenario.access_phrase,"Access decision: granted.",{navigate:false,duplicate:true});
  assert.equal(posts,1);
  await submit(scenario.other,scenario.access_phrase,"Access decision: denied.");
  await submit(scenario.camera,scenario.access_phrase,"Authentication could not be verified.");
  await screen.goto(scenario.terminal);
  await submit(scenario.terminal,scenario.access_phrase,"result is unknown",{navigate:false});
  assert.equal(await checkButton.isDisabled(),true);
  assert.deepEqual(await screen.evaluate(()=>[Object.keys(localStorage),Object.keys(sessionStorage),document.cookie]),[[],[],""]);
  await review("revoke");
  await subjectButton("Confirm and apply").click();
  await subjectStatus("Access password revoked.");
  await submit(scenario.terminal,scenario.access_phrase,"Authentication could not be verified.");
  await context.close();
  console.log("77 passed: Chrome password setup, explicit confirmation, decision-only terminal, lost reply and revocation");
}

async function terminalDecisionScenario(sequence) {
  await page.addInitScript(() => {
    window.terminalTestReplies = [];
    const fetchFromPage = window.fetch.bind(window);
    window.fetch = async (input, options) => {
      const response = await fetchFromPage(input, options);
      if (input === "/terminal/check" || input === "/terminal/face") {
        const body = await response.clone().json();
        window.terminalTestReplies.push(body);
      }
      return response;
    };
  });
  await page.goto(config.scenario.terminal);
  const requests = [];
  page.on("request", request => {
    const path = new URL(request.url()).pathname;
    if (request.method() === "POST" && ["/terminal/check", "/terminal/face"].includes(path)) requests.push(path);
  });
  const status = page.getByRole("status");
  const password = page.getByLabel("Access password", {exact:true});
  const expectedPaths = [];
  for (const {method, code, message, result, reset} of sequence) {
    const path = method === "face" ? "/terminal/face" : "/terminal/check";
    const button = page.getByRole("button", {name:method === "face" ? "Check synthetic face access" : "Check access", exact:true});
    if (reset) {
      assert.equal(await button.isDisabled(), true);
      await page.getByRole("button", {name:"Start a new request", exact:true}).click();
      assert.deepEqual(requests, expectedPaths);
    }
    if (method === "password") {
      await page.getByLabel("Username", {exact:true}).fill("access-visitor");
      await password.fill(config.scenario.access_phrase);
    }
    const answered = page.waitForResponse(response => new URL(response.url()).pathname === path);
    await button.click();
    const response = await answered;
    assert.equal(response.status(), code);
    assert.match(response.headers()["cache-control"] ?? "", /no-store/);
    await status.filter({hasText:message}).waitFor();
    assert.equal(await status.textContent(), message);
    const payload = await page.evaluate(() => window.terminalTestReplies.shift());
    assert.deepEqual(payload, result ? {result} : {status:"denied"});
    expectedPaths.push(path);
    assert.deepEqual(requests, expectedPaths);
    assert.equal(await password.inputValue(), "");
  }
  assert.deepEqual(requests, expectedPaths);
  assert.deepEqual(await page.evaluate(() => [localStorage.length, sessionStorage.length]), [0, 0]);
}

async function deniedWorkflow() {
  await terminalDecisionScenario([
    {method:"password", code:200, result:"DENIED", message:"Access decision: denied."},
    {method:"face", code:200, result:"DENIED", message:"Access decision: denied. Try your access password."},
    {method:"password", code:403, message:"Authentication could not be verified."},
    {method:"face", code:503, message:"Face access is unavailable. The result is unknown. Check with an authorized operator."},
  ]);
}

async function alternativeAuthentication() {
  const {phase, expected} = config.scenario;
  const rejected = {method:"password", code:403, message:"Authentication could not be verified."};
  if (phase === "revoked") {
    await terminalDecisionScenario([rejected]);
    return;
  }
  const granted = expected === "GRANTED";
  const passwordDecision = {method:"password", code:200, result:expected,
    message:granted ? "Access decision: granted." : "Access decision: denied."};
  if (phase === "withdrawn") {
    await terminalDecisionScenario([
      {method:"face", code:403, message:"Face access could not be verified. Try your access password."},
      passwordDecision,
    ]);
    return;
  }
  assert.equal(phase, "outage");
  await terminalDecisionScenario([
    {method:"face", code:200, result:expected,
      message:granted ? "Access decision: granted." : "Access decision: denied. Try your access password."},
    passwordDecision,
    {method:"face", code:503, message:"Face access is unavailable. The result is unknown. Check with an authorized operator."},
    {...passwordDecision, reset:true},
  ]);
}

async function facialTerminal() {
  const {terminal,withdrawn,access_phrase:password}=config.scenario;
  let facePosts=0,passwordPosts=0;
  page.on("request",r=>{
    if(r.url().endsWith("/terminal/face")) facePosts++;
    if(r.url().endsWith("/terminal/check")) passwordPosts++;
  });
  await page.goto(terminal);
  const face=page.getByRole("button",{name:"Check synthetic face access"});
  const status=text=>page.getByRole("status").filter({hasText:text}).waitFor();
  const measure=async text=>{
    const start=performance.now();
    const reply=page.waitForResponse(response=>response.url().endsWith("/terminal/face"));
    await face.press("Enter");
    const response=await reply;
    await status(text).catch(async ()=>{
      console.error(`78 expected ${text}; response status ${response.status()}; view status ${await page.getByRole("status").textContent()}`);
      throw new Error("Facial terminal outcome differed");
    });
    if(response.ok()) assert.deepEqual(Object.keys(await response.json()),["result"]);
    return Math.round(performance.now()-start);
  };
  if(withdrawn) {
    await measure("Try your access password.");
    assert.equal(passwordPosts,0);
    await page.getByLabel("Username",{exact:true}).fill("face-visitor");
    await page.getByLabel("Access password",{exact:true}).fill(password);
    await page.getByRole("button",{name:"Check access",exact:true}).click();
    await status("Access decision: granted.");
    assert.equal(passwordPosts,1);
    assert.equal(await page.getByLabel("Access password",{exact:true}).inputValue(),"");
    return;
  }
  const invalid=await page.evaluate(async ()=>{
    const headers={"Content-Type":"application/json","X-FaceAccess-Activation":"1"};
    return (await fetch("/terminal/face",{method:"POST",headers,body:JSON.stringify({request_id:crypto.randomUUID(),tenant:1})})).status;
  });
  assert.equal(invalid,422);
  const denied=await measure("Access decision: denied.");
  const granted=await measure("Access decision: granted.");
  if(config.step===130) {
    const prior=facePosts;
    // Drop only the browser's copy after a real successful HTTPS exchange.
    await page.evaluate(()=>{
      const original=window.fetch;
      window.fetch=async (...args)=>{
        const response=await original(...args);
        if(response.url.endsWith("/terminal/face")) {
          window.fetch=original;
          throw new TypeError("Synthetic lost reply");
        }
        return response;
      };
    });
    const lost=page.waitForResponse(r=>r.url().endsWith("/terminal/face"));
    await face.evaluate(button=>{button.click();button.click();});
    assert.equal((await lost).status(),200);
    await status("The result is unknown");
    assert.equal(await face.isDisabled(),true);
    assert.equal(facePosts,prior+1);
    assert.equal(passwordPosts,0);
    await page.getByRole("button",{name:"Start a new request"}).click();
    console.log("130 passed: one request after double click and no grant display on lost response");
  }
  await measure("Face access could not be verified.");
  await face.click();
  const cancel=page.getByRole("button",{name:"Cancel face check"});
  await cancel.waitFor();
  await new Promise(resolve=>setTimeout(resolve,650));
  const competing=await page.evaluate(async ()=>(await fetch("/terminal/face",{method:"POST",
    headers:{"Content-Type":"application/json","X-FaceAccess-Activation":"1"},
    body:JSON.stringify({request_id:crypto.randomUUID()})})).status);
  assert.equal(competing,429);
  await cancel.click();
  await status("Face check cancelled.");
  assert.equal(await face.isDisabled(),true);
  await new Promise(resolve=>setTimeout(resolve,650));
  await page.getByRole("button",{name:"Start a new request"}).click();
  const timedOut=await measure("Face access is unavailable.");
  assert.equal(passwordPosts,0);
  assert.ok(timedOut>=4500 && timedOut<8000);
  assert.deepEqual(await page.evaluate(()=>[Object.keys(localStorage),Object.keys(sessionStorage),document.cookie]),[[],[],""]);
  console.log(`78 Chrome timings ms: denied ${denied}, granted ${granted}, timeout ${timedOut}`);
}

async function pairedIsolation() {
  page.setDefaultTimeout(12000);
  const button = name => page.getByRole("button",{name,exact:true});
  await page.goto(config.origin);
  await signIn(page,config.organization);
  await shell(page);
  await page.evaluate(()=>{
    const original=Response.prototype.json;
    const hold=new Promise(resolve=>{window.releaseTenant=resolve;});
    window.held=[];
    Response.prototype.json=async function(){
      const value=await original.call(this);
      if(this.url.endsWith("/users/list") && value.users?.some(u=>u.first_name==="FirstScope"))
        window.held.push("users");
      else if(this.url.endsWith("/access-history/list") && value.items?.length===50 && value.next_cursor)
        window.held.push("history");
      else return value;
      if(window.held.includes("history")) Response.prototype.json=original;
      await hold;
      return value;
    };
  });
  await navigateReport("People");
  await page.waitForFunction(()=>window.held.includes("users"));
  await navigateReport("Access decisions");
  await page.getByLabel("From (inclusive)",{exact:true}).fill(new Date(Date.now()-3600000).toISOString().slice(0,16));
  await button("Load report").click();
  await page.waitForFunction(()=>window.held.includes("history"));
  await button("Sign out").click();
  await page.getByRole("status").filter({hasText:"Signed out."}).waitFor();
  const login=page.waitForResponse(r=>r.url()===endpoint("login"));
  await signIn(page,config.foreign,{code:config.second_code});
  const token=(await (await login).json()).access_token;
  await shell(page);
  await navigateReport("People");
  await page.getByText(/SecondScope/).waitFor();
  await page.evaluate(()=>window.releaseTenant());
  await page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve))));
  assert.equal(await page.getByText(/FirstScope/).count(),0);
  await page.getByText(/SecondScope/).waitFor();
  assert.equal(await button("Facilities").count(),0);
  assert.equal(await api(page,"facilities/locations/create",{organization:config.foreign,
    request_id:crypto.randomUUID(),name:"Denied",address:"Synthetic",time_zone:"UTC"},
    {...headers,Authorization:"Bearer "+token}),403);
  await navigateReport("Access decisions");
  const reply=page.waitForResponse(r=>r.url()===endpoint("access-history/list"));
  await button("Load report").click();
  const result=await (await reply).json();
  assert.deepEqual(result.items,[]);
  assert.equal(result.next_cursor,null);
  await page.getByText("No matching records.",{exact:true}).waitFor();
  assert.equal(await page.getByRole("row").count(),0);
  assert.equal(await button("Next page").count(),0);
  console.log("149 passed: two delayed responses, new tenant, restricted mutation");
}

async function isolatedDemo() {
  context.setDefaultTimeout(15_000);
  const scenario=config.scenario;
  const rollback=config.step===147;
  const journey=config.step===148;
  const outage=config.step===113;
  const button=(view,name)=>view.getByRole("button",{name,exact:true});
  const field=(view,name)=>view.getByLabel(name,{exact:true});
  const status=async(view,text)=>{
    try { await view.getByRole("status").filter({hasText:text}).waitFor(); }
    catch (error) {
      // Static checkpoint labels only. Never echo a page or credential.
      console.error("Demo missed checkpoint",String(text));
      throw error;
    }
  };
  const request=async (view,path,action,expected=200)=>{
    const [reply]=await Promise.all([view.waitForResponse(response=>response.url().endsWith(path)),action()]);
    if(reply.status()!==expected) console.error(`80 route ${path} returned ${reply.status()}, expected ${expected}`);
    assert.equal(reply.status(),expected,`${path} returned ${reply.status()}`);
    return expected===204?null:reply.json();
  };
  await page.goto(config.origin);
  await signIn(page,config.organization);
  await shell(page);
  if (config.step===80) {
    await navigateReport("People");
    await button(page,"Add user").click();
    await field(page,"First name").fill("Synthetic");
    await field(page,"Last name").fill("Walkthrough");
    await field(page,"Username").fill("walkthrough");
    const roles=field(page,"Initial role");
    await roles.locator("option").nth(1).waitFor({state:"attached"});
    const visitor=roles.locator(`option[value="${scenario.visitor_role}"]`);
    if(!(await visitor.count())) await button(page,"More initial role options").click();
    await visitor.waitFor({state:"attached"});
    await roles.selectOption(String(scenario.visitor_role));
    await request(page,"/admin/users/create",()=>button(page,"Create user").click(),201);
    await page.getByRole("heading",{name:"Profile · walkthrough"}).waitFor();
  }
  await navigateReport("Entitlements");
  async function choose(label,id,query) {
    await field(page,`Find ${label}`).fill(query);
    await button(page,`Find options for ${label}`).click();
    const picker=field(page,label[0].toUpperCase()+label.slice(1));
    await picker.locator(`option[value="${id}"]`).waitFor({state:"attached"});
    await picker.selectOption(String(id));
  }
  async function grant(plan) {
    await button(page,"Zone permissions").click();
    await button(page,"Add permission").click();
    if (plan) {
      await field(page,"Grant subject").selectOption("plan");
      await choose("grant plan",plan,"Journey");
    } else await choose("grant user",scenario.user,"reviewer");
    await choose("grant zone",scenario.zone,"Demo zone");
    const permission=await request(page,"/admin/access-permissions/create",()=>button(page,"Create permission").click(),201);
    assert.equal(permission.plan_id,plan ?? null);
    assert.equal(permission.user_id,plan ? null : scenario.user);
  }
  let term;
  if (journey) {
    await button(page,"Add plan").click();
    await field(page,"Plan name").fill("Journey");
    await field(page,"Duration in days").fill("5");
    const plan=await request(page,"/admin/access-plans/create",()=>button(page,"Create plan").click(),201);
    await button(page,"Subscriptions").click();
    await button(page,"Add subscription").click();
    await choose("subscription user",scenario.user,"reviewer");
    await choose("subscription plan",plan.plan_id,"Journey");
    term=await request(page,"/admin/subscriptions/create",()=>button(page,"Assign subscription").click(),201);
    assert.ok(term.end_at && Date.parse(term.end_at)-Date.parse(term.start_at)===5*86400000);
    await grant(plan.plan_id);
  } else await grant();

  const subject=await context.newPage();
  await subject.goto(scenario.subject_origin);
  async function subjectSignIn(flow) {
    await button(subject,flow).click();
    await field(subject,"Subject account").fill("reviewer");
    await field(subject,"Subject password").fill(scenario.phrase);
    await button(subject,"Sign in as subject").click();
    await status(subject,"Subject signed in");
  }
  async function review() {
    if (journey) await byKeyboard(subject, button(subject,"Review action"));
    else await button(subject,"Review action").click();
    await button(subject,"Confirm and apply").waitFor();
  }
  await subjectSignIn("Consent");
  await review();
  const consent=await request(subject,"/biometrics/consents/grant",()=>journey
    ? byKeyboard(subject, button(subject,"Confirm and apply")) : button(subject,"Confirm and apply").click(),201);
  await subjectSignIn("Synthetic capture");
  await field(subject,"Consent ID").fill(String(consent.consent_id));
  await review();
  const template=await request(subject,"/biometrics/templates/enroll",()=>button(subject,"Confirm and apply").click(),201);
  assert.equal(template.embedding_dimension,128);
  assert.ok(!Object.hasOwn(template,"embedding_encrypted"));
  await subjectSignIn("Access password");
  await review();
  await field(subject,"New access password").fill(scenario.access_phrase);
  await button(subject,"Confirm and apply").click();
  await status(subject,"Access password enrolled.");

  const terminal=await context.newPage();
  await terminal.goto(scenario.terminal);
  if (rollback || journey) {
    if (rollback) {
      await button(terminal,"Check synthetic face access").click();
      await status(terminal,/unavailable|could not be verified/i);
    }
    writeFileSync(scenario.barrier,"checkpoint");
    for(let i=0;i<200 && !existsSync(scenario.barrier+".ok");i++) await new Promise(resolve=>setTimeout(resolve,50));
    assert.ok(existsSync(scenario.barrier+".ok"));
    await terminal.reload();
  }
  if (journey) await byKeyboard(terminal, button(terminal,"Check synthetic face access"));
  else await button(terminal,"Check synthetic face access").click();
  await status(terminal,"Access decision: granted.");

  if (rollback) {
    await navigateReport("Access decisions");
    const load=()=>button(page,"Load report").click();
    const path="/admin/access-history/list";
    const first=await request(page,path,load);
    assert.equal(first.items.length,1);
    await page.route("**"+path,route=>route.fulfill({status:503,json:{status:"denied"}}),{times:1});
    await request(page,path,load,503);
    await status(page,/unavailable|try again|failed/i);
    assert.equal(await page.getByRole("cell",{name:"Granted",exact:true}).count(),0);
    assert.deepEqual((await request(page,path,load)).items,first.items);
  } else if (outage) {
    await navigateReport("Notifications");
    let retry=false;
    for (let index=0;index<15;index++) {
      const list=await request(page,"/admin/notifications/list",()=>button(page,"Search notifications").click());
      retry=list.items.some(item=>item.channel==="WHATSAPP" && item.status==="RETRY");
      if (retry) break;
      await new Promise(resolve=>setTimeout(resolve,300));
    }
    assert.ok(retry,"Provider outage did not reach the retry state");
    await navigateReport("Gate events");
    let opened=false;
    for (let index=0;index<15;index++) {
      const report=await request(page,"/admin/gate-history/events/list",()=>button(page,"Load report").click());
      opened=report.items.some(item=>item.event_type==="GATE_OPENED");
      if (opened) break;
      await new Promise(resolve=>setTimeout(resolve,250));
    }
    assert.ok(opened,"Simulation did not complete its OPEN during the outage");
    await page.getByRole("cell",{name:"Gate opened",exact:true}).waitFor();
    const preferences=await context.newPage();
    await preferences.goto(scenario.notification_origin);
    await field(preferences,"Subject account").fill("reviewer");
    await field(preferences,"Subject password").fill(scenario.phrase);
    await button(preferences,"Sign in as subject").click();
    await status(preferences,"Subject signed in");
    const choice=button(preferences,"WhatsApp for access granted");
    assert.equal(await choice.getAttribute("aria-pressed"),"true");
    await choice.click();
    const revision=await request(preferences,"/notifications/change",()=>button(preferences,"Confirm preference").click());
    assert.deepEqual(revision,{revision:2});
    await status(preferences,"Preference saved");
    assert.equal(await choice.getAttribute("aria-pressed"),"false");
    assert.equal(await button(preferences,"Email for access granted").getAttribute("aria-pressed"),"true");
  }
  async function passwordDecision(result) {
    await field(terminal,"Username").fill("reviewer");
    await field(terminal,"Access password").fill(scenario.access_phrase);
    await button(terminal,"Check access").click();
    await status(terminal,`Access decision: ${result}.`);
  }
  if (journey) {
    writeFileSync(scenario.barrier+".granted","granted");
    for(let i=0;i<200 && !existsSync(scenario.barrier+".opened");i++) await new Promise(resolve=>setTimeout(resolve,50));
    assert.ok(existsSync(scenario.barrier+".opened"));
    await page.bringToFront();
    await button(page,"Subscriptions").click();
    const current=await request(page,"/admin/subscriptions/get",
      ()=>button(page,`View Subscription #${term.user_access_plan_id}`).click());
    assert.equal(current.status,"ACTIVE");
    assert.equal(current.derived_state,"CURRENT");
    await button(page,"Suspend subscription").click();
    const suspended=await request(page,"/admin/subscriptions/suspend",()=>button(page,"Confirm suspend subscription").click());
    assert.equal(suspended.derived_state,"SUSPENDED");
  }
  if (!rollback) {
    await subjectSignIn("Consent");
    await field(subject,"Consent action").selectOption("withdraw");
    await field(subject,"Consent ID").fill(String(consent.consent_id));
    await review();
    await request(subject,"/biometrics/consents/withdraw",()=>button(subject,"Confirm and apply").click());
    await button(terminal,"Check synthetic face access").click();
    await status(terminal,"Try your access password.");
    if (journey) {
      // Prove explicit password fallback after withdrawal, before any direct grant.
      await passwordDecision("denied");
      await grant();
    }
    await passwordDecision("granted");
    if (journey) {
      for (const view of [subject,terminal]) {
        assert.ok(await view.evaluate(()=>!localStorage.length && !sessionStorage.length));
        assert.ok(await view.evaluate(()=>Array.from(document.querySelectorAll("input[type=password]")).every(i=>!i.value)));
      }
    }
  }
  if (config.step===80) {
    await navigateReport("Manual gate console");
    await request(page,"/admin/facilities/access-points/list",()=>button(page,"Load access points").click());
    await field(page,"Access point").selectOption(String(scenario.point));
    await field(page,"Operation").selectOption("CLOSE");
    await field(page,"Reason").selectOption("SECURE_AREA");
    await button(page,"Review command").click();
    await button(page,"Confirm command").click();
    await status(page,"Command recorded");
    await new Promise(resolve=>setTimeout(resolve,700));
  }
  await navigateReport("Gate events");
  const events=await request(page,"/admin/gate-history/events/list",()=>button(page,"Load report").click());
  if (!rollback) await page.getByRole("cell",{name:"Gate opened",exact:true}).waitFor();
  if (config.step===80) await page.getByRole("cell",{name:"Obstacle detected",exact:true}).waitFor();
  await navigateReport("Access decisions");
  const access=await request(page,"/admin/access-history/list",()=>button(page,"Load report").click());
  await page.getByRole("cell",{name:"Granted",exact:true}).first().waitFor();
  await navigateReport("Gate commands");
  const commands=await request(page,"/admin/gate-history/commands/list",()=>button(page,"Load report").click());
  await page.getByRole("cell",{name:"Simulated",exact:true}).first().waitFor();
  await navigateReport("Notifications");
  let notifications;
  for(let index=0;index<10;index++) {
    notifications=await request(page,"/admin/notifications/list",()=>button(page,"Search notifications").click());
    if (journey && notifications.items.filter(item=>item.status==="SENT").length===2) break;
    if (rollback && notifications.items.some(item=>item.status==="SENT")) break;
    if (outage ? notifications.items.filter(item=>["SENT","CANCELLED"].includes(item.status)).length===3
               : notifications.items.filter(item=>["SENT","FAILED"].includes(item.status)).length===4) break;
    await new Promise(resolve=>setTimeout(resolve,400));
  }
  await page.getByRole("cell",{name:"Sent",exact:true}).first().waitFor();
  assert.equal(await page.getByText("reviewer@example.invalid",{exact:true}).count(),0);
  console.log(config.step+" history "+JSON.stringify({access:access.items.map(item=>[item.access_log_id,item.result,item.authentication_method]),
    commands:commands.items.map(item=>[item.gate_command_id,item.source,item.status]),
    events:events.items.map(item=>[item.gate_event_id,item.event_type,item.provenance]),
    notifications:notifications.items.map(item=>[item.notification_id,item.channel,item.status])}));
  if (config.step===80) console.log("80 passed: Chrome MFA, People, grant, subject consent and capture, terminal and simulated outcomes, password fallback and history");
}

try {
  if (config.step === 149) await pairedIsolation();
  else if (config.step === 120) await receptionistBoundary();
  else if (config.step === 115) await frontendFoundation();
  else if (config.step === 114) await frontendLayout();
  else if (config.step === 113) await isolatedDemo();
  else if (config.step === 112) await notificationHistory();
  else if (config.step === 66) {
    await authentication();
    console.log("66 passed: Chrome HTTPS sign-in, MFA, CSRF, isolation, concurrent refresh, logout fencing and browser storage");
  } else if ([67,127,128].includes(config.step)) {
    await dashboard();
    if (config.scenario.without_capability) console.log("67 passed: browser denies reports without view_access_logs");
  } else if (config.step === 68) await gateConsole();
  else if ([69,122].includes(config.step)) await people();
  else if ([70,121,124].includes(config.step)) await facilities();
  else if ([71,125,126].includes(config.step)) await entitlements();
  else if (config.step === 72) await roles();
  else if (config.step === 73) await devices();
  else if ([74,123].includes(config.step)) await biometrics();
  else if ([75,129].includes(config.step)) await notifications();
  else if (config.step === 77) await terminalPassword();
  else if ([78,130].includes(config.step)) await facialTerminal();
  else if ([80,147,148].includes(config.step)) await isolatedDemo();
  else if (config.step === 96) await deniedWorkflow();
  else if (config.step === 98) await alternativeAuthentication();
  else if (config.step === 99) await gateConsole();
  else throw new Error("Unknown checkpoint");
} catch (error) {
  // Avoid test runner diagnostics that reproduce passwords, tokens or browser messages.
  const frame = String(error.stack ?? "").split("\n").find(line => line.includes("browser.mjs:"));
  const networkCode = String(error.message).match(/net::ERR_[A-Z_]+/)?.[0] ?? "";
  console.error(`Browser acceptance failed (${error.name}) ${networkCode} ${frame?.trim() ?? ""}`);
  process.exitCode = 1;
} finally {
  await browser.close();
}
