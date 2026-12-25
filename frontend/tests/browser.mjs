import assert from "node:assert/strict";
import {existsSync, readFileSync} from "node:fs";
import {chromium} from "playwright-core";

const config = JSON.parse(readFileSync(0,"utf8"));
const browserPath = process.env.FACEACCESS_TEST_BROWSER ?? [
  "C:/Program Files/Google/Chrome/Application/chrome.exe",
  "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
].find(existsSync);

const browser = await chromium.launch({executablePath:browserPath,headless:true,chromiumSandbox:true,
  args:[`--ignore-certificate-errors-spki-list=${config.certificate_pin}`]});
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

async function signIn(page, organization, {password=config.password,code=config.code}={}) {
  await page.getByLabel("Organization ID").fill(String(organization));
  await page.getByLabel("Username").fill("admin");
  await page.getByLabel("Password").fill(password);
  await page.getByLabel("Authenticator code").fill(code);
  await page.getByRole("button",{name:"Sign in",exact:true}).click();
}

async function shell(page) {
  await page.getByRole("heading",{name:"Administration",exact:true}).waitFor();
}

async function authentication() {
  await page.goto(config.origin);
  await page.keyboard.press("Tab");
  assert.equal(await page.evaluate(() => document.activeElement.textContent),"Skip to content");
  await page.keyboard.press("Tab");
  assert.equal(await page.evaluate(() => document.activeElement.getAttribute("name")),"organization");
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),true);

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
  assert.equal(await page.evaluate(() => performance.getEntriesByType("resource").some(entry => new URL(entry.name).origin !== location.origin)),false);
}

async function navigateReport(name) {
  await page.getByRole("navigation",{name:"Administration sections"}).getByRole("button",{name,exact:true}).click();
}

async function loadReport() {
  const response = page.waitForResponse(result => result.url().includes("/admin/") && result.request().method() === "POST");
  await page.getByRole("button",{name:"Load report"}).click();
  return response;
}

async function dashboard() {
  await page.goto(config.origin);
  const login = page.waitForResponse(response => response.url() === endpoint("login"));
  await signIn(page,config.organization);
  const access = (await (await login).json()).access_token;
  await shell(page);
  if (config.scenario.without_capability) {
    await loadReport();
    await page.getByRole("status").filter({hasText:"Access denied"}).waitFor();
    await navigateReport("Gate events");
    assert.equal((await loadReport()).status(),403);
    await page.getByRole("status").filter({hasText:"Access denied"}).waitFor();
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

  await review("OPEN","AUTHORIZED_VISITOR");
  await page.getByRole("button",{name:"Cancel",exact:true}).click();
  assert.equal(posted.length,0);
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
  await page.getByRole("button",{name:"Reconcile original request"}).click();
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
  await page.getByRole("button",{name:"Reconcile original request"}).click();
  await page.getByRole("heading",{name:"Expired before a recorded acknowledgement",exact:true}).waitFor();
  assert.deepEqual(posted[4],posted[5]);
  await page.getByRole("button",{name:"New command"}).click();

  await navigateReport("Gate events");
  await page.getByLabel("Event type",{exact:true}).selectOption("GATE_STOPPED");
  await loadReport();
  await page.getByRole("cell",{name:"Gate stopped",exact:true}).waitFor();
  await page.getByRole("cell",{name:"Simulated",exact:true}).waitFor();
  await navigateReport("Manual gate console");
  await review("STOP","OPERATOR_SAFETY_CHECK");
  await page.getByRole("button",{name:"Confirm command",exact:true}).click();
  await page.getByRole("status").filter({hasText:"fresh MFA"}).waitFor();
  assert.equal(posted.length,7);
  console.log("68 passed: real browser manual OPEN/CLOSE/STOP, simulation-only boundary, timeout reconciliation and expiry");
}

try {
  if (config.step === 66) {
    await authentication();
    console.log("66 passed: Chrome HTTPS sign-in, MFA, CSRF, isolation, concurrent refresh, logout fencing and browser storage");
  } else if (config.step === 67) {
    await dashboard();
    if (config.scenario.without_capability) console.log("67 passed: browser denies reports without view_access_logs");
  } else if (config.step === 68) await gateConsole();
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
