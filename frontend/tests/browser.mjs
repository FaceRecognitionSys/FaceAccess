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

try {
  if (config.step !== 66) throw new Error("Unknown checkpoint");
  await authentication();
  console.log("66 passed: Chrome HTTPS sign-in, MFA, CSRF, isolation, concurrent refresh, logout fencing and browser storage");
} catch (error) {
  // Avoid test runner diagnostics that reproduce passwords, tokens or browser messages.
  const frame = String(error.stack ?? "").split("\n").find(line => line.includes("browser.mjs:"));
  console.error(`Browser acceptance failed (${error.name}) ${frame?.trim() ?? ""}`);
  process.exitCode = 1;
} finally {
  await browser.close();
}
