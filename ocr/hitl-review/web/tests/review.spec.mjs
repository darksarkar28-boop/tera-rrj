import {test,expect} from "@playwright/test";
import {createHmac} from "node:crypto";
function token(tenant,actor,role){
  const claims=Buffer.from(JSON.stringify({tenant_id:tenant,sub:actor,roles:[role],exp_ms:Date.now()+3600000})).toString("base64url");
  return claims+"."+createHmac("sha256",process.env.RRJ_TEST_SECRET).update(claims).digest("base64url");
}
const admin=()=>token("tenant-a","alice","admin");
const other=()=>token("tenant-b","bob","admin");
const reader=()=>token("tenant-a","read-only","viewer");
const headers=t=>({Authorization:"Bearer "+t});
async function open(page,id,t){
  await page.goto("/");
  await page.getByLabel("Queue ID").fill(id);
  await page.getByLabel("Bearer token").fill(t);
  await page.getByRole("button",{name:"Open queue"}).click();
  await expect(page.getByRole("heading",{name:"Field verification"})).toBeVisible();
  await expect(page.getByRole("img")).toBeVisible();
}
test("real authenticated page, source crop and keyboard review",async({page,request})=>{
  await open(page,"ui",admin());
  await expect(page.getByRole("heading",{name:"Total · Page 1"})).toBeVisible();
  await expect.poll(()=>page.getByRole("img").evaluate(img=>[img.naturalWidth,img.naturalHeight])).toEqual([64,32]);
  await expect(page.getByRole("button",{name:"Approve A"})).toBeEnabled();
  await page.getByRole("region",{name:"Field review"}).focus();
  await page.keyboard.press("e");
  await page.getByLabel("Corrected value").fill("1054.00");
  await page.getByRole("button",{name:"Save correction"}).click();
  await expect(page.getByText("Saved edit for Total.")).toBeVisible();
  await expect(page.getByRole("heading",{name:"Date · Page 1"})).toBeVisible();
  await expect(page.getByRole("button",{name:"Approve A"})).toBeEnabled();
  await page.getByRole("region",{name:"Field review"}).focus();
  await page.keyboard.press("a");
  await expect(page.getByText("Review complete (no ERP posting performed)",{exact:false})).toBeVisible();
  await page.getByRole("button",{name:/Vendor/}).click();
  await expect(page.getByRole("button",{name:"Reject R"})).toBeEnabled();
  await page.getByRole("region",{name:"Field review"}).focus();
  await page.keyboard.press("r");
  await expect(page.getByText("Blocked: rejected or escalated field",{exact:false})).toBeVisible();
  await page.getByRole("button",{name:/Vendor/}).click();
  await expect(page.getByRole("button",{name:"Approve A"})).toBeEnabled();
  await page.getByLabel("Resolution reason (admin required)").fill("Verified source crop");
  await page.getByRole("button",{name:"Approve A"}).click();
  await expect(page.getByText("Review complete (no ERP posting performed)",{exact:false})).toBeVisible();
  const res=await request.get("/api/queues/ui",{headers:headers(admin())});
  const {queue}=await res.json();
  expect(queue.fields.find(f=>f.field_id==="low").current_value).toBe("1054.00");
  expect(queue.reviewer_audit_trail.map(x=>x.reviewer_actor_id)).toEqual(["alice","alice","alice","alice"]);
  expect(queue.qa_speed_sla_met).toBe(false);
  await page.reload();
  await expect(page.getByLabel("Bearer token")).toBeVisible();
  expect(await page.evaluate(()=>[localStorage.length,sessionStorage.length])).toEqual([0,0]);
});

test("tenant-specific crop, non-spoofed actor and read-only denial",async({request,page})=>{
  let res=await request.get("/api/queues/ui");expect(res.status()).toBe(401);
  res=await request.get("/api/queues/ui",{headers:{...headers(admin()),"x-tenant-id":"tenant-b"}});expect(res.status()).toBe(403);
  const a=await request.get("/api/queues/ui/crop/low",{headers:headers(admin())}),b=await request.get("/api/queues/ui/crop/low",{headers:headers(other())});
  expect(a.ok()).toBe(true);expect(b.ok()).toBe(true);expect((await a.body()).equals(await b.body())).toBe(false);
  expect(a.headers()["cache-control"]).toBe("no-store");
  const t=await request.get("/api/queues/ui",{headers:headers(other())});
  expect((await t.json()).queue.fields.find(f=>f.field_id==="low").current_value).toBe("9999.00");
  const read=await request.patch("/api/queues/ui",{headers:headers(reader()),data:{expected_version:1,field_id:"low",action:"approve"}});expect(read.status()).toBe(403);
  const forged=await request.patch("/api/queues/ui",{headers:headers(admin()),data:{expected_version:1,field_id:"low",action:"approve",reviewer_actor_id:"forged"}});expect(forged.status()).toBe(422);
  await open(page,"ui",reader());
  await expect(page.getByText("Read-only access")).toBeVisible();
  await expect(page.getByRole("button",{name:"Approve A"})).toBeDisabled();
});

test("stale decision is not retried silently; refresh recovers",async({page,request})=>{
  await open(page,"race",admin());
  await expect(page.getByRole("button",{name:"Approve A"})).toBeEnabled();
  const res=await request.patch("/api/queues/race",{headers:headers(admin()),data:{expected_version:1,field_id:"mid",action:"approve"}});
  expect(res.ok()).toBe(true);
  await page.getByRole("button",{name:"Approve A"}).click();
  await expect(page.getByRole("alert")).toContainText("Someone changed this queue");
  await expect(page.getByRole("button",{name:"Approve A"})).toBeDisabled();
  await page.getByRole("button",{name:"Refresh queue"}).click();
  await expect(page.getByRole("button",{name:"Approve A"})).toBeEnabled();
  await page.getByRole("button",{name:"Approve A"}).click();
  await expect(page.getByText("Review complete (no ERP posting performed)",{exact:false})).toBeVisible();
});
