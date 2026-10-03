import { chromium } from "playwright";
import fs from "node:fs/promises";
import path from "node:path";

const baseUrl=process.env.CAPTURE_BASE_URL||"http://127.0.0.1:8844";
const username=process.env.CAPTURE_USERNAME||"capture";
const password=process.env.CAPTURE_PASSWORD||"";
if(!password) throw new Error("CAPTURE_PASSWORD is required");
const outputDir=path.resolve("docs/evidence/runtime");
await fs.mkdir(outputDir,{recursive:true});

const browser=await chromium.launch({headless:true});
const context=await browser.newContext({viewport:{width:1600,height:1000},colorScheme:"dark",reducedMotion:"reduce"});
const page=await context.newPage();
const artifacts=[];
async function shot(file,label){
  await page.waitForTimeout(700);
  await page.screenshot({path:path.join(outputDir,file),fullPage:true});
  artifacts.push({file,label,route:new URL(page.url()).pathname||"/",viewport:"1600x1000"});
}

await page.goto(baseUrl,{waitUntil:"networkidle",timeout:90000});
await page.locator("#setup-display").fill("Synthetic Evidence Operator");
await page.locator("#setup-username").fill(username);
await page.locator("#setup-password").fill(password);
await page.locator("#setup-form button[type=submit]").click();
await page.waitForTimeout(1500);
await shot("operational-control-command-nexus.png","Command Nexus");

const projects=page.locator('.nav[data-view="projects"]').first();
if(await projects.count()){
  await projects.click();
  await page.waitForTimeout(700);
  await shot("operational-control-project-matrix.png","Project Matrix");
}

await fs.writeFile(path.join(outputDir,"manifest.json"),JSON.stringify({
  schemaVersion:1,
  product:"DPN Operational Control",
  repository:"DPN-Operational-Control",
  generatedAt:new Date().toISOString(),
  sourceCommit:process.env.GITHUB_SHA||"local",
  evidenceType:"actual-rendered-ui",
  dataBoundary:"Captured from an isolated local runtime using a synthetic bootstrap identity. Runner-local telemetry may be visible; no production systems or private infrastructure are asserted.",
  artifacts
},null,2)+"\n");
await browser.close();
