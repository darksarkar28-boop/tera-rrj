import {defineConfig} from "@playwright/test";
import {randomBytes} from "node:crypto";
process.env.RRJ_TEST_SECRET ||= randomBytes(32).toString("hex");
export default defineConfig({
  testDir:"./tests",workers:1,timeout:30000,fullyParallel:false,
  use:{baseURL:"http://127.0.0.1:18758",browserName:"chromium",headless:true,launchOptions:process.env.RRJ_CHROMIUM?{executablePath:process.env.RRJ_CHROMIUM}:{}},
  webServer:{command:"node tests/fixture-server.mjs",url:"http://127.0.0.1:18758/",reuseExistingServer:false,timeout:30000,env:{RRJ_TEST_SECRET:process.env.RRJ_TEST_SECRET}}
});
