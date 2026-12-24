import {mkdtempSync,writeFileSync,mkdirSync,rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join,resolve} from "node:path";
import {createHash} from "node:crypto";
import {deflateSync} from "node:zlib";
import {spawn} from "node:child_process";

const root=mkdtempSync(join(tmpdir(),"rrj-review-fixture-"));
function crc(buf){let n=0xffffffff;for(const v of buf){n^=v;for(let j=0;j<8;j++)n=(n>>>1)^((n&1)?0xedb88320:0);}return (n^0xffffffff)>>>0;}
function chunk(type,data){let head=Buffer.alloc(8);head.writeUInt32BE(data.length);head.write(type,4);let tail=Buffer.alloc(4);tail.writeUInt32BE(crc(Buffer.concat([Buffer.from(type),data])));return Buffer.concat([head,data,tail]);}
function png(color){
  const w=256,h=128,raw=Buffer.alloc((w*3+1)*h);
  for(let y=0;y<h;y++)for(let x=0;x<w;x++){
    const i=y*(w*3+1)+1+x*3;
    const band=x>30&&x<220&&y>12&&y<100&&(x%20<3||y%16<2);
    const c=band?color:[250,250,250];raw[i]=c[0];raw[i+1]=c[1];raw[i+2]=c[2];
  }
  const hdr=Buffer.alloc(13);hdr.writeUInt32BE(w,0);hdr.writeUInt32BE(h,4);hdr[8]=8;hdr[9]=2;
  return Buffer.concat([Buffer.from([137,80,78,71,13,10,26,10]),chunk("IHDR",hdr),chunk("IDAT",deflateSync(raw)),chunk("IEND",Buffer.alloc(0))]);
}
const queues=[];
for(const [tenant,color] of [["tenant-a",[20,45,100]],["tenant-b",[130,30,40]]]){
  const file=tenant+".png", bytes=png(color);
  writeFileSync(join(root,file),bytes);
  for(const id of ["ui","race"]){
    const fields=[
      {field_id:"low",field_name:"Total",page_index:0,bbox_xywh:[.125,.125,.25,.25],crop_ref:"fixture",extracted_value:tenant==="tenant-a"?"1045.00":"9999.00",confidence:.40},
      {field_id:"mid",field_name:"Date",page_index:0,bbox_xywh:[.5,.125,.25,.25],crop_ref:"fixture",extracted_value:"2026-12-18",confidence:.72},
      {field_id:"high",field_name:"Vendor",page_index:0,bbox_xywh:[.125,.5,.25,.25],crop_ref:"fixture",extracted_value:tenant==="tenant-a"?"Synthetic A":"Synthetic B",confidence:.98}
    ];
    queues.push({tenant,request:{id,document_id:tenant+"-invoice",confidence_threshold:.85,fields},pages:[{index:0,file,sha256:createHash("sha256").update(bytes).digest("hex")}]});
  }
}
writeFileSync(join(root,"registry.json"),JSON.stringify({queues}));
writeFileSync(join(root,"auth.json"),JSON.stringify({api_keys:{},sessions:{}}));
mkdirSync(join(root,"data"));
const binary=resolve(process.env.RRJ_REVIEW_BIN||"../target/debug/review-server");
const child=spawn(binary,[join(root,"registry.json"),join(root,"data"),join(root,"auth.json"),resolve("dist/app.js"),"18758"],{stdio:"inherit",env:{...process.env,TERA_RRJ_SIGNING_SECRET:process.env.RRJ_TEST_SECRET}});
let closing=false;
function stop(){if(!closing){closing=true;child.kill("SIGTERM");}}
process.on("SIGTERM",stop);process.on("SIGINT",stop);
child.on("exit",(code)=>{rmSync(root,{recursive:true,force:true});process.exit(code||0);});
child.on("error",e=>{console.error("Fixture startup failed",e.message);rmSync(root,{recursive:true,force:true});process.exit(1);});
