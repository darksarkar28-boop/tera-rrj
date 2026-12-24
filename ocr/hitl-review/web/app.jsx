import React, {useEffect,useRef,useState} from "react";
import {createRoot} from "react-dom/client";

const blocked = f => ["reject","escalate"].includes(f.review_action);
const pending = f => f.requires_review && (!f.review_action || !f.reviewer_verified);
const pathFor = id => "/api/queues/"+encodeURIComponent(id);
const statusText = {review_complete:"Review complete (no ERP posting performed)",blocked_pending_review:"Review pending",blocked_rejected_or_escalated:"Blocked: rejected or escalated field",blocked_degraded:"Blocked: service degraded",blocked_invalid_source:"Blocked: invalid source geometry"};

function App(){
  const token=useRef("");
  const sequence=useRef(0);
  const reviewFocus=useRef(null);
  const editRef=useRef(null);
  const [queueId,setQueueId]=useState("");
  const [session,setSession]=useState(null);
  const [selected,setSelected]=useState("");
  const [crop,setCrop]=useState("");
  const [cropState,setCropState]=useState("idle");
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState("");
  const [message,setMessage]=useState("");
  const [editing,setEditing]=useState(false);
  const [draft,setDraft]=useState("");
  const [note,setNote]=useState("");
  const [stale,setStale]=useState(false);
  const q=session?.queue;
  const field=q?.fields.find(f=>f.field_id===selected);
  async function api(url,options={}){
    const res=await fetch(url,{...options,headers:{Authorization:"Bearer "+token.current,...options.headers},cache:"no-store",credentials:"omit"});
    if(!res.ok){const err=new Error(res.status===409?"Someone changed this queue. Refresh before trying again.":res.status===401?"Sign in again.":res.status===403?"You do not have permission for this action.":res.status===429?"Too many requests. Try again shortly.":"The server refused the request.");err.status=res.status;throw err;}
    return res;
  }
  function apply(data,preferNext=false){
    setSession(data);setStale(false);
    if(preferNext || !data.queue.fields.some(f=>f.field_id===selected)){
      const next=data.queue.fields.find(pending)||data.queue.fields.find(blocked)||data.queue.fields[0];
      setSelected(next?.field_id||"");
    }
    setEditing(false);setNote("");setDraft("");
  }
  async function load(id=queueId){
    const current=++sequence.current;
    setBusy(true);setError("");
    try{
      const result=await (await api(pathFor(id))).json();
      if(current!==sequence.current)return;
      apply(result);setMessage("Queue loaded.");
      setTimeout(()=>reviewFocus.current?.focus(),0);
    }catch(e){
      if(current===sequence.current){setError(e.message);if(e.status===401){setSession(null);token.current="";}}
    }finally{if(current===sequence.current)setBusy(false);}
  }
  function signOut(){
    ++sequence.current;token.current="";setSession(null);setSelected("");setCrop("");setCropState("idle");
    setBusy(false);setEditing(false);setDraft("");setNote("");setError("");setMessage("Signed out.");setStale(false);
  }
  async function login(e){
    e.preventDefault();
    const data=new FormData(e.currentTarget);
    token.current=String(data.get("token")).trim();e.currentTarget.reset();
    setQueueId(String(data.get("queue")).trim());
    await load(String(data.get("queue")).trim());
  }
  useEffect(()=>{
    if(!q||!field){setCrop("");setCropState("idle");return;}
    const controller=new AbortController();let url="";
    setCrop("");setCropState("loading");
    api(pathFor(q.id)+"/crop/"+encodeURIComponent(field.field_id),{signal:controller.signal}).then(r=>{
      if(!r.headers.get("content-type")?.startsWith("image/png"))throw Error("Source crop unavailable.");
      return r.blob();
    }).then(blob=>{
      if(controller.signal.aborted)return;
      url=URL.createObjectURL(blob);setCrop(url);setCropState("decoding");
    }).catch(e=>{if(!controller.signal.aborted){setCropState("failed");setError(e.message);}});
    return()=>{controller.abort();if(url)URL.revokeObjectURL(url);};
  },[q?.id,field?.field_id]);
  const ready=!!field && !!session?.can_edit && !busy && !stale && !!crop && cropState==="ready";
  const resolving=!!field && blocked(field);
  async function decide(action,value){
    if(!ready)return;
    if((action==="approve"||action==="edit")&&resolving&&(!session.can_resolve||!note.trim())){
      setError("An admin must provide a resolution reason for this blocked field.");return;
    }
    if(action==="edit"&&!value?.trim()){setError("Enter a corrected value.");return;}
    const current=++sequence.current;
    setBusy(true);setError("");
    try{
      const data=await (await api(pathFor(q.id),{method:"PATCH",headers:{"Content-Type":"application/json"},body:JSON.stringify({
        expected_version:q.version,field_id:field.field_id,action,corrected_value:action==="edit"?value:null,notes:note.trim()||null
      })})).json();
      if(current!==sequence.current)return;
      setMessage("Saved "+action+" for "+field.field_name+".");
      apply(data,true);
      setTimeout(()=>reviewFocus.current?.focus(),0);
    }catch(e){
      if(current!==sequence.current)return;
      setError(e.message);if(e.status===409)setStale(true);
      if(e.status===401){setSession(null);token.current="";}
    }finally{if(current===sequence.current)setBusy(false);}
  }
  function edit(){
    if(!ready)return;setDraft(field.current_value);setEditing(true);setTimeout(()=>editRef.current?.focus(),0);
  }
  function keyboard(e){
    if(!ready||editing||e.ctrlKey||e.metaKey||e.altKey||e.shiftKey||e.repeat||/INPUT|TEXTAREA|SELECT|BUTTON/.test(e.target.tagName)||e.target.isContentEditable)return;
    const actions={a:()=>decide("approve"),e:edit,r:()=>decide("reject"),s:()=>decide("escalate")};
    if(actions[e.key]){e.preventDefault();actions[e.key]();}
  }
  if(!session)return <main><h1>Field verification</h1><p>Connect to an operator-provisioned review queue. Credentials are used only in this page's memory.</p>
    <form onSubmit={login}><label htmlFor="queue">Queue ID</label><input id="queue" name="queue" required maxLength={128} autoComplete="off"/>
      <label htmlFor="token">Bearer token</label><input type="password" name="token" id="token" required autoComplete="off"/>
      <div className="actions"><button disabled={busy}>Open queue</button></div></form>
    {error&&<p className="error" role="alert">{error}</p>}<p role="status">{message}</p></main>;
  return <main onKeyDown={keyboard}>
    <header><div><h1>Field verification</h1><p className="muted">{q.document_id} · Reviewer {session.actor} · Version {q.version}</p></div><div className="actions"><button className="secondary" disabled={busy} onClick={()=>load()}>Refresh queue</button><button className="secondary" onClick={signOut}>Sign out</button></div></header>
    <p role="status" className="status">{statusText[q.erp_gate_status]||q.erp_gate_status} · {q.pending_low_conf_count} pending · {q.rejected_or_escalated_count} blocked</p>
    <p aria-live="polite">{message}</p>{error&&<p role="alert" className="error">{error}</p>}
    <nav className="queue" aria-label="Review fields">{q.fields.map(f=><button key={f.field_id} className="secondary" disabled={busy} aria-current={selected===f.field_id} onClick={()=>{setSelected(f.field_id);setEditing(false);setNote("");setDraft("");}}>
      {f.field_name} · {blocked(f)?"Blocked":pending(f)?"Pending":f.review_action||"High confidence"} · {Math.round(f.confidence*100)}%</button>)}</nav>
    {field&&<section className="card" tabIndex={-1} ref={reviewFocus} aria-label="Field review">
      <h2>{field.field_name} <small> · Page {field.page_index+1}</small></h2>
      <div className="split"><div><h3>Source crop</h3><div className="crop">{crop?<img src={crop} alt={"Source crop for "+field.field_name} onLoad={()=>setCropState("ready")} onError={()=>{setCropState("failed");setError("Source crop could not be decoded.");}}/>:<span>{cropState==="failed"?"Crop unavailable":"Loading source crop…"}</span>}</div></div>
        <div><h3>Extracted value</h3><p className="value">{field.current_value||"(empty)"}</p><p className="muted">Original: {field.original_value||"(empty)"} · Confidence {Math.round(field.confidence*100)}%</p>
        {editing&&<><label htmlFor="corrected">Corrected value</label><input ref={editRef} id="corrected" value={draft} onChange={e=>setDraft(e.target.value)} maxLength={4096}/></>}
        <label htmlFor="notes">{resolving?"Resolution reason (admin required)":"Review notes (optional)"}</label><textarea id="notes" disabled={!session.can_edit||busy} value={note} onChange={e=>setNote(e.target.value)} maxLength={4096}/>
        {!session.can_edit&&<p>Read-only access</p>}
        <div className="actions">{editing?<><button disabled={!ready||!draft.trim()} onClick={()=>decide("edit",draft)}>Save correction</button><button className="secondary" onClick={()=>setEditing(false)}>Cancel edit</button></>:<>
          <button disabled={!ready||(resolving&&!session.can_resolve)} onClick={()=>decide("approve")}>Approve <kbd>A</kbd></button>
          <button disabled={!ready||(resolving&&!session.can_resolve)} onClick={edit}>Edit <kbd>E</kbd></button>
          <button className="danger" disabled={!ready} onClick={()=>decide("reject")}>Reject <kbd>R</kbd></button>
          <button className="secondary" disabled={!ready} onClick={()=>decide("escalate")}>Escalate <kbd>S</kbd></button></>}</div>
        <p className="muted">Shortcuts work in the review panel, not while typing. A blocked field requires a recorded admin resolution.</p>
      </div></div>
    </section>}
  </main>;
}
createRoot(document.getElementById("root")).render(<App/>);
