import React,{useEffect,useState} from "react";
import {createRoot} from "react-dom/client";
import "./style.css";

const API=import.meta.env.VITE_API_URL||"http://localhost:5000";

function App(){
 const [dash,setDash]=useState(null),[name,setName]=useState("Lab Assessment"),[target,setTarget]=useState(""),[msg,setMsg]=useState("");
 const load=()=>fetch(API+"/api/dashboard").then(r=>r.json()).then(setDash).catch(e=>setMsg(e.message));
 useEffect(load,[]);
 async function scan(e){
  e.preventDefault(); setMsg("Queueing assessment...");
  const r=await fetch(API+"/api/assessments",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({name,target})});
  const j=await r.json(); setMsg(j.error||`Assessment #${j.assessment_id} queued`);
  setTimeout(load,1000);
 }
 return <div className="app">
  <header><div><h1>VulnSight</h1><span>Automated Vulnerability Assessment Platform · V0.4</span></div><span className="status">● Evidence-grounded</span></header>
  <main>
   <section className="hero"><h2>Security Assessment Command Center</h2><p>Discover assets, correlate vulnerability intelligence, prioritize risk, generate remediation and export professional reports.</p></section>
   <form className="scan" onSubmit={scan}><input value={name} onChange={e=>setName(e.target.value)} placeholder="Assessment name"/><input value={target} onChange={e=>setTarget(e.target.value)} placeholder="Authorized target, e.g. 192.168.56.0/24"/><button>Start Scan</button></form>
   {msg&&<div className="message">{msg}</div>}
   {dash&&<><div className="cards">
    {Object.entries(dash.stats).map(([k,v])=><div className="card" key={k}><span>{k}</span><strong>{v}</strong></div>)}
   </div>
   <section className="panel"><h2>Top Priority Findings</h2><table><thead><tr><th>Severity</th><th>Finding</th><th>CVE</th><th>Asset</th><th>CVSS</th><th>EPSS</th><th>KEV</th><th>Priority</th></tr></thead><tbody>
   {dash.top.map(f=><tr key={f.id}><td><b className={"sev "+(f.severity||"").toLowerCase()}>{f.severity}</b></td><td>{f.title}</td><td>{f.cve||"—"}</td><td>{f.ip||"—"}:{f.port||""}</td><td>{f.cvss??"—"}</td><td>{f.epss?Math.round(f.epss*100)+"%":"—"}</td><td>{f.kev?"YES":"—"}</td><td>{f.priority??"—"}</td></tr>)}
   </tbody></table></section>
   <section className="panel"><h2>Recent Assessments</h2><table><thead><tr><th>ID</th><th>Name</th><th>Target</th><th>Status</th><th>Report</th></tr></thead><tbody>
   {dash.recent.map(a=><tr key={a.id}><td>#{a.id}</td><td>{a.name}</td><td>{a.target}</td><td>{a.status}</td><td><a href={`${API}/api/assessments/${a.id}/report`}>PDF</a></td></tr>)}
   </tbody></table></section></>}
  </main>
 </div>
}
createRoot(document.getElementById("root")).render(<App/>);
