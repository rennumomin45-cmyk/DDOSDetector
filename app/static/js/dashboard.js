(function(){"use strict";
function $(s){return document.querySelector(s)}function $$(s){return Array.prototype.slice.call(document.querySelectorAll(s))}
function lsGet(k){try{return localStorage.getItem(k)||""}catch(e){return""}}
function lsSet(k,v){try{localStorage.setItem(k,v)}catch(e){}}
function lsDel(k){try{localStorage.removeItem(k)}catch(e){}}
var token=lsGet("tp_token"),role=lsGet("tp_role"),username=lsGet("tp_user");
var state={windows:[],detections:[],alerts:[],status:null,wsFail:0,pollTimer:null,pollCount:0,healthTimer:null,charts:{},lastAlertId:0,pendingMsgs:[],rafScheduled:false};
function el(id){return document.getElementById(id)}
function on(node,ev,fn){if(node)node.addEventListener(ev,fn)}
var theme=localStorage.getItem("tp_theme");if(theme)document.documentElement.setAttribute("data-theme",theme);
function toast(msg){var t=document.createElement("div");t.className="toast";t.textContent=msg;$("#toasts").appendChild(t);setTimeout(function(){t.remove()},4500)}
function beep(){if(!$("#soundToggle").checked)return;try{var C=window.AudioContext||window.webkitAudioContext;if(!C)return;var ctx=new C(),o=ctx.createOscillator(),g=ctx.createGain();o.frequency.value=880;g.gain.value=.08;o.connect(g);g.connect(ctx.destination);o.start();o.stop(ctx.currentTime+.18)}catch(e){}}
function api(path,opts){opts=opts||{};opts.headers=Object.assign({"Content-Type":"application/json"},opts.headers||{});if(token)opts.headers.Authorization="Bearer "+token;
return fetch(path,opts).then(function(r){if(r.status===401){logout();throw new Error("Session expired")}if(!r.ok)return r.text().then(function(t){throw new Error(t||("HTTP "+r.status))});var ct=r.headers.get("content-type")||"";return ct.indexOf("json")>=0?r.json():r.text()})}
function fmt(n,d){return (n===null||n===undefined||isNaN(n))?"—":Number(n).toFixed(d===undefined?0:d)}
function pct(v){return (typeof v==="number")?(v<=1?(v*100).toFixed(2):v.toFixed(2))+"%":"—"}
function esc(s){return String(s===null||s===undefined?"":s).replace(/[&<>"']/g,function(c){return{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]})}
function timeStr(ts){try{return new Date(ts).toLocaleTimeString()}catch(e){return ts||"—"}}
/* Auth */
function setLoginError(msg){var n=el("loginErr");if(n)n.textContent=msg||""}
function setLoginBusy(busy){var btn=el("loginBtn");if(btn){btn.disabled=busy;var sp=btn.querySelector(".spinner");if(sp)sp.hidden=!busy;var lb=btn.querySelector(".btn-label");if(lb)lb.textContent=busy?"Signing in…":"Sign in"}
var demo=el("demoLoginBtn");if(demo)demo.disabled=busy}
function loginErrorMessage(status,detail){
if(status===401)return "Wrong username or password.";
if(status===429)return detail||"Too many attempts — wait a minute and try again.";
return detail||("Sign-in failed (HTTP "+status+").")}
function doLogin(user,pass){setLoginError("");setLoginBusy(true);
return fetch("/api/auth/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({username:user,password:pass})})
.then(function(r){return r.json().catch(function(){return{}}).then(function(d){if(!r.ok)throw new Error(loginErrorMessage(r.status,d&&d.detail));return d})})
.then(function(d){token=d.access_token;role=d.role;username=d.username;lsSet("tp_token",token);lsSet("tp_role",role);lsSet("tp_user",username);setLoginBusy(false);curtainEnter(function(){enterApp(d.must_change_password)})})
.catch(function(e){setLoginBusy(false);setLoginError(e instanceof TypeError?"Server not reachable — check the backend is running (run.bat) and try again.":e.message)})}
function curtainEnter(cb){var c=el("curtain");var reduced=false;try{reduced=window.matchMedia("(prefers-reduced-motion: reduce)").matches}catch(e){}
if(!c||reduced){cb();return}
c.classList.remove("wipe-out");c.classList.add("wipe-in");
setTimeout(function(){cb();c.classList.remove("wipe-in");c.classList.add("wipe-out");setTimeout(function(){c.classList.remove("wipe-out")},360)},330)}
on(el("loginForm"),"submit",function(e){e.preventDefault();var u=el("liUser"),p=el("liPass");doLogin(u?u.value.trim():"",p?p.value:"")});
on(el("demoLoginBtn"),"click",function(){doLogin("admin","Admin@123")});
function checkHealth(){fetch("/api/health").then(function(r){if(!r.ok)throw new Error("bad");return r.json()}).then(function(d){
var dot=el("healthDot"),txt=el("healthText");if(dot)dot.className="health-dot ok";if(txt)txt.textContent="Backend online";
var demo=el("demoLoginBtn");if(demo)demo.hidden=!d.demo_mode}).catch(function(){
var dot=el("healthDot"),txt=el("healthText");if(dot)dot.className="health-dot bad";if(txt)txt.textContent="Backend offline";
var demo=el("demoLoginBtn");if(demo)demo.hidden=true})}
function startHealthPoll(){checkHealth();if(state.healthTimer)return;state.healthTimer=setInterval(function(){var lv=el("loginView");if(lv&&!lv.hidden)checkHealth()},5000)}
function stopHealthPoll(){if(state.healthTimer){clearInterval(state.healthTimer);state.healthTimer=null}}
function logout(){token="";role="";username="";lsDel("tp_token");lsDel("tp_role");lsDel("tp_user");if(state.ws)try{state.ws.close()}catch(e){}stopPolling();setLoginBusy(false);var av=el("appView"),lv=el("loginView");if(av)av.hidden=true;if(lv)lv.hidden=false;startHealthPoll()}
on(el("logoutBtn"),"click",logout);
function enterApp(mustChange){stopHealthPoll();$("#loginView").hidden=true;$("#appView").hidden=false;$("#whoUser").textContent=username;$("#whoRole").textContent=role;$("#pwNotice").hidden=!mustChange;applyRole();initCharts();loadAll();connectWS()}
function applyRole(){var admin=role==="admin";$$(".scen,#retrainBtn,#saveSettings,#replayBtn,#demoBtn,#demoStop").forEach(function(b){b.disabled=!admin});$("#userForm").querySelectorAll("input,select,button").forEach(function(b){b.disabled=!admin});
if(!admin){$("#labNote").textContent="Viewer role: scenario controls, settings, retraining and user management are disabled. Ask an admin to run lab scenarios.";$("#retrainMsg").textContent="Viewer role: retraining disabled."}}
function changePw(cur,nw){return api("/api/auth/change-password",{method:"POST",body:JSON.stringify({current_password:cur,new_password:nw})}).then(function(){toast("Password changed");$("#pwNotice").hidden=true})}
on(el("pwForm"),"submit",function(e){e.preventDefault();changePw($("#pwCur").value,$("#pwNew").value).catch(function(x){toast(x.message)})});
on(el("pwForm2"),"submit",function(e){e.preventDefault();changePw($("#pwCur2").value,$("#pwNew2").value).catch(function(x){toast(x.message)})});
/* Nav */
var titles={overview:"Overview",live:"Live Traffic Monitor",detection:"DDoS Detection",alerts:"Attack Alerts",analysis:"Traffic Analysis",history:"Attack History",model:"ML Model Evaluation",lab:"Lab Controller",settings:"Settings & Users"};
$("#sideNav").addEventListener("click",function(e){var b=e.target.closest("button[data-page]");if(!b)return;$$("#sideNav button").forEach(function(x){x.classList.toggle("active",x===b)});$$(".page").forEach(function(p){p.hidden=p.id!=="page-"+b.dataset.page});$("#pageTitle").textContent=titles[b.dataset.page]||b.textContent;if(b.dataset.page==="model")loadMetrics();if(b.dataset.page==="lab")loadInterfaces();if(b.dataset.page==="settings")loadUsers();if(b.dataset.page==="alerts"||b.dataset.page==="history")loadAlerts()});
$("#gotoLab").addEventListener("click",function(){document.querySelector('[data-page="lab"]').click()});
$("#themeBtn").addEventListener("click",function(){var cur=document.documentElement.getAttribute("data-theme")==="light"?"dark":"light";document.documentElement.setAttribute("data-theme",cur);localStorage.setItem("tp_theme",cur)});
/* Charts */
function initCharts(){if(typeof Chart==="undefined"){$$(".chart-fallback").forEach(function(x){x.hidden=false});return}
try{state.charts.ov=new Chart($("#ovChart"),{type:"line",data:{labels:[],datasets:[{label:"pps",data:[],borderColor:"#22d3ee",yAxisID:"y",pointRadius:0,tension:.3},{label:"Bps",data:[],borderColor:"#f59e0b",yAxisID:"y1",pointRadius:0,tension:.3}]},options:{animation:false,scales:{y:{type:"linear",position:"left"},y1:{type:"linear",position:"right",grid:{drawOnChartArea:false}}}}});
state.charts.proto=new Chart($("#protoChart"),{type:"doughnut",data:{labels:["TCP","UDP","ICMP","HTTP"],datasets:[{data:[1,0,0,0],backgroundColor:["#22d3ee","#f59e0b","#f87171","#a78bfa"]}]},options:{animation:false}});
state.charts.ana=new Chart($("#anaChart"),{type:"line",data:{labels:[],datasets:["tcp_share","udp_share","icmp_share","http_share"].map(function(k,i){return{label:k.replace("_share","").toUpperCase(),data:[],borderColor:["#22d3ee","#f59e0b","#f87171","#a78bfa"][i],pointRadius:0,tension:.3}})},options:{animation:false}})}catch(e){}}
function pushChart(w){var c=state.charts.ov;if(c){c.data.labels.push(timeStr(w.ts));c.data.datasets[0].data.push(w.packets_per_sec);c.data.datasets[1].data.push(w.bytes_per_sec);while(c.data.labels.length>60){c.data.labels.shift();c.data.datasets.forEach(function(d){d.data.shift()})}c.update("none")}
var p=state.charts.proto;if(p){p.data.datasets[0].data=[w.tcp_share,w.udp_share,w.icmp_share,w.http_share];p.update("none")}
var a=state.charts.ana;if(a){a.data.labels.push(timeStr(w.ts));["tcp_share","udp_share","icmp_share","http_share"].forEach(function(k,i){a.data.datasets[i].data.push(w[k])});while(a.data.labels.length>60){a.data.labels.shift();a.data.datasets.forEach(function(d){d.data.shift()})}a.update("none")}}
/* Rendering */
function renderStatus(s){if(!s)return;state.status=s;$("#modeBadge").textContent="mode: "+s.mode;$("#scenarioBadge").textContent="scenario: "+s.scenario;
$("#kTotal").textContent=fmt(s.total_packets);$("#kAttacks").textContent=fmt(s.detected_attacks);$("#kDelay").textContent=(s.avg_detection_delay_s===null||s.avg_detection_delay_s===undefined)?"—":fmt(s.avg_detection_delay_s,2)+" s";
var bad=s.current_state&&s.current_state!=="Normal"&&s.current_state!=="NORMAL";var b=$("#statusBanner");b.className="banner "+(bad?"bad":"ok");b.textContent=bad?("UNDER ATTACK — "+s.current_state):"NORMAL — traffic within expected behaviour";
var ln=$("#liveNotice");if(s.live_notice){ln.hidden=false;ln.textContent=s.live_notice}else ln.hidden=true;
$("#demoState").textContent=s.demo_running?"Demo running…":"";$("#winRange").value=s.window_seconds;$("#winVal").textContent=s.window_seconds;$("#nRange").value=s.consecutive_n;$("#nVal").textContent=s.consecutive_n;$("#modeSel").value=s.mode}
function renderWindow(w){$("#kPps").textContent=fmt(w.packets_per_sec);$("#kBps").textContent=fmt(w.bytes_per_sec);pushChart(w);
var tb=$("#winBody");var tr=document.createElement("tr");tr.tabIndex=0;tr.innerHTML="<td>"+esc(timeStr(w.ts))+"</td><td>"+fmt(w.packets_per_sec)+"</td><td>"+fmt(w.bytes_per_sec)+"</td><td>"+fmt(w.avg_packet_size)+"</td><td>"+fmt(w.syn_ratio,2)+"</td><td>"+fmt(w.unique_src_ips)+"</td><td>"+fmt(w.unique_dst_ports)+"</td><td>"+esc(w.source)+"</td>";
tr.addEventListener("click",function(){showFeatures(w)});tr.addEventListener("keydown",function(e){if(e.key==="Enter")showFeatures(w)});
tb.insertBefore(tr,tb.firstChild);while(tb.children.length>30)tb.removeChild(tb.lastChild);
showSummary(w);renderTops(w)}
function featureHTML(w){var rows=[["Packets/sec",fmt(w.packets_per_sec,1)],["Bytes/sec",fmt(w.bytes_per_sec,1)],["Avg packet size",fmt(w.avg_packet_size,1)],["SYN ratio",fmt(w.syn_ratio,3)],["TCP share",pct(w.tcp_share)],["UDP share",pct(w.udp_share)],["ICMP share",pct(w.icmp_share)],["HTTP share",pct(w.http_share)],["Unique src IPs",fmt(w.unique_src_ips)],["Unique dst ports",fmt(w.unique_dst_ports)]];
return rows.map(function(r){return "<div><strong>"+r[0]+"</strong><br>"+r[1]+"</div>"}).join("")}
function showFeatures(w){$("#featureView").innerHTML=featureHTML(w)}function showSummary(w){$("#summaryView").innerHTML=featureHTML(w)}
function renderTops(w){$("#topPorts").innerHTML=(w.top_dst_ports||[]).map(function(p){return "<li>Port "+esc(p.port)+" — "+fmt(p.packets)+" packets</li>"}).join("")||"<li class='muted'>No port data yet</li>";
$("#topTalkers").innerHTML=(w.top_src_ips||[]).map(function(p){return "<li>"+esc(p.ip)+" — "+fmt(p.packets)+" packets</li>"}).join("")||"<li class='muted'>No source data yet</li>"}
function renderDetection(d){if(!d)return;state.detections.push(d);if(state.detections.length>30)state.detections.shift();
var confirmed=/confirm/i.test(String(d.state||""))||(state.status&&(d.streak||0)>=state.status.consecutive_n);
$$(".tile").forEach(function(t){var hot=d.predicted_class===t.dataset.attack&&confirmed,warm=d.predicted_class===t.dataset.attack;t.className="tile"+(hot?" hot":warm?" warm":"");t.querySelector(".tile-state").textContent=hot?"CONFIRMED ATTACK":warm?"suspected — confirming…":"clear"});
var last=state.detections.slice(-4);$("#timeline").innerHTML=last.map(function(x,i){var lbl=i===last.length-1?"T":"T-"+(last.length-1-i);var atk=x.predicted_class&&x.predicted_class!=="Normal"&&x.predicted_class!=="Legitimate Spike";return '<div class="tl '+(atk?"atk":"ok")+'"><strong>'+lbl+'</strong><br>'+esc(x.predicted_class)+'<br>'+pct(x.confidence)+'</div>'}).join("");
var conf=(d.confidence||0);$("#confBar").style.width=(conf<=1?conf*100:conf)+"%";$("#confText").textContent=d.predicted_class+" · confidence "+pct(conf)+" · streak "+(d.streak||0)+" · state "+(d.state||"—");
$("#featBars").innerHTML=(d.top_features||[]).map(function(f){var v=f.contribution||0;var w=v<=1?v*100:v;return '<div class="bar-row"><span>'+esc(f.feature)+'</span><span class="bar"><i style="width:'+Math.min(100,w)+'%"></i></span><span>'+fmt(w,1)+'%</span></div>'}).join("")||"<p class='muted'>No feature contributions yet.</p>"}
function renderAlert(a){if(!a)return;if(a.id&&a.id>state.lastAlertId){state.lastAlertId=a.id;if(a.severity==="HIGH")beep();toast(a.severity+" alert: "+a.attack_type)}
$("#mitTitle").textContent=a.attack_type+" · "+a.severity+" · confidence "+pct(a.confidence);$("#mitList").innerHTML=(a.precautions||[]).map(function(p){return "<li>"+esc(p)+"</li>"}).join("");
var li=document.createElement("li");li.innerHTML="<span class='sev-"+esc(a.severity)+"'>"+esc(a.severity)+"</span> "+esc(a.attack_type)+" — "+esc(timeStr(a.ts));var ul=$("#recentAlerts");ul.insertBefore(li,ul.firstChild);while(ul.children.length>8)ul.removeChild(ul.lastChild)}
function alertRow(a,hist){var ips=(a.top_src_ips||[]).map(function(x){return typeof x==="string"?x:(x.ip||"")}).join(", ");
return "<tr data-id='"+a.id+"'><td>"+esc(timeStr(a.ts))+"</td><td>"+esc(a.attack_type)+"</td><td class='sev-"+esc(a.severity)+"'>"+esc(a.severity)+"</td><td>"+esc(a.status)+"</td>"+(hist?"":"<td>"+pct(a.confidence)+"</td><td>"+fmt(a.pps)+"</td><td>"+fmt(a.detection_delay_s,2)+"s</td>")+(hist?"<td>"+pct(a.confidence)+"</td><td>"+fmt(a.pps)+"</td><td>"+esc(ips)+"</td>":"<td><button class='btn small' data-act='view'>Details</button> <button class='btn small ghost' data-act='ack'>Ack</button> <button class='btn small ghost' data-act='resolve'>Resolve</button></td>")+"</tr>"}
function loadAlerts(){var q="/api/alerts?limit=100&status="+encodeURIComponent($("#fStatus").value)+"&severity="+encodeURIComponent($("#fSev").value)+"&q="+encodeURIComponent($("#fQ").value);
api(q).then(function(list){state.alerts=list;var shown=list.slice(0,50);$("#alertBody").innerHTML=shown.map(function(a){return alertRow(a,false)}).join("")||"<tr><td colspan='8' class='muted'>No alerts match.</td></tr>";$("#histBody").innerHTML=shown.map(function(a){return alertRow(a,true)}).join("")||"<tr><td colspan='7' class='muted'>No history yet.</td></tr>"}).catch(function(e){toast(e.message)})}
$("#fApply").addEventListener("click",loadAlerts);
$("#alertBody").addEventListener("click",function(e){var btn=e.target.closest("button[data-act]");if(!btn)return;var tr=btn.closest("tr"),id=tr.dataset.id;var a=state.alerts.filter(function(x){return String(x.id)===String(id)})[0];
if(btn.dataset.act==="view"&&a){$("#drawer").hidden=false;$("#drawerBody").innerHTML="<h2>"+esc(a.attack_type)+"</h2><p>Severity: <span class='sev-"+esc(a.severity)+"'>"+esc(a.severity)+"</span> · Status: "+esc(a.status)+"</p><p>Confidence: "+pct(a.confidence)+" · pps: "+fmt(a.pps)+" · Detection delay: "+fmt(a.detection_delay_s,2)+"s</p><p>Top sources: "+esc((a.top_src_ips||[]).map(function(x){return typeof x==="string"?x:x.ip}).join(", "))+"</p><h3>Recommended precautions</h3><ul>"+(a.precautions||[]).map(function(p){return "<li>"+esc(p)+"</li>"}).join("")+"</ul>";return}
api("/api/alerts/"+id+"/"+btn.dataset.act,{method:"POST"}).then(function(){toast("Alert updated");loadAlerts()}).catch(function(x){toast(x.message)})});
$("#drawerClose").addEventListener("click",function(){$("#drawer").hidden=true});
/* Model */
function loadMetrics(){api("/api/model/metrics").then(function(d){if(!d.available){$("#modelMeta").textContent="No trained model metrics yet — run training (Retrain) to generate real metrics.";$("#modelBody").innerHTML="";return}
$("#selBadge").textContent="selected: "+(d.selected_model||"").replace(/_/g," ");
$("#modelMeta").textContent="Criterion: "+(d.selection_criterion||"")+" · Trained: "+(d.trained_at||"—")+" · Dataset: "+((d.dataset||{}).source||"")+" ("+((d.dataset||{}).rows||0)+" rows)";
$("#modelBody").innerHTML=["random_forest","decision_tree","logistic_regression"].map(function(k){var m=(d.models||{})[k]||{};return "<tr><td>"+k.replace(/_/g," ")+(k===d.selected_model?" ★":"")+"</td><td>"+pct(m.accuracy)+"</td><td>"+pct(m.precision)+"</td><td>"+pct(m.recall)+"</td><td>"+pct(m.f1)+"</td><td>"+pct(m.false_positive_rate)+"</td><td>"+fmt(m.latency_ms,3)+"</td></tr>"}).join("");
$("#modelLimit").textContent=d.limitations||"";
var labels=d.labels||[],cm=d.confusion_matrix||[];var max=1;cm.forEach(function(r){r.forEach(function(v){if(v>max)max=v})});
$("#cmWrap").innerHTML="<table class='cm'><thead><tr><th></th>"+labels.map(function(l){return "<th>"+esc(l)+"</th>"}).join("")+"</tr></thead><tbody>"+cm.map(function(r,i){return "<tr><th>"+esc(labels[i]||i)+"</th>"+r.map(function(v,j){return "<td class='"+(i===j?"diag":"")+"' style='background:rgba(245,158,11,"+(v/max*.55)+")'>"+v+"</td>"}).join("")+"</tr>"}).join("")+"</tbody></table>";
$("#impBars").innerHTML=(d.feature_importances||[]).map(function(f){return '<div class="bar-row"><span>'+esc(f.feature)+'</span><span class="bar"><i style="width:'+Math.min(100,(f.importance||0)*100)+'%"></i></span><span>'+pct(f.importance)+'</span></div>'}).join("")}).catch(function(e){$("#modelMeta").textContent="Metrics unavailable: "+e.message})}
$("#retrainBtn").addEventListener("click",function(){api("/api/model/retrain",{method:"POST"}).then(function(){toast("Retraining started");pollRetrain()}).catch(function(e){toast(e.message)})});
function pollRetrain(){var iv=setInterval(function(){api("/api/model/retrain/status").then(function(s){$("#retrainMsg").textContent=s.message||"";if(!s.running){clearInterval(iv);loadMetrics()}}).catch(function(){clearInterval(iv)})},2000)}
/* Lab + settings */
$$(".scen").forEach(function(b){b.addEventListener("click",function(){api("/api/scenario/"+b.dataset.s,{method:"POST"}).then(function(){toast("Scenario: "+b.dataset.s);refreshStatus()}).catch(function(e){toast(e.message)})})});
$("#demoBtn").addEventListener("click",function(){api("/api/demo/start",{method:"POST"}).then(function(){toast("Demo Mode started — watch Overview");document.querySelector('[data-page="overview"]').click()}).catch(function(e){toast(e.message)})});
$("#demoStop").addEventListener("click",function(){api("/api/demo/stop",{method:"POST"}).then(function(){toast("Demo stopped")}).catch(function(e){toast(e.message)})});
$("#winRange").addEventListener("input",function(){$("#winVal").textContent=this.value});$("#nRange").addEventListener("input",function(){$("#nVal").textContent=this.value});
$("#saveSettings").addEventListener("click",function(){var body={window_seconds:+$("#winRange").value,consecutive_n:+$("#nRange").value,mode:$("#modeSel").value,interface:$("#ifaceSel").value||null,replay_speed:+$("#replaySpeed").value};
api("/api/settings",{method:"PUT",body:JSON.stringify(body)}).then(function(){toast("Settings applied");refreshStatus()}).catch(function(e){toast(e.message)})});
function loadInterfaces(){api("/api/interfaces").then(function(d){$("#ifaceSel").innerHTML=(d.interfaces||[]).map(function(i){return "<option>"+esc(i)+"</option>"}).join("");$("#ifaceNotice").textContent=d.live_available?"Live capture available.":(d.notice||"Live capture unavailable — simulation remains active.")}).catch(function(e){$("#ifaceNotice").textContent=e.message})}
$("#replayBtn").addEventListener("click",function(){var f=$("#replayFile").files[0];if(!f){toast("Choose a CSV/PCAP file first");return}var fd=new FormData();fd.append("file",f);
fetch("/api/replay/upload",{method:"POST",headers:{Authorization:"Bearer "+token},body:fd}).then(function(r){if(!r.ok)throw new Error("Upload failed");toast("Replay started")}).catch(function(e){toast(e.message)})});
function loadUsers(){api("/api/users").then(function(list){$("#userList").innerHTML=list.map(function(u){return "<li>"+esc(u.username)+" — "+esc(u.role)+"</li>"}).join("")}).catch(function(e){toast(e.message)})}
$("#userForm").addEventListener("submit",function(e){e.preventDefault();api("/api/users",{method:"POST",body:JSON.stringify({username:$("#nuName").value.trim(),password:$("#nuPass").value,role:$("#nuRole").value})}).then(function(){toast("User created");loadUsers()}).catch(function(x){toast(x.message)})});
/* Exports via blob (auth header) */
function download(path,name){fetch(path,{headers:{Authorization:"Bearer "+token}}).then(function(r){if(!r.ok)throw new Error("Export failed");return r.blob()}).then(function(b){var a=document.createElement("a");a.href=URL.createObjectURL(b);a.download=name;a.click();setTimeout(function(){URL.revokeObjectURL(a.href)},2000)}).catch(function(e){toast(e.message)})}
$("#expAlerts").addEventListener("click",function(){download("/api/export/alerts.csv","alerts.csv")});
$("#expDet").addEventListener("click",function(){download("/api/export/detections.csv","detections.csv")});
$("#expPdf").addEventListener("click",function(){download("/api/export/report.pdf","threat-pulse-report.pdf")});
/* Live data */
function refreshStatus(){api("/api/status").then(renderStatus).catch(function(){})}
function loadAll(){refreshStatus();api("/api/windows?limit=30").then(function(list){list.slice().reverse().forEach(renderWindow)}).catch(function(){});
api("/api/detections?limit=20").then(function(list){list.slice().reverse().forEach(renderDetection)}).catch(function(){});loadAlerts();loadMetrics()}
function stopPolling(){if(state.pollTimer){clearInterval(state.pollTimer);state.pollTimer=null}}
function startPolling(){if(state.pollTimer)return;$("#wsState").textContent="polling fallback (2s)";state.pollCount=0;
state.pollTimer=setInterval(function(){state.pollCount++;refreshStatus();
api("/api/windows?limit=5").then(function(list){if(list.length)renderWindow(list[0])}).catch(function(){});
if(state.pollCount%3===0)loadAlerts()},2000)}
function flushPending(){state.rafScheduled=false;var msgs=state.pendingMsgs.splice(0,state.pendingMsgs.length);
msgs.forEach(function(m){if(m.status)renderStatus(m.status);if(m.window)renderWindow(m.window);if(m.detection)renderDetection(m.detection);if(m.alert)renderAlert(m.alert)})}
function queueMsg(m){state.pendingMsgs.push(m);if(state.pendingMsgs.length>20)state.pendingMsgs.splice(0,state.pendingMsgs.length-20);
if(!state.rafScheduled){state.rafScheduled=true;requestAnimationFrame(flushPending)}}
function connectWS(){var proto=location.protocol==="https:"?"wss:":"ws:";var ws;try{ws=new WebSocket(proto+"//"+location.host+"/ws/live?token="+encodeURIComponent(token))}catch(e){startPolling();return}
state.ws=ws;var openTimer=setTimeout(function(){if(ws.readyState!==1)startPolling()},4000);
ws.onopen=function(){clearTimeout(openTimer);state.wsFail=0;stopPolling();$("#wsState").textContent="live (WebSocket)"};
ws.onmessage=function(ev){try{queueMsg(JSON.parse(ev.data))}catch(e){}};
ws.onerror=function(){$("#wsState").textContent="reconnecting…"};
ws.onclose=function(){clearTimeout(openTimer);if(!token)return;state.wsFail++;startPolling();setTimeout(function(){if(token)connectWS()},Math.min(8000,1000*state.wsFail))}}
/* Restore session */
startHealthPoll();
if(token){api("/api/auth/me").then(function(me){username=me.username;role=me.role;lsSet("tp_user",username);lsSet("tp_role",role);enterApp(me.must_change_password)}).catch(function(){logout()})}
})();
