const $ = id => document.getElementById(id);
const labels = {auth_failure:'Failed login',auth_success:'Successful login',privileged_action:'Privileged action',api_access:'API access',account_change:'Account change'};
const pages = {incidents:['Incident workspace','Connect the events. Understand the sequence. Decide what matters.'],logs:['Event explorer','Search the evidence across authentication and API activity.'],rules:['Detection rule','Make the logic clear. Tune the threshold. Understand the tradeoffs.'],ingest:['Import logs','Turn scattered JSON events into a consistent, searchable record.'],evaluation:['Detection evaluation','Measure what the rule catches, what it misses, and what it flags by mistake.']};
pages.simulation=['End-to-end simulation','Generate the activity. Follow the logs. Investigate the result.'];
let incidents = [], selected = null, offset = 0, filters = {}, eventTotal = 0;
let evaluationReport = null, savedRule = null;
let simulationCatalog = [], simulationReport = null;
const escape = value => String(value ?? '').replace(/[&<>"']/g, char => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[char]));
const date = value => new Date(value).toISOString().slice(0,19).replace('T',' ');
const preciseDate = value => new Date(value).toISOString().slice(0,23).replace('T',' ');
function message(text, error=false){ $('message').textContent=text; $('message').classList.toggle('error',error); $('message').hidden=false; }
async function api(path, options={}){
  const response = await fetch(path,{...options, headers:{'Content-Type':'application/json',...options.headers}});
  const data = await response.json();
  if(!response.ok){ const detail = data.detail; throw new Error(typeof detail==='string'?detail:JSON.stringify(detail)); }
  return data;
}
async function busy(button, task){
  const text=button.textContent; button.disabled=true; button.textContent='Working…';
  try { await task(); } catch(error) { message(error.message,true); }
  finally { button.disabled=button.id==='previous'?offset===0:button.id==='next'?offset+25>=eventTotal:false; button.textContent=text; }
}
function badge(value){return `<span class="badge ${escape(value)}">${escape(value)}</span>`;}
function navigate(view){
  document.querySelectorAll('.view').forEach(section=>section.hidden=section.id!==`${view}-view`);
  document.querySelectorAll('.nav').forEach(button=>{const active=button.dataset.view===view;button.classList.toggle('active',active); if(active)button.setAttribute('aria-current','page');else button.removeAttribute('aria-current');});
  $('page-title').textContent=pages[view][0];$('page-description').textContent=pages[view][1];
  if(view==='logs') loadEvents().catch(error=>message(error.message,true));
  if(view==='simulation') loadSimulationCatalog().catch(error=>message(error.message,true));
}
document.querySelectorAll('.nav').forEach(button=>button.addEventListener('click',()=>navigate(button.dataset.view)));
async function refresh(){
  const data = await api('/api/incidents'); incidents=data.incidents;
  savedRule=data.rule;
  updateEvaluationStatus();
  $('stat-events').textContent=data.event_count;
  $('stat-open').textContent=incidents.filter(i=>i.status==='open').length;
  $('stat-critical').textContent=incidents.filter(i=>i.severity==='critical').length;
  $('stat-reviewed').textContent=incidents.filter(i=>i.status!=='open').length;
  $('nav-count').textContent=incidents.filter(i=>i.status==='open').length;
  $('rule-enabled').checked=data.rule.enabled;$('threshold').value=data.rule.failure_threshold;$('window').value=data.rule.window_minutes;
  if(!incidents.some(i=>i.id===selected))selected=null;
  renderQueue();
}
function renderQueue(){
  const status=$('status-filter').value, rows=incidents.filter(i=>status==='all'||i.status===status);
  if(!rows.some(i=>i.id===selected))selected=rows[0]?.id??null;
  $('queue-count').textContent=rows.length;
  $('incident-list').innerHTML=rows.length?rows.map(i=>`<button class="incident-item ${i.id===selected?'selected':''}" data-id="${escape(i.id)}" aria-pressed="${i.id===selected}"><div class="incident-top"><strong>${escape(i.user)}</strong>${badge(i.severity)}</div><p>Failures followed by privileged access</p><div class="incident-meta"><span>${escape(i.client)}</span>${badge(i.status)}</div><div class="incident-meta" style="margin-top:12px"><span>${date(i.timestamp)} UTC</span><span>${i.events.length} events</span></div></button>`).join(''):`<div class="empty"><h2>${incidents.length?'No incidents with this status':'No matching incidents yet'}</h2><p>${incidents.length?'Choose another status to see more incidents.':'Load demo events to explore two suspicious sequences and a routine password mistake, or import your own logs.'}</p></div>`;
  document.querySelectorAll('.incident-item').forEach(button=>button.addEventListener('click',()=>{selected=button.dataset.id;renderQueue();}));
  renderDetail();
}
function renderDetail(){
  const i=incidents.find(i=>i.id===selected);
  if(!i){$('incident-detail').innerHTML='<div class="empty"><h2>Your investigation starts here</h2><p>Select a matching incident to see why it fired and review its event timeline.</p></div>';return;}
  $('incident-detail').innerHTML=`<div class="detail-heading"><div>${badge(i.status)}<h2>Suspicious access sequence</h2><div class="sub">${escape(i.user)} · ${escape(i.client)}</div></div><div class="score"><strong>${i.score}<small>/100</small></strong>Priority score</div></div><div class="reason"><strong>Why this fired</strong><br>${escape(i.reason)}</div><h3>Event timeline <span class="count">${i.events.length} events</span></h3><p class="footnote">${date(i.events[0].timestamp).slice(0,10)} · UTC · Rule ${escape(i.rule.id)}</p><ol class="timeline">${i.events.map(e=>`<li><time datetime="${escape(e.timestamp)}" title="${escape(e.timestamp)}">${date(e.timestamp).slice(11)}</time><div><strong>${escape(labels[e.kind]||e.kind)}</strong><small>${escape(e.action)} · ${escape(e.source)}</small></div></li>`).join('')}</ol><form id="review-form" class="review"><h3>Analyst review</h3><label for="analyst-note" class="footnote">Investigation notes</label><textarea id="analyst-note" maxlength="2000" placeholder="What did you find? Add context for your decision.">${escape(i.note)}</textarea><div class="review-controls"><select id="review-status" aria-label="Incident status"><option value="open">Open — needs investigation</option><option value="confirmed">Confirmed — suspicious activity</option><option value="benign">Benign — expected activity</option></select><button class="button primary" type="submit">Save review</button></div><p class="footnote">Reviews are saved locally. Marking benign does not suppress future detections or change the rule.</p></form>`;
  $('review-status').value=i.status;
  $('review-form').addEventListener('submit',event=>{event.preventDefault();busy(event.submitter,async()=>{await api(`/api/incidents/${i.id}`,{method:'PATCH',body:JSON.stringify({status:$('review-status').value,note:$('analyst-note').value})});await refresh();message('Review saved. The detection rule has not changed.');});});
}
async function loadEvents(){
  const result=await api('/api/events?'+new URLSearchParams({...filters,offset,limit:25}));eventTotal=result.total;
  $('event-total').textContent=`${result.total} matching events`;
  $('event-rows').innerHTML=result.events.length?result.events.map(e=>`<tr><td>${date(e.timestamp)}</td><td>${escape(e.user)}</td><td>${escape(e.client)}</td><td>${escape(labels[e.kind]||e.kind)}</td><td>${escape(e.source)}</td><td>${escape(e.action)}</td></tr>`).join(''):'<tr><td colspan="6" class="empty">No events found. Adjust the filters or import logs to get started.</td></tr>';
  $('page-label').textContent=result.total?`${offset+1}–${offset+result.events.length} of ${result.total}`:'0 events';
  $('previous').disabled=offset===0;$('next').disabled=offset+25>=result.total;
}
$('status-filter').addEventListener('change',renderQueue);
$('refresh').addEventListener('click',event=>busy(event.currentTarget,async()=>{await refresh();if(!$('logs-view').hidden)await loadEvents();message('Workspace refreshed from stored events.');}));
$('demo').addEventListener('click',event=>busy(event.currentTarget,async()=>{const result=await api('/api/demo',{method:'POST'});await refresh();if(!$('logs-view').hidden)await loadEvents();message(`Demo dataset: ${result.inserted} events added, ${result.duplicates} duplicates skipped. Includes two suspicious sequences and one routine mistake.`);}));
$('search-form').addEventListener('submit',event=>{event.preventDefault();busy(event.submitter,async()=>{filters={};for(const [key,value] of new FormData(event.target))if(value)filters[key]=['start','end'].includes(key)?new Date(value).toISOString():value;offset=0;await loadEvents();});});
$('clear-search').addEventListener('click',()=>{$('search-form').reset();filters={};offset=0;loadEvents().catch(e=>message(e.message,true));});
$('previous').addEventListener('click',event=>busy(event.currentTarget,async()=>{offset=Math.max(0,offset-25);await loadEvents();}));
$('next').addEventListener('click',event=>busy(event.currentTarget,async()=>{if(offset+25<eventTotal)offset+=25;await loadEvents();}));
$('rule-form').addEventListener('submit',event=>{event.preventDefault();busy(event.submitter,async()=>{await api('/api/rule',{method:'PUT',body:JSON.stringify({enabled:$('rule-enabled').checked,failure_threshold:Number($('threshold').value),window_minutes:Number($('window').value)})});await refresh();message('Rule saved. All stored events were re-evaluated.');});});
$('json-file').addEventListener('change',async event=>{const file=event.target.files[0];if(!file)return;if(file.size>2000000){event.target.value='';message('File exceeds 2 MB. Split it into smaller batches.',true);return;}try{$('json-input').value=await file.text();}catch(error){message('Could not read the file. Try selecting it again.',true);}});
$('import-form').addEventListener('submit',event=>{event.preventDefault();busy(event.submitter,async()=>{let events;try{events=JSON.parse($('json-input').value);}catch(error){throw new Error('The JSON is invalid. Check quotes, brackets, and commas, then try again.');}const result=await api('/api/events',{method:'POST',body:JSON.stringify(events)});await refresh();message(`Import complete: ${result.inserted} events added, ${result.duplicates} duplicates skipped. Detection queue updated.`);});});
const outcomeLabels={true_positive:'Attack detected',false_positive:'False alarm',true_negative:'Benign, no alert',false_negative:'Attack missed'};
const outcomeClasses={true_positive:'confirmed',false_positive:'high',true_negative:'benign',false_negative:'critical'};
function updateEvaluationStatus(){
  if(!evaluationReport)return;
  const report=evaluationReport;
  const stale=savedRule&&['enabled','failure_threshold','window_minutes'].some(key=>savedRule[key]!==report.rule[key]);
  $('evaluation-status').textContent=`Run at ${date(report.evaluated_at)} UTC. ${stale?'Your saved rule has changed. Run evaluation again for current results.':'Results reflect the rule snapshot below; rerun after changing settings elsewhere.'}`;
  $('evaluation-status').classList.toggle('stale',Boolean(stale));
}
function renderEvaluation(){
  const report=evaluationReport;
  const percent=value=>value===null?'N/A':`${(value*100).toFixed(1)}%`;
  $('evaluation-report').hidden=false;
  $('eval-recall').textContent=percent(report.metrics.recall);
  $('eval-precision').textContent=percent(report.metrics.precision);
  $('eval-fpr').textContent=percent(report.metrics.false_positive_rate);
  for(const [id,key] of [['tp','true_positive'],['fp','false_positive'],['tn','true_negative'],['fn','false_negative']])$('eval-'+id).textContent=`${report.counts[key]} ${id.toUpperCase()}`;
  $('eval-settings').textContent=`${report.rule.id} · ${report.rule.enabled?'Enabled':'Disabled'} · Minimum ${report.rule.failure_threshold} failed logins · ${report.rule.window_minutes}-minute window`;
  $('eval-corpus').textContent=`${report.corpus_version} · ${report.scenario_count} scenarios · ${report.event_count} events · Scenario-level metrics`;
  $('eval-hash').textContent=report.corpus_sha256;
  $('export-evaluation').disabled=false;
  updateEvaluationStatus();renderScenarios();
}
function renderScenarios(){
  if(!evaluationReport)return;
  const filter=$('evaluation-filter').value;
  const rows=evaluationReport.scenarios.filter(row=>filter==='all'||(filter==='errors'?['false_positive','false_negative'].includes(row.outcome):row.outcome===filter));
  $('evaluation-scenarios').innerHTML=rows.length?rows.map(row=>`<details class="panel scenario"><summary><span><strong>${escape(row.name)}</strong><span class="scenario-label">Label: ${row.malicious?'malicious':'benign'} · ${row.events.length} events · ${row.incident_count} incidents</span></span><span class="badge ${outcomeClasses[row.outcome]}">${escape(outcomeLabels[row.outcome])}</span></summary><div class="scenario-content"><p>${escape(row.rationale)}</p><div class="table-scroll"><table><thead><tr><th>Time (UTC)</th><th>Client</th><th>Event</th><th>Action</th></tr></thead><tbody>${row.events.map(event=>`<tr><td>${date(event.timestamp)}</td><td>${escape(event.client)}</td><td>${escape(labels[event.kind]||event.kind)}</td><td>${escape(event.action)}</td></tr>`).join('')}</tbody></table></div></div></details>`).join(''):'<div class="panel empty">No scenarios match this outcome.</div>';
}
$('run-evaluation').addEventListener('click',event=>busy(event.currentTarget,async()=>{
  const report=await api('/api/evaluation');
  evaluationReport=report;savedRule=report.rule;renderEvaluation();
  message(`Evaluation complete: ${report.scenario_count} scenarios tested. Live logs and reviews were not changed.`);
}));
$('evaluation-filter').addEventListener('change',renderScenarios);
$('export-evaluation').addEventListener('click',()=>{
  if(!evaluationReport)return;
  const url=URL.createObjectURL(new Blob([JSON.stringify(evaluationReport,null,2)],{type:'application/json'}));
  const link=document.createElement('a');link.href=url;link.download='trace-evaluation-report.json';document.body.appendChild(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);
});
async function loadSimulationCatalog(){
  if(simulationCatalog.length)return;
  const result=await api('/api/simulations');simulationCatalog=result.scenarios;
  $('simulation-scenario').innerHTML=simulationCatalog.map(scenario=>`<option value="${escape(scenario.id)}">${escape(scenario.name)}</option>`).join('');
  $('run-simulation').disabled=false;describeSimulation();
}
function describeSimulation(){
  $('simulation-description').textContent=simulationCatalog.find(scenario=>scenario.id===$('simulation-scenario').value)?.description||'';
}
function renderSimulation(){
  const report=simulationReport;$('simulation-result').hidden=false;
  $('simulation-outcome').textContent=report.status==='completed'?'Run completed':'Run failed';
  $('simulation-name').textContent=report.name;
  $('simulation-summary').textContent=`${report.user} · Client ${report.client} · ${report.stored_events} events stored · ${report.incidents.length} incident(s) under the rule snapshot. ${report.error||''}`;
  $('simulation-rule').textContent=`Rule ${report.rule.id}: ${report.rule.enabled?'enabled':'disabled'}, ${report.rule.failure_threshold} failures, ${report.rule.window_minutes}-minute window. Started ${date(report.started_at)} UTC. Current queue may differ after rule changes.`;
  $('simulation-open-incidents').hidden=!report.incidents.length;
  $('simulation-event-count').textContent=`${report.events.length} acknowledged by ingestion`;
  $('simulation-steps').innerHTML=report.steps.length?report.steps.map(step=>`<tr><td>${step.number}</td><td>${escape(step.request)}</td><td>${step.http_status}</td><td>${escape(step.outcome||'Unexpected service response')}</td></tr>`).join(''):'<tr><td colspan="4">No service responses received.</td></tr>';
  $('simulation-events').innerHTML=report.events.length?report.events.map(event=>`<tr><td title="${escape(event.timestamp)}">${preciseDate(event.timestamp)}</td><td>${escape(event.source)}</td><td>${escape(labels[event.kind]||event.kind)}</td><td>${escape(event.action)}</td></tr>`).join(''):'<tr><td colspan="4">No events were acknowledged. Check the last service response before retrying.</td></tr>';
}
$('simulation-scenario').addEventListener('change',describeSimulation);
$('simulation-form').addEventListener('submit',event=>{event.preventDefault();busy(event.submitter,async()=>{
  $('simulation-scenario').disabled=true;$('simulation-status').textContent='Running local service requests. Events are being delivered to ingestion…';
  try{
    simulationReport=await api('/api/simulations/run',{method:'POST',body:JSON.stringify({scenario:$('simulation-scenario').value})});
    renderSimulation();await refresh();
    $('simulation-status').textContent=simulationReport.status==='completed'?'Run completed. Inspect the request trace and delivered events below.':'Run failed. Already delivered events remain stored; inspect the trace below.';
    if(simulationReport.status!=='completed')message(simulationReport.error,true);
  }catch(error){$('simulation-status').textContent='Could not finish the run. Some events may already be stored. Refresh the workspace before retrying.';throw error;}
  finally{$('simulation-scenario').disabled=false;}
});});
$('simulation-open-events').addEventListener('click',()=>{
  if(!simulationReport)return;
  $('search-form').reset();$('search-form').elements.user.value=simulationReport.user;filters={user:simulationReport.user};offset=0;navigate('logs');
});
$('simulation-open-incidents').addEventListener('click',()=>busy($('simulation-open-incidents'),async()=>{
  if(!simulationReport)return;
  await refresh();
  const current=incidents.find(incident=>incident.user===simulationReport.user);
  if(!current){message('This run no longer matches the current rule. Review the rule settings or explore its stored events.',true);return;}
  selected=current.id;$('status-filter').value='all';renderQueue();navigate('incidents');
}));
refresh().catch(error=>message(`Could not load workspace: ${error.message}. Check that the server is running, then select Refresh.`,true));
