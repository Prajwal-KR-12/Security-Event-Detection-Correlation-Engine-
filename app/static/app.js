const $ = id => document.getElementById(id);
const labels = {auth_failure:'Failed login',auth_success:'Successful login',privileged_action:'Privileged action',api_access:'API access',account_change:'Account change'};
const pages = {incidents:['Incident workspace','Connect the events. Understand the sequence. Decide what matters.'],logs:['Event explorer','Search the evidence across authentication and API activity.'],rules:['Detection rule','Make the logic clear. Tune the threshold. Understand the tradeoffs.'],ingest:['Import logs','Turn scattered JSON events into a consistent, searchable record.']};
let incidents = [], selected = null, offset = 0, filters = {}, eventTotal = 0;
const escape = value => String(value ?? '').replace(/[&<>"']/g, char => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[char]));
const date = value => new Date(value).toISOString().slice(0,19).replace('T',' ');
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
}
document.querySelectorAll('.nav').forEach(button=>button.addEventListener('click',()=>navigate(button.dataset.view)));
async function refresh(){
  const data = await api('/api/incidents'); incidents=data.incidents;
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
refresh().catch(error=>message(`Could not load workspace: ${error.message}. Check that the server is running, then select Refresh.`,true));
