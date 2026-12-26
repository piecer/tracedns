/* Selected-target read lifetime and lazy, paged evidence presentation. */
(function(root, factory){
  const api = factory();
  if(typeof module === 'object' && module.exports) module.exports = api;
  else root.TraceHistoryView = api;
})(typeof window !== 'undefined' ? window : globalThis, () => {
  'use strict';
  function retentionNotice(history){
    const discarded = history.meta?.events_discarded;
    if(Number.isSafeInteger(discarded) && discarded > 0){
      return `Partial history: at least ${discarded} older events have rotated out. The server keeps only the latest 1,000 changes.`;
    }
    return history.events?.length >= 1000 ? 'History limit reached. Older changes may be missing.' : '';
  }

  function create({getSelection, getAuth, ensureTargetHistory, formatUnixTsLocal, aEventText, currentAText,
                   viewNode, lazyViewDetails, viewFeedbackOwner, feedbackCurrent, feedbackFailure}){
    let active = null, lastGood = null;

    function cancelHistoryRead(){
      const previous = active;
      if(previous){
        previous.controller.abort(); previous.feedback?.invalidate();
        if(getSelection() === previous.selection){
          const status = document.getElementById('historyStatus');
          if(status) status.textContent = (previous.selection.historyFailure || '') +
            ' History read stopped. Select History again to retry.' + (lastGood ? ' Previous history is stale.' : '');
        }
      }
      active = null;
    }

    function historyEventText(h){
      const t = formatUnixTsLocal(h.ts);
      const evidence = (h.type === 'A' || h.old?.a_decode || h.a_decode) && aEventText?.(h);
      if(evidence) return `${t} [${h.server}] (${h.type || 'A'})\n${evidence}`;
      if(h.new && h.old){
        if(h.type === 'ENS' && (h.new.ens_watch || h.old.ens_watch || h.new.record_state || h.old.record_state)){
          const kind = side => side.record_state || (side.ens_watch ? 'IPv4 candidate' : 'Other decoder');
          const label = kind(h.old) === kind(h.new) ? kind(h.new) : `${kind(h.old)} → ${kind(h.new)}`;
          const ips = side => (side.decoded_ips || []).join(', ') || '(none)';
          return `${t} [${h.server}] (ENS) ${label}: ${ips(h.old)} → ${ips(h.new)}\n` +
            `  Raw text: ${(h.old.values || []).join(', ')} → ${(h.new.values || []).join(', ')}`;
        }
        if(String(h.type).toUpperCase() === 'RPC'){
          const lines = [`${t} [${h.server}] (${h.type}) C2 ${(h.old.decoded_endpoints||[]).join(',') || '(none)'} -> ${(h.new.decoded_endpoints||[]).join(',') || '(none)'}`];
          for(const side of ['old','new']){
            const snapshot = h[side];
            lines.push(`  ${side} raw ABI: ${(snapshot.values||[]).join(',')}`);
            lines.push(`  ${side} RPC provenance (auxiliary roles are not C2): ${JSON.stringify({profile:snapshot.rpc_profile,record:snapshot.rpc_record||{}})}`);
          }
          return lines.join('\n');
        }
        return `${t} [${h.server}] (${h.type}) ${(h.old.values||[]).join(',')} -> ${(h.new.values||[]).join(',')}`;
      }
      return h.values ? `${t} [${h.server}] (${h.type}) ${(h.values||[]).join(',')}` : JSON.stringify(h);
    }
    function historyPageText(domain, hist, offset = 0){
      const events = hist.events || [], meta = hist.meta || {};
      const lines = [(events.length ? 'History for ' : 'No history for ') + domain];
      if(meta.first_seen) lines.push('First seen: '+formatUnixTsLocal(meta.first_seen));
      if(meta.last_changed) lines.push('Last changed: '+formatUnixTsLocal(meta.last_changed));
      if(events.length) lines.push('---', ...events.slice(offset,offset+50).map(historyEventText));
      return lines.join('\n');
    }
    function renderHistoryPage(record, offset = 0){
      const box = document.getElementById('historyBox');
      const selection = getSelection();
      if(!box || !selection || selection !== record.selection || getAuth()?.accessInvalidated) return;
      const events = record.history.events || [];
      const fragment = document.createDocumentFragment();
      const summary = viewNode('p', events.length ? `History for ${record.domain} · Events ${offset+1}–${Math.min(offset+50,events.length)} of ${events.length}` : historyPageText(record.domain, record.history));
      fragment.appendChild(summary);
      const notice = retentionNotice(record.history);
      if(notice) fragment.appendChild(viewNode('p', notice));
      const current = currentAText?.(record.history.current);
      if(current) fragment.appendChild(viewNode('pre', current));
      fragment.appendChild(viewNode('p', 'Entire history response received by the browser; pages bound rendering only, not server response size. Last read (browser): '+record.readAt));
      for(const [id,label,next] of [['historyPrev','Previous events',offset-50],['historyNext','Next events',offset+50]]){
        const button = viewNode('button',label); button.id=id; button.disabled=next<0 || next>=events.length;
        button.onclick = () => {
          if(button.isConnected && !button.disabled && getSelection() === selection && lastGood === record){
            renderHistoryPage(record,next);
            const same = document.getElementById(id);
            (same?.disabled ? document.getElementById(id === 'historyNext' ? 'historyPrev' : 'historyNext') : same)?.focus();
          }
        };
        fragment.appendChild(button);
      }
      events.slice(offset,offset+50).forEach((event,index) => {
        const detail = lazyViewDetails(`${formatUnixTsLocal(event.ts)} · ${event.type || 'Event'} · ${event.server || 'source unknown'}`, body => {
          if(detail.isConnected && getSelection() === selection && lastGood === record && !getAuth()?.accessInvalidated) body.appendChild(viewNode('pre',historyEventText(event)));
        });
        detail.className='history-event'; detail.dataset.index=String(offset+index); fragment.appendChild(detail);
      });
      // Request outcome belongs to the selected target, not the cached event page.
      // Keep its live node mounted while paging, including during an in-flight read.
      let page = box.querySelector('.history-page');
      if(!page){ page = viewNode('div'); page.className = 'history-page'; box.appendChild(page); }
      page.replaceChildren(fragment);
    }

    async function loadHistory(domain){
      if(getAuth()?.accessInvalidated) return;
      cancelHistoryRead();
      const el = ensureTargetHistory(domain);
      const feedback = viewFeedbackOwner('history', 'historyBox');
      const selection = getSelection();
      const owner = {domain, selection, controller:new AbortController(), feedback, token:feedback?.begin(domain)};
      const current = () => active === owner && getSelection() === selection && el.isConnected &&
        !owner.controller.signal.aborted && feedbackCurrent(owner.token) && !getAuth()?.accessInvalidated;
      active = owner;
      const retained = lastGood?.domain === domain ? lastGood : null;
      let status = document.getElementById('historyStatus');
      if(!status){ status=viewNode('p'); status.id='historyStatus'; status.setAttribute('role','status'); el.appendChild(status); }
      status.textContent = (selection.historyFailure || '') + ` Loading history for ${domain}…` + (retained ? ' Previous history is stale.' : '');
      try{
        const j = await getAuth().readJSON('/history?domain='+encodeURIComponent(domain),
          {signal:owner.controller.signal, feedback:owner.token});
        if(!current()) return;
        const hist = j?.history;
        if(!hist || typeof hist !== 'object' || Array.isArray(hist) || !Array.isArray(hist.events ?? [])) throw new Error('Invalid history');
        const record = {domain, selection, history:hist, readAt:new Date().toISOString()};
        renderHistoryPage(record);
        lastGood = record;
        selection.historyFailure = '';
        status.textContent = 'History for ' + domain;
        feedback?.succeed(owner.token);
      }catch(e){
        if(!current()) return;
        feedbackFailure(feedback, owner.token, e);
        selection.historyFailure = `History read failed for ${domain}. Select History again to retry.` +
          (retained ? ' Previous history is stale.' : ' No successful history read for this target.');
        status.textContent = selection.historyFailure;
      }finally{
        if(active === owner) active = null;
      }
    }

    function reset(){
      cancelHistoryRead();
      lastGood = null;
    }
    return {loadHistory, cancelHistoryRead, reset, historyPageText};
  }
  return {create, retentionNotice};
});
