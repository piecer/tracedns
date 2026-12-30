/* Read exactly one history window per action. The owning Query controls cancellation. */
window.TraceQueryHistory = async function({owner, scope, current, read, success, failed}){
  const root = document.getElementById('queryHistoryResult');
  const status = document.getElementById('queryHistoryStatus');
  const cancel = document.getElementById('cancelQuery');
  let activePage = null;
  if(!current()) return;

  function retireNavigation(){
    for(const button of activePage?.buttons || []){
      button.disabled = true;
      button.onclick = null;
    }
    activePage = null;
  }
  owner.controller.signal.addEventListener('abort', () => {
    if(activePage?.buttons.length){
      status.textContent = 'History paging ended. Previous result is stale. Search again to continue.';
    }
    retireNavigation();
  }, {once:true});

  async function load(cursor, previous, priorFailures, number){
    if(!current()) return;
    owner.parts.history.pending = true;
    cancel.disabled = false;
    retireNavigation();
    status.textContent = `Reading history page ${number}…` + (root.hasChildNodes() ? ' Previous result is stale.' : '');
    try{
      const query = new URLSearchParams({q:owner.value, scope, cursor});
      const page = await read('history', '/history-search?' + query);
      if(!current()) return;
      const next = page.next_cursor;
      if(page.scope !== scope || !Array.isArray(page.matches) || page.matches.length > 50 ||
         ![page.completed_targets, page.total_targets, page.failed_targets, page.scanned_events]
           .every(n => Number.isSafeInteger(n) && n >= 0) || page.completed_targets > page.total_targets ||
         (next !== null && (typeof next !== 'string' || !/^\d+\.\d+$/.test(next) || next === cursor))){
        throw new Error('Invalid history page');
      }
      const failures = priorFailures + page.failed_targets;
      const label = failures ? `History partial: ${failures} target reads incomplete` :
        next ? 'History search in progress' : 'History read complete';
      success('history', page.matches, `${label} · ${page.completed_targets} of ${page.total_targets} currently listed targets processed · page ${number}, ${page.scanned_events} events checked on this page`);
      const active = activePage = {buttons:[]};
      const nav = document.createElement('div');
      function button(text, destination, from, count, index){
        const control = document.createElement('button');
        control.type = 'button'; control.textContent = text;
        control.onclick = () => {
          if(activePage === active && control.isConnected && current()) void load(destination, from, count, index);
        };
        active.buttons.push(control); nav.appendChild(control);
      }
      if(previous) button('Previous history page', previous.cursor, previous.before, previous.failures, number-1);
      if(next) button('Next history page', next, {cursor, before:previous, failures:priorFailures}, failures, number+1);
      if(next || previous || failures){
        const note = document.createElement('p');
        note.textContent = `History page ${number}. Matches on this page only.` + (next ? ' More history remains to be searched.' : '') +
          (failures ? ' Some history could not be read. Review individual target histories.' : '');
        root.prepend(note, nav);
      }
    }catch(error){
      if(!current()) return;
      failed('history', error, error?.status === 409 ? 'Listed targets or observations changed.' : 'History page failed.');
    }finally{
      if(current() && owner.finished) cancel.disabled = true;
    }
  }
  return load('0.0', null, 0, 1);
};
