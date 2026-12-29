/* Query presentation only. The main script owns reads, cancellation and retirement. */
(function(root, factory){
  const api = factory();
  if(typeof module === 'object' && module.exports) module.exports = api;
  else root.TraceQueryResults = api;
})(globalThis.window || globalThis, () => {
  'use strict';
  function create({document, queryParts, queryResultViews, viewNode, lazyViewDetails, formatUnixTsLocal}){
    function renderQueryList(part, value, rows){
      const root=document.getElementById(queryParts[part][0]);
      const projection={value,rows}; queryResultViews.set(part,projection);
      const render=offset=>{
        if(queryResultViews.get(part)!==projection) return;
        const fragment=document.createDocumentFragment();
        const empty=part==='local'?'No current matches':part==='history'?'No history matches':'No MISP matches';
        fragment.appendChild(viewNode('p',`${rows.length ? rows.length+' matches' : empty} · query: ${value} · ${rows.length ? `showing ${offset+1}–${Math.min(offset+50,rows.length)}` : 'recorded data only'}`));
        for(const [label,next] of [['Previous matches',offset-50],['Next matches',offset+50]]){
          const button=viewNode('button',label); button.disabled=next<0 || next>=rows.length;
          button.onclick=()=>render(next); fragment.appendChild(button);
        }
        rows.slice(offset,offset+50).forEach(row=>{
          const title=part==='misp'?`${row.value || 'value unknown'} · ${row.type || 'type unknown'} · event ${row.event_id || 'unknown'}`
            : `${row.domain || 'target unknown'} · ${row.rtype || row.type || 'observation'} · ${formatUnixTsLocal(row.ts)}`;
          fragment.appendChild(lazyViewDetails(title,body=>{
            if(queryResultViews.get(part)===projection) body.appendChild(viewNode('pre',JSON.stringify(row,null,2)));
          }));
        });
        root.replaceChildren(fragment);
      };
      render(0);
    }
    return renderQueryList;
  }
  return {create};
});
