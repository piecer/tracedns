/* Domain Verify presentation only. The caller owns requests, auth and the result. */
(function(root, factory){
  const api = factory();
  if(typeof module === 'object' && module.exports) module.exports = api;
  else root.TraceDomainVerifyView = api;
})(typeof window !== 'undefined' ? window : globalThis, () => {
  'use strict';
  const PAGE_SIZE = 8;

  function create({document, getResult, renderers, dhtEvidenceText, rpcEvidenceText,
                   setSummaryMessage, renderCellWithClickableIps, formatListPreview,
                   isIPv4, openQueryForValue, runDomainVerify}){
    const view = {bindPanels, reset, renderDomainVerifySummary, renderDomainVerifyEvidence,
                  renderDomainVerifyDecoderTable, renderDomainVerifyServerTable,
                  renderDomainVerifyIpTable, domainVerifyPage, toVerifyStatusClass};
    // Nested renders and pager callbacks use the same hooks as the caller.
    const live = renderers || view;

    function bindPanels(){
      document.querySelectorAll('#domainverify .verify-evidence').forEach(panel=>{
        if(panel._verifyBound) return;
        panel._verifyBound = true;
        panel.addEventListener('toggle', ()=>{
          if(panel.open) document.querySelectorAll('#domainverify .verify-evidence').forEach(other=>{
            if(other !== panel) other.open = false;
          });
          live.renderDomainVerifyEvidence(getResult());
        });
      });
    }

    function reset(){
      live.renderDomainVerifySummary(null);
      document.querySelectorAll('#domainverify .verify-evidence').forEach(panel=>{
        panel._verifyResult = null; panel._verifyOffset = 0; panel.open = false;
      });
      live.renderDomainVerifyEvidence(null);
    }

    function renderDomainVerifyEvidence(result){
      live.renderDomainVerifyDecoderTable(result);
      live.renderDomainVerifyServerTable(result);
      live.renderDomainVerifyIpTable(result);
      const raw = document.getElementById('verifyRaw');
      if(raw) raw.querySelector('pre').textContent = raw.open && result ? JSON.stringify(result, null, 2) : '';
    }

    // One mounted evidence page. The response remains intact for raw inspection;
    // paging and disclosure only project cached data and never perform I/O.
    function domainVerifyPage(result, field, panelId, render){
      const panel = document.getElementById(panelId);
      if(!panel || !panel.open){
        panel?.querySelector('.verify-pager')?.remove();
        return null;
      }
      const rows = Array.isArray(result?.[field]) ? result[field] : [];
      if(panel._verifyResult !== result){ panel._verifyResult = result; panel._verifyOffset = 0; }
      const offset = panel._verifyOffset || 0;
      let pager = panel.querySelector('.verify-pager');
      if(!pager){
        pager = document.createElement('div'); pager.className = 'verify-pager';
        panel.querySelector('table').before(pager);
      }
      pager.replaceChildren();
      const previous = document.createElement('button'); previous.type = 'button'; previous.textContent = 'Previous';
      previous.disabled = offset === 0;
      previous.onclick = ()=>{ panel._verifyOffset = Math.max(0, offset - PAGE_SIZE); render(result); };
      const next = document.createElement('button'); next.type = 'button'; next.textContent = 'Next';
      next.disabled = offset + PAGE_SIZE >= rows.length;
      next.onclick = ()=>{ panel._verifyOffset = offset + PAGE_SIZE; render(result); };
      const range = document.createElement('span'); range.setAttribute('role', 'status');
      range.textContent = `${rows.length ? offset + 1 : 0}–${Math.min(offset + PAGE_SIZE, rows.length)} of ${rows.length}`;
      pager.append(previous, range, next);
      return rows.slice(offset, offset + PAGE_SIZE);
    }

    function toVerifyStatusClass(status){
      const s = String(status || '').toLowerCase();
      if(s === 'ok') return 'verify-status-ok';
      if(s === 'nxdomain') return 'verify-status-nxdomain';
      if(s === 'nodata') return 'verify-status-nodata';
      return 'verify-status-error';
    }

    function renderDomainVerifySummary(result){
      const el = document.getElementById('domainVerifySummary');
      if(!el) return;
      if(!result || result.error){
        el.textContent = result && result.error ? `Error: ${result.error}` : 'No validation result.';
        return;
      }
      const notes = Array.isArray(result.notes) ? result.notes : [];
      const detected = Array.isArray(result.detected_types) ? result.detected_types : [];
      const selectedType = String(result.selected_type || '').toUpperCase() || '-';
      const managedIps = Array.isArray(result.managed_ips) ? result.managed_ips : [];
      const resolvedIps = Array.isArray(result.resolved_ips) ? result.resolved_ips : [];
      const lines = [
        `Domain: ${result.domain || '-'}`,
        `Requested Type: ${result.requested_type || '-'}`,
        `Detected Types: ${detected.length ? detected.join(', ') : '-'}`,
        `Selected Type: ${selectedType}`,
        `Resolved IPs: ${resolvedIps.length}`,
        `Managed IPs: ${managedIps.length}`,
        `Registration: ${result.can_add === false ? 'not eligible' : 'eligible'} — lookup success and registration eligibility are separate.`,
      ];
      if(selectedType === 'DHT'){
        const target = result.domain_object || result.domain_obj || {};
        lines.push(dhtEvidenceText({...target, ...result}, result.dht_observation));
      }
      if(selectedType === 'RPC') lines.push(rpcEvidenceText(result, result.rpc_observation));
      if(selectedType === 'ENS' && result.record_state){
        const message = result.record_state === 'parked' ? 'valid record, no managed IP'
          : result.record_state === 'candidate' ? 'unauthenticated IPv4' : 'no usable observation';
        lines.unshift(`ENS record: ${result.record_state} · ${message}`);
      }
      if(selectedType === 'ENS' && result.ens_watch && managedIps.length){
        lines.unshift(`Candidate IPv4: ${managedIps[0]} · unauthenticated record`);
      }
      if(notes.length){
        lines.push(`Notes: ${notes.join(' | ')}`);
      }
      el.textContent = lines.join('\n');
    }

    function renderDomainVerifyServerTable(result){
      const body = document.querySelector('#domainVerifyServerTable tbody');
      if(!body) return;
      body.innerHTML = '';
      const rows = live.domainVerifyPage(result, 'by_server', 'verifyServers', live.renderDomainVerifyServerTable);
      if(rows === null) return;
      if(!rows.length){
        setSummaryMessage(body, 6, 'No server-level result.');
        return;
      }
      rows.forEach(row=>{
        const tr = document.createElement('tr');
        const rowErr = String((row && row.error) || '').trim();
        const tdSrv = document.createElement('td');
        tdSrv.textContent = row.server || '-';
        const tdType = document.createElement('td');
        tdType.textContent = String(row.type || '-').toUpperCase();
        const tdStatus = document.createElement('td');
        const statusBadge = document.createElement('span');
        statusBadge.className = `verify-status-badge ${live.toVerifyStatusClass(row.status)}`;
        statusBadge.textContent = String(row.status || 'error').toUpperCase();
        if(row.record_state) statusBadge.textContent += ` · ${row.record_state}`;
        if(rowErr) statusBadge.title = rowErr;
        tdStatus.appendChild(statusBadge);
        const tdVals = document.createElement('td');
        tdVals.className = 'wrap-cell';
        const values = Array.isArray(row.values) ? row.values : [];
        tdVals.textContent = values.join(', ') || '-';
        tdVals.title = values.join(', ');
        const tdManaged = document.createElement('td');
        renderCellWithClickableIps(tdManaged, Array.isArray(row.managed_ips) ? row.managed_ips : [], formatListPreview(row.managed_ips || [], 4), 6);
        const tdMethod = document.createElement('td');
        tdMethod.className = 'wrap-cell';
        if(rowErr){
          tdMethod.textContent = `${row.method || '-'} | ERROR: ${rowErr}`;
          tdMethod.title = `${row.method || '-'}\n${rowErr}`;
          tdMethod.style.color = '#8b1f1f';
          tdMethod.style.fontWeight = '700';
        } else {
          tdMethod.textContent = row.method || '-';
          tdMethod.title = row.method || '-';
        }
        tr.appendChild(tdSrv);
        tr.appendChild(tdType);
        tr.appendChild(tdStatus);
        tr.appendChild(tdVals);
        tr.appendChild(tdManaged);
        tr.appendChild(tdMethod);
        body.appendChild(tr);
      });
    }

    function vtBadge(malicious, suspicious, partial = false){
      const m = Number(malicious || 0);
      const s = Number(suspicious || 0);
      const badge = document.createElement('span');
      badge.className = 'vt-badge';
      if(m > 0) badge.classList.add('high');
      else if(s > 0) badge.classList.add('mid');
      badge.textContent = `${m}/${s}${partial ? ' (partial)' : ''}`;
      return badge;
    }

    function renderDomainVerifyIpTable(result){
      const body = document.querySelector('#domainVerifyIpTable tbody');
      if(!body) return;
      body.innerHTML = '';
      const rows = live.domainVerifyPage(result, 'ip_rows', 'verifyIps', live.renderDomainVerifyIpTable);
      if(rows === null) return;
      if(!rows.length){
        setSummaryMessage(body, 6, 'No IP rows.');
        return;
      }
      rows.forEach(row=>{
        const tr = document.createElement('tr');
        const tdIp = document.createElement('td');
        tdIp.textContent = row.ip || '-';
        if(isIPv4(row.ip)){
          tdIp.style.cursor = 'pointer';
          tdIp.title = 'Open in Query';
          tdIp.onclick = ()=> openQueryForValue(row.ip);
        }
        const tdRole = document.createElement('td');
        tdRole.textContent = row.role || '-';
        const tdVt = document.createElement('td');
        const tdAsn = document.createElement('td');
        const tdOwner = document.createElement('td');
        const tdCountry = document.createElement('td');
        const vt = row.vt || null;
        if(vt){
          tdVt.appendChild(vtBadge(vt.malicious, vt.suspicious));
          tdAsn.textContent = String(vt.asn || '-');
          tdOwner.textContent = String(vt.as_owner || '-');
          tdCountry.textContent = String(vt.country || '-');
        } else {
          tdVt.textContent = (result && result.include_vt) ? (row.vt_status || '-') : 'VT off';
          tdAsn.textContent = '-';
          tdOwner.textContent = '-';
          tdCountry.textContent = '-';
        }
        tr.appendChild(tdIp);
        tr.appendChild(tdRole);
        tr.appendChild(tdVt);
        tr.appendChild(tdAsn);
        tr.appendChild(tdOwner);
        tr.appendChild(tdCountry);
        body.appendChild(tr);
      });
    }

    function selectDecoder(row){
      const type = String(row.decoder_type).toUpperCase();
      if(type !== 'TXT' && type !== 'A') return;
      const select = document.getElementById(type === 'TXT' ? 'verifyTxtDecode' : 'verifyADecode');
      if(select){
        const name = String(row.name || '').trim();
        if(name && !Array.from(select.options).some(option=>option.value === name)){
          const option = document.createElement('option');
          option.value = name; option.textContent = name;
          select.appendChild(option);
        }
        if(name) select.value = name;
      }
      const mode = document.getElementById('verifyDomainType');
      if(mode && mode.value === 'AUTO') mode.value = type;
    }

    function vtGroups(groups){
      return Array.isArray(groups) ? groups.map(x=>x[0]+'('+x[1]+')').join(', ') : '-';
    }

    function renderDomainVerifyDecoderTable(result){
      const body = document.querySelector('#domainVerifyDecoderTable tbody');
      if(!body) return;
      body.innerHTML = '';
      const rows = live.domainVerifyPage(result, 'decoder_candidates', 'verifyCandidates', live.renderDomainVerifyDecoderTable);
      if(rows === null) return;
      if(!rows.length){
        setSummaryMessage(body, 8, 'No decoder analysis (disable "Try all decoders" or no TXT/A values)');
        return;
      }
      rows.forEach(row=>{
        const tr = document.createElement('tr');
        const tdT = document.createElement('td'); tdT.textContent = String(row.decoder_type || '-');
        const tdN = document.createElement('td'); tdN.textContent = String(row.name || '-');
        const tdS = document.createElement('td'); tdS.textContent = String(row.score != null ? row.score : '-');
        const tdC = document.createElement('td'); tdC.textContent = String(row.ip_count || 0);

        const tdAn = document.createElement('td');
        const an = Number(row.anomaly_score || 0);
        tdAn.textContent = row.vt_status && row.anomaly_score == null ? row.vt_status : String(an || 0);
        tdAn.title = 'Composite anomaly score (higher = more suspicious signals)';

        const tdVT = document.createElement('td');
        if(row.vt_summary){
          tdVT.appendChild(vtBadge(row.vt_summary.malicious_total, row.vt_summary.suspicious_total,
                                   row.vt_status === 'partial'));
          // more context in title
          const mr = (row.vt_summary.malicious_ratio != null) ? String(row.vt_summary.malicious_ratio) : '-';
          const sr = (row.vt_summary.suspicious_ratio != null) ? String(row.vt_summary.suspicious_ratio) : '-';
          tdVT.title = `malicious_ratio=${mr} suspicious_ratio=${sr} unique_asn=${row.vt_summary.unique_asn || 0} unique_country=${row.vt_summary.unique_country || 0}`;
        } else {
          tdVT.textContent = (result && result.include_vt) ? (row.vt_status || '-') : 'VT off';
        }

        const tdAs = document.createElement('td'); tdAs.textContent = vtGroups(row.vt_summary?.top_asn);
        const tdCo = document.createElement('td'); tdCo.textContent = vtGroups(row.vt_summary?.top_country);
        const tdSm = document.createElement('td');
        tdSm.className = 'wrap-cell';
        const sample = Array.isArray(row.sample_ips) ? row.sample_ips : [];
        tdSm.textContent = sample.join(' | ') || '-';
        tdSm.title = sample.join(' | ');

        const apply = document.createElement('button');
        apply.type = 'button'; apply.textContent = 'Apply decoder and validate';
        tdN.appendChild(apply);
        apply.onclick = async ()=>{
          selectDecoder(row);
          await runDomainVerify();
        };

        tr.appendChild(tdT);
        tr.appendChild(tdN);
        tr.appendChild(tdS);
        tr.appendChild(tdC);
        tr.appendChild(tdAn);
        tr.appendChild(tdVT);
        tr.appendChild(tdAs);
        tr.appendChild(tdCo);
        tr.appendChild(tdSm);
        body.appendChild(tr);
      });
    }

    return view;
  }
  return {create};
});
