/* Definition only. No server or persistence adapter for local reports. */
(() => {
  'use strict';
  const PAGE = 50, LIMIT = 8 * 1024 * 1024;
  const words = text => text.trim().split(/\s+/);
  const revisions = words('added changed unchanged not_listed not_compared unmatched_input');
  const matches = words('endpoint_match ip_only name_only raw_only insufficient_evidence not_in_snapshot not_compared');
  const issues = words('masked empty_ip empty_domain unknown_code');
  const statuses = words(`active unknown inactive nxdomain down degraded decoy sinkholed unconfirmed dead parked
    intermittent observed`);
  const methods = words(`unknown tls-relay-6000 dns_then_tcp xor_encoded_dns_a doh_rc4 dns_txt dns_then_http dns
    tls-director opennic dns_a http-getdomainlist http-xc-portal http http-dexloader ens_xor sns_txt badbox-a1-config
    badbox-t1-cpc operator_infra ens_txt connectivity_check nc_shell_c2 dns_xtea ens_text_record relay_director
    http_loader_c2 relay_broker hardcoded_encrypted ens_plaintext scan_reportback http-cpc-activate http-dexdescriptor
    tor http_delivery https-regdev`);
  const roles = words(`unknown relay c2_relay stun scanner_report connectivity_check c2_tor c2 c2_dns_txt delivery
    c2_ens_txt c2_ens director c2_loader dropper c2_dns_decoy c2_real c2_fallback c2_director datacenter_pool
    staging_http mesh_peer mining_proxy payload_delivery badbox-c2-t1 payload c2_table_entry_0 c2_table_entry_1
    c2_table_entry_2 staging relay_director c2_parent xc-portal badbox-c2-a1 badbox-c2-pdns distribution panel ssh
    report relay_broker loader staging_nc c2-middle badbox-loader badbox-proxy-relay payload_distribution c2_go
    staging+c2 resolver c2_resolution c2_resolution_embedded embedded c2_active c2_hardcoded_fallback
    c2_hardcoded_unresponsive adb_staging_primary adb_staging_secondary adb_staging_inactive adb_staging_apk
    adb_staging_elf adb_staging_fallback adb_staging_apk_fallback adb_staging_elf_fallback`);
  const fields = words(`family source_file row side kind value role method port_kind ports date_kind date status label
    issue revision_state status_changed previous_row previous_status previous_date_kind previous_date match_state snapshot_ts
    snapshot_count matched_ports`);
  const integer = (n, max = 10000) => Number.isSafeInteger(n) && n >= 0 && n <= max;
  const text = (s, pattern) => typeof s === 'string' && pattern.test(s);
  const token = s => text(s, /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/);
  const code = (s, allowed) => s === null || allowed.includes(s);
  const missingRaw = c => c && (c.legacy_missing || c.omitted_limit);
  function check(ok) { if (!ok) throw Error('invalid_report'); }
  function shape(obj, keys) {
    check(obj && typeof obj === 'object' && !Array.isArray(obj) && Object.keys(obj).length === keys.length &&
      keys.every(k => Object.hasOwn(obj,k)));
  }
  function date(kind, value) {
    check(code(kind, ['first_seen','observed','registered']));
    if (value === null) return;
    check(kind && text(value, /^(?!0000)\d{4}-\d{2}(-\d{2})?$/));
    const day = value.length === 7 ? value + '-01' : value;
    check(new Date(day + 'T00:00:00Z').toISOString().slice(0,10) === day);
  }
  function ip(s) {
    if (typeof s !== 'string' || s.length > 39) return false;
    if (!s.includes(':')) return s.split('.').length === 4 && s.split('.').every(x => /^(0|[1-9]\d{0,2})$/.test(x) && +x <= 255);
    const parts = s.split('::');
    const groups = parts.flatMap(p => p ? p.split(':') : []);
    return (parts.length === 1 ? groups.length === 8 : parts.length === 2 && groups.length < 8) &&
      groups.every(g => /^[0-9a-f]{1,4}$/.test(g));
  }
  function ports(values) {
    check(Array.isArray(values) && values.length <= 16 && values.every((p,i) => integer(p,65535) && p > (values[i-1] ?? 0)));
  }
  function claim(r) {
    shape(r, fields);
    check(token(r.family) && ['domain','ip','relay'].includes(r.kind) &&
      r.source_file === `${r.family}/iocs/${r.kind}s.csv`);
    check(code(r.issue,issues) && code(r.role,roles) && code(r.method,methods) && code(r.status,statuses));
    check(r.method === null || (r.kind === 'domain' && r.role === null));
    date(r.date_kind, r.date);
    if (r.kind === 'relay') check(r.role === 'relay' && text(r.label,/^[A-Za-z]?\d{1,32}$/) && r.date_kind === null && r.status === null);
    else check(r.label === null && r.role !== 'relay');
    if (r.value === null) check(r.issue === 'masked' || r.issue === (r.kind === 'domain' ? 'empty_domain' : 'empty_ip'));
    else {
      check(r.issue === null || r.issue === 'unknown_code');
      if (r.kind === 'domain') {
        check(typeof r.value === 'string' && r.value.length <= 253 && r.value.includes('.') &&
          r.value.split('.').every(v => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(v)));
      } else check(ip(r.value));
    }
    ports(r.ports);
    check(['absent','description','numeric'].includes(r.port_kind) && (r.port_kind === 'numeric') === !!r.ports.length);
    if (r.kind === 'domain') check(r.port_kind === 'absent');
  }
  function local(r, doc) {
    const m = r.match_state;
    check(matches.includes(m) && integer(r.snapshot_count,doc.snapshots ?? 0));
    check(r.snapshot_ts === null || (r.snapshot_count && integer(r.snapshot_ts,253402300799)));
    ports(r.matched_ports);
    check(r.matched_ports.every(p => r.ports.includes(p)) && (m === 'endpoint_match') === !!r.matched_ports.length);
    check((m === 'not_compared') === (doc.snapshots === null || !r.value || r.value.endsWith('.onion')));
    check((matches.indexOf(m) < 4) === !!r.snapshot_count);
    if (m === 'not_compared') return;
    if (r.kind === 'domain') check(m === 'name_only' || m === 'not_in_snapshot');
    else {
      check(m !== 'name_only');
      if (m === 'raw_only') check(r.snapshot_count <= doc.raw_coverage.complete - doc.raw_coverage.empty);
      if (!r.snapshot_count) check(m === (missingRaw(doc.raw_coverage) ? 'insufficient_evidence' : 'not_in_snapshot'));
    }
  }
  function source(doc) {
    const files = new Map();
    check(Array.isArray(doc.files) && doc.files.length <= 128);
    for (const f of doc.files) {
      shape(f,words('source_file current_rows previous_rows current_sha256 previous_sha256 reason'));
      check(text(f.source_file,/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}\/iocs\/(domains|ips|relays)\.csv$/) && !files.has(f.source_file));
      check(f.current_rows !== null || (doc.previous && f.previous_rows !== null));
      check(doc.previous !== null || f.previous_rows === null);
      files.set(f.source_file,{f,current:new Set(),previous:new Set(),usable:{current:0,previous:0}});
    }
    for (const side of ['current','previous']) {
      let total = 0, count = 0;
      for (const f of doc.files) {
        const n = f[side+'_rows'], digest = f[side+'_sha256'];
        if (n === null) { check(digest === null); continue; }
        check(integer(n,5000) && text(digest,/^[0-9a-f]{64}$/));
        count++; total += n;
      }
      check(count <= 64 && total <= 5000);
    }
    return files;
  }
  function revision(r, entry) {
    const state = r.revision_state;
    check(entry && revisions.includes(state) && ['current','previous'].includes(r.side));
    function use(side, line) {
      check(integer(line,2*1024*1024) && line >= 2 && !entry[side].has(line));
      entry[side].add(line);
      if (r.value) entry.usable[side]++;
    }
    use(r.side,r.row);
    if (!r.value) check(state === 'unmatched_input');
    else if (entry.f.reason !== null) check(state === 'not_compared');
    else if (r.side === 'previous') check(state === 'not_listed');
    else check(['added','changed','unchanged'].includes(state));
    if (state === 'changed' || state === 'unchanged') {
      use('previous',r.previous_row);
      check(code(r.previous_status,statuses));
      date(r.previous_date_kind, r.previous_date);
      check(typeof r.status_changed === 'boolean');
      if (!(r.issue === 'unknown_code' && r.status === 'unknown' && r.previous_status === 'unknown')) {
        check(r.status_changed === (r.status !== r.previous_status));
      }
      check((state === 'unchanged') === (r.date === r.previous_date && r.date_kind === r.previous_date_kind && !r.status_changed));
    } else check([r.previous_row,r.previous_status,r.previous_date,r.previous_date_kind,r.status_changed].every(v => v === null));
  }
  function validate(doc) {
    shape(doc,words('version current previous files rows snapshots raw_coverage summary'));
    check(doc.version === 'research-evidence/v1' && token(doc.current) && (doc.previous === null || token(doc.previous)));
    check(Array.isArray(doc.rows) && doc.rows.length <= 10000);
    const c = doc.raw_coverage, s = doc.summary, files = source(doc);
    if (doc.snapshots === null) check(c === null);
    else {
      shape(c,words('complete empty legacy_missing omitted_limit'));
      check(integer(doc.snapshots) && Object.values(c).every(n => integer(n)) && c.empty <= c.complete &&
        c.complete + c.legacy_missing + c.omitted_limit <= doc.snapshots);
    }
    shape(s,words('changes compared_files revision_states match_states issues'));
    for (const r of doc.rows) {
      claim(r); local(r,doc); revision(r,files.get(r.source_file));
    }
    for (const {f,current,previous,usable} of files.values()) {
      check(current.size === (f.current_rows ?? 0) && previous.size === (f.previous_rows ?? 0));
      const reason = !doc.previous ? 'no_baseline' : f.current_rows === null || f.previous_rows === null ? 'file_missing' :
        !current.size || !previous.size ? 'header_only' : !usable.current || !usable.previous ? 'no_usable_rows' : null;
      check(f.reason === reason);
    }
    for (const [totals,keys,field] of [[s.revision_states,revisions,'revision_state'],[s.match_states,matches,'match_state'],[s.issues,issues,'issue']]) {
      shape(totals,keys);
      for (const key of keys) check(totals[key] === doc.rows.reduce((n,r) => n + (r[field] === key),0));
    }
    const states = s.revision_states;
    check(s.compared_files === doc.files.filter(f => !f.reason).length);
    check(s.changes === (s.compared_files ? states.added + states.changed + states.not_listed : null));
  }

  function node(tag, content, className) {
    const el = document.createElement(tag);
    if (content !== undefined) el.textContent = content;
    if (className) el.className = className;
    return el;
  }
  function disclosure(title, build) {
    const details = node('details'), summary = node('summary',title);
    details.append(summary);
    details.ontoggle = () => {
      // Keep the native summary attached: replacing it drops keyboard focus.
      summary.nextElementSibling?.remove();
      if (details.open && details.isConnected) details.append(build());
    };
    return details;
  }
  function overview(doc, root) {
    const s = doc.summary, c = doc.raw_coverage, states = s.revision_states;
    const baseline = doc.previous ? `Previous: ${doc.previous}` : 'No baseline';
    root.append(node('h4',`Current: ${doc.current} · ${baseline}`),
      node('p',`Compared: ${s.compared_files}/${doc.files.length} files · Changes: ${s.changes ?? 'not calculated'} · IP only: ${s.match_states.ip_only}`));
    if (s.compared_files) root.append(node('p',`Added: ${states.added} · Changed: ${states.changed} · Not listed: ${states.not_listed} (not proof of shutdown)`));
    if (c) root.append(node('p',`Snapshots: ${doc.snapshots} · Raw A complete: ${c.complete} (Empty: ${c.empty}) · Legacy missing: ${c.legacy_missing} · Omitted by limit: ${c.omitted_limit} · Insufficient evidence: ${s.match_states.insufficient_evidence}`,
      missingRaw(c) ? 'research-warning' : ''));
    else root.append(node('p','No local snapshots supplied.'));
    if (states.unmatched_input || s.issues.unknown_code || s.compared_files !== doc.files.length) {
      const gaps = [`Uncompared files: ${doc.files.length-s.compared_files}`];
      for (const [reason,label] of [['file_missing','Missing file'],['header_only','Header only'],['no_usable_rows','No usable rows']]) {
        const count = doc.files.filter(f => f.reason === reason).length;
        if (count) gaps.push(`${label}: ${count}`);
      }
      gaps.push(`Unidentified rows: ${states.unmatched_input}`,`Unknown source codes: ${s.issues.unknown_code}`);
      root.append(node('p',gaps.join(' · '),'research-warning'));
    }
    root.append(node('p','Status is a source claim. Matches are not attribution. Retained snapshot times are not last contact or last collection.', 'field-help'));
    root.append(disclosure('File coverage and SHA-256',() => {
      const list = node('div');
      for (const f of doc.files) list.append(node('p',`${f.source_file} · ${f.reason ?? 'compared'} · Current: ${f.current_rows ?? '—'} (${f.current_sha256 ?? '—'}) · Previous: ${f.previous_rows ?? '—'} (${f.previous_sha256 ?? '—'})`));
      return list;
    }));
  }
  function row(r) {
    const tr = node('tr'), first = node('td');
    first.append(disclosure(r.value ?? r.issue, () => {
      const lines = [`${r.side} · ${r.source_file}:${r.row}`,`Role: ${r.role ?? '—'} · Method: ${r.method ?? '—'}`,
        `Ports: ${r.ports.join(', ') || r.port_kind}`,`Matched ports: ${r.matched_ports.join(', ') || '—'}`,`Snapshots: ${r.snapshot_count}`];
      if (r.label) lines.push(`Label: ${r.label}`);
      if (r.issue) lines.push(`Issue: ${r.issue}`);
      if (r.status_changed && r.status === r.previous_status) lines.push('Source status changed; unrecognized codes are hidden.');
      if (r.previous_row) lines.push(`Previous: ${r.source_file}:${r.previous_row} · ${r.previous_status ?? '—'} · ${r.previous_date_kind ?? ''} ${r.previous_date ?? '—'}`);
      return node('p',lines.join('\n'));
    }),node('span',`${r.family} · ${r.role ?? r.method ?? '—'}`));
    tr.append(first,node('td',`${r.status ?? '—'} · ${r.revision_state}`),node('td',r.match_state),
      node('td',r.date ? `${r.date_kind}: ${r.date}` : '—'),
      node('td',r.snapshot_ts === null ? '—' : new Date(r.snapshot_ts*1000).toISOString()));
    return tr;
  }
  function render(doc) {
    const root = document.createDocumentFragment();
    overview(doc,root);
    const controls = node('div',undefined,'research-controls'), filters = new Map();
    const prev = node('button','Previous'), next = node('button','Next'), position = node('span');
    prev.type = next.type = 'button';
    position.setAttribute('role','status');
    const region = node('div'), table = node('table'), headings = node('tr');
    region.tabIndex = 0; region.setAttribute('role','region'); region.setAttribute('aria-label','Research rows');
    for (const name of ['Source and role','Status and revision','Match','Source date','Retained snapshot (UTC)']) {
      const th = node('th',name); th.scope = 'col'; headings.append(th);
    }
    table.createTHead().append(headings);
    const body = table.createTBody();
    region.append(table);
    let offset = 0;
    function show(start) {
      const rows = doc.rows.filter(r => [...filters].every(([key,select]) => !select.value || (r[key] ?? '—') === select.value));
      offset = start;
      body.replaceChildren(...rows.slice(offset,offset+PAGE).map(row));
      region.scrollTo(0,0);
      position.textContent = `${rows.length ? offset+1 : 0}–${Math.min(offset+PAGE,rows.length)} of ${rows.length}`;
      prev.disabled = offset === 0; next.disabled = offset+PAGE >= rows.length;
    }
    for (const [name,key] of [['Family','family'],['Role','role'],['Status','status'],['Match','match_state']]) {
      const label = node('label',name), select = node('select');
      select.setAttribute('aria-label',name);
      for (const v of ['', ...Array.from(new Set(doc.rows.map(r => r[key] ?? '—'))).sort()]) {
        const option = node('option',v || 'All'); option.value = v; select.append(option);
      }
      select.onchange = () => show(0);
      filters.set(key,select); label.append(select); controls.append(label);
    }
    prev.onclick = () => show(offset-PAGE); next.onclick = () => show(offset+PAGE);
    controls.append(prev, position, next); root.append(controls,region); show(0);
    return root;
  }
  function create(panel, auth) {
    const picker = panel.querySelector('input'), alert = panel.querySelector('[role=alert]');
    const report = panel.querySelector('.research-report');
    let generation = 0;
    function clear() {
      generation++; picker.value = ''; alert.textContent = ''; report.replaceChildren();
    }
    function retire() { clear(); picker.disabled = true; }
    auth.onInvalidated(retire);
    auth.onReady(() => { picker.disabled = false; });
    picker.disabled = !auth.user || auth.accessInvalidated;
    document.addEventListener('click', event => { if (event.target.closest?.('#logout')) retire(); },true);
    window.addEventListener('pagehide',clear);
    new MutationObserver(records => {
      if (records.some(record => record.oldValue !== null)) clear();
    }).observe(panel,{attributes:true, attributeFilter:['open'], attributeOldValue:true});
    picker.onchange = async () => {
      const file = picker.files[0];
      clear();
      const active = generation, current = () => active === generation && panel.open && !picker.disabled && !auth.accessInvalidated;
      if (!file || !current()) return;
      if (file.size > LIMIT) { alert.textContent = 'Report exceeds 8 MiB.'; return; }
      try {
        const bytes = await file.arrayBuffer();
        if (!current()) return;
        const data = new TextDecoder('utf-8',{fatal:true}).decode(bytes);
        const doc = JSON.parse(data);
        validate(doc);
        // The CLI emits compact ASCII JSON. A round trip also rejects duplicate keys.
        check(data.trimEnd() === JSON.stringify(doc));
        report.replaceChildren(render(doc));
      } catch (_) {
        if (current()) alert.textContent = 'Invalid research report.';
      }
    };
    panel.hidden = false;
  }
  window.TraceResearchEvidence = Object.freeze({create});
})();
