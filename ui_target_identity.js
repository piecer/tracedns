/* Shared identity and storage names. No UI, requests or mutable application state. */
(function(root, factory){
  const api = factory();
  if(typeof module === 'object' && module.exports) module.exports = api;
  else root.TraceTargetIdentity = api;
})(globalThis.window || globalThis, () => {
  'use strict';
  function normalizeDomainName(domain){
    return String(domain || '').trim().replace(/\.+$/, '').toLowerCase();
  }

  function domainConfigIdentity(domainObj){
    if(!domainObj || typeof domainObj !== 'object'){
      return normalizeDomainName(domainObj);
    }
    const name = normalizeDomainName(domainObj.name);
    const type = String(domainObj.type || 'A').trim().toUpperCase() || 'A';
    if(domainObj.resolver_group_id) return `${name}|DNS|${type}|${domainObj.resolver_group_id}`;
    if(type === 'RPC'){
      return `${String(domainObj.name || '').trim().toLowerCase()}|RPC|${domainObj.rpc_profile ?? 'polygon_aes_gcm_v1'}`;
    }
    if(type === 'DHT'){
      // A DHT name is a display label, not a DNS name (a trailing dot is literal).
      const label = String(domainObj.name || '').trim().toLowerCase();
      return `${label}|DHT|${String(domainObj.dht_public_key || '').toLowerCase()}`;
    }
    if(type === 'ENS'){
      const textKey = String(domainObj.ens_text_key || 'ipv6').trim() || 'ipv6';
      const node = String(domainObj.ens_node || '').trim().toLowerCase();
      const resolver = String(domainObj.ens_resolver || '').trim().toLowerCase();
      return `${name}|ENS|${textKey}|${node}|${resolver}`;
    }
    if(type === 'SNS'){
      const textKey = String(domainObj.ens_text_key || 'TXT').trim() || 'TXT';
      return `${name}|SNS|${textKey}`;
    }
    return name;
  }

  // Match startup's first-identity-wins rule. Only bare strings are lists;
  // structured targets retain their literal labels, options and resolver groups.
  function domainConfigRows(domains){
    const rows = new Map();
    const add = target => {
      if(!String(target.name ?? '').trim()) return;
      const key = domainConfigIdentity(target);
      if(!rows.has(key)) rows.set(key, target);
    };
    for(const item of Array.isArray(domains) ? domains : [domains]){
      if(typeof item === 'string'){
        // config_manager._plain_names uses comma plus Python splitlines().
        for(const name of item.split(/[,\r\n\v\f\x1c-\x1e\x85\u2028\u2029]/)) add({name:name.trim(), type:'A'});
      }else if(item && typeof item === 'object' && !Array.isArray(item)){
        add(item);
      }else if(item !== null){
        throw new Error('Invalid saved configuration');
      }
    }
    return [...rows.values()];
  }

  function domainStorageName(target){
    const name = String(typeof target === 'string' ? target : (target && target.name) || '').trim();
    const type = String(target?.type || '').trim().toUpperCase();
    if(type === 'RPC'){
      return `${name} [RPC:${target.rpc_profile ?? 'polygon_aes_gcm_v1'}]`;
    }
    if(type === 'DHT'){
      return `${name} [DHT:${String(target.dht_public_key || '').toLowerCase()}]`;
    }
    const storageName = name.replace(/\.+$/, '');
    if(target?.resolver_group_id) return `${storageName.toLowerCase()} [DNS:${type}:${target.resolver_group_id}]`;
    if(type === 'ENS' || type === 'SNS'){
      const key = String(target.ens_text_key || '').trim() || (type === 'ENS' ? 'ipv6' : 'TXT');
      const node = type === 'ENS' && String(target.ens_node || '').trim();
      const resolver = type === 'ENS' && String(target.ens_resolver || '').trim();
      return `${storageName} [${type}:${key}${node ? ' node:'+node : ''}${resolver ? ' resolver:'+resolver : ''}]`;
    }
    return storageName;
  }

  return {normalizeDomainName, domainConfigIdentity, domainConfigRows, domainStorageName};
});
