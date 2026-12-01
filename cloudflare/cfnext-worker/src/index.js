import { parse, stringify } from 'yaml';

const MAX_BODY_BYTES = 4 * 1024 * 1024;
const DEFAULT_CONFIG_URL = 'https://github.com/chris202010/ACL4SSR/raw/refs/heads/A/3.ini';
const ACL4SSR_BASE_URL = 'https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/';
const DEFAULT_TEST_URL = 'http://www.gstatic.com/generate_204';
const SPECIAL_PROXIES = new Set(['DIRECT', 'REJECT']);
const CACHE_TTL_MS = 10 * 60 * 1000;
const textCache = new Map();

const RULE_TYPE_MAP = {
  DOMAIN: 'DOMAIN',
  'DOMAIN-SUFFIX': 'DOMAIN-SUFFIX',
  'DOMAIN-KEYWORD': 'DOMAIN-KEYWORD',
  'IP-CIDR': 'IP-CIDR',
  'IP-CIDR6': 'IP-CIDR6',
  'SRC-IP-CIDR': 'SRC-IP-CIDR',
  'SRC-PORT': 'SRC-PORT',
  'DST-PORT': 'DST-PORT',
  GEOIP: 'GEOIP',
  MATCH: 'MATCH',
  FINAL: 'MATCH',
  'PROCESS-NAME': 'PROCESS-NAME',
  'USER-AGENT': 'DOMAIN-KEYWORD',
  'URL-REGEX': 'DOMAIN-KEYWORD',
};

class ConvertError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === '/health' && request.method === 'GET') {
      return new Response('ok', { headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
    }

    if (request.method !== 'POST' || (url.pathname !== '/api/cfnext' && url.pathname !== '/')) {
      return json({ error: 'Not found' }, 404);
    }

    if (!isAuthorized(url, env)) {
      return json({ error: 'Unauthorized' }, 401);
    }

    const contentLength = Number(request.headers.get('content-length') || 0);
    if (contentLength > MAX_BODY_BYTES) {
      return json({ error: 'Subscription content is too large' }, 413);
    }

    const body = await request.arrayBuffer();
    if (body.byteLength > MAX_BODY_BYTES) {
      return json({ error: 'Subscription content is too large' }, 413);
    }

    const content = new TextDecoder().decode(body);

    try {
      const output = await convertCfnextClashYaml(content, env);
      return new Response(output, {
        status: 200,
        headers: {
          'Content-Type': 'text/yaml; charset=utf-8',
          'Cache-Control': 'no-cache, no-store, must-revalidate',
          'profile-update-interval': '24',
        },
      });
    } catch (error) {
      if (error instanceof ConvertError) {
        return json({ error: error.message }, error.status);
      }
      console.error('CFNext conversion error:', error);
      return json({ error: 'Conversion failed' }, 500);
    }
  },
};

function json(body, status) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8' },
  });
}

function isAuthorized(url, env) {
  const expected = env.CFNEXT_CONVERTER_TOKEN;
  if (!expected) return true;

  const actual = url.searchParams.get('token') || '';
  if (actual.length !== expected.length) return false;

  let diff = 0;
  for (let i = 0; i < actual.length; i++) {
    diff |= actual.charCodeAt(i) ^ expected.charCodeAt(i);
  }
  return diff === 0;
}

async function convertCfnextClashYaml(content, env) {
  if (!content.trim()) {
    throw new ConvertError(400, 'Empty subscription content');
  }

  const config = parseClashConfig(content);
  const proxies = getProxies(config);
  const proxyNames = proxies.map((proxy) => proxy.name);
  const configUrl = env.CFNEXT_CONFIG_URL || DEFAULT_CONFIG_URL;

  if (!/^https?:\/\//i.test(configUrl)) {
    throw new ConvertError(500, 'Invalid CFNEXT_CONFIG_URL');
  }

  let configText;
  try {
    configText = await fetchTextCached(configUrl);
  } catch {
    throw new ConvertError(502, 'Failed to fetch ACL4SSR config');
  }

  if (!configText.trim()) {
    throw new ConvertError(502, 'ACL4SSR config is empty');
  }

  const parsedConfig = parseIni(configText);
  const groups = pruneGroups(generateGroups(parsedConfig.proxyGroups, proxyNames), proxyNames);

  if (groups.length === 0) {
    throw new ConvertError(502, 'No proxy groups generated from config');
  }

  const rules = parsedConfig.enableRuleGenerator
    ? await loadRules(parsedConfig.rulesets, configUrl)
    : [];

  config['proxy-groups'] = groups;
  config.rules = finalizeRules(rules, groups, getOriginalRules(config));
  delete config.listeners;

  return stringify(config, { lineWidth: 0 });
}

function parseClashConfig(content) {
  let parsed;
  try {
    parsed = parse(content);
  } catch {
    throw new ConvertError(415, 'Unsupported subscription format: expected Clash YAML');
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new ConvertError(415, 'Unsupported subscription format: expected Clash YAML');
  }

  return parsed;
}

function getProxies(config) {
  if (!Array.isArray(config.proxies) || config.proxies.length === 0) {
    throw new ConvertError(415, 'Unsupported subscription format: expected Clash YAML');
  }

  for (const proxy of config.proxies) {
    if (!proxy || typeof proxy !== 'object' || Array.isArray(proxy) || typeof proxy.name !== 'string' || !proxy.name.trim()) {
      throw new ConvertError(415, 'Unsupported subscription format: invalid Clash proxy');
    }
  }

  return config.proxies;
}

function getOriginalRules(config) {
  if (!Array.isArray(config.rules)) return [];
  return config.rules.filter((rule) => typeof rule === 'string');
}

function parseIni(content) {
  const config = { rulesets: [], proxyGroups: [], enableRuleGenerator: true };

  for (const rawLine of content.split('\n')) {
    const line = rawLine.trim();
    if (!line || line.startsWith(';') || line.startsWith('#')) continue;

    const eqIndex = line.indexOf('=');
    if (eqIndex === -1) continue;

    const key = line.substring(0, eqIndex).trim().toLowerCase();
    const value = line.substring(eqIndex + 1).trim();

    if (key === 'ruleset') {
      const commaIndex = value.indexOf(',');
      if (commaIndex !== -1) {
        const group = value.substring(0, commaIndex).trim();
        const ruleset = value.substring(commaIndex + 1).trim();
        if (group && ruleset) config.rulesets.push({ group, ruleset });
      }
    } else if (key === 'custom_proxy_group') {
      const group = parseProxyGroup(value);
      if (group) config.proxyGroups.push(group);
    } else if (key === 'enable_rule_generator') {
      config.enableRuleGenerator = value.toLowerCase() === 'true';
    }
  }

  return config;
}

function parseProxyGroup(value) {
  const parts = value.split('`');
  if (parts.length < 3) return null;

  const name = parts[0].trim();
  const type = parts[1].trim().toLowerCase();
  if (!name || !['select', 'url-test', 'fallback', 'load-balance', 'relay'].includes(type)) return null;

  const group = { name, type, proxies: [] };

  for (let i = 2; i < parts.length; i++) {
    const part = parts[i].trim();
    if (!part) continue;

    if (part.startsWith('[]')) {
      group.proxies.push(part.substring(2));
    } else if (part.startsWith('http://') || part.startsWith('https://')) {
      group.url = part;
    } else if (/^\d+/.test(part)) {
      const nums = part.split(',');
      if (nums[0]) group.interval = parseInt(nums[0], 10);
      if (nums.length >= 3 && nums[2]) group.tolerance = parseInt(nums[2], 10);
      else if (nums.length === 2 && nums[1]) group.tolerance = parseInt(nums[1], 10);
    } else {
      group.proxies.push(part);
    }
  }

  return group;
}

async function loadRules(rulesets, configUrl) {
  const chunks = await Promise.all(rulesets.map(async ({ group, ruleset }) => {
    if (ruleset.startsWith('[]')) {
      const rule = parseRuleLine(ruleset.substring(2), group);
      return rule ? [rule] : [];
    }

    try {
      const content = await fetchTextCached(resolveRulesetUrl(ruleset, configUrl));
      return parseRulesetContent(content, group);
    } catch {
      return [];
    }
  }));

  return chunks.flat();
}

function resolveRulesetUrl(ruleset, baseUrl) {
  if (ruleset.startsWith('http://') || ruleset.startsWith('https://')) return ruleset;

  const match = ruleset.match(/^rules\/ACL4SSR\/Clash\/(.+)$/i);
  if (match) return `${ACL4SSR_BASE_URL}${match[1]}`;

  if (baseUrl) {
    const baseDir = baseUrl.substring(0, baseUrl.lastIndexOf('/') + 1);
    return new URL(ruleset.replace(/^rules\//, ''), baseDir).href;
  }

  return ruleset;
}

function parseRulesetContent(content, targetGroup) {
  const rules = [];

  for (const rawLine of content.split('\n')) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#') || line.startsWith(';') || line.startsWith('//') || line.startsWith('payload:')) continue;

    let ruleLine = line;
    if (line.startsWith('- ')) {
      ruleLine = line.substring(2).trim();
      if ((ruleLine.startsWith("'") && ruleLine.endsWith("'")) || (ruleLine.startsWith('"') && ruleLine.endsWith('"'))) {
        ruleLine = ruleLine.slice(1, -1);
      }
    }

    const rule = parseRuleLine(ruleLine, targetGroup);
    if (rule) rules.push(rule);
  }

  return rules;
}

function parseRuleLine(line, targetGroup) {
  if (!line.includes(',') && isValidDomain(line)) {
    return `DOMAIN-SUFFIX,${line},${targetGroup}`;
  }

  const logicalRule = line.match(/^(AND|OR|NOT)\s*,\s*(\(.+\))$/i);
  if (logicalRule) {
    return `${logicalRule[1].toUpperCase()},${logicalRule[2]},${targetGroup}`;
  }

  const parts = line.split(',').map((part) => part.trim());
  const ruleType = parts[0]?.toUpperCase();
  const mappedType = RULE_TYPE_MAP[ruleType];
  if (!mappedType) return null;

  if (mappedType === 'MATCH') return `MATCH,${targetGroup}`;

  const value = parts[1];
  if (!value) return null;

  if ((mappedType === 'DST-PORT' || mappedType === 'SRC-PORT') && value.includes('/')) return null;

  let rule = `${mappedType},${value},${targetGroup}`;
  const options = parts.slice(2).join(',');
  if (options) rule += `,${options}`;
  else if (mappedType === 'IP-CIDR' || mappedType === 'IP-CIDR6') rule += ',no-resolve';

  return rule;
}

function isValidDomain(str) {
  return /^[a-zA-Z0-9]([a-zA-Z0-9-]*\.)+[a-zA-Z]{2,}$/.test(str) ||
    /^\+\.[a-zA-Z0-9]([a-zA-Z0-9-]*\.)*[a-zA-Z]{2,}$/.test(str);
}

async function fetchTextCached(url) {
  const cached = textCache.get(url);
  if (cached && cached.expires > Date.now()) return cached.text;

  const response = await fetch(url, {
    headers: { 'User-Agent': 'cfnext-subconverter-worker/0.1.0' },
  });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);

  const text = await response.text();
  textCache.set(url, { text, expires: Date.now() + CACHE_TTL_MS });
  return text;
}

function generateGroups(configs, proxyNames) {
  const groupNames = new Set(configs.map((config) => config.name));
  const groups = [];

  for (const config of configs) {
    const resolved = [];
    const seen = new Set();
    const add = (name) => {
      if (!seen.has(name)) {
        seen.add(name);
        resolved.push(name);
      }
    };
    const addMany = (names) => names.forEach(add);

    for (const entry of config.proxies) {
      if (SPECIAL_PROXIES.has(entry) || groupNames.has(entry) || proxyNames.includes(entry)) {
        add(entry);
      } else if (entry === '.*' || entry === '.+') {
        addMany(proxyNames);
      } else if (entry.startsWith('!!')) {
        try {
          const regex = new RegExp(entry.substring(2), 'i');
          addMany(proxyNames.filter((name) => !regex.test(name)));
        } catch {}
      } else {
        try {
          const regex = new RegExp(entry, 'i');
          addMany(proxyNames.filter((name) => regex.test(name)));
        } catch {}
      }
    }

    if (resolved.length === 0) continue;

    const group = { name: config.name, type: config.type, proxies: resolved };
    if (config.type === 'url-test' || config.type === 'fallback' || config.type === 'load-balance') {
      group.url = config.url || DEFAULT_TEST_URL;
      group.interval = config.interval || 300;
    }
    if (config.type === 'url-test' && config.tolerance) group.tolerance = config.tolerance;
    if (config.type === 'load-balance') group.strategy = config.strategy || 'consistent-hashing';

    groups.push(group);
  }

  return groups;
}

function pruneGroups(groups, proxyNames) {
  let current = groups;

  while (true) {
    const validNames = new Set([...proxyNames, ...SPECIAL_PROXIES, ...current.map((group) => group.name)]);
    const next = current
      .map((group) => ({
        ...group,
        proxies: group.proxies.filter((name) => name !== group.name && validNames.has(name)),
      }))
      .filter((group) => group.proxies.length > 0);

    if (next.length === current.length && next.every((group, index) => group.proxies.length === current[index].proxies.length)) {
      return next;
    }

    current = next;
  }
}

function finalizeRules(rules, groups, originalRules) {
  const validTargets = new Set([...groups.map((group) => group.name), ...SPECIAL_PROXIES]);
  const fallback = pickFallbackGroup(groups);
  let matchTarget = fallback;
  const remapped = [];

  for (const rule of rules) {
    if (/^MATCH,/i.test(rule)) {
      const target = rule.split(',')[1]?.trim();
      if (target && validTargets.has(target)) matchTarget = target;
      continue;
    }
    remapped.push(remapRuleTarget(rule, validTargets, fallback));
  }

  const finalRules = [];
  const seen = new Set();
  const push = (rule) => {
    if (!seen.has(rule)) {
      seen.add(rule);
      finalRules.push(rule);
    }
  };

  for (const rule of preservedDirectRules(originalRules)) push(rule);
  for (const rule of remapped) push(rule);
  push(`MATCH,${matchTarget}`);

  return finalRules;
}

function remapRuleTarget(rule, validTargets, fallback) {
  if (/^(AND|OR|NOT),/i.test(rule)) {
    const match = rule.match(/^(.*),([^,]+)$/);
    if (match && !validTargets.has(match[2].trim())) return `${match[1]},${fallback}`;
    return rule;
  }

  const parts = rule.split(',');
  if (parts.length >= 3 && !validTargets.has(parts[2].trim())) {
    parts[2] = fallback;
    return parts.join(',');
  }

  return rule;
}

function preservedDirectRules(originalRules) {
  const preserved = [];

  originalRules.forEach((rule, index) => {
    if (index < 8 && /^(DOMAIN|DOMAIN-SUFFIX),[^,]+,DIRECT(?:,no-resolve)?$/i.test(rule)) {
      preserved.push(rule);
    }
  });

  for (const suffix of ['pages.dev', 'workers.dev']) {
    const rule = `DOMAIN-SUFFIX,${suffix},DIRECT`;
    if (!preserved.includes(rule)) preserved.push(rule);
  }

  return preserved;
}

function pickFallbackGroup(groups) {
  return groups.find((group) => group.name === '🐟 漏网之鱼')?.name ||
    groups.find((group) => group.name === '🚀 节点选择')?.name ||
    groups.find((group) => group.type === 'select')?.name ||
    groups[0]?.name ||
    'DIRECT';
}
