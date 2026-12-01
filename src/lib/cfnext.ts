/**
 * CFNext Clash YAML adapter.
 *
 * CFNext POSTs the subscription body it generated locally. For Clash
 * requests that body is already a complete YAML config whose proxies may
 * contain fields this service's older node parsers do not model (for
 * example VLESS XHTTP). This adapter therefore preserves the original
 * `proxies` array exactly and only replaces `proxy-groups` and `rules`
 * with the groups/rules generated from the ACL4SSR INI config.
 */

import YAML from 'yaml';
import { loadAllRulesets, parseConfig } from '@/lib/parsers';
import type { ProxyGroupConfig } from '@/lib/types/config';
import { fetchText } from '@/lib/utils/fetch';

export const CFNEXT_MAX_BODY_BYTES = 4 * 1024 * 1024;

export const DEFAULT_CFNEXT_CONFIG_URL =
  'https://github.com/chris202010/ACL4SSR/raw/refs/heads/A/3.ini';

const SPECIAL_PROXIES = new Set(['DIRECT', 'REJECT']);
const DEFAULT_TEST_URL = 'http://www.gstatic.com/generate_204';

export class CfnextConvertError extends Error {
  status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = 'CfnextConvertError';
    this.status = status;
  }
}

interface ClashProxy {
  name: string;
  [key: string]: unknown;
}

interface ClashConfig {
  proxies?: unknown;
  rules?: unknown;
  [key: string]: unknown;
}

interface GeneratedGroup {
  name: string;
  type: string;
  proxies: string[];
  url?: string;
  interval?: number;
  tolerance?: number;
  strategy?: string;
}

export interface CfnextConvertOptions {
  configUrl?: string;
  fetchConfigText?: (url: string) => Promise<string>;
  loadRules?: typeof loadAllRulesets;
}

/**
 * Convert a CFNext-generated Clash YAML body with an ACL4SSR INI config.
 *
 * Only Clash YAML is supported in this first phase. Other CFNext output
 * formats (sing-box JSON, Surge text, plain node lists, ...) fail with
 * 415 instead of being silently returned in the wrong format.
 */
export async function convertCfnextClashYaml(
  content: string,
  options: CfnextConvertOptions = {}
): Promise<string> {
  if (!content.trim()) {
    throw new CfnextConvertError(400, 'Empty subscription content');
  }

  const config = parseClashConfig(content);
  const proxies = getProxies(config);
  const proxyNames = proxies.map((proxy) => proxy.name);

  const configUrl =
    options.configUrl || process.env.CFNEXT_CONFIG_URL || DEFAULT_CFNEXT_CONFIG_URL;

  if (!/^https?:\/\//i.test(configUrl)) {
    throw new CfnextConvertError(500, 'Invalid CFNEXT_CONFIG_URL');
  }

  let configText: string;
  try {
    configText = options.fetchConfigText
      ? await options.fetchConfigText(configUrl)
      : await fetchText(configUrl, { timeout: 30000 });
  } catch {
    throw new CfnextConvertError(502, 'Failed to fetch ACL4SSR config');
  }

  if (!configText.trim()) {
    throw new CfnextConvertError(502, 'ACL4SSR config is empty');
  }

  const parsedConfig = parseConfig(configText);
  const groups = pruneGroups(generateGroups(parsedConfig.proxyGroups, proxyNames), proxyNames);

  if (groups.length === 0) {
    throw new CfnextConvertError(502, 'No proxy groups generated from config');
  }

  let rules: string[] = [];
  if (parsedConfig.enableRuleGenerator && parsedConfig.rulesets.length > 0) {
    try {
      rules = options.loadRules
        ? await options.loadRules(parsedConfig.rulesets, configUrl)
        : await loadAllRulesets(parsedConfig.rulesets, configUrl);
    } catch {
      throw new CfnextConvertError(502, 'Failed to load rulesets');
    }
  }

  config['proxy-groups'] = groups;
  config.rules = finalizeRules(rules, groups, getOriginalRules(config));

  // CFNext listeners may point at proxy groups that no longer exist after
  // the ACL4SSR groups replace the original ones.
  delete config.listeners;

  return YAML.stringify(config, { lineWidth: 0 });
}

function parseClashConfig(content: string): ClashConfig {
  let parsed: unknown;
  try {
    parsed = YAML.parse(content);
  } catch {
    throw new CfnextConvertError(415, 'Unsupported subscription format: expected Clash YAML');
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new CfnextConvertError(415, 'Unsupported subscription format: expected Clash YAML');
  }

  return parsed as ClashConfig;
}

function getProxies(config: ClashConfig): ClashProxy[] {
  if (!Array.isArray(config.proxies) || config.proxies.length === 0) {
    throw new CfnextConvertError(415, 'Unsupported subscription format: expected Clash YAML');
  }

  const proxies: ClashProxy[] = [];
  for (const proxy of config.proxies) {
    if (!proxy || typeof proxy !== 'object' || Array.isArray(proxy)) {
      throw new CfnextConvertError(415, 'Unsupported subscription format: invalid Clash proxy');
    }

    const name = (proxy as Record<string, unknown>).name;
    if (typeof name !== 'string' || !name.trim()) {
      throw new CfnextConvertError(415, 'Unsupported subscription format: invalid Clash proxy');
    }

    proxies.push(proxy as ClashProxy);
  }

  return proxies;
}

function getOriginalRules(config: ClashConfig): string[] {
  if (!Array.isArray(config.rules)) return [];
  return config.rules.filter((rule): rule is string => typeof rule === 'string');
}

function generateGroups(configs: ProxyGroupConfig[], proxyNames: string[]): GeneratedGroup[] {
  const groupNames = new Set(configs.map((config) => config.name));
  const groups: GeneratedGroup[] = [];

  for (const config of configs) {
    const resolved: string[] = [];
    const seen = new Set<string>();
    const add = (name: string) => {
      if (!seen.has(name)) {
        seen.add(name);
        resolved.push(name);
      }
    };
    const addMany = (names: string[]) => names.forEach(add);

    for (const entry of config.proxies) {
      if (SPECIAL_PROXIES.has(entry) || groupNames.has(entry) || proxyNames.includes(entry)) {
        add(entry);
      } else if (entry === '.*' || entry === '.+') {
        addMany(proxyNames);
      } else if (entry.startsWith('!!')) {
        const pattern = entry.substring(2);
        try {
          const regex = new RegExp(pattern, 'i');
          addMany(proxyNames.filter((name) => !regex.test(name)));
        } catch {
          // Ignore an invalid negative filter instead of failing the whole conversion.
        }
      } else {
        try {
          const regex = new RegExp(entry, 'i');
          addMany(proxyNames.filter((name) => regex.test(name)));
        } catch {
          // Ignore an invalid filter instead of failing the whole conversion.
        }
      }
    }

    if (resolved.length === 0) continue;

    const group: GeneratedGroup = {
      name: config.name,
      type: config.type,
      proxies: resolved,
    };

    if (config.type === 'url-test' || config.type === 'fallback' || config.type === 'load-balance') {
      group.url = config.url || DEFAULT_TEST_URL;
      group.interval = config.interval || 300;
    }

    if (config.type === 'url-test' && config.tolerance) {
      group.tolerance = config.tolerance;
    }

    if (config.type === 'load-balance') {
      group.strategy = config.strategy || 'consistent-hashing';
    }

    groups.push(group);
  }

  return groups;
}

function pruneGroups(groups: GeneratedGroup[], proxyNames: string[]): GeneratedGroup[] {
  let current = groups;

  while (true) {
    const validNames = new Set<string>([
      ...proxyNames,
      ...SPECIAL_PROXIES,
      ...current.map((group) => group.name),
    ]);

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

function finalizeRules(rules: string[], groups: GeneratedGroup[], originalRules: string[]): string[] {
  const groupNames = new Set(groups.map((group) => group.name));
  const fallback = pickFallbackGroup(groups);
  const validTargets = new Set<string>([...groupNames, ...SPECIAL_PROXIES]);

  let matchTarget = fallback;
  const remapped: string[] = [];

  for (const rule of rules) {
    if (/^MATCH,/i.test(rule)) {
      const target = rule.split(',')[1]?.trim();
      if (target && validTargets.has(target)) matchTarget = target;
      continue;
    }

    remapped.push(remapRuleTarget(rule, validTargets, fallback));
  }

  const finalRules: string[] = [];
  const seen = new Set<string>();
  const push = (rule: string) => {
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

function remapRuleTarget(rule: string, validTargets: Set<string>, fallback: string): string {
  if (/^(AND|OR|NOT),/i.test(rule)) {
    const match = rule.match(/^(.*),([^,]+)$/);
    if (match && !validTargets.has(match[2].trim())) {
      return `${match[1]},${fallback}`;
    }
    return rule;
  }

  const parts = rule.split(',');
  if (parts.length >= 3 && !validTargets.has(parts[2].trim())) {
    parts[2] = fallback;
    return parts.join(',');
  }

  return rule;
}

function preservedDirectRules(originalRules: string[]): string[] {
  const preserved: string[] = [];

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

function pickFallbackGroup(groups: GeneratedGroup[]): string {
  return (
    groups.find((group) => group.name === '🐟 漏网之鱼')?.name ||
    groups.find((group) => group.name === '🚀 节点选择')?.name ||
    groups.find((group) => group.type === 'select')?.name ||
    groups[0]?.name ||
    'DIRECT'
  );
}
