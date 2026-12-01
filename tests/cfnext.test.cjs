const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const ts = require('typescript');
const YAML = require('yaml');

// Compile the TypeScript adapter in memory so tests can run with Node alone.
const source = fs.readFileSync(path.join(__dirname, '../src/lib/cfnext.ts'), 'utf8');
const compiled = ts.transpileModule(source, {
  compilerOptions: {
    module: ts.ModuleKind.CommonJS,
    target: ts.ScriptTarget.ES2020,
    esModuleInterop: true,
  },
}).outputText;
const moduleUnderTest = { exports: {} };
new Function('require', 'module', 'exports', compiled)(
  (id) => {
    if (id === 'yaml') return YAML;
    if (id === '@/lib/utils/fetch') return { fetchText: async () => '' };
    if (id === '@/lib/parsers') {
      return {
        parseConfig: () => ({
          enableRuleGenerator: true,
          overwriteOriginalRules: true,
          rulesets: [{ group: '🚀 节点选择', ruleset: '[]DOMAIN-SUFFIX,example.com' }],
          proxyGroups: [
            { name: '🚀 节点选择', type: 'select', proxies: ['.*'] },
            { name: '🐟 漏网之鱼', type: 'select', proxies: ['🚀 节点选择'] },
          ],
        }),
        loadAllRulesets: async () => ['DOMAIN-SUFFIX,example.com,🚀 节点选择'],
      };
    }
    throw new Error(`Unexpected dependency: ${id}`);
  },
  moduleUnderTest,
  moduleUnderTest.exports
);
const { convertCfnextClashYaml } = moduleUnderTest.exports;

const clashYaml = `
mixed-port: 7890
listeners:
  - name: old
    type: mixed
    port: 7891
    proxy: OldGroup
proxies:
  - name: 🇭🇰 香港 01
    type: vless
    server: example.com
    port: 443
    uuid: 00000000-0000-4000-8000-000000000000
    network: xhttp
    xhttp-opts:
      mode: stream-one
      path: /xhttp
  - name: 🇺🇲 美国 01
    type: trojan
    server: example.org
    port: 443
    password: secret
    network: ws
    ws-opts:
      path: /trojan
proxy-groups:
  - name: OldGroup
    type: select
    proxies:
      - 🇭🇰 香港 01
rules:
  - DOMAIN-SUFFIX,workers.dev,DIRECT
  - RULE-SET,old,OldGroup
  - MATCH,OldGroup
`;

test('preserves CFNext proxies while replacing groups and rules', async () => {
  const output = await convertCfnextClashYaml(clashYaml, {
    fetchConfigText: async () => '[custom]',
  });
  const parsed = YAML.parse(output);

  assert.equal(parsed.proxies[0]['xhttp-opts'].mode, 'stream-one');
  assert.equal(parsed.proxies[1]['ws-opts'].path, '/trojan');
  assert.equal(parsed.listeners, undefined);
  assert.deepEqual(
    parsed['proxy-groups'].map((group) => group.name),
    ['🚀 节点选择', '🐟 漏网之鱼']
  );
  assert.equal(parsed.rules[0], 'DOMAIN-SUFFIX,workers.dev,DIRECT');
  assert.ok(parsed.rules.includes('DOMAIN-SUFFIX,example.com,🚀 节点选择'));
  assert.equal(parsed.rules[parsed.rules.length - 1], 'MATCH,🐟 漏网之鱼');
});

test('rejects non-Clash bodies with 415', async () => {
  await assert.rejects(
    () => convertCfnextClashYaml('{"outbounds":[]}', { fetchConfigText: async () => '[custom]' }),
    (error) => error.status === 415
  );
});
