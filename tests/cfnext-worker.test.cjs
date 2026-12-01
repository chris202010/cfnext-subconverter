const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const YAML = require('yaml');

const ini = [
  '[custom]',
  'ruleset=🚀 节点选择,[]DOMAIN-SUFFIX,example.com',
  'ruleset=🐟 漏网之鱼,[]FINAL',
  'custom_proxy_group=🚀 节点选择`select`.*',
  'custom_proxy_group=🐟 漏网之鱼`select`[]🚀 节点选择',
  'enable_rule_generator=true',
].join('\n');

const clashYaml = `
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
proxy-groups:
  - name: OldGroup
    type: select
    proxies:
      - 🇭🇰 香港 01
rules:
  - DOMAIN-SUFFIX,workers.dev,DIRECT
  - MATCH,OldGroup
`;

async function loadWorker() {
  const moduleUrl = pathToFileURL(path.join(__dirname, '../cloudflare/cfnext-worker/src/index.js')).href;
  return (await import(moduleUrl)).default;
}

test('Cloudflare Worker preserves CFNext proxies and applies groups', async () => {
  const originalFetch = global.fetch;
  global.fetch = async (url) => {
    if (String(url).includes('3.ini')) return new Response(ini);
    return new Response('', { status: 404 });
  };

  try {
    const worker = await loadWorker();
    const response = await worker.fetch(
      new Request('https://example.com/api/cfnext?token=secret', {
        method: 'POST',
        body: clashYaml,
        headers: { 'Content-Type': 'text/plain; charset=utf-8' },
      }),
      { CFNEXT_CONVERTER_TOKEN: 'secret' }
    );

    assert.equal(response.status, 200);
    const parsed = YAML.parse(await response.text());
    assert.equal(parsed.proxies[0]['xhttp-opts'].mode, 'stream-one');
    assert.deepEqual(parsed['proxy-groups'].map((group) => group.name), ['🚀 节点选择', '🐟 漏网之鱼']);
    assert.equal(parsed.rules[parsed.rules.length - 1], 'MATCH,🐟 漏网之鱼');
  } finally {
    global.fetch = originalFetch;
  }
});

test('Cloudflare Worker rejects non-Clash bodies with 415', async () => {
  const worker = await loadWorker();
  const response = await worker.fetch(
    new Request('https://example.com/api/cfnext', { method: 'POST', body: '{"outbounds":[]}' }),
    {}
  );

  assert.equal(response.status, 415);
});
