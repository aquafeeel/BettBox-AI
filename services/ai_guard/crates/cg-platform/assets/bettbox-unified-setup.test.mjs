import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const source = readFileSync(new URL('./bettbox-unified-setup.js', import.meta.url), 'utf8');
const residential = {
  name: '__ClaudeGuard_Residential', type: 'socks5', server: '198.51.100.8',
  port: 1080, username: 'user', password: 'secret', udp: false, 'dialer-proxy': 'Airport',
};
const base = () => ({
  mode: 'rule', proxies: [{ name: 'Airport', type: 'trojan', server: '192.0.2.1', port: 443 }],
  'proxy-groups': [{ name: 'Existing', type: 'select', proxies: ['Airport', 'DIRECT'] }],
  dns: { enable: true, nameserver: ['1.1.1.1'] }, 'mixed-port': 7890,
  rules: ['PROCESS-NAME,Other.exe,DIRECT', 'MATCH,Existing'],
});
function run(config, proxy = residential, processes = ['Claude.exe']) {
  const script = source.replace('/*__CG_PROXY__*/null', JSON.stringify(proxy))
    .replace('/*__CG_PROCESSES__*/[]', JSON.stringify(processes));
  return JSON.parse(JSON.stringify(vm.runInNewContext(`${script}\nmain(input)`, { input: config })));
}

test('additive setup preserves all unrelated routing and configuration', () => {
  const original = base();
  const result = run(structuredClone(original));
  for (const key of ['proxy-groups', 'dns', 'mixed-port', 'mode']) {
    assert.deepEqual(result[key], original[key]);
  }
  assert.deepEqual(result.proxies.slice(0, -1), original.proxies);
  assert.deepEqual(result.rules.slice(-original.rules.length), original.rules);
  assert.equal(result.rules[0], 'PROCESS-NAME,claude.exe,__ClaudeGuard_Residential');
  assert.equal(result['find-process-mode'], 'strict');
  assert.deepEqual(result.proxies.at(-1), residential);
});

test('one fixed residential outbound has no fallback or alternate residential option', () => {
  const result = run(base(), residential, ['Claude.exe', 'ChatGPT.exe']);
  assert.equal(result.proxies.filter(p => p.name === residential.name).length, 1);
  assert.equal(result.proxies.at(-1)['dialer-proxy'], 'Airport');
  assert.deepEqual(result['proxy-groups'], base()['proxy-groups']);
  assert.ok(result.rules.slice(0, 2).every(rule => rule.endsWith(',__ClaudeGuard_Residential')));
});

test('SOCKS5 credentials remain data with JavaScript metacharacters', () => {
  const password = "'\"\\\n;throw new Error('injected');//";
  assert.equal(run(base(), { ...residential, password }).proxies.at(-1).password, password);
});

test('bad root input fails explicitly', () => {
  for (const value of [null, [], 'config']) assert.throws(() => run(value));
});

test('missing, chained, or conflicting relay fails closed without replacing other nodes', () => {
  for (const change of [
    c => { c.proxies = []; },
    c => { c.proxies[0]['dialer-proxy'] = 'Another'; },
    c => { c['proxy-groups'].push({ name: 'Airport', type: 'select', proxies: ['DIRECT'] }); },
    c => { c.proxies.push({ ...residential, password: 'foreign' }); },
    c => { c['proxy-groups'].push({ name: residential.name, type: 'select', proxies: ['DIRECT'] }); },
  ]) {
    const config = base();
    change(config);
    const proxies = structuredClone(config.proxies);
    const result = run(config);
    assert.equal(result.rules[0], 'PROCESS-NAME,claude.exe,REJECT');
    assert.deepEqual(result.proxies, proxies);
  }
});

test('invalid residential configuration rejects protected requests', () => {
  for (const proxy of [null, { ...residential, port: 0 }, { ...residential, port: 65536 },
    { ...residential, server: '' }, { ...residential, type: 'direct' }]) {
    assert.equal(run(base(), proxy).rules[0], 'PROCESS-NAME,claude.exe,REJECT');
  }
});

test('process injection is refused and duplicate choices produce one rule', () => {
  for (const processes of [[], ['Claude.exe,DIRECT'], ['../Claude.exe'], ['Claude.exe\nMATCH,DIRECT']]) {
    assert.throws(() => run(base(), residential, processes));
  }
  const config = run(base(), residential, ['Claude.exe', 'claude.exe']);
  assert.equal(config.rules.filter(r => r.startsWith('PROCESS-NAME,claude.exe,')).length, 1);
});

test('only probe domains of the daemon are routed, leaving notification destinations unchanged', () => {
  const config = run(base());
  const daemonRules = config.rules.filter(rule => rule.includes('claudeguard-daemon.exe'));
  assert.ok(daemonRules.length >= 3);
  assert.ok(daemonRules.every(rule => rule.startsWith('AND,') && rule.includes('(DOMAIN,')));
  assert.ok(daemonRules.every(rule => !rule.includes('feishu') && !rule.includes('larksuite')));
  assert.ok(!config.rules.some(rule => /^PROCESS-NAME,(cg-daemon|claudeguard-daemon)\.exe,/i.test(rule)));
});

test('reapplying the same generated script is idempotent', () => {
  const first = run(base());
  assert.deepEqual(run(structuredClone(first)), first);
});
