import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const source = readFileSync(new URL('./bettbox-chain-template.js', import.meta.url), 'utf8');
const startMarker = '/*__CLAUDEGUARD_LANDING_TEMPLATES__*/';
const endMarker = '/*__END_CLAUDEGUARD_LANDING_TEMPLATES__*/';
const relay = { name: '美国中转01', type: 'socks5', server: '192.0.2.1', port: 1080 };
const slot = (code, changes = {}) => ({
  slot: code, name: `住宅${code}`, group: `链式落地${code}`, enabled: true,
  server: '198.51.100.11', port: 1080, username: 'user', password: 'secret', udp: true,
  ...changes,
});
function render(slots, options = {}, globals = {}) {
  const begin = source.indexOf(startMarker) + startMarker.length;
  const end = source.indexOf(endMarker);
  const script = `${source.slice(0, begin)} ${JSON.stringify(slots)} ${source.slice(end)}\n` +
    `Object.assign(ruleOptionsEnable, ${JSON.stringify(options)}); main(input);`;
  return JSON.parse(JSON.stringify(vm.runInNewContext(script, {
    input: { proxies: [relay, { ...relay, name: '日本中转02' }] }, ...globals,
  })));
}
function aiGroup(config) {
  const ai = config['proxy-groups'].find((group) => group.name === 'AI');
  assert.ok(ai, 'AI group must exist');
  return ai;
}
function assertFixed(config, target = '住宅A') {
  const ai = aiGroup(config);
  assert.equal(ai.type, 'select');
  assert.deepEqual(ai.proxies, [target]);
  assert.equal(ai['default-selected'], target);
  assert.equal(ai['empty-fallback'], 'REJECT');
  assert.ok(config.rules.includes('PROCESS-NAME,Claude.exe,AI'));
  const privateDirect = config.rules.indexOf('RULE-SET,private,DIRECT');
  assert.ok(config.rules.indexOf('PROCESS-NAME,Claude.exe,AI') < privateDirect);
  assert.ok(config.rules.indexOf('RULE-SET,ai,AI') < privateDirect);
  assert.ok(config.rules.indexOf('RULE-SET,openai_ip,AI') < privateDirect);
  assert.ok(config.rules.indexOf('RULE-SET,ai,AI') < config.rules.indexOf('RULE-SET,geolocation-cn,直连'));
  assert.ok(config.rules.indexOf('RULE-SET,openai_ip,AI') < config.rules.indexOf('RULE-SET,cn_ip,直连'));
}

test('fixed residence is the sole AI option across group settings', () => {
  for (const options of [{}, { 分流组添加所有节点: true }, { 极简国内外分流模式: true },
    { AI: false }, { AI: false, 极简国内外分流模式: true },
    { 生成地区自动选择组: true, 隐藏地区手动选择组: true }]) {
    const config = render([slot('A'), slot('B')], options);
    assertFixed(config);
    const fixed = config.proxies.find((proxy) => proxy.name === '住宅A');
    assert.equal(fixed['dialer-proxy'], '链式落地A');
    const chain = config['proxy-groups'].find((group) => group.name === fixed['dialer-proxy']);
    assert.ok(chain.proxies.length > 0);
    assert.ok(chain.proxies.every((name) => !['住宅A', '住宅B', 'AI', 'DIRECT', 'REJECT'].includes(name)));
  }
});

test('failed first configured residence never selects another slot', () => {
  for (const changes of [{ server: '127.0.0.1' }, { server: '' }, { port: 0 },
    { port: 65536 }, { username: 'REPLACE_ME' }, { name: 'AI' },
    { name: '美国' }, { name: '美国-A' }, { group: '住宅A' },
    { group: 'DIRECT' }, { group: '' }, { name: '' }]) {
    assertFixed(render([slot('A', changes), slot('B')]), 'REJECT');
  }
});

test('disabled chain generation fails closed in both modes', () => {
  for (const minimal of [true, false]) {
    assertFixed(render([slot('A'), slot('B')], {
      生成链式落地节点与分组: false, 极简国内外分流模式: minimal,
    }), 'REJECT');
  }
});

test('first enabled slot follows configuration order and disabled slots are ignored', () => {
  assertFixed(render([slot('A', { enabled: false }), slot('B'), slot('C')]), '住宅B');
  assertFixed(render([slot('C'), slot('A')]), '住宅C');
});

test('duplicate names, groups and slots fail closed', () => {
  for (const changes of [{ name: '住宅A' }, { group: '链式落地A' },
    { name: '链式落地A' }, { slot: 'A' }]) {
    assertFixed(render([slot('A'), slot('B', changes)]), 'REJECT');
  }
});

test('no configured residence retains ordinary subscription routing', () => {
  const config = render([slot('A', { enabled: false })]);
  assert.ok(aiGroup(config).proxies.includes('默认代理'));
  assert.ok(config.proxies.some((proxy) => proxy.name.includes('美国中转01')));
  assert.ok(!config.proxies.some((proxy) => proxy.name === '住宅A'));
  const disabled = render([], { AI: false });
  assert.ok(!disabled['proxy-groups'].some((group) => group.name === 'AI'));
  assert.ok(!disabled.rules.includes('PROCESS-NAME,Claude.exe,AI'));
});

test('priority custom direct rules cannot precede protected AI rules', () => {
  const config = render([slot('A')], {}, {
    bettboxRoutes: [{ name: '自定义直连', target: '直连', sets: [{ tag: 'category-ai-!cn' }] }],
  });
  assertFixed(config);
});

test('subscription node collisions cannot replace the fixed landing or its dialer group', () => {
  const config = render([slot('A')], {}, {
    input: { proxies: [relay, { ...relay, name: '住宅A' }, { ...relay, name: '链式落地A' }] },
  });
  assertFixed(config);
  const names = [...config.proxies, ...config['proxy-groups']].map((item) => item.name);
  assert.equal(names.length, new Set(names).size);
  const fixed = config.proxies.find((proxy) => proxy.name === '住宅A');
  assert.equal(fixed.server, '198.51.100.11');
  assert.equal(fixed['dialer-proxy'], '链式落地A');
  assert.ok(config.proxies.some((proxy) => proxy.name === '住宅A 2'));
});

test('legacy active slots without enabled property remain fixed', () => {
  const legacy = slot('A');
  delete legacy.enabled;
  assertFixed(render([legacy, slot('B')]));
});
