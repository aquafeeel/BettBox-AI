'use strict'

const assert = require('node:assert/strict')
const { spawnSync } = require('node:child_process')
const path = require('node:path')
const test = require('node:test')
const { validateArguments, childArguments, endpoint, completionRecord, workspaceRoot } = require('./ManagedNodeAppContainerProbe.cjs')

test('the ordinary-user fixture may write only its fixed run project', () => {
  const run = '20261222T003000Z'
  const root = 'C:\\Users\\BettBoxAILab1234abcd\\BettBoxAIUserLaunch\\' + run
  assert.equal(workspaceRoot(run, '', root), 'C:\\BettBox-AI-Acceptance\\Protocol\\' + run)
  assert.equal(workspaceRoot(run, root, root), root)
  for (const candidate of [root + '\\extra', root + 'other', root.replace('BettBoxAILab1234abcd', 'Administrator'), root.replace('BettBoxAIUserLaunch', '..'), '\\\\server\\share\\' + run]) {
    assert.throws(() => workspaceRoot(run, candidate, candidate))
  }
  assert.throws(() => workspaceRoot(run, root, root + '\\different'))
})

test('only an explicitly finished fixed network result may complete a held runtime', () => {
  assert.equal(completionRecord(['system-dns', '20261221T120000Z', 'node-test'], 10), 'finished|system-dns|20261221T120000Z|node-test|10')
  assert.equal(completionRecord(['proxy', '20261221T120000Z', 'node-test'], 0), 'finished|proxy|20261221T120000Z|node-test|0')
  assert.throws(() => completionRecord(['proxy', '20261221T120000Z', 'node-test'], 20))
  assert.throws(() => completionRecord(['shell', '20261221T120000Z', 'node-test'], 10))
})

test('only fixed modes, a fixed run identity and bounded labels are accepted', () => {
  for (const mode of ['tcp4', 'proxy', 'system-dns', 'child-proxy']) {
    assert.equal(validateArguments([mode, '20261221T120000Z', 'node-test']), true)
  }
  for (const args of [[], ['proxy', '../run', 'node-test'], ['shell', '20261221T120000Z', 'node-test'], ['proxy', '20261221T120000Z', 'a'.repeat(50)], ['proxy', '20261221T120000Z', 'bad label']]) {
    assert.equal(validateArguments(args), false)
  }
})

test('native child arguments remain fixed tokens and the marker fits the native bound', () => {
  assert.deepEqual(childArguments('identity', '20261221T120000Z', 'node-test'), ['identity', '20261221T120000Z', 'node-test-identity'])
  assert.deepEqual(childArguments('proxy', '20261221T120000Z', 'node-test'), ['proxy', '20261221T120000Z', 'node-test'])
  assert.throws(() => childArguments('shell', '20261221T120000Z', 'node-test'))
})

test('the runtime accepts only reserved direct and exact loopback proxy endpoints', () => {
  assert.deepEqual(endpoint('tcp4'), { host: '192.0.2.20', port: 18766 })
  assert.deepEqual(endpoint('proxy'), { host: '127.0.0.1', port: 17890 })
  assert.throws(() => endpoint('https://example.com'))
})

test('execution on the ordinary build host is rejected before probe effects', () => {
  const result = spawnSync(process.execPath, [path.join(__dirname, 'ManagedNodeAppContainerProbe.cjs'), 'proxy', '20261221T120000Z', 'host-refusal'], { env: { ...process.env, COMPUTERNAME: 'BUILD-HOST' }, timeout: 5000, encoding: 'utf8' })
  assert.equal(result.error, undefined)
  assert.equal(result.status, 20)
  assert.match(result.stderr, /disposable protected guest/)
})
