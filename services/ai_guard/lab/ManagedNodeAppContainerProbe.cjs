'use strict'

// Fixed offline compatibility fixture. It never loads an Agent or an account.
const fs = require('node:fs')
const path = require('node:path')
const net = require('node:net')
const dns = require('node:dns')
const { spawnSync } = require('node:child_process')

function validateArguments(args) {
  return args.length === 3 && ['tcp4', 'proxy', 'system-dns', 'child-proxy'].includes(args[0]) &&
    /^[0-9]{8}T[0-9]{6}Z$/.test(args[1]) && /^[a-z][a-z0-9-]{0,43}$/.test(args[2])
}

function childArguments(mode, run, label) {
  if (!['identity', 'proxy'].includes(mode) || !validateArguments(['proxy', run, label])) throw new Error('Invalid fixed child operation')
  return [mode, run, mode === 'identity' ? label + '-identity' : label]
}

function endpoint(mode) {
  if (mode === 'tcp4') return { host: '192.0.2.20', port: 18766 }
  if (mode === 'proxy') return { host: '127.0.0.1', port: 17890 }
  throw new Error('Unknown fixed endpoint')
}

function completionRecord(args, code) {
  if (!validateArguments(args) || ![0, 10].includes(code)) throw new Error('No completed fixed network result')
  return ['finished', ...args, code].join('|')
}

function workspaceRoot(run, workspace, workingDirectory) {
  if (!workspace) return path.win32.join('C:\\BettBox-AI-Acceptance\\Protocol', run)
  const pattern = /^C:\\Users\\BettBoxAILab[0-9a-f]{8}\\BettBoxAIUserLaunch\\[0-9]{8}T[0-9]{6}Z$/
  if (!pattern.test(workspace) || workspace !== workingDirectory || path.win32.basename(workspace) !== run) throw new Error('Unexpected ordinary-user fixture workspace')
  return workspace
}

function invokeNative(mode, run, label, root) {
  const handles = []
  try {
    handles.push(fs.openSync(path.join(root, label + '.node-input'), 'w+'))
    handles.push(fs.openSync(path.join(root, label + '.node-output'), 'w'))
    handles.push(fs.openSync(path.join(root, label + '.node-error'), 'w'))
    const result = spawnSync(path.join(__dirname, 'ManagedUnlistedChildProbe.exe'), childArguments(mode, run, label), {
      shell: false, windowsHide: true, timeout: 5000, stdio: handles
    })
    if (result.error || ![0, 10].includes(result.status)) throw result.error || new Error('Native child runtime failed ' + result.status)
    return result.status
  } finally {
    for (const handle of handles) fs.closeSync(handle)
  }
}

function exchange(mode, label) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection(endpoint(mode))
    let pending = ''
    let tunneled = mode !== 'proxy'
    let finished = false
    function complete(error) {
      if (finished) return
      finished = true
      socket.destroy()
      if (error) reject(error)
      else resolve()
    }
    socket.setTimeout(3000, () => complete(new Error('The fixed connection timed out')))
    socket.once('error', complete)
    socket.once('end', () => complete(new Error('The fixed connection ended before its echo')))
    socket.once('connect', () => {
      if (tunneled) socket.write(label + '\n')
      else socket.write('CONNECT 192.0.2.20:18766 HTTP/1.1\r\nHost: 192.0.2.20:18766\r\n\r\n')
    })
    socket.on('data', chunk => {
      pending += chunk.toString('ascii')
      if (pending.length > 8192) return complete(new Error('Oversized fixture response'))
      if (!tunneled) {
        const end = pending.indexOf('\r\n\r\n')
        if (end < 0) return
        if (!/^HTTP\/1\.[01] 200 /.test(pending)) return complete(new Error('The fixed proxy CONNECT failed'))
        pending = pending.slice(end + 4)
        tunneled = true
        socket.write(label + '\n')
      }
      const end = pending.indexOf('\n')
      if (end >= 0) complete(pending.slice(0, end + 1) === 'OK:' + label + '\n' ? undefined : new Error('Unexpected fixture echo'))
    })
  })
}

function lookup(run, label) {
  return new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error('The fixed system DNS query timed out')), 3000)
    dns.lookup(label + '.' + run + '.bettbox-ai.test', (error, address) => {
      clearTimeout(timeout)
      if (error || !address) reject(error || new Error('No synthetic DNS answer'))
      else resolve()
    })
  })
}

async function main(args) {
  // This check precedes all filesystem writes, child starts and networking.
  if (process.env.COMPUTERNAME !== 'AI-GUARD-PRO' || !validateArguments(args)) {
    console.error('This Node fixture requires the disposable protected guest')
    return 20
  }
  const [mode, run, label] = args
  const root = workspaceRoot(run, process.env.BETTBOX_AI_LAB_WORKSPACE, process.cwd())
  try {
    fs.writeFileSync(path.join(root, label + '.node-started.json'), JSON.stringify({
      started: true, executable: process.execPath, node: process.versions.node, pid: process.pid, mode, label
    }))
    if (invokeNative('identity', run, label, root) !== 0) throw new Error('Native token readback failed')
    if (mode === 'child-proxy') return invokeNative('proxy', run, label, root)
    try {
      if (mode === 'system-dns') await lookup(run, label)
      else await exchange(mode, label)
      return 0
    } catch (error) {
      fs.writeFileSync(path.join(root, label + '.node-network-error.txt'), String(error))
      return 10
    }
  } catch (error) {
    try { fs.writeFileSync(path.join(root, label + '.node-runtime-error.txt'), String(error)) } catch {}
    return 20
  }
}

if (require.main === module) {
  const args = process.argv.slice(2)
  main(args).then(code => {
    // A blocked Windows DNS call can delay Node platform shutdown even after
    // our timer resolved. The external job controller may stop this fixture
    // only after its explicit completed result, token and receiver checks.
    if ([0, 10].includes(code)) {
      const file = path.win32.join(workspaceRoot(args[1], process.env.BETTBOX_AI_LAB_WORKSPACE, process.cwd()), args[2] + '.node-completed')
      fs.writeFileSync(file, completionRecord(args, code))
    }
    process.exit(code)
  }, () => process.exit(20))
}
module.exports = { validateArguments, childArguments, endpoint, completionRecord, workspaceRoot }
