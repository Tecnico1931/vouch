import { spawn } from 'node:child_process';

const procs = [
  { name: 'validator', color: '\x1b[36m', cmd: 'pnpm', args: ['--filter', '@vouch/validator', 'dev'] },
  { name: 'web', color: '\x1b[35m', cmd: 'pnpm', args: ['--filter', '@vouch/web', 'dev'] },
  { name: 'demo-agents', color: '\x1b[32m', cmd: 'pnpm', args: ['--filter', '@vouch/demo-agents', 'dev'] },
];

const reset = '\x1b[0m';
const children = [];

function startProcess(proc) {
  const child = spawn(proc.cmd, proc.args, {
    stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, FORCE_COLOR: '1' },
  });
  children.push(child);

  const prefix = `${proc.color}[${proc.name}]${reset}`;
  child.stdout.on('data', (chunk) => {
    for (const line of chunk.toString().split('\n')) {
      if (line.length > 0) console.log(`${prefix} ${line}`);
    }
  });
  child.stderr.on('data', (chunk) => {
    for (const line of chunk.toString().split('\n')) {
      if (line.length > 0) console.error(`${prefix} ${line}`);
    }
  });
  child.on('exit', (code) => {
    if (code && code !== 0) {
      console.error(`${prefix} exited with code ${code}`);
    }
  });
}

console.log('\x1b[1mStarting Vouch local stack...\x1b[0m');
console.log('  Validator (control plane): http://localhost:4000');
console.log('  Friends Web UI:            http://localhost:5173');
console.log('  Alice Agent (peer):        http://localhost:4101');
console.log('  Bob Agent (peer):          http://localhost:4102\n');

startProcess(procs[0]);
setTimeout(() => {
  startProcess(procs[1]);
  startProcess(procs[2]);
}, 1200);

function shutdown() {
  for (const child of children) {
    child.kill('SIGTERM');
  }
  process.exit(0);
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
