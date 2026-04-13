import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { join, dirname } from 'node:path';
import { check, analyzeCsp, grade } from '../src/check.js';
import { serve } from './helpers.js';

const cli = join(dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'security-headers-check.js');
const ids = (r) => r.findings.map((f) => f.id).sort();

const HARDENED = {
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'nonce-abc'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'camera=(), microphone=()',
};

test('CSP analysis', () => {
  assert.equal(analyzeCsp("default-src 'self'; script-src 'self' 'unsafe-inline'").unsafeInline, true);
  assert.equal(analyzeCsp("script-src 'self' 'unsafe-inline' 'nonce-x'").unsafeInline, false);
  assert.equal(analyzeCsp("default-src *").wildcard, true);
  assert.equal(analyzeCsp("frame-ancestors 'none'").frameAncestors, true);
});

test('grades', () => {
  assert.equal(grade([]), 'A');
  assert.equal(grade([{ severity: 'medium' }, { severity: 'low' }]), 'B');
  assert.equal(grade([{ severity: 'high' }]), 'C');
  assert.equal(grade([{ severity: 'high' }, { severity: 'medium' }, { severity: 'medium' }, { severity: 'medium' }]), 'F');
});

test('bare server: every header missing, leaky cookies and version', async () => {
  const s = await serve((req, res) => {
    res.setHeader('X-Powered-By', 'Express 4.18.2');
    res.setHeader('Set-Cookie', ['session_id=abc; Path=/', 'theme=dark; Path=/; SameSite=Lax']);
    res.end('<h1>hi</h1>');
  });
  try {
    const r = await check(s.url);
    assert.deepEqual(ids(r), ['HDR000', 'HDR003', 'HDR004', 'HDR005', 'HDR006', 'HDR007', 'HDR008', 'HDR009', 'HDR009']);
    const session = r.findings.find((f) => f.title.includes('session_id'));
    assert.equal(session.severity, 'medium');
    assert.match(session.title, /HttpOnly, SameSite/);
    assert.equal(r.grade, 'F');
  } finally {
    await s.close();
  }
});

test('hardened server only gets the plain-HTTP warning', async () => {
  const s = await serve((req, res) => {
    for (const [k, v] of Object.entries(HARDENED)) res.setHeader(k, v);
    res.setHeader('Set-Cookie', 'sid=1; Path=/; HttpOnly; SameSite=Strict');
    res.end('ok');
  });
  try {
    const r = await check(s.url);
    assert.deepEqual(ids(r), ['HDR000']);
    assert.ok(r.rows.every((row) => row.label === 'OK'));
  } finally {
    await s.close();
  }
});

test('follows redirects and reports the final URL', async () => {
  const s = await serve((req, res) => {
    if (req.url === '/') {
      res.writeHead(301, { Location: '/home' });
      return res.end();
    }
    for (const [k, v] of Object.entries(HARDENED)) res.setHeader(k, v);
    res.end('home');
  });
  try {
    const r = await check(s.url + '/');
    assert.equal(r.url, `${s.url}/home`);
    assert.equal(r.status, 200);
  } finally {
    await s.close();
  }
});

test('unreachable host is a clear error', async () => {
  await assert.rejects(check('http://127.0.0.1:1', { timeoutMs: 2000 }), /Could not reach/);
});

test('CLI with several URLs', async () => {
  const a = await serve((req, res) => res.end('a'));
  const b = await serve((req, res) => {
    for (const [k, v] of Object.entries(HARDENED)) res.setHeader(k, v);
    res.end('b');
  });
  try {
    const child = spawn(process.execPath, [cli, a.url, b.url, '--fail-on', 'medium'], { env: { ...process.env, NO_COLOR: '1' } });
    let out = '';
    child.stdout.on('data', (d) => (out += d));
    const code = await new Promise((done) => child.on('close', done));
    assert.equal(code, 1);
    assert.match(out, new RegExp(`F  ${a.url}`));
    assert.match(out, new RegExp(`C  ${b.url}`));
  } finally {
    await a.close();
    await b.close();
  }
});
