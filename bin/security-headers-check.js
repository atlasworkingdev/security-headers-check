#!/usr/bin/env node
import { main } from '../src/cli.js';
import { check } from '../src/check.js';
import { finalize } from '../src/report.js';

await main({
  name: 'security-headers-check',
  usage: 'security-headers-check <url> [more urls] [options]',
  description: "Grades a website's HTTP security headers and cookies, and prints the exact header to add.",
  positional: 'urls',
  flags: { '--timeout': { key: 'timeout', value: true, metavar: 'seconds', parse: Number, help: 'Request timeout (default: 10)' } },
  run: async (opts) => {
    const results = [];
    for (const url of opts.urls) results.push(await check(url, { timeoutMs: (opts.timeout ?? 10) * 1000 }));
    if (results.length === 1) return results[0];
    return finalize({
      tool: 'security-headers-check',
      header: results.map((r) => `${r.grade}  ${r.url}`),
      results,
      findings: results.flatMap((r) => r.findings),
      okMessage: 'All recommended security headers are in place on every URL.',
    });
  },
});
