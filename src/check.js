import { finalize } from './report.js';

const UA = 'security-headers-check (+https://github.com/atlasworkingdev/security-headers-check)';

async function get(url, { timeoutMs, redirect = 'follow', method = 'GET' }) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { method, redirect, signal: controller.signal, headers: { 'User-Agent': UA } });
  } catch (err) {
    throw new Error(`Could not reach ${url}: ${err.cause?.code ?? err.message}`);
  } finally {
    clearTimeout(timer);
  }
}

/** Splits Set-Cookie headers (Node exposes getSetCookie on recent versions). */
export function setCookies(headers) {
  if (typeof headers.getSetCookie === 'function') return headers.getSetCookie();
  const raw = headers.get('set-cookie');
  return raw ? raw.split(/,(?=\s*[^;,=\s]+=)/) : [];
}

export function analyzeCsp(csp) {
  const directives = Object.fromEntries(
    csp.split(';').map((d) => d.trim().split(/\s+/)).filter((d) => d[0]).map(([k, ...v]) => [k.toLowerCase(), v]),
  );
  const script = directives['script-src'] ?? directives['default-src'] ?? [];
  return {
    directives,
    frameAncestors: Boolean(directives['frame-ancestors']),
    unsafeInline: script.includes("'unsafe-inline'") && !script.some((s) => s.startsWith("'nonce-") || s.startsWith("'sha")),
    unsafeEval: script.includes("'unsafe-eval'"),
    wildcard: script.includes('*'),
  };
}

export function grade(findings) {
  const score = 100 - findings.reduce((s, f) => s + { high: 30, medium: 15, low: 5 }[f.severity], 0);
  if (score >= 90) return 'A';
  if (score >= 75) return 'B';
  if (score >= 60) return 'C';
  if (score >= 40) return 'D';
  return 'F';
}

export async function check(url, { timeoutMs = 10000, checkHttpRedirect = true } = {}) {
  const res = await get(url, { timeoutMs });
  const h = res.headers;
  const finalUrl = res.url || url;
  const https = finalUrl.startsWith('https://');
  const findings = [];
  const rows = [];
  const add = (f) => findings.push({ location: finalUrl, ...f });
  const row = (name, ok, note, tone) => rows.push({ label: ok ? 'OK' : 'MISSING', tone: tone ?? (ok ? 'ok' : 'bad'), text: name, note });

  if (!https) {
    add({
      id: 'HDR000',
      severity: 'high',
      title: 'The page is served over plain HTTP',
      detail: 'Everything, including logins and cookies, travels unencrypted.',
      fix: 'Serve the site over HTTPS (free on Vercel, Netlify and with Let\'s Encrypt) and redirect HTTP to it.',
    });
  }

  // HTTP -> HTTPS redirect.
  if (https && checkHttpRedirect) {
    try {
      const plain = await get(finalUrl.replace(/^https:/, 'http:'), { timeoutMs, redirect: 'manual' });
      const loc = plain.headers.get('location') ?? '';
      const redirects = plain.status >= 300 && plain.status < 400 && loc.startsWith('https://');
      row('HTTP -> HTTPS redirect', redirects);
      if (!redirects) {
        add({
          id: 'HDR001',
          severity: 'medium',
          title: 'http:// does not redirect to https://',
          detail: `The plain HTTP version answered ${plain.status} instead of redirecting.`,
          fix: 'Turn on "Force HTTPS" in your host, or redirect port 80 to HTTPS in your server config.',
        });
      }
    } catch {
      row('HTTP -> HTTPS redirect', true, '(port 80 closed)');
    }
  }

  const hsts = h.get('strict-transport-security');
  if (https) {
    const maxAge = Number(/max-age=(\d+)/i.exec(hsts ?? '')?.[1] ?? 0);
    row('Strict-Transport-Security', Boolean(hsts), hsts ? `max-age=${maxAge}` : undefined);
    if (!hsts) {
      add({
        id: 'HDR002',
        severity: 'medium',
        title: 'No Strict-Transport-Security header',
        detail: 'Browsers will still try plain HTTP first, which leaves room for downgrade attacks on public Wi-Fi.',
        fix: 'Strict-Transport-Security: max-age=63072000; includeSubDomains',
      });
    } else if (maxAge < 15552000) {
      add({
        id: 'HDR002',
        severity: 'low',
        title: `Strict-Transport-Security max-age is short (${maxAge}s)`,
        detail: 'Less than 180 days gives little protection between visits.',
        fix: 'Use max-age=63072000 (two years) once you are sure the whole site works over HTTPS.',
      });
    }
  }

  const cspHeader = h.get('content-security-policy');
  const csp = cspHeader ? analyzeCsp(cspHeader) : null;
  row('Content-Security-Policy', Boolean(csp), csp?.unsafeInline ? "allows 'unsafe-inline' scripts" : undefined, csp?.unsafeInline ? 'warn' : undefined);
  if (!csp) {
    add({
      id: 'HDR003',
      severity: 'medium',
      title: 'No Content-Security-Policy',
      detail: 'If any user content reaches the page unescaped, injected scripts run with full access to the session.',
      fix: "Start with Content-Security-Policy: default-src 'self'; img-src 'self' data: https:; frame-ancestors 'none'; then add the domains your app really uses.",
    });
  } else if (csp.unsafeInline || csp.wildcard) {
    add({
      id: 'HDR003',
      severity: 'low',
      title: `Content-Security-Policy allows ${csp.wildcard ? 'scripts from any domain' : "inline scripts ('unsafe-inline')"}`,
      detail: 'The policy exists but would not stop an injected script.',
      fix: "Use nonces or hashes for inline scripts and remove 'unsafe-inline' / '*' from script-src.",
    });
  }

  const xfo = h.get('x-frame-options');
  const framing = Boolean(xfo) || Boolean(csp?.frameAncestors);
  row('Clickjacking protection', framing, xfo ? `X-Frame-Options: ${xfo}` : csp?.frameAncestors ? 'frame-ancestors' : undefined);
  if (!framing) {
    add({
      id: 'HDR004',
      severity: 'medium',
      title: 'Any website can load this page in a frame',
      detail: 'An attacker can show your page invisibly on top of theirs and trick users into clicking buttons (clickjacking).',
      fix: "X-Frame-Options: DENY, or frame-ancestors 'none' in the Content-Security-Policy.",
    });
  }

  const nosniff = (h.get('x-content-type-options') ?? '').toLowerCase() === 'nosniff';
  row('X-Content-Type-Options', nosniff);
  if (!nosniff) {
    add({ id: 'HDR005', severity: 'low', title: 'No X-Content-Type-Options: nosniff', detail: 'Browsers may guess file types, which turns some uploads into executable scripts.', fix: 'X-Content-Type-Options: nosniff' });
  }

  const referrer = h.get('referrer-policy');
  row('Referrer-Policy', Boolean(referrer), referrer ?? undefined);
  if (!referrer) {
    add({ id: 'HDR006', severity: 'low', title: 'No Referrer-Policy', detail: 'Full URLs, sometimes with tokens or IDs in them, are sent to every external site you link to.', fix: 'Referrer-Policy: strict-origin-when-cross-origin' });
  }

  const permissions = h.get('permissions-policy');
  row('Permissions-Policy', Boolean(permissions), undefined, permissions ? 'ok' : 'warn');
  if (!permissions) {
    add({ id: 'HDR007', severity: 'low', title: 'No Permissions-Policy', detail: 'Embedded scripts and frames can ask for camera, microphone or location.', fix: 'Permissions-Policy: camera=(), microphone=(), geolocation=()' });
  }

  const leak = [h.get('x-powered-by'), h.get('server')].filter((v) => v && /\d/.test(v));
  if (leak.length) {
    add({ id: 'HDR008', severity: 'low', title: `Server version disclosed: ${leak.join(', ')}`, detail: 'Tells attackers exactly which known vulnerabilities to try.', fix: 'Hide X-Powered-By (Express: app.disable("x-powered-by")) and the version in the Server header.' });
  }

  for (const cookie of setCookies(h)) {
    const name = cookie.split('=')[0].trim();
    const attrs = cookie.toLowerCase();
    const missing = [
      https && !/;\s*secure/.test(attrs) && 'Secure',
      !/;\s*httponly/.test(attrs) && 'HttpOnly',
      !/;\s*samesite=/.test(attrs) && 'SameSite',
    ].filter(Boolean);
    if (missing.length) {
      const session = /sess|auth|token|sid|jwt/i.test(name);
      add({
        id: 'HDR009',
        severity: session ? 'medium' : 'low',
        title: `Cookie "${name}" is missing ${missing.join(', ')}`,
        detail: session
          ? 'This looks like a session cookie: without HttpOnly any injected script can steal it, without Secure it can leak over HTTP.'
          : 'Cookie flags limit who can read the cookie and when the browser sends it.',
        fix: `Set-Cookie: ${name}=...; Secure; HttpOnly; SameSite=Lax`,
      });
    }
  }

  const result = finalize({
    tool: 'security-headers-check',
    header: [`${finalUrl} answered ${res.status}`],
    rows,
    url: finalUrl,
    status: res.status,
    findings,
    okMessage: 'All recommended security headers are in place.',
  });
  result.grade = grade(findings);
  result.header.push(`grade: ${result.grade}`);
  return result;
}
