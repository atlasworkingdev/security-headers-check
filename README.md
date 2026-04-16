# security-headers-check

[![test](https://github.com/atlasworkingdev/security-headers-check/actions/workflows/test.yml/badge.svg)](https://github.com/atlasworkingdev/security-headers-check/actions/workflows/test.yml)
![node](https://img.shields.io/badge/node-%3E%3D18-brightgreen)
![dependencies](https://img.shields.io/badge/dependencies-0-blue)
[![license](https://img.shields.io/badge/license-MIT-lightgrey)](LICENSE)

A few HTTP headers block whole families of attacks: clickjacking, injected scripts, downgrade to HTTP, cookies stolen by JavaScript. Most sites built quickly ship with none of them, and it only takes a few lines of config to fix.

`security-headers-check` requests your site like a browser would, lists what is there and what is missing, gives a grade from A to F, and prints the exact header to add.

![security-headers-check output](docs/screenshot.png)

## What it checks

| ID | Severity | Problem |
| --- | --- | --- |
| `HDR000` | high | The page is served over plain HTTP |
| `HDR001` | medium | `http://` does not redirect to `https://` |
| `HDR002` | medium / low | No `Strict-Transport-Security`, or a `max-age` under 180 days |
| `HDR003` | medium / low | No `Content-Security-Policy`, or one that still allows inline or any-domain scripts |
| `HDR004` | medium | No clickjacking protection (`X-Frame-Options` or `frame-ancestors`) |
| `HDR005` | low | No `X-Content-Type-Options: nosniff` |
| `HDR006` | low | No `Referrer-Policy` |
| `HDR007` | low | No `Permissions-Policy` |
| `HDR008` | low | Server or framework version disclosed (`X-Powered-By: Express 4.18.2`) |
| `HDR009` | medium / low | Cookies without `Secure`, `HttpOnly` or `SameSite` (medium when it looks like a session cookie) |

Redirects are followed and the final URL is the one graded.

## Installation

No install needed and no dependencies. You need Node.js 18 or newer.

```bash
npx github:atlasworkingdev/security-headers-check https://your-site.com
```

Or clone it and run it directly:

```bash
git clone https://github.com/atlasworkingdev/security-headers-check.git
node security-headers-check/bin/security-headers-check.js https://your-site.com
```

## Usage

```bash
npx github:atlasworkingdev/security-headers-check https://your-site.com

# several pages at once
npx github:atlasworkingdev/security-headers-check https://your-site.com https://app.your-site.com/login
```

| Option | Description |
| --- | --- |
| `--timeout <seconds>` | Request timeout (default 10) |

Every command also accepts `--json` for machine-readable output and `--fail-on <high|medium|low|none>` to choose when the exit code is 1 (default: `high`). Exit code 2 means a usage error.

## Adding the headers

Netlify, in `netlify.toml`:

```toml
[[headers]]
  for = "/*"
  [headers.values]
    Strict-Transport-Security = "max-age=63072000; includeSubDomains"
    X-Frame-Options = "DENY"
    X-Content-Type-Options = "nosniff"
    Referrer-Policy = "strict-origin-when-cross-origin"
    Permissions-Policy = "camera=(), microphone=(), geolocation=()"
```

Vercel, in `vercel.json`:

```json
{
  "headers": [
    {
      "source": "/(.*)",
      "headers": [
        { "key": "X-Frame-Options", "value": "DENY" },
        { "key": "X-Content-Type-Options", "value": "nosniff" },
        { "key": "Referrer-Policy", "value": "strict-origin-when-cross-origin" }
      ]
    }
  ]
}
```

Add the Content-Security-Policy last and test it: a policy that is too strict breaks analytics, fonts or payment widgets. Start from `default-src 'self'` and add the domains your app really loads.

## Limits

It checks the response to one request per URL, not every page of the site. The grade is a quick summary, not a full security audit.

## Development

```bash
npm test
```

The tests use the built-in Node test runner, with a small local HTTP server instead of real websites.

## Contact

If it finds something and you'd rather have someone fix it, I'm on X: [@rivesandev](https://x.com/rivesandev).

## License

[MIT](LICENSE)
