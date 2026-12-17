import { createServer } from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import { extname, join, resolve, sep } from 'node:path';

const [dir, port, host = '127.0.0.1', gatewayPort] = process.argv.slice(2);
if (!dir || !port) {
  console.error('usage: serve-static.mjs <dir> <port> [host] [gateway-port]');
  process.exit(2);
}
const root = resolve(dir);
const types = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.mjs': 'text/javascript',
  '.css': 'text/css', '.json': 'application/json', '.txt': 'text/plain; charset=utf-8',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.jpg': 'image/jpeg', '.ico': 'image/x-icon',
  '.webp': 'image/webp', '.woff2': 'font/woff2', '.woff': 'font/woff', '.pdf': 'application/pdf',
  '.xml': 'application/xml', '.webmanifest': 'application/manifest+json',
};

async function text(name) {
  try {
    return await readFile(join(root, name), 'utf8');
  } catch {
    return '';
  }
}

const headers = new Map();
let current = null;
for (const line of (await text('_headers')).split('\n')) {
  if (!line.trim() || line.trim().startsWith('#')) continue;
  if (!/^\s/.test(line)) headers.set((current = line.trim()), {});
  else if (current) {
    const i = line.indexOf(':');
    headers.get(current)[line.slice(0, i).trim()] = line.slice(i + 1).trim();
  }
}
const redirects = (await text('_redirects')).split('\n')
  .map((l) => l.trim().split(/\s+/))
  .filter((p) => p.length >= 2 && !p[0].startsWith('#'))
  .map(([from, to, code]) => ({ from, to, code: Number(code) || 302 }));

const matches = (rule, pathname) => rule === pathname || (rule.endsWith('*') && pathname.startsWith(rule.slice(0, -1)));

function redirect(pathname) {
  for (const r of redirects) {
    if (matches(r.from, pathname)) return { ...r, to: r.to.replace(':splat', pathname.slice(r.from.length - 1)) };
  }
  return null;
}

function headersFor(pathname) {
  return Object.assign({}, ...[...headers].filter(([rule]) => matches(rule, pathname)).map(([, h]) => h));
}

async function file(path) {
  try {
    return (await stat(path)).isFile() ? path : null;
  } catch {
    return null;
  }
}

async function find(pathname) {
  const base = resolve(join(root, pathname));
  if (base !== root && !base.startsWith(root + sep)) return null;
  const trimmed = base.endsWith(sep) ? base.slice(0, -1) : base;
  return (await file(base)) ?? (await file(trimmed + '.html')) ?? (await file(join(base, 'index.html')));
}

createServer(async (req, res) => {
  let pathname;
  try {
    pathname = decodeURIComponent(new URL(req.url, 'http://x').pathname);
  } catch {
    res.writeHead(400).end();
    return;
  }
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.writeHead(405).end();
    return;
  }
  if (gatewayPort && host === '127.0.0.1' && req.method === 'GET' && pathname === '/v1/providers') {
    try {
      const upstream = await fetch(`http://127.0.0.1:${Number(gatewayPort)}/v1/providers`, { redirect: 'error' });
      const body = await upstream.text();
      res.writeHead(upstream.status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }).end(body);
    } catch {
      res.writeHead(502).end();
    }
    return;
  }
  const moved = redirect(pathname);
  if (moved && moved.code !== 200) {
    res.writeHead(moved.code, { Location: moved.to }).end();
    return;
  }
  const found = await find(moved ? moved.to : pathname);
  const path = found ?? (await file(join(root, '404.html')));
  const status = found ? 200 : 404;
  if (!path) {
    res.writeHead(404).end();
    return;
  }
  const body = await readFile(path);
  res.writeHead(status, {
    'Content-Type': types[extname(path)] ?? 'application/octet-stream',
    'Content-Length': body.length,
    ...(found ? headersFor(pathname) : undefined),
  });
  res.end(req.method === 'HEAD' ? undefined : body);
}).listen(Number(port), host, () => console.log(`listening on http://${host}:${port}`));
