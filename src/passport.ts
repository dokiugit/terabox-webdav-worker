// @ts-nocheck
import { md5Hex } from './md5';

// Passport (email + password) login so the Worker can obtain a fresh ndus
// cookie itself when no static COOKIE secret is configured. Credentials come
// from the TB_EMAIL / TB_PASSWORD secrets; the cookie is only cached in
// memory and never logged or returned to clients.

export interface PassportEnv {
  COOKIE?: string;
  TB_EMAIL?: string;
  TB_PASSWORD?: string;
}

const BASE = 'https://www.terabox.com';
const UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
let cached: { cookie: string; until: number } | null = null;

function b64ToBytes(s: string): Uint8Array {
  const norm = s.trim().replace(/-/g, '+').replace(/_/g, '/');
  const padded = norm + '='.repeat((4 - (norm.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function bytesToB64Url(b: Uint8Array): string {
  let bin = '';
  for (const x of b) bin += String.fromCharCode(x);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function hex(bytes: Uint8Array): string {
  return [...bytes].map((x) => x.toString(16).padStart(2, '0')).join('');
}

// --- RSA PKCS#1 v1.5 public-key encryption via BigInt (WebCrypto only does OAEP) ---
function readTlv(buf: Uint8Array, off: number): { tag: number; start: number; len: number; next: number } {
  const tag = buf[off];
  let len = buf[off + 1];
  let hdr = 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    len = 0;
    for (let i = 0; i < n; i++) len = (len << 8) | buf[off + 2 + i];
    hdr = 2 + n;
  }
  return { tag, start: off + hdr, len, next: off + hdr + len };
}
function parseRsaPublicKey(pem: string): { n: bigint; e: bigint; k: number } {
  const der = b64ToBytes(pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, ''));
  const outer = readTlv(der, 0);
  const alg = readTlv(der, outer.start);
  const bits = readTlv(der, alg.next);
  const seq = alg.tag === 0x02 ? outer : readTlv(der, bits.start + 1);
  const nTlv = readTlv(der, seq.start);
  const eTlv = readTlv(der, nTlv.next);
  const toBig = (t: { start: number; len: number }) => {
    let v = 0n;
    for (let i = 0; i < t.len; i++) v = (v << 8n) | BigInt(der[t.start + i]);
    return v;
  };
  const n = toBig(nTlv);
  return { n, e: toBig(eTlv), k: Math.ceil(n.toString(16).length / 2) };
}
function rsaEncrypt(pem: string, message: string): string {
  const { n, e, k } = parseRsaPublicKey(pem);
  const msg = new TextEncoder().encode(message);
  const psLen = k - msg.length - 3;
  const em = new Uint8Array(k);
  em[1] = 2;
  const ps = new Uint8Array(psLen);
  while (ps.includes(0)) crypto.getRandomValues(ps);
  em.set(ps, 2);
  em.set(msg, 3 + psLen);
  let m = 0n;
  for (const x of em) m = (m << 8n) | BigInt(x);
  let result = 1n;
  let base = m % n;
  let exp = e;
  while (exp > 0n) {
    if (exp & 1n) result = (result * base) % n;
    base = (base * base) % n;
    exp >>= 1n;
  }
  const out = new Uint8Array(k);
  for (let i = k - 1; i >= 0; i--) {
    out[i] = Number(result & 0xffn);
    result >>= 8n;
  }
  return bytesToB64Url(out);
}

async function decryptPublicKey(pp1: string, pp2: string): Promise<string> {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(pp2), 'AES-CBC', false, ['decrypt']);
  const plain = await crypto.subtle.decrypt(
    { name: 'AES-CBC', iv: new TextEncoder().encode(pp1.slice(0, 16)) },
    key,
    b64ToBytes(pp1.slice(16)),
  );
  return new TextDecoder().decode(plain);
}

export async function resolveCookie(env: PassportEnv): Promise<string> {
  if (env.COOKIE) return env.COOKIE;
  if (cached && cached.until > Date.now()) return cached.cookie;
  if (!env.TB_EMAIL || !env.TB_PASSWORD) return '';
  const jar = new Map<string, string>();
  const absorb = (res: Response) => {
    const list = typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [];
    for (const c of list) {
      const pair = c.split(';')[0];
      const eq = pair.indexOf('=');
      if (eq > 0) jar.set(pair.slice(0, eq).trim(), pair.slice(eq + 1).trim());
    }
  };
  const cookieHeader = () =>
    [...jar.entries()].filter(([, v]) => v).map(([k, v]) => `${k}=${v}`).join('; ') || 'lang=en';
  const call = async (url: string, init: RequestInit = {}): Promise<Response> => {
    const res = await fetch(url, {
      ...init,
      redirect: 'manual',
      headers: {
        'User-Agent': UA,
        Referer: `${BASE}/`,
        Cookie: cookieHeader(),
        ...(init.headers as Record<string, string> | undefined),
      },
    });
    absorb(res);
    return res;
  };
  const json = async (res: Response): Promise<Record<string, unknown>> => {
    const text = await res.text();
    try {
      return JSON.parse(text) as Record<string, unknown>;
    } catch {
      throw new Error(`TeraBox passport returned non-JSON (HTTP ${res.status})`);
    }
  };

  let pcftoken = '';
  for (const path of ['/wap/outlogin/login', '/wap/outlogin/emailRegister']) {
    const res = await call(`${BASE}${path}`);
    const html = await res.text();
    const m = /<script>var templateData = (.*?);<\/script>/.exec(html);
    if (m) {
      try {
        pcftoken = String((JSON.parse(m[1]) as { pcftoken?: unknown }).pcftoken ?? '');
      } catch { /* keep empty */ }
    }
    if (pcftoken) break;
  }
  if (!jar.has('csrfToken')) jar.set('csrfToken', pcftoken);

  const pubPayload = await json(await call(`${BASE}/passport/getpubkey`)); const pubData = (pubPayload.data ?? {}) as Record<string, unknown>; const pp1 = String(pubData.pp1 ?? ''); const pp2 = String(pubData.pp2 ?? ''); if (!pp1 || !pp2) throw new Error('getpubkey: ' + JSON.stringify(pubPayload).slice(0, 200)); const publicKeyPem = await decryptPublicKey(pp1, pp2); const prePayload = await json(await call(`${BASE}/passport/prelogin`, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ client: 'web', pass_version: '2.8', clientfrom: 'h5', pcftoken, email: env.TB_EMAIL ?? '' }).toString() })); const pre = (prePayload.data ?? {}) as Record<string, unknown>;
     
  
  const seval = String(pre.seval ?? '');
  const random = String(pre.random ?? '');
  const timestamp = String(pre.timestamp ?? '');
  if (!seval || !random) throw new Error('prelogin pcftoken=' + (pcftoken ? 'yes' : 'no') + ' payload=' + JSON.stringify(prePayload).slice(0, 300));

   
     
  
   
   
   
  

  const digest = md5Hex(env.TB_PASSWORD);
  const encPassword = rsaEncrypt(publicKeyPem, `${digest}${digest.length}`);
  const prandDigest = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(`web-${seval}-${encPassword}-${env.TB_EMAIL}-${jar.get('browserid') ?? 'None'}-${random}`)); const prand = hex(new Uint8Array(prandDigest));
   
  const body = new URLSearchParams({
    client: 'web', pass_version: '2.8', clientfrom: 'h5', pcftoken,
    email: env.TB_EMAIL ?? '', password: encPassword, seval, random, timestamp, mode: '1',
    prand,
  });
  const loginRes = await call(`${BASE}/passport/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: body.toString(),
  });
  const loginData = await json(loginRes);
  if (Number(loginData.code ?? loginData.errno ?? -1) !== 0) {
    throw new Error(`TeraBox passport login failed: errno=${String(loginData.errno)} ${String(loginData.errmsg ?? '')}`);
  }
  const ndus = jar.get('ndus');
  if (!ndus) throw new Error('TeraBox passport login set no ndus cookie');
  const cookie = `ndus=${ndus}; lang=en`;
  cached = { cookie, until: Date.now() + 6 * 60 * 60 * 1000 };
  return cookie;
}
