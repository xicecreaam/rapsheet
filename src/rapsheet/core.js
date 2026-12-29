// RapSheet checker core : signature, decryption and checks of RapSheet reports (format RSE1)
import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { blake2b } from '@noble/hashes/blake2.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';

const utf8 = new TextDecoder('utf-8');
const ascii = new TextEncoder();

export function toHex(b) { return Array.from(b, x => x.toString(16).padStart(2, '0')).join(''); }
export function fromB64(s) {
  const bin = atob(s.replace(/\s+/g, ''));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
export function toB64(b) {
  let s = '';
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s);
}
function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}
function indexOf(hay, needle, from = 0) {
  const n = ascii.encode(needle);
  outer: for (let i = from; i <= hay.length - n.length; i++) {
    for (let j = 0; j < n.length; j++) if (hay[i + j] !== n[j]) continue outer;
    return i;
  }
  return -1;
}
function text(bytes) {
  let s = utf8.decode(bytes);
  if (s.charCodeAt(0) === 0xfeff) s = s.slice(1);
  return s.replace(/\r\n/g, '\n');
}

export function keyId(pk) { return toHex(blake2b(pk, { dkLen: 32 }).slice(0, 8)).toUpperCase(); }
export function sha256Hex(bytes) { return toHex(sha256(bytes)); }
// First 16 characters of the SHA-256 of the hashes, sorted, each followed by \n (configuration code, list fingerprint)
export function listCode(hashes) {
  const joined = [...new Set(hashes.map(h => h.toLowerCase()))].sort().map(h => h + '\n').join('');
  return toHex(sha256(ascii.encode(joined))).slice(0, 16).toUpperCase();
}

// ---------------------------------------------------------------- report file

export const MARK = {
  dataBegin: '-----BEGIN RAPSHEET MODERATOR DATA-----',
  dataEnd: '-----END RAPSHEET MODERATOR DATA-----',
  sigBegin: '-----BEGIN RAPSHEET SIGNATURE-----',
  sigEnd: '-----END RAPSHEET SIGNATURE-----',
};

export function parseReport(bytes) {
  const iData = indexOf(bytes, MARK.dataBegin);
  const iDataEnd = indexOf(bytes, MARK.dataEnd, iData + 1);
  const iSig = indexOf(bytes, MARK.sigBegin, iDataEnd + 1);
  const iSigEnd = indexOf(bytes, MARK.sigEnd, iSig + 1);
  if (iData < 0 || iDataEnd < 0 || iSig < 0 || iSigEnd < 0) {
    return { ok: false, error: 'This is not a RapSheet report (protected format), or the file is incomplete.' };
  }
  const sigText = text(bytes.subarray(iSig + MARK.sigBegin.length, iSigEnd));
  const keyLine = /^Key:\s*(\S+)/m.exec(sigText);
  const sigLine = sigText.split('\n').map(l => l.trim()).filter(l => l && !l.startsWith('Key:'))[0] || '';
  return {
    ok: true,
    part1: text(bytes.subarray(0, iData)),
    data: fromB64(text(bytes.subarray(iData + MARK.dataBegin.length, iDataEnd))),
    signed: bytes.subarray(0, iSig),
    keyId: keyLine ? keyLine[1] : '',
    sig: sigLine,
    trailing: text(bytes.subarray(iSigEnd + MARK.sigEnd.length)).trim(),
  };
}

// keys: [{ version, keyId, pk (base64), current }]
export function verifySignature(rep, keys) {
  if (rep.keyId === 'UNSIGNED') return { ok: false, reason: 'Unsigned report: made by a development build of RapSheet, not by the official RapSheet.exe.' };
  const k = keys.find(k => k.keyId === rep.keyId);
  if (!k) return { ok: false, reason: 'Signed with an unknown key (' + (rep.keyId || 'none') + '): not an official RapSheet version known to this page.' };
  let sig;
  try { sig = fromB64(rep.sig); } catch (e) { return { ok: false, reason: 'Damaged signature.' }; }
  let valid = false;
  try { valid = sig.length === 64 && ed25519.verify(sig, rep.signed, fromB64(k.pk)); } catch (e) { valid = false; }
  if (!valid) return { ok: false, key: k, reason: 'INVALID signature: the report was modified after RapSheet wrote it.' };
  return { ok: true, key: k };
}

export function decrypt(data, modSk) {
  if (data.length < 4 + 32 + 24 + 16 || utf8.decode(data.subarray(0, 4)) !== 'RSE1') throw new Error('Unknown encrypted format.');
  const epk = data.subarray(4, 36), nonce = data.subarray(36, 60), ct = data.subarray(60);
  const modPk = x25519.getPublicKey(modSk);
  const shared = x25519.getSharedSecret(modSk, epk);
  const key = blake2b(concat(shared, epk, modPk), { dkLen: 32 });
  let pt;
  try { pt = xchacha20poly1305(key, nonce).decrypt(ct); }
  catch (e) { throw new Error('Decryption failed: wrong moderator key, or damaged data.'); }
  return text(pt);
}

// ---------------------------------------------------------------- moderator key

export function newModeratorKey() {
  const sk = x25519.utils.randomSecretKey();
  return { sk, pk: x25519.getPublicKey(sk) };
}
export function modKeyFile(sk) {
  return 'RapSheet moderator key - PRIVATE: anyone who has it can read every report. Never publish it.\r\n' +
         'RSMK-PRIV:' + toB64(sk) + '\r\n';
}
export function modPublicText(pk) { return 'RSMK-PUB:' + toB64(pk); }
export function parseModKey(s) {
  const m = /RSMK-PRIV:([A-Za-z0-9+/=]+)/.exec(s);
  if (!m) throw new Error('No moderator private key found (expected a line starting with RSMK-PRIV:).');
  const sk = fromB64(m[1]);
  if (sk.length !== 32) throw new Error('Damaged moderator key.');
  return { sk, pk: x25519.getPublicKey(sk) };
}

// ---------------------------------------------------------------- report contents

export function fields(t) {
  const f = {};
  for (const k of ['ID', 'Result', 'Game version', 'Game started', 'Game closed', 'Reference list', 'Cheat tools', 'RapSheet']) {
    const m = new RegExp('^' + k + ':[ \\t]+(.*)$', 'm').exec(t);
    if (m) f[k] = m[1].trim();
  }
  const title = /^(RapSheet [0-9.]+)/m.exec(t);
  if (title) f.title = title[1];
  return f;
}

export function configSection(t) {
  const head = /^Configuration items \(code ([0-9A-F?]+)\)[^\n]*\n(?:of ([0-9/-]+) \((\d+) hashes, fingerprint ([0-9A-F]+)\):)?/m.exec(t);
  const items = [];
  const re = /^(listed|NOT LISTED)\s+([0-9a-f]{64})  (.+)$/gm;
  let m;
  while ((m = re.exec(t))) items.push({ listed: m[1] === 'listed', hash: m[2], label: m[3].trim() });
  return head ? { code: head[1], listDate: head[2], listCount: head[3] ? +head[3] : 0, fingerprint: head[4], items } : { items };
}

export function savesSection(t) {
  const out = [];
  const i = t.indexOf('Saves written during the session');
  if (i < 0) return out;
  const lines = t.slice(i).split('\n').slice(1);
  for (const l of lines) {
    const m = /^([0-9a-f]{64})  (.+)$/.exec(l.trim());
    if (!m) break;
    out.push({ hash: m[1], path: m[2] });
  }
  return out;
}

export function shortName(label) {
  if (label.includes(' : ')) label = label.split(' : ').slice(1).join(' : ');
  return label.split('\\').pop();
}

// All checks ref: { hashes: [...], fingerprint, date }
export function analyze(rep, sigResult, full, ref) {
  const checks = [];
  const add = (level, msg) => checks.push({ level, msg });
  const p1 = fields(rep.part1);
  const p2 = fields(full);
  const cfg = configSection(full);

  if (sigResult.ok) add(sigResult.key.current ? 'ok' : 'warn', 'Signature valid: written by an official RapSheet build' +
    (sigResult.key.current ? '' : ' (not the current one)') + ', not modified since.');
  else add('bad', sigResult.reason);
  if (rep.trailing) add('warn', 'Extra text after the signature (ignored).');

  for (const k of ['ID', 'Result', 'Game started', 'Game closed']) {
    if (p1[k] === undefined || p2[k] === undefined) add('bad', '"' + k + '" missing from the report.');
    else if (p1[k] !== p2[k]) add('bad', '"' + k + '" differs between the readable part and the encrypted part.');
  }

  const idParts = (p2.ID || '').replace(/^(\[current time\]|\d+)-/, '').replace(/\*$/, '').split('-');
  const idCode = idParts[1] || '';
  const code = listCode(cfg.items.map(i => i.hash));
  if (!cfg.items.length) add('bad', 'No configuration items found in the encrypted part.');
  else if (code !== idCode || code !== cfg.code) add('bad', 'Configuration code recomputed from the items (' + code + ') does not match the ID (' + idCode + ').');
  else add('ok', 'Configuration code ' + code + ' matches the ' + cfg.items.length + ' configuration items.');

  if (cfg.fingerprint && cfg.fingerprint !== ref.fingerprint)
    add('warn', 'RapSheet used the reference list ' + cfg.fingerprint + ' (' + (cfg.listDate || '?') + '); this page has ' + ref.fingerprint + ' (' + ref.date + '). Items are checked again against this page\'s list below.');
  const refSet = new Set(ref.hashes);
  const unlisted = cfg.items.filter(i => !refSet.has(i.hash));
  const marked = cfg.items.filter(i => !i.listed);
  if (!unlisted.length) add('ok', 'All ' + cfg.items.length + ' items are in the reference list (' + ref.fingerprint + ').');
  else add('warn', unlisted.length + ' item(s) NOT in the reference list: ' + unlisted.map(i => shortName(i.label)).join(', ') + '.');
  if (marked.length !== unlisted.length && (!cfg.fingerprint || cfg.fingerprint === ref.fingerprint))
    add('bad', 'The listed / NOT LISTED marks do not match the reference list.');

  const result = p2.Result || '';
  if (result === 'GREEN') add('ok', 'Result GREEN.');
  else if (result === 'ORANGE') add('warn', 'Result ORANGE: see the ?? lines in the full report.');
  else add('bad', 'Result ' + (result || 'missing') + ': see the !! lines in the full report.');
  if (/Recorder closed during the session/.test(full)) add('warn', 'RapSheet was closed while the game was running: incomplete report.');
  return { checks, p1, p2, cfg, unlisted, saves: savesSection(full) };
}
