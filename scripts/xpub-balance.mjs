#!/usr/bin/env node
// Watch-only xpub balance check.
// Derives receive (0/i) and change (1/i) addresses from an extended public key
// and queries the Blockstream Esplora API for each address's spendable balance.
//
// Usage:
//   node scripts/xpub-balance.mjs <xpub> [--type=p2wpkh|p2pkh|p2sh-p2wpkh]
//                                  [--count=20] [--api=https://blockstream.info/api]
//                                  [--json]
//
// Note: an xpub can only derive public addresses (watch-only). It can never
// sign or move funds; a non-zero balance here does NOT mean the funds are spendable
// without the corresponding private key / seed.

import crypto from 'node:crypto';
import { parseArgs } from 'node:util';

// ---------- base58 / hashing ----------

const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

function base58Decode(s) {
  let num = 0n;
  for (const ch of s) {
    const idx = ALPHABET.indexOf(ch);
    if (idx < 0) throw new Error(`Invalid base58 character: ${ch}`);
    num = num * 58n + BigInt(idx);
  }
  let hex = num.toString(16);
  if (hex.length % 2) hex = '0' + hex;
  const body = num === 0n ? Buffer.alloc(0) : Buffer.from(hex, 'hex');
  let zeros = 0;
  for (const ch of s) {
    if (ch === '1') zeros++;
    else break;
  }
  return Buffer.concat([Buffer.alloc(zeros), body]);
}

function base58Encode(buf) {
  let num = 0n;
  for (const b of buf) num = (num << 8n) + BigInt(b);
  let out = '';
  while (num > 0n) {
    out = ALPHABET[Number(num % 58n)] + out;
    num /= 58n;
  }
  let zeros = 0;
  for (const b of buf) {
    if (b === 0) zeros++;
    else break;
  }
  return '1'.repeat(zeros) + out;
}

const sha256 = (buf) => crypto.createHash('sha256').update(buf).digest();
const hash160 = (buf) => crypto.createHash('ripemd160').update(sha256(buf)).digest();

function base58CheckEncode(payload) {
  const checksum = sha256(sha256(payload)).subarray(0, 4);
  return base58Encode(Buffer.concat([payload, checksum]));
}

function base58CheckDecode(s) {
  const buf = base58Decode(s);
  if (buf.length < 5) throw new Error('Invalid base58check payload');
  const payload = buf.subarray(0, buf.length - 4);
  const checksum = buf.subarray(buf.length - 4);
  if (!sha256(sha256(payload)).subarray(0, 4).equals(checksum)) {
    throw new Error('Invalid base58check checksum');
  }
  return payload;
}

// ---------- secp256k1 (BigInt) ----------

const P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const G = [
  0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
  0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n,
];

const mod = (a, m = P) => {
  const r = a % m;
  return r >= 0n ? r : r + m;
};

function powMod(base, exp, m = P) {
  let r = 1n;
  base = mod(base, m);
  while (exp > 0n) {
    if (exp & 1n) r = (r * base) % m;
    base = (base * base) % m;
    exp >>= 1n;
  }
  return r;
}

const inv = (a, m = P) => powMod(a, m - 2n, m);

function pointAdd(p1, p2) {
  if (!p1) return p2;
  if (!p2) return p1;
  const [x1, y1] = p1;
  const [x2, y2] = p2;
  if (x1 === x2) {
    if (mod(y1 + y2) === 0n) return null; // point at infinity
    const lam = mod(3n * x1 * x1 * inv(2n * y1));
    const x3 = mod(lam * lam - 2n * x1);
    return [x3, mod(lam * (x1 - x3) - y1)];
  }
  const lam = mod((y2 - y1) * inv(x2 - x1));
  const x3 = mod(lam * lam - x1 - x2);
  return [x3, mod(lam * (x1 - x3) - y1)];
}

function pointMul(k, pt) {
  let r = null;
  let addend = pt;
  while (k > 0n) {
    if (k & 1n) r = pointAdd(r, addend);
    addend = pointAdd(addend, addend);
    k >>= 1n;
  }
  return r;
}

function decompress(prefix, xBytes) {
  const x = BigInt('0x' + xBytes.toString('hex'));
  const y2 = mod(x * x * x + 7n);
  let y = powMod(y2, (P + 1n) / 4n);
  if (mod(y * y) !== y2) throw new Error('Invalid curve point');
  if ((y & 1n) === 1n !== (prefix === 0x03)) y = P - y;
  return [x, y];
}

function compress(pt) {
  const [x, y] = pt;
  const prefix = (y & 1n) === 1n ? 0x03 : 0x02;
  const xb = Buffer.from(x.toString(16).padStart(64, '0'), 'hex');
  return Buffer.concat([Buffer.from([prefix]), xb]);
}

// ---------- BIP32 (public-only derivation) ----------

// version -> { mainnet, label }
const XPUB_VERSIONS = {
  0x0488b21e: { mainnet: true, label: 'xpub' },
  0x049d7cb2: { mainnet: true, label: 'ypub' },
  0x04b24746: { mainnet: true, label: 'zpub' },
  0x043587cf: { mainnet: false, label: 'tpub' },
  0x044a5262: { mainnet: false, label: 'upub' },
  0x045f1cf6: { mainnet: false, label: 'vpub' },
};

function parseXpub(str) {
  const payload = base58CheckDecode(str.trim());
  if (payload.length !== 78) throw new Error(`Invalid xpub length: ${payload.length}`);
  const version = payload.readUInt32BE(0);
  const info = XPUB_VERSIONS[version];
  if (!info) throw new Error(`Unsupported version 0x${version.toString(16)}`);
  const key = payload.subarray(45, 78);
  if (key[0] === 0x00) throw new Error('This is an extended PRIVATE key (xprv) — not supported; pass an xpub.');
  if (key[0] !== 0x02 && key[0] !== 0x03) throw new Error('Invalid public key in xpub');
  return {
    version,
    mainnet: info.mainnet,
    depth: payload[4],
    fingerprint: payload.subarray(5, 9),
    childNumber: payload.readUInt32BE(9),
    chainCode: payload.subarray(13, 45),
    key,
  };
}

function deriveChild(node, index) {
  if (index < 0 || index >= 0x80000000) throw new Error('Only non-hardened indices are derivable from an xpub');
  const indexBuf = Buffer.alloc(4);
  indexBuf.writeUInt32BE(index);
  const I = crypto.createHmac('sha512', node.chainCode).update(Buffer.concat([node.key, indexBuf])).digest();
  const IL = I.subarray(0, 32);
  const IR = I.subarray(32);
  const il = BigInt('0x' + IL.toString('hex'));
  if (il >= N) throw new Error(`Invalid child at index ${index}`);
  const parentPt = decompress(node.key[0], node.key.subarray(1));
  const childPt = pointAdd(pointMul(il, G), parentPt);
  if (!childPt) throw new Error(`Invalid child at index ${index}`);
  return {
    version: node.version,
    mainnet: node.mainnet,
    depth: node.depth + 1,
    fingerprint: hash160(node.key).subarray(0, 4),
    childNumber: index,
    chainCode: IR,
    key: compress(childPt),
  };
}

// ---------- addresses ----------

const BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const BECH32_GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

function bech32Polymod(values) {
  let chk = 1;
  for (const v of values) {
    const top = chk >> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((top >> i) & 1) chk ^= BECH32_GEN[i];
  }
  return chk;
}

function convertBits(data, from, to, pad) {
  let acc = 0;
  let bits = 0;
  const out = [];
  const maxv = (1 << to) - 1;
  for (const value of data) {
    acc = (acc << from) | value;
    bits += from;
    while (bits >= to) {
      bits -= to;
      out.push((acc >> bits) & maxv);
    }
  }
  if (pad) {
    if (bits > 0) out.push((acc << (to - bits)) & maxv);
  } else if (bits >= from || ((acc << (to - bits)) & maxv)) {
    throw new Error('Invalid padding in bech32 conversion');
  }
  return out;
}

function bech32Encode(hrp, data) {
  const hrpExpand = [];
  for (const ch of hrp) hrpExpand.push(ch.charCodeAt(0) >> 5);
  hrpExpand.push(0);
  for (const ch of hrp) hrpExpand.push(ch.charCodeAt(0) & 31);
  const values = [...hrpExpand, ...data];
  const polymod = bech32Polymod([...values, 0, 0, 0, 0, 0, 0]) ^ 1;
  const checksum = [];
  for (let i = 0; i < 6; i++) checksum.push((polymod >> (5 * (5 - i))) & 31);
  return hrp + '1' + [...data, ...checksum].map((d) => BECH32_CHARSET[d]).join('');
}

function addressFromPubkey(key, type, mainnet) {
  const h160 = hash160(key);
  switch (type) {
    case 'p2wpkh':
      return bech32Encode(mainnet ? 'bc' : 'tb', [0, ...convertBits([...h160], 8, 5, true)]);
    case 'p2pkh':
      return base58CheckEncode(Buffer.concat([Buffer.from([mainnet ? 0x00 : 0x6f]), h160]));
    case 'p2sh-p2wpkh': {
      const redeem = Buffer.concat([Buffer.from([0x00, 0x14]), h160]);
      return base58CheckEncode(Buffer.concat([Buffer.from([mainnet ? 0x05 : 0xc4]), hash160(redeem)]));
    }
    default:
      throw new Error(`Unknown address type: ${type}`);
  }
}

// ---------- blockchain API ----------

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function fetchAddressBalance(api, address, retries = 4) {
  for (let attempt = 0; ; attempt++) {
    const res = await fetch(`${api}/address/${address}`);
    if (res.status === 429 && attempt < retries) {
      const retryAfter = Number(res.headers.get('retry-after')) || 1;
      await sleep((retryAfter * 1000) + Math.floor(Math.random() * 500));
      continue;
    }
    if (!res.ok) throw new Error(`HTTP ${res.status} for ${address}`);
    const j = await res.json();
    const confirmed = j.chain_stats.funded_txo_sum - j.chain_stats.spent_txo_sum;
    const pending = j.mempool_stats.funded_txo_sum - j.mempool_stats.spent_txo_sum;
    const txCount = j.chain_stats.tx_count + j.mempool_stats.tx_count;
    return { confirmed, pending, txCount };
  }
}

async function mapWithConcurrency(items, limit, fn) {
  const results = new Array(items.length);
  let next = 0;
  async function worker() {
    while (next < items.length) {
      const i = next++;
      results[i] = await fn(items[i], i);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return results;
}

// ---------- main ----------

async function main() {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      type: { type: 'string', default: 'p2wpkh' },
      count: { type: 'string', default: '20' },
      api: { type: 'string', default: 'https://blockstream.info/api' },
      concurrency: { type: 'string', default: '2' },
      json: { type: 'boolean', default: false },
    },
  });

  const xpubStr = positionals[0] || process.env.XPUB;
  if (!xpubStr) {
    console.error('Usage: node scripts/xpub-balance.mjs <xpub> [--type=p2wpkh|p2pkh|p2sh-p2wpkh] [--count=20] [--json]');
    process.exit(1);
  }
  const type = values.type;
  if (!['p2wpkh', 'p2pkh', 'p2sh-p2wpkh'].includes(type)) {
    throw new Error(`Invalid --type: ${type}`);
  }
  const count = Number.parseInt(values.count, 10);
  if (!Number.isInteger(count) || count < 1 || count > 1000) {
    throw new Error('--count must be an integer between 1 and 1000');
  }
  const concurrency = Number.parseInt(values.concurrency, 10) || 4;

  const root = parseXpub(xpubStr);
  const api = values.api.replace(/\/+$/, '');

  // Derive receive (0/i) and change (1/i) addresses.
  const entries = [];
  for (const [chain, label] of [[0, 'receive'], [1, 'change']]) {
    const chainNode = deriveChild(root, chain);
    for (let i = 0; i < count; i++) {
      const child = deriveChild(chainNode, i);
      entries.push({
        path: `${chain}/${i}`,
        chain: label,
        address: addressFromPubkey(child.key, type, root.mainnet),
      });
    }
  }

  const balances = await mapWithConcurrency(entries, concurrency, async (e) => {
    const b = await fetchAddressBalance(api, e.address);
    return { ...e, ...b };
  });

  let totalConfirmed = 0;
  let totalPending = 0;
  let funded = 0;
  for (const b of balances) {
    totalConfirmed += b.confirmed;
    totalPending += b.pending;
    if (b.confirmed + b.pending > 0) funded++;
  }

  const summary = {
    xpub: xpubStr.trim(),
    type,
    network: root.mainnet ? 'mainnet' : 'testnet',
    scanned: entries.length,
    fundedAddresses: funded,
    totalSpendableSats: totalConfirmed + totalPending,
    totalConfirmedSats: totalConfirmed,
    totalPendingSats: totalPending,
    totalSpendableBtc: (totalConfirmed + totalPending) / 1e8,
    addresses: balances.map((b) => ({
      path: b.path,
      address: b.address,
      confirmedSats: b.confirmed,
      pendingSats: b.pending,
      txCount: b.txCount,
    })),
  };

  if (values.json) {
    console.log(JSON.stringify(summary, null, 2));
    return;
  }

  console.log(`xpub: ${summary.xpub}`);
  console.log(`network: ${summary.network}  type: ${type}  scanned: ${summary.scanned} addresses (${count} receive + ${count} change)`);
  console.log('');
  const width = Math.max(...balances.map((b) => b.address.length), 10);
  console.log('Address'.padEnd(width) + '  Path    Confirmed sats   Pending sats   Txs');
  for (const b of balances) {
    console.log(
      b.address.padEnd(width) +
        '  ' +
        b.path.padEnd(6) +
        '  ' +
        String(b.confirmed).padStart(14) +
        '  ' +
        String(b.pending).padStart(12) +
        '  ' +
        String(b.txCount).padStart(3),
    );
  }
  console.log('');
  console.log(`Funded addresses: ${funded}`);
  console.log(`Total spendable: ${summary.totalSpendableSats} sats (${summary.totalSpendableBtc} BTC)`);
  console.log(
    summary.totalSpendableSats > 0
      ? 'RESULT: balance found on derived addresses.'
      : 'RESULT: no spendable balance on the scanned derived addresses.',
  );
}

export { parseXpub, deriveChild, addressFromPubkey };

import { pathToFileURL } from 'node:url';

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    console.error('Error:', err.message);
    process.exit(1);
  });
}
