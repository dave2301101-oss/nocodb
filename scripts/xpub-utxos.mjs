#!/usr/bin/env node
// Watch-only xpub UTXO scan.
// Derives receive (0/i) and change (1/i) addresses from an extended public key
// and queries the Blockstream Esplora API for each address's unspent outputs
// (spendable outputs), reporting txid:vout, value and confirmation status.
//
// Usage:
//   node scripts/xpub-utxos.mjs <xpub> [--type=p2wpkh|p2pkh|p2sh-p2wpkh]
//                                 [--count=20] [--api=https://blockstream.info/api]
//                                 [--concurrency=2] [--json]
//
// Note: an xpub is watch-only. This lists outputs that exist on-chain for the
// derived addresses; it cannot sign or spend them without the private key.

import { parseXpub, deriveChild, addressFromPubkey } from './xpub-balance.mjs';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function fetchUtxos(api, address, retries = 4) {
  for (let attempt = 0; ; attempt++) {
    const res = await fetch(`${api}/address/${address}/utxo`);
    if (res.status === 429 && attempt < retries) {
      const retryAfter = Number(res.headers.get('retry-after')) || 1;
      await sleep(retryAfter * 1000 + Math.floor(Math.random() * 500));
      continue;
    }
    if (!res.ok) {
      const text = await res.text().catch(() => '');
      throw new Error(`HTTP ${res.status}${text ? ` (${text.trim().slice(0, 80)})` : ''}`);
    }
    return res.json();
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

async function main() {
  const args = process.argv.slice(2);
  const opt = (name, def) => {
    const eq = args.find((a) => a.startsWith(`--${name}=`));
    if (eq) return eq.slice(name.length + 3);
    const i = args.indexOf(`--${name}`);
    return i >= 0 && args[i + 1] ? args[i + 1] : def;
  };
  const hasFlag = (name) => args.includes(`--${name}`);
  const positional = args.find((a) => !a.startsWith('--'));

  const xpubStr = positional || process.env.XPUB;
  if (!xpubStr) {
    console.error('Usage: node scripts/xpub-utxos.mjs <xpub> [--type=p2wpkh|p2pkh|p2sh-p2wpkh] [--count=20] [--json]');
    process.exit(1);
  }
  const type = opt('type', 'p2wpkh');
  if (!['p2wpkh', 'p2pkh', 'p2sh-p2wpkh'].includes(type)) {
    throw new Error(`Invalid --type: ${type}`);
  }
  const count = Number.parseInt(opt('count', '20'), 10);
  if (!Number.isInteger(count) || count < 1 || count > 1000) {
    throw new Error('--count must be an integer between 1 and 1000');
  }
  const api = opt('api', 'https://blockstream.info/api').replace(/\/+$/, '');
  const concurrency = Number.parseInt(opt('concurrency', '2'), 10) || 2;
  const json = hasFlag('json');

  const root = parseXpub(xpubStr);

  // Build receive (0/i) and change (1/i) address list.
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

  const scanned = await mapWithConcurrency(entries, concurrency, async (e) => {
    try {
      const utxos = await fetchUtxos(api, e.address);
      return { ...e, utxos, error: null };
    } catch (err) {
      return { ...e, utxos: [], error: err.message };
    }
  });

  const outputs = [];
  let errors = 0;
  for (const s of scanned) {
    if (s.error) {
      errors++;
      continue;
    }
    for (const u of s.utxos) {
      outputs.push({
        path: s.path,
        address: s.address,
        txid: u.txid,
        vout: u.vout,
        valueSats: u.value,
        confirmed: Boolean(u.status && u.status.confirmed),
        blockHeight: u.status && u.status.confirmed ? u.status.block_height : null,
      });
    }
  }

  const totalSats = outputs.reduce((a, o) => a + o.valueSats, 0);
  const confirmedSats = outputs.filter((o) => o.confirmed).reduce((a, o) => a + o.valueSats, 0);

  const summary = {
    xpub: xpubStr.trim(),
    type,
    network: root.mainnet ? 'mainnet' : 'testnet',
    scanned: entries.length,
    addressesWithErrors: errors,
    utxoCount: outputs.length,
    totalSats,
    confirmedSats,
    unconfirmedSats: totalSats - confirmedSats,
    totalBtc: totalSats / 1e8,
    utxos: outputs,
    errors: scanned.filter((s) => s.error).map((s) => ({ path: s.path, address: s.address, error: s.error })),
  };

  if (json) {
    console.log(JSON.stringify(summary, null, 2));
    return;
  }

  console.log(`xpub: ${summary.xpub}`);
  console.log(`network: ${summary.network}  type: ${type}  scanned: ${summary.scanned} addresses`);
  console.log('');
  if (outputs.length === 0) {
    console.log('No unspent outputs found on the scanned derived addresses.');
  } else {
    console.log('Txid                                                              Vout   Sats        Conf  Path   Address');
    for (const o of outputs) {
      console.log(
        `${o.txid}  ${String(o.vout).padStart(4)}  ${String(o.valueSats).padStart(11)}  ${o.confirmed ? 'yes' : 'no '}   ${o.path.padEnd(5)}  ${o.address}`,
      );
    }
  }
  if (errors > 0) {
    console.log('');
    console.log(`Errors on ${errors} address(es):`);
    for (const e of summary.errors) console.log(`  ${e.path} ${e.address}: ${e.error}`);
  }
  console.log('');
  console.log(`Unspent outputs: ${summary.utxoCount}`);
  console.log(`Total value: ${totalSats} sats (${summary.totalBtc} BTC) — confirmed ${confirmedSats} sats, unconfirmed ${summary.unconfirmedSats} sats`);
}

export { fetchUtxos };

import { pathToFileURL } from 'node:url';

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    console.error('Error:', err.message);
    process.exit(1);
  });
}
