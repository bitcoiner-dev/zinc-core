// Run the actual web bindings with synthetic regtest data and no network.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { createHash } from 'node:crypto';

globalThis.window = globalThis;
globalThis.self = globalThis;
const pkg = process.argv[2];
assert(pkg, 'Pass the directory containing the generated web bindings.');
const api = await import(pathToFileURL(pkg + '/zinc_core.js'));
api.initSync({ module: readFileSync(pkg + '/zinc_core_bg.wasm') });
const endpoint = 'https://example.invalid';
const genesis = '0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206';
// First BIP86 regtest output of the public mnemonic below.
const scriptpubkey = '51203b82b2b2a9185315da6f80da5f06d0440d8a5e1457fa93387c2d919c86ec8786';
const scriptPath =
  '/scripthash/' + createHash('sha256').update(Buffer.from(scriptpubkey, 'hex')).digest('hex');
const txid = 'f9b91e8213deb9840e06aa7b6c3c333403d15881cb74438c526e88d81fa1b94c';
const status = { confirmed: true, block_height: 1, block_hash: '07'.repeat(32), block_time: 1000 };
const tx = {
  txid,
  version: 2,
  locktime: 0,
  vin: [
    {
      txid: '03'.repeat(32),
      vout: 0,
      prevout: { value: 51000, scriptpubkey: '51' },
      scriptsig: '',
      witness: [],
      sequence: 4294967295,
      is_coinbase: false,
    },
  ],
  vout: [{ value: 50000, scriptpubkey }],
  size: 94,
  weight: 376,
  status,
  fee: 1000,
};
const empty = {
  funded_txo_count: 0,
  funded_txo_sum: 0,
  spent_txo_count: 0,
  spent_txo_sum: 0,
  tx_count: 0,
};
const cached = [{ id: txid + 'i0', number: 1, satpoint: txid + ':0:0', value: 50000 }];
let present = true,
  spent = false,
  amount = 50000,
  counts;
let unexpected = false;
function reply(path) {
  if (path === '/blocks/tip/hash') {
    counts.tips++;
    return status.block_hash;
  }
  if (path === '/blocks')
    return [
      {
        id: status.block_hash,
        height: 1,
        version: 1,
        timestamp: 1000,
        tx_count: 2,
        size: 250,
        weight: 1000,
        merkle_root: txid,
        previousblockhash: genesis,
        mediantime: 999,
        nonce: 0,
        bits: 545259519,
        difficulty: 1,
      },
    ];
  if (path === '/block-height/0') return genesis;
  if (path === scriptPath + '/utxo') {
    counts.utxo++;
    return present ? [{ txid, vout: 0, value: amount, status }] : [];
  }
  if (/^\/scripthash\/[a-f0-9]{64}$/.test(path))
    return {
      chain_stats:
        path === scriptPath
          ? { ...empty, funded_txo_count: 1, funded_txo_sum: 50000, tx_count: 1 }
          : empty,
      mempool_stats: path === scriptPath && !present
        ? { ...empty, tx_count: 1, spent_txo_count: 1, spent_txo_sum: 50000 } : empty,
    };
  if (path === '/tx/' + txid + '/status') {
    counts.status++;
    return status;
  }
  if (path === '/tx/' + txid) {
    counts.tx++;
    return tx;
  }
  if (path === '/txs/outspends' || path === '/tx/' + txid + '/outspend/0') {
    counts.spend++;
    const s = spent
      ? { spent: true, vin: 0, txid: '04'.repeat(32), status: { confirmed: false } }
      : { spent: false };
    return path === '/txs/outspends' ? [[s]] : s;
  }
  unexpected = true;
  throw new Error('unexpected mock request ' + path);
}
globalThis.fetch = async (request) => {
  const url = new URL(request.url);
  assert.equal(url.origin, endpoint);
  const body = reply(url.pathname);
  const r = new Response(typeof body === 'string' ? body : JSON.stringify(body));
  Object.defineProperty(r, 'url', { value: request.url });
  return r;
};
function open(state) {
  return new api.ZincWasmWallet(
    'regtest',
    'abandon '.repeat(11) + 'about',
    'dual',
    state,
    0,
    'account',
    'native',
  );
}
for (const batch of [true, false]) {
  present = true;
  let w = open();
  async function read({ bodies = 0, statuses = 0, fail = false } = {}) {
    counts = { tips: 0, utxo: 0, tx: 0, status: 0, spend: 0 };
    const pending = w.sync(endpoint, batch);
    if (fail) await assert.rejects(pending);
    else await pending;
    assert.equal(unexpected, false);
    assert.equal(counts.tx, bodies);
    assert.equal(counts.status, statuses);
    assert.equal(counts.utxo, 1);
    assert.equal(counts.spend, Number(present && amount === 50000));
    // SharedChainReads shares pre-scan and post-scan tip checks across dual roles (2 instead of 4).
    if (!fail) assert.equal(counts.tips, 2);
    assert.equal(Number(w.get_balance().total.confirmed), present ? 50000 : 0);
  }
  try {
    await read({ bodies: 1 });
    await read();
    const saved = w.export_changeset();
    w.free();
    w = open(saved);
    await read();
    assert.equal(w.loadInscriptions(cached), 1);
    amount = 51000;
    await read({ fail: true });
    amount = 50000;
    spent = true;
    await read({ fail: true });
    spent = false;
    // BDK continues to monitor the shallow transaction after its output leaves.
    present = false;
    await read({ statuses: 1 });
    assert.equal(w.get_inscriptions().length, 0);
    assert.equal(w.loadInscriptions(cached), 0);
    assert.equal(w.get_inscriptions().length, 0);
    // A returned output must be checked again after leaving the current set.
    present = true;
    await read({ bodies: 1 });
    assert.equal(w.get_inscriptions().length, 0);
  } finally {
    w.free();
  }
}
console.log('PASS funding reuse, fresh outspends, removal and stale cache rejection');

// A stable tip alone cannot rule out a partially indexed block.
for (const batch of [true, false]) {
  const w = open();
  const normalFetch = globalThis.fetch;
  counts = { tips: 0, utxo: 0, tx: 0, spend: 0 };
  try {
    let summaries = 0;
    let fault = 'gap';
    globalThis.fetch = async req => {
      const path = new URL(req.url).pathname;
      let data;
      if (fault === 'new-block') {
        const next = '08'.repeat(32);
        if (path === '/blocks/tip/hash') data = next;
        if (path === '/blocks') {
          const [first] = reply(path);
          data = [{ ...first, height: 2, id: next, previousblockhash: first.id }, first];
        }
      }
      if (path === scriptPath) {
        assert.equal(req.cache, 'no-store');
        summaries++;
        if (fault === 'no-history' || fault === 'new-block' || (fault === 'gap' && summaries === 1)) {
          data = { chain_stats: empty, mempool_stats: empty };
        }
      }
      if (path === scriptPath + '/utxo' && fault) {
        const row = { txid, vout: 0, value: 50000, status };
        data = fault === 'duplicate' ? [row, row] :
          fault === 'conflict' ? [row, { ...row, status: { confirmed: false } }] : [];
      }
      if (!data) return normalFetch(req);
      const response = new Response(typeof data === 'string' ? data : JSON.stringify(data));
      Object.defineProperty(response, 'url', { value: req.url });
      return response;
    };
    await assert.rejects(w.sync(endpoint, batch));
    assert.equal(summaries, 2);
    fault = null;
    await w.sync(endpoint, batch);
    assert.equal(w.loadInscriptions(cached), 1);
    for (fault of ['empty', 'no-history', 'new-block', 'duplicate', 'conflict']) {
      await assert.rejects(w.sync(endpoint, batch));
      assert.equal(Number(w.get_balance().total.confirmed), 50000);
      assert.equal(w.get_inscriptions().length, 1);
      assert.equal(w.getUtxos().length, 1);
    }
    fault = null;
    await w.sync(endpoint, batch);
    assert.equal(Number(w.get_balance().total.confirmed), 50000);
  } finally {
    globalThis.fetch = normalFetch;
    w.free();
  }
}
console.log('PASS inconsistent indexer views cannot replace wallet state');

// More batches than the concurrency limit. A malformed last response must
// not publish the first four batches, and a subsequent read must recover.
const originalFetch = globalThis.fetch;
const wallet = open();
try {
  counts = { tips: 0, utxo: 0, tx: 0, spend: 0 };
  await wallet.sync(endpoint, true);
  const ids = Array.from({ length: 401 }, (_, i) => txid + 'i' + i);
  for (const incomplete of [true, false]) {
    const batches = [];
    const unexpectedPaths = [];
    globalThis.fetch = async (request) => {
      const { origin, pathname } = new URL(request.url);
      assert.equal(origin, endpoint);
      let body;
      if (pathname === '/blockheight') {
        body = 1;
      } else if (pathname === '/blockhash/1') {
        body = status.block_hash;
      } else if (pathname === '/outputs') {
        body = [{
          outpoint: txid + ':0',
          transaction: txid,
          indexed: true,
          value: 50000,
          sat_ranges: [[100, 50100]],
          inscriptions: ids,
          runes: {},
        }];
      } else if (pathname === '/inscriptions') {
        const batch = await request.json();
        batches.push(batch);
        body = batch.map((id) => {
          const offset = ids.indexOf(id);
          return { id, number: offset, satpoint: txid + ':0:' + offset, value: 50000 };
        });
        if (incomplete && batch.includes(ids.at(-1))) body.pop();
      } else {
        unexpectedPaths.push(pathname);
        throw new Error('unexpected Ord request');
      }
      const response = new Response(typeof body === 'string' ? body : JSON.stringify(body));
      Object.defineProperty(response, 'url', { value: request.url });
      return response;
    };
    const pending = wallet.syncOrdinals(endpoint, true);
    if (incomplete) await assert.rejects(pending);
    else await pending;
    assert.deepEqual(unexpectedPaths, []);
    batches.sort((a, b) => ids.indexOf(a[0]) - ids.indexOf(b[0]));
    assert.deepEqual(batches.map((batch) => batch.length), [100, 100, 100, 100, 1]);
    assert.deepEqual(batches.flat(), ids);
    const expected = incomplete ? [] : ids;
    assert.deepEqual(wallet.get_inscriptions().map((item) => item.id).sort(), [...expected].sort());
    const [output] = wallet.getUtxos();
    assert.equal(output.inscriptionIds.length, expected.length);
    assert.equal(output.inscriptionOffsets.length, expected.length);
    output.inscriptionIds.forEach((id, i) => assert.equal(id, ids[output.inscriptionOffsets[i]]));
  }
} finally {
  wallet.free();
  globalThis.fetch = originalFetch;
}
console.log('PASS bulk Ord rejects incomplete reads and recovers all inscription offsets');

// Exercise the real WASM sync boundary. No external network or storage.
{
  const chain = globalThis.fetch;
  const ord = 'https://ord.example.invalid';
  const second = 'https://other.example.invalid';
  const originalHash = status.block_hash;
  let proof = originalHash;
  let runes = { TESTRUNE: { amount: 5, divisibility: 2, symbol: 'R' } };
  let runeId = '1:1';
  let reads = [];
  let instance = open();
  const ordered = [[9000000000, 9000000037], [5000000000, 5000049963]];
  const expectedRanges = [{ outpoint: txid + ':0', ranges: ordered }];
  counts = { tips: 0, utxo: 0, tx: 0, spend: 0 };
  globalThis.fetch = async (req) => {
    const { origin, pathname } = new URL(req.url);
    if (origin === endpoint) return chain(req);
    assert.ok(origin === ord || origin === second);
    reads.push(pathname);
    let data;
    if (pathname === '/blockheight') data = '1';
    else if (pathname === '/blockhash/1') data = proof;
    else if (pathname === '/outputs') {
      assert.deepEqual(await req.json(), [txid + ':0']);
      data = [{
        outpoint: txid + ':0', transaction: txid, indexed: true, value: 50000,
        address: instance.getUtxos()[0].address, spent: false,
        sat_ranges: ordered, inscriptions: [], runes,
      }];
    } else if (pathname === '/rune/TESTRUNE' || pathname === '/rune/NEW') {
      const known = pathname.endsWith('TESTRUNE');
      data = {
        id: known ? runeId : '1:2',
        entry: { spaced_rune: known ? 'TEST•RUNE' : 'NEW', divisibility: 2, symbol: 'R' },
        mintable: true,
      };
    } else throw new Error('unexpected Ord read');
    const response = new Response(typeof data === 'string' ? data : JSON.stringify(data));
    Object.defineProperty(response, 'url', { value: req.url });
    return response;
  };
  const scan = async (expected, origin = ord, bulk = true) => {
    reads = [];
    await instance.syncOrdinals(origin, bulk);
    assert.deepEqual(reads.filter((p) => p.startsWith('/rune/')).sort(), expected);
    assert.equal(reads.filter((p) => p === '/outputs').length, 1);
    assert.equal(reads.filter((p) => p === '/blockheight').length, 1);
    assert.equal(reads.filter((p) => p === '/blockhash/1').length, Object.keys(runes).length ? 1 : 0);
    const balances = instance.getRuneBalances();
    assert.ok(balances.every((b) => !('mintable' in b)));
    return balances;
  };
  const cold = ['/rune/TESTRUNE'];
  try {
    await instance.sync(endpoint, true);
    assert.equal((await scan(cold))[0].id, runeId);
    assert.deepEqual(JSON.parse(instance.verifiedSatRanges(ord, endpoint)), expectedRanges);
    assert.equal(instance.verifiedSatRanges(second, endpoint), undefined);
    assert.equal(instance.verifiedSatRanges(ord, second), undefined);
    assert.equal(Number(instance.getUtxos()[0].rareSats[0].offset), 37);
    assert.ok(!instance.export_changeset().includes('9000000037'));
    const generation = instance.assetDataGeneration();
    assert.match(generation, /^\d+$/);
    // A new matching base read permits a single incremental reconciliation.
    // Unchanged outputs need no POST, but still require the chain proof.
    await instance.sync(endpoint, true);
    assert.equal(instance.verifiedSatRanges(ord, endpoint), undefined);
    reads = [];
    await instance.syncOrdinals(ord, true);
    assert.deepEqual(JSON.parse(instance.verifiedSatRanges(ord, endpoint)), expectedRanges);
    assert.equal(instance.assetDataGeneration(), generation);
    assert.deepEqual(reads, ['/blockheight', '/blockhash/1']);
    assert.equal(instance.getRuneBalances()[0].amount, '5');
    // A subsequent Ord-only reconciliation has to read live holdings again.
    runes = { TESTRUNE: { amount: '18446744073709551618', divisibility: 2, symbol: 'R' } };
    assert.equal((await scan([]))[0].amount, '18446744073709551618');
    assert.notEqual(instance.assetDataGeneration(), generation);
    assert.equal(instance.verifiedSatRanges(ord, endpoint), undefined);
    runes.NEW = { amount: 7, divisibility: 2 };
    assert.equal((await scan(['/rune/NEW'])).length, 2);
    delete runes.NEW;
    assert.equal((await scan([])).length, 1);
    const saved = instance.export_changeset();
    assert.ok(!saved.includes('TEST•RUNE'));
    instance.free();
    instance = open(saved);
    assert.equal(instance.verifiedSatRanges(ord, endpoint), undefined);
    await instance.sync(endpoint, true);
    await scan(cold);
    await scan(cold, second, false);
    await scan([], second, false);
    await scan(cold);
    proof = '08'.repeat(32);
    await assert.rejects(instance.syncOrdinals(ord, true));
    assert.equal(instance.verifiedSatRanges(ord, endpoint), undefined);
    proof = originalHash;
    await scan(cold);
    runes.TESTRUNE.divisibility = 3;
    await assert.rejects(instance.syncOrdinals(ord, true));
    runes.TESTRUNE.divisibility = 2;
    await scan(cold);
    // Replace the tip at the same height, preserving the observed output.
    status.block_hash = proof = '09'.repeat(32);
    runeId = '1:3';
    await instance.sync(endpoint, true);
    assert.equal((await scan(cold))[0].id, runeId);
    assert.equal((await scan([]))[0].id, runeId);
    runes = {};
    assert.deepEqual(await scan([]), []);
  } finally {
    status.block_hash = originalHash;
    instance.free();
    globalThis.fetch = chain;
  }
}
console.log('PASS rune identity reuse, fresh holdings, provider changes, reorg and recovery');

// A single fan-out payment exceeds the old wallet-wide 16,384-output cap.
// Two wallet outputs are far apart. A second ordinary payment must still
// receive the requested provider policy. No network access is used here.
function wideFunding() {
  const input = '06'.repeat(32);
  const owned = '50c300000000000022' + scriptpubkey;
  const other = '00000000000000000151';
  const raw = Buffer.from(
    '0200000001' + input + '0000000000fffffffffd0140' +
      owned + other.repeat(16383) + owned + '00000000',
    'hex',
  );
  const digest = (b) => createHash('sha256').update(b).digest();
  return {
    ...tx,
    txid: digest(digest(raw)).reverse().toString('hex'),
    vin: [{ ...tx.vin[0], txid: input, prevout: { value: 101000, scriptpubkey: '51' } }],
    vout: [tx.vout[0], ...Array(16383).fill({ value: 0, scriptpubkey: '51' }), tx.vout[0]],
    size: raw.length,
    weight: raw.length * 4,
    // The body may be cached. The fresh UTXO list supplies confirmation.
    status: { confirmed: false },
  };
}
const wide = wideFunding();
for (const batch of [true, false]) {
  let w = open();
  try {
    for (const mode of ['cold', 'warm', 'reopen', 'spent', 'incomplete', 'missing', 'recover']) {
      if (mode === 'reopen') {
        const saved = w.export_changeset();
        w.free();
        w = open(saved);
      }
      const reads = [];
      counts = { tips: 0, tx: 0, utxo: 0, spend: 0 };
      const reject = ['spent', 'incomplete', 'missing'].includes(mode);
      globalThis.fetch = async (req) => {
        const url = new URL(req.url);
        assert.equal(url.origin, endpoint);
        const path = url.pathname;
        let body;
        let code = 200;
        if (path === scriptPath) {
          body = { chain_stats: { ...empty, funded_txo_count: 3, funded_txo_sum: 150000, tx_count: 2 }, mempool_stats: empty };
        } else if (path === scriptPath + '/utxo') {
          body = [tx, wide, wide].map((t, i) => ({
            txid: t.txid, vout: i === 2 ? 16384 : 0, value: 50000, status,
          }));
        } else if (path === '/tx/' + wide.txid) {
          reads.push('wide body');
          body = wide;
        } else if (path === '/tx/' + txid) {
          reads.push('normal body');
          body = tx;
        } else if (path.startsWith('/tx/' + wide.txid + '/outspend/')) {
          assert.equal(req.cache, 'no-store');
          const index = Number(path.split('/').at(-1));
          reads.push('wide ' + index);
          body = { spent: false };
          if (index === 16384 && reject) {
            if (mode === 'spent') body = { spent: true, vin: 0, txid, status: { confirmed: false } };
            if (mode === 'incomplete') body = { spent: false, vin: 1 };
            if (mode === 'missing') code = 404;
          }
        } else if (path === '/txs/outspends') {
          assert.equal(req.cache, 'no-store');
          assert.equal(url.searchParams.get('txids'), txid);
          reads.push('batch');
          body = [[{ spent: false }]];
        } else if (path === '/tx/' + txid + '/outspend/0') {
          assert.equal(req.cache, 'no-store');
          reads.push('single');
          body = { spent: false };
        } else {
          body = reply(path);
        }
        const res = new Response(typeof body === 'string' ? body : JSON.stringify(body), { status: code });
        Object.defineProperty(res, 'url', { value: req.url });
        return res;
      };
      const pending = w.sync(endpoint, batch);
      if (reject) {
        await assert.rejects(pending);
        assert.ok(reads.includes('wide 16384'));
        assert.equal(reads.filter((r) => r.endsWith('body')).length, 0);
      } else {
        await pending;
        const expected = ['wide 0', 'wide 16384', batch ? 'batch' : 'single'];
        if (mode === 'cold') expected.push('wide body', 'normal body');
        assert.deepEqual(reads.sort(), expected.sort());
      }
      assert.equal(Number(w.get_balance().total.confirmed), 150000);
      assert.equal(w.getUtxos().length, 3);
    }
  } finally {
    w.free();
  }
}
console.log('PASS large funding bodies are reused with fresh, complete mixed spend checks');
