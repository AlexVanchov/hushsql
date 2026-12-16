'use strict';
const mysql = require('mysql2/promise');
const crypto = require('crypto');

const env = (k, d) => process.env[k] || d;

async function check(name, fn) {
  try {
    await fn();
  } catch (e) {
    console.log(`FAIL ${name}: ${e && e.message ? e.message : e}`);
    process.exit(1);
  }
  console.log(`PASS ${name}`);
}

function ensure(ok, msg) {
  if (!ok) throw new Error(msg);
}

(async () => {
  let conn;
  await check('connect', async () => {
    conn = await mysql.createConnection({
      host: env('HUSH_HOST', 'hushsql'),
      port: Number(env('HUSH_PORT', '3306')),
      user: env('HUSH_USER', 'app'),
      password: env('HUSH_PASSWORD', 'app-pass'),
      database: env('HUSH_DB', 'hushtest'),
      charset: 'utf8mb4',
    });
  });

  await check('create', async () => {
    await conn.query('DROP TABLE IF EXISTS cn_items');
    await conn.query('CREATE TABLE cn_items (id INT PRIMARY KEY, name VARCHAR(100) NULL, note TEXT NULL, data LONGBLOB NULL) ENGINE=InnoDB');
  });

  await check('text_crud', async () => {
    await conn.query("INSERT INTO cn_items (id, name) VALUES (1, 'alpha')");
    let [rows] = await conn.query('SELECT name FROM cn_items WHERE id = 1');
    ensure(rows.length === 1 && rows[0].name === 'alpha', 'select got ' + JSON.stringify(rows));
    await conn.query("UPDATE cn_items SET name = 'beta' WHERE id = 1");
    [rows] = await conn.query('SELECT name FROM cn_items WHERE id = 1');
    ensure(rows[0].name === 'beta', 'update got ' + JSON.stringify(rows));
    await conn.query('DELETE FROM cn_items WHERE id = 1');
    [rows] = await conn.query('SELECT COUNT(*) AS n FROM cn_items');
    ensure(Number(rows[0].n) === 0, 'delete failed');
  });

  await check('prepared', async () => {
    await conn.execute('INSERT INTO cn_items (id, name, note) VALUES (?, ?, ?)', [10, 'ünï', 'n10']);
    await conn.execute('INSERT INTO cn_items (id, name, note) VALUES (?, ?, ?)', [11, null, null]);
    let [rows] = await conn.execute('SELECT name, note FROM cn_items WHERE id = ?', [10]);
    ensure(rows.length === 1 && rows[0].name === 'ünï' && rows[0].note === 'n10', 'got ' + JSON.stringify(rows));
    [rows] = await conn.execute('SELECT name, note FROM cn_items WHERE id = ?', [11]);
    ensure(rows[0].name === null && rows[0].note === null, 'expected NULLs');
    [rows] = await conn.execute('SELECT id FROM cn_items WHERE name = ?', ['ünï']);
    ensure(rows.length === 1 && rows[0].id === 10, 'string param lookup');
  });

  await check('tx_commit', async () => {
    await conn.beginTransaction();
    await conn.execute('INSERT INTO cn_items (id, name) VALUES (?, ?)', [20, 'committed']);
    await conn.commit();
    const [rows] = await conn.execute('SELECT COUNT(*) AS n FROM cn_items WHERE id = ?', [20]);
    ensure(Number(rows[0].n) === 1, 'row not visible');
  });

  await check('tx_rollback', async () => {
    await conn.beginTransaction();
    await conn.execute('INSERT INTO cn_items (id, name) VALUES (?, ?)', [21, 'rolled']);
    let [rows] = await conn.execute('SELECT COUNT(*) AS n FROM cn_items WHERE id = ?', [21]);
    ensure(Number(rows[0].n) === 1, 'row not visible in tx');
    await conn.rollback();
    [rows] = await conn.execute('SELECT COUNT(*) AS n FROM cn_items WHERE id = ?', [21]);
    ensure(Number(rows[0].n) === 0, 'row visible after rollback');
  });

  await check('null_roundtrip', async () => {
    await conn.query('INSERT INTO cn_items (id, name, note, data) VALUES (30, NULL, NULL, NULL)');
    let [rows] = await conn.query('SELECT name, note, data FROM cn_items WHERE id = 30');
    ensure(rows[0].name === null && rows[0].note === null && rows[0].data === null, 'text NULLs: ' + JSON.stringify(rows));
    [rows] = await conn.execute('SELECT name, note, data FROM cn_items WHERE id = ?', [30]);
    ensure(rows[0].name === null && rows[0].note === null && rows[0].data === null, 'binary NULLs: ' + JSON.stringify(rows));
  });

  await check('multi_row', async () => {
    await conn.beginTransaction();
    for (let i = 0; i < 600; i++) {
      await conn.execute('INSERT INTO cn_items (id, name) VALUES (?, ?)', [1000 + i, `row-${i}`]);
    }
    await conn.commit();
    const verify = (rows, label) => {
      ensure(rows.length === 600, `${label}: got ${rows.length} rows`);
      rows.forEach((r, i) => ensure(r.id === 1000 + i && r.name === `row-${i}`, `${label}: bad row ${i}`));
    };
    verify((await conn.query('SELECT id, name FROM cn_items WHERE id >= 1000 ORDER BY id'))[0], 'text');
    verify((await conn.execute('SELECT id, name FROM cn_items WHERE id >= ? ORDER BY id', [1000]))[0], 'binary');
  });

  await check('large_value_1mb', async () => {
    const blob = Buffer.alloc(1 << 20);
    for (let i = 0; i < blob.length; i++) blob[i] = (i * 31 + (i >> 8)) % 251;
    await conn.execute('INSERT INTO cn_items (id, data) VALUES (?, ?)', [40, blob]);
    const [rows] = await conn.execute('SELECT data FROM cn_items WHERE id = ?', [40]);
    const got = rows[0].data;
    ensure(Buffer.isBuffer(got) && got.length === blob.length, 'length mismatch');
    ensure(crypto.createHash('sha256').update(got).digest('hex') === crypto.createHash('sha256').update(blob).digest('hex'), 'content mismatch');
  });

  await check('dup_key_1062', async () => {
    try {
      await conn.execute('INSERT INTO cn_items (id, name) VALUES (?, ?)', [20, 'dup']);
    } catch (e) {
      ensure(e.errno === 1062, `code ${e.errno}: ${e.message}`);
      return;
    }
    throw new Error('no error raised');
  });

  await conn.end();
})();
