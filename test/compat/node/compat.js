'use strict';
const mysql = require('mysql2/promise');
const crypto = require('crypto');
const fs = require('fs');
const dns = require('dns').promises;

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

// TLS with the server certificate verified against the test CA (chain and host name).
const caPath = env('HUSH_TLS_CA', '');
const tls = (path) => ({ ca: fs.readFileSync(path), rejectUnauthorized: true, verifyIdentity: true, minVersion: 'TLSv1.2' });
const connect = (extra) => mysql.createConnection(Object.assign({
  host: env('HUSH_HOST', 'hushsql'),
  port: Number(env('HUSH_PORT', '3306')),
  user: env('HUSH_USER', 'app'),
  password: env('HUSH_PASSWORD', 'app-test-password'),
  database: env('HUSH_DB', 'hushtest'),
  charset: 'utf8mb4',
}, extra));

async function refused(what, extra) {
  let c;
  try {
    c = await connect(extra);
  } catch (e) {
    return;
  }
  await c.end();
  throw new Error(what + ' was accepted');
}

(async () => {
  let conn;
  await check('connect', async () => {
    conn = await connect(caPath ? { ssl: tls(caPath) } : {});
  });

  if (caPath) {
    await check('tls_plaintext_refused', () => refused('a connection without TLS', {}));
    await check('tls_wrong_ca_refused', () => refused('a certificate from another CA',
      { ssl: tls(env('HUSH_TLS_WRONG_CA', '/run/secrets/wrong-ca.pem')) }));
    await check('tls_wrong_host_name_refused', async () => {
      // The certificate names the host, not its address.
      const { address } = await dns.lookup(env('HUSH_HOST', 'hushsql'));
      await refused('a certificate for another name', { host: address, ssl: tls(caPath) });
    });
  }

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

  if (process.env.HUSH_SENSITIVE === '1') {
    const email1 = 'zq7m-drvnode@hushmark-drv.test';
    const email2 = 'zq7m-drvnode2@hushmark-drv.test';
    const phone1 = '+1 (555) 908-3001';
    const phone2 = '+1 (555) 908-3002';
    const idsOf = async (sql, args) => (await conn.execute(sql, args || []))[0].map((r) => Number(r.id));

    await check('sens_create', async () => {
      await conn.query('DROP TABLE IF EXISTS customers');
      await conn.query('CREATE TABLE customers (id BIGINT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(100), email VARCHAR(255), phone VARCHAR(32), created_at DATETIME, balance DECIMAL(10,2), note TEXT NULL)');
    });

    await check('sens_insert_prepared', async () => {
      const sql = 'INSERT INTO customers (id, name, email, phone, created_at, balance, note) VALUES (?, ?, ?, ?, ?, ?, ?)';
      const [r1] = await conn.execute(sql, [3001, 'Drv Node', email1, phone1, '2026-02-03 04:05:06', '7.25', null]);
      ensure(r1.affectedRows === 1, 'affectedRows ' + r1.affectedRows);
      await conn.execute(sql, [3002, 'Drv Node Null', null, null, '2026-02-03 04:05:07', '0.00', 'n']);
    });

    await check('sens_lookup_by_email', async () => {
      ensure(JSON.stringify(await idsOf('SELECT id FROM customers WHERE email = ?', [email1])) === '[3001]', 'prepared lookup');
      const [rows] = await conn.query(`SELECT id FROM customers WHERE email = '${email1}'`);
      ensure(rows.length === 1 && Number(rows[0].id) === 3001, 'text lookup');
      ensure(JSON.stringify(await idsOf('SELECT id FROM customers WHERE phone = ?', ['1-555-908-3001'])) === '[3001]', 'phone format lookup');
      ensure((await idsOf('SELECT id FROM customers WHERE email = ?', [email2])).length === 0, 'absent value found');
    });

    await check('sens_mask_on_read', async () => {
      let [rows, fields] = await conn.execute('SELECT * FROM customers WHERE id = ?', [3001]);
      ensure(JSON.stringify(fields.map((f) => f.name)) === JSON.stringify(['id', 'name', 'email', 'phone', 'created_at', 'balance', 'note']), 'columns ' + fields.map((f) => f.name));
      let r = rows[0];
      ensure(Number(r.id) === 3001 && r.name === 'Drv Node', 'plain columns ' + JSON.stringify(r));
      ensure(r.email === '***@hushmark-drv.test' && r.phone === '****3001', 'masks ' + JSON.stringify(r));
      ensure(String(r.balance) === '7.25' && r.note === null, 'types ' + JSON.stringify(r));
      [rows] = await conn.query('SELECT * FROM customers WHERE id = 3001');
      ensure(rows[0].email === '***@hushmark-drv.test' && rows[0].phone === '****3001', 'text masks ' + JSON.stringify(rows[0]));
      [rows] = await conn.execute('SELECT email, phone FROM customers WHERE id = ?', [3002]);
      ensure(rows[0].email === null && rows[0].phone === null, 'NULLs ' + JSON.stringify(rows[0]));
    });

    await check('sens_update_and_lookup', async () => {
      let [r] = await conn.execute('UPDATE customers SET email = ? WHERE id = ?', [email2, 3001]);
      ensure(r.affectedRows === 1, 'affectedRows ' + r.affectedRows);
      ensure((await idsOf('SELECT id FROM customers WHERE email = ?', [email1])).length === 0, 'old value still found');
      ensure(JSON.stringify(await idsOf('SELECT id FROM customers WHERE email = ?', [email2])) === '[3001]', 'new value not found');
      [r] = await conn.execute('UPDATE customers SET phone = ? WHERE email = ?', [phone2, email2]);
      ensure(r.affectedRows === 1, 'update by email affectedRows ' + r.affectedRows);
      const [rows] = await conn.execute('SELECT phone FROM customers WHERE id = ?', [3001]);
      ensure(rows[0].phone === '****3002', 'phone mask after update ' + rows[0].phone);
    });

    await check('sens_reject_order_by', async () => {
      try {
        await conn.query('SELECT id FROM customers ORDER BY email');
      } catch (e) {
        ensure(e.errno === 1105 && String(e.message).includes('HSH001:'), `got ${e.errno}: ${e.message}`);
        return;
      }
      throw new Error('ORDER BY email was accepted');
    });

    await check('sens_delete_by_email', async () => {
      const [r] = await conn.execute('DELETE FROM customers WHERE email = ?', [email2]);
      ensure(r.affectedRows === 1, 'affectedRows ' + r.affectedRows);
      ensure((await idsOf('SELECT id FROM customers WHERE email = ?', [email2])).length === 0, 'deleted row found');
      ensure(JSON.stringify(await idsOf('SELECT id FROM customers WHERE id >= 3000 AND id < 4000')) === '[3002]', 'remaining rows');
    });
  }

  await conn.end();
})();
