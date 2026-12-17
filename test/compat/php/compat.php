<?php
declare(strict_types=1);

function env(string $k, string $d): string
{
    $v = getenv($k);
    return ($v === false || $v === '') ? $d : $v;
}

function check(string $name, callable $fn): void
{
    try {
        $fn();
    } catch (Throwable $e) {
        echo "FAIL $name: " . $e->getMessage() . "\n";
        exit(1);
    }
    echo "PASS $name\n";
}

function ensure(bool $ok, string $msg): void
{
    if (!$ok) {
        throw new RuntimeException($msg);
    }
}

$dsn = sprintf('mysql:host=%s;port=%s;dbname=%s;charset=utf8mb4', env('HUSH_HOST', 'hushsql'), env('HUSH_PORT', '3306'), env('HUSH_DB', 'hushtest'));
$pdo = null;
$base = [
    PDO::ATTR_EMULATE_PREPARES => false,
    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    PDO::ATTR_STRINGIFY_FETCHES => false,
];
// TLS with the server certificate verified against the test CA (chain and host name).
$tls = fn (string $ca): array => [PDO::MYSQL_ATTR_SSL_CA => $ca, PDO::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT => true];
$ca = env('HUSH_TLS_CA', '');
$connect = fn (string $dsn, array $extra): PDO => new PDO($dsn, env('HUSH_USER', 'app'), env('HUSH_PASSWORD', 'app-test-password'), $base + $extra);
check('connect', function () use (&$pdo, $dsn, $connect, $tls, $ca) {
    $pdo = $connect($dsn, $ca === '' ? [] : $tls($ca));
});

if ($ca !== '') {
    $refused = function (string $what, callable $fn): void {
        try {
            $fn();
        } catch (PDOException $e) {
            return;
        }
        throw new RuntimeException($what . ' was accepted');
    };
    check('tls_plaintext_refused', function () use ($refused, $connect, $dsn) {
        $refused('a connection without TLS', fn () => $connect($dsn, []));
    });
    check('tls_wrong_ca_refused', function () use ($refused, $connect, $dsn, $tls) {
        $refused('a certificate from another CA', fn () => $connect($dsn, $tls(env('HUSH_TLS_WRONG_CA', '/run/secrets/wrong-ca.pem'))));
    });
    check('tls_wrong_host_name_refused', function () use ($refused, $connect, $tls, $ca) {
        // The certificate names the host, not its address.
        $ip = gethostbyname(env('HUSH_HOST', 'hushsql'));
        ensure(filter_var($ip, FILTER_VALIDATE_IP) !== false, 'could not resolve the server');
        $byAddress = sprintf('mysql:host=%s;port=%s;dbname=%s;charset=utf8mb4', $ip, env('HUSH_PORT', '3306'), env('HUSH_DB', 'hushtest'));
        $refused('a certificate for another name', fn () => $connect($byAddress, $tls($ca)));
    });
}

check('create', function () use ($pdo) {
    $pdo->exec('DROP TABLE IF EXISTS cp_items');
    $pdo->exec('CREATE TABLE cp_items (id INT PRIMARY KEY, name VARCHAR(100) NULL, note TEXT NULL, data LONGBLOB NULL) ENGINE=InnoDB');
});

function scalar(PDO $pdo, string $sql, array $args = []): mixed
{
    $st = $pdo->prepare($sql);
    $st->execute($args);
    return $st->fetchColumn();
}

check('text_crud', function () use ($pdo) {
    $pdo->exec("INSERT INTO cp_items (id, name) VALUES (1, 'alpha')");
    $row = $pdo->query('SELECT name FROM cp_items WHERE id = 1')->fetch();
    ensure($row['name'] === 'alpha', 'select got ' . json_encode($row));
    $pdo->exec("UPDATE cp_items SET name = 'beta' WHERE id = 1");
    $row = $pdo->query('SELECT name FROM cp_items WHERE id = 1')->fetch();
    ensure($row['name'] === 'beta', 'update got ' . json_encode($row));
    $pdo->exec('DELETE FROM cp_items WHERE id = 1');
    ensure((int) $pdo->query('SELECT COUNT(*) FROM cp_items')->fetchColumn() === 0, 'delete failed');
});

check('prepared', function () use ($pdo) {
    $st = $pdo->prepare('INSERT INTO cp_items (id, name, note) VALUES (?, ?, ?)');
    $st->execute([10, "\u{fc}n\u{ef}", 'n10']);
    $st->execute([11, null, null]);
    $row = $pdo->prepare('SELECT name, note FROM cp_items WHERE id = ?');
    $row->execute([10]);
    $r = $row->fetch();
    ensure($r['name'] === "\u{fc}n\u{ef}" && $r['note'] === 'n10', 'got ' . json_encode($r));
    $row->execute([11]);
    $r = $row->fetch();
    ensure($r['name'] === null && $r['note'] === null, 'expected NULLs');
    ensure((int) scalar($pdo, 'SELECT id FROM cp_items WHERE name = ?', ["\u{fc}n\u{ef}"]) === 10, 'string param lookup');
});

check('tx_commit', function () use ($pdo) {
    $pdo->beginTransaction();
    $pdo->prepare('INSERT INTO cp_items (id, name) VALUES (?, ?)')->execute([20, 'committed']);
    $pdo->commit();
    ensure((int) scalar($pdo, 'SELECT COUNT(*) FROM cp_items WHERE id = ?', [20]) === 1, 'row not visible');
});

check('tx_rollback', function () use ($pdo) {
    $pdo->beginTransaction();
    $pdo->prepare('INSERT INTO cp_items (id, name) VALUES (?, ?)')->execute([21, 'rolled']);
    ensure((int) scalar($pdo, 'SELECT COUNT(*) FROM cp_items WHERE id = ?', [21]) === 1, 'row not visible in tx');
    $pdo->rollBack();
    ensure((int) scalar($pdo, 'SELECT COUNT(*) FROM cp_items WHERE id = ?', [21]) === 0, 'row visible after rollback');
});

check('null_roundtrip', function () use ($pdo) {
    $pdo->exec('INSERT INTO cp_items (id, name, note, data) VALUES (30, NULL, NULL, NULL)');
    $r = $pdo->query('SELECT name, note, data FROM cp_items WHERE id = 30')->fetch();
    ensure($r['name'] === null && $r['note'] === null && $r['data'] === null, 'text NULLs: ' . json_encode($r));
    $st = $pdo->prepare('SELECT name, note, data FROM cp_items WHERE id = ?');
    $st->execute([30]);
    $r = $st->fetch();
    ensure($r['name'] === null && $r['note'] === null && $r['data'] === null, 'binary NULLs: ' . json_encode($r));
});

check('multi_row', function () use ($pdo) {
    $pdo->beginTransaction();
    $st = $pdo->prepare('INSERT INTO cp_items (id, name) VALUES (?, ?)');
    for ($i = 0; $i < 600; $i++) {
        $st->execute([1000 + $i, "row-$i"]);
    }
    $pdo->commit();
    $verify = function (array $rows, string $label) {
        ensure(count($rows) === 600, "$label: got " . count($rows) . ' rows');
        foreach ($rows as $i => $r) {
            ensure((int) $r['id'] === 1000 + $i && $r['name'] === "row-$i", "$label: bad row $i");
        }
    };
    $verify($pdo->query('SELECT id, name FROM cp_items WHERE id >= 1000 ORDER BY id')->fetchAll(), 'text');
    $st = $pdo->prepare('SELECT id, name FROM cp_items WHERE id >= ? ORDER BY id');
    $st->execute([1000]);
    $verify($st->fetchAll(), 'binary');
});

check('large_value_1mb', function () use ($pdo) {
    $blob = '';
    for ($i = 0; $i < 1 << 20; $i++) {
        $blob .= chr(($i * 31 + ($i >> 8)) % 251);
    }
    $st = $pdo->prepare('INSERT INTO cp_items (id, data) VALUES (?, ?)');
    $st->bindValue(1, 40, PDO::PARAM_INT);
    $st->bindValue(2, $blob, PDO::PARAM_LOB);
    $st->execute();
    $got = scalar($pdo, 'SELECT data FROM cp_items WHERE id = ?', [40]);
    if (is_resource($got)) {
        $got = stream_get_contents($got);
    }
    ensure(is_string($got) && strlen($got) === strlen($blob), 'length mismatch');
    ensure(hash_equals($blob, $got), 'content mismatch');
});

check('dup_key_1062', function () use ($pdo) {
    try {
        $pdo->prepare('INSERT INTO cp_items (id, name) VALUES (?, ?)')->execute([20, 'dup']);
    } catch (PDOException $e) {
        $code = $e->errorInfo[1] ?? null;
        ensure($code === 1062, 'code ' . var_export($code, true) . ': ' . $e->getMessage());
        return;
    }
    throw new RuntimeException('no error raised');
});

if (getenv('HUSH_SENSITIVE') === '1') {
    $email1 = 'zq7m-drvphp@hushmark-drv.test';
    $email2 = 'zq7m-drvphp2@hushmark-drv.test';
    $phone1 = '+1 (555) 908-2001';
    $phone2 = '+1 (555) 908-2002';

    $idsOf = function (string $sql, array $args = []) use ($pdo): array {
        $st = $pdo->prepare($sql);
        $st->execute($args);
        return array_map('intval', $st->fetchAll(PDO::FETCH_COLUMN));
    };

    check('sens_create', function () use ($pdo) {
        $pdo->exec('DROP TABLE IF EXISTS customers');
        $pdo->exec('CREATE TABLE customers (id BIGINT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(100), email VARCHAR(255), phone VARCHAR(32), created_at DATETIME, balance DECIMAL(10,2), note TEXT NULL)');
    });

    check('sens_insert_prepared', function () use ($pdo, $email1, $phone1) {
        $st = $pdo->prepare('INSERT INTO customers (id, name, email, phone, created_at, balance, note) VALUES (?, ?, ?, ?, ?, ?, ?)');
        $st->execute([2001, 'Drv Php', $email1, $phone1, '2026-02-03 04:05:06', '7.25', null]);
        ensure($st->rowCount() === 1, 'rowCount ' . $st->rowCount());
        $st->execute([2002, 'Drv Php Null', null, null, '2026-02-03 04:05:07', '0.00', 'n']);
    });

    check('sens_lookup_by_email', function () use ($pdo, $idsOf, $email1, $email2) {
        ensure($idsOf('SELECT id FROM customers WHERE email = ?', [$email1]) === [2001], 'prepared lookup');
        $got = array_map('intval', $pdo->query("SELECT id FROM customers WHERE email = '$email1'")->fetchAll(PDO::FETCH_COLUMN));
        ensure($got === [2001], 'text lookup');
        ensure($idsOf('SELECT id FROM customers WHERE phone = ?', ['1-555-908-2001']) === [2001], 'phone format lookup');
        ensure($idsOf('SELECT id FROM customers WHERE email = ?', [$email2]) === [], 'absent value found');
    });

    check('sens_mask_on_read', function () use ($pdo) {
        $st = $pdo->prepare('SELECT * FROM customers WHERE id = ?');
        $st->execute([2001]);
        $r = $st->fetch();
        ensure(array_keys($r) === ['id', 'name', 'email', 'phone', 'created_at', 'balance', 'note'], 'columns ' . json_encode(array_keys($r)));
        ensure((int) $r['id'] === 2001 && $r['name'] === 'Drv Php', 'plain columns ' . json_encode($r));
        ensure($r['email'] === '***@hushmark-drv.test' && $r['phone'] === '****2001', 'masks ' . json_encode($r));
        ensure($r['created_at'] === '2026-02-03 04:05:06' && $r['balance'] === '7.25' && $r['note'] === null, 'types ' . json_encode($r));
        $r = $pdo->query('SELECT * FROM customers WHERE id = 2001')->fetch();
        ensure($r['email'] === '***@hushmark-drv.test' && $r['phone'] === '****2001', 'text masks ' . json_encode($r));
        $r = $pdo->query('SELECT email, phone FROM customers WHERE id = 2002')->fetch();
        ensure($r['email'] === null && $r['phone'] === null, 'NULLs ' . json_encode($r));
    });

    check('sens_update_and_lookup', function () use ($pdo, $idsOf, $email1, $email2, $phone2) {
        $st = $pdo->prepare('UPDATE customers SET email = ? WHERE id = ?');
        $st->execute([$email2, 2001]);
        ensure($st->rowCount() === 1, 'update rowCount ' . $st->rowCount());
        ensure($idsOf('SELECT id FROM customers WHERE email = ?', [$email1]) === [], 'old value still found');
        ensure($idsOf('SELECT id FROM customers WHERE email = ?', [$email2]) === [2001], 'new value not found');
        $st = $pdo->prepare('UPDATE customers SET phone = ? WHERE email = ?');
        $st->execute([$phone2, $email2]);
        ensure($st->rowCount() === 1, 'update by email rowCount ' . $st->rowCount());
        ensure(scalar($pdo, 'SELECT phone FROM customers WHERE id = ?', [2001]) === '****2002', 'phone mask after update');
    });

    check('sens_reject_order_by', function () use ($pdo) {
        try {
            $pdo->query('SELECT id FROM customers ORDER BY email');
        } catch (PDOException $e) {
            ensure(($e->errorInfo[1] ?? null) === 1105 && str_contains($e->getMessage(), 'HSH001:'), 'got ' . $e->getMessage());
            return;
        }
        throw new RuntimeException('ORDER BY email was accepted');
    });

    check('sens_delete_by_email', function () use ($pdo, $idsOf, $email2) {
        $st = $pdo->prepare('DELETE FROM customers WHERE email = ?');
        $st->execute([$email2]);
        ensure($st->rowCount() === 1, 'delete rowCount ' . $st->rowCount());
        ensure($idsOf('SELECT id FROM customers WHERE email = ?', [$email2]) === [], 'deleted row found');
        ensure($idsOf('SELECT id FROM customers WHERE id >= 2000 AND id < 3000') === [2002], 'remaining rows');
    });
}
