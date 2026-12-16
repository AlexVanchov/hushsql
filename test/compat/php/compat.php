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
check('connect', function () use (&$pdo, $dsn) {
    $pdo = new PDO($dsn, env('HUSH_USER', 'app'), env('HUSH_PASSWORD', 'app-pass'), [
        PDO::ATTR_EMULATE_PREPARES => false,
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_STRINGIFY_FETCHES => false,
    ]);
});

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
