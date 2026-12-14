<?php
// Group5 enterprise portal (Lab 8 idea:
// write to the master, read back from the slave through the load balancer)
require '/var/www/soc-config.php';
$server = gethostname();
$client = $_SERVER['HTTP_X_FORWARDED_FOR'] ?? $_SERVER['REMOTE_ADDR'];
$rows = []; $dbError = '';
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
try {
    $w = mysqli_init(); $w->options(MYSQLI_OPT_CONNECT_TIMEOUT, 3);
    $w->real_connect($DB_WRITE_HOST, $DB_USER, $DB_PASS, $DB_NAME, $DB_WRITE_PORT);
    $st = $w->prepare('INSERT INTO visits (server, client_ip) VALUES (?, ?)');
    $st->bind_param('ss', $server, $client); $st->execute(); $w->close();
    usleep(300000);   // give replication a moment
    $r = mysqli_init(); $r->options(MYSQLI_OPT_CONNECT_TIMEOUT, 3);
    $r->real_connect($DB_READ_HOST, $DB_USER, $DB_PASS, $DB_NAME, $DB_READ_PORT);
    $rows = $r->query('SELECT id, server, client_ip, visited_at FROM visits ORDER BY id DESC LIMIT 8')
              ->fetch_all(MYSQLI_ASSOC);
    $r->close();
} catch (Throwable $e) { $dbError = $e->getMessage(); }
?>
<!doctype html><html><head><meta charset="utf-8"><title>Group5 Enterprise Portal</title>
<style>body{font-family:sans-serif;max-width:720px;margin:40px auto;color:#222}
table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;padding:6px 10px;text-align:left}
.srv{font-size:1.4em;font-weight:bold}.err{color:#b00020}</style></head><body>
<h1>Group5 Enterprise Portal</h1>
<p>Served by <span class="srv"><?= htmlspecialchars($server) ?></span>
 &middot; your address: <?= htmlspecialchars($client) ?></p>
<?php if ($dbError): ?>
<p class="err">Database unavailable: <?= htmlspecialchars($dbError) ?></p>
<?php else: ?>
<h3>Latest visits (written to the master, read from the slave)</h3>
<table><tr><th>#</th><th>Server</th><th>Client</th><th>Time</th></tr>
<?php foreach ($rows as $v): ?><tr><td><?= (int)$v['id'] ?></td><td><?= htmlspecialchars($v['server']) ?></td>
<td><?= htmlspecialchars($v['client_ip']) ?></td><td><?= htmlspecialchars($v['visited_at']) ?></td></tr>
<?php endforeach; ?></table>
<?php endif; ?>
</body></html>
