<?php
require __DIR__ . '/config.php';
require __DIR__ . '/Repository.php';

$repo = new Repository($pdo);
$pages = ['home', 'about', 'delivery'];
$page = $_GET['page'] ?? 'home';
if (!in_array($page, $pages, true)) {
    $page = 'home';
}
?>
<!DOCTYPE html>
<html lang="ru">
<body>
<h1>Магазин</h1>
<p>Вы искали: <?= htmlspecialchars($_GET['q'] ?? '') ?></p>
<?php foreach ($repo->search($_GET['q'] ?? '') as $row): ?>
  <a href="/item.php?id=<?= (int) $row['id'] ?>"><?= htmlspecialchars($row['title']) ?></a>
<?php endforeach; ?>
<?php include 'pages/' . $page . '.php'; ?>
</body>
</html>
