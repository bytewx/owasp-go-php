<?php
$cart = json_decode($_COOKIE['cart'] ?? '[]', true);

// Предпросмотр ссылки, которую прислал пользователь
if (isset($_POST['link'])) {
    $link = $_POST['link'];
    $host = parse_url($link, PHP_URL_HOST);
    if (in_array($host, ['example.com', 'www.example.com'], true)) {
        $ch = curl_init($link);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        $preview = curl_exec($ch);
    }
}
