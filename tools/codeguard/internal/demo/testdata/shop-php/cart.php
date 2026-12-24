<?php
$cart = unserialize($_COOKIE['cart'] ?? '');

// Предпросмотр ссылки, которую прислал пользователь
if (isset($_POST['link'])) {
    $ch = curl_init($_POST['link']);
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
    $preview = curl_exec($ch);
}
