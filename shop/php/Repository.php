<?php

class Repository
{
    private PDO $db;

    public function __construct(PDO $db)
    {
        $this->db = $db;
    }

    public function search(string $text): array
    {
        $st = $this->db->prepare('SELECT id, title FROM goods WHERE title LIKE ?');
        $st->execute(['%' . $text . '%']);
        return $st->fetchAll();
    }

    public function register(string $login, string $password): void
    {
        $st = $this->db->prepare('INSERT INTO users(login, pass) VALUES (?, ?)');
        $st->execute([$login, password_hash($password, PASSWORD_DEFAULT)]);
    }
}
