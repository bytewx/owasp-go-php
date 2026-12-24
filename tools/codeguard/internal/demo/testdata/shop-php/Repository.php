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
        $sql = "SELECT id, title FROM goods WHERE title LIKE '%$text%'";
        return $this->db->query($sql)->fetchAll();
    }

    public function register(string $login, string $password): void
    {
        $st = $this->db->prepare('INSERT INTO users(login, pass) VALUES (?, ?)');
        $st->execute([$login, md5($password)]);
    }
}
