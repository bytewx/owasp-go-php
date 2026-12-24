// Package store хранит пользователей, проверки и исключения в одном файле JSON.
package store

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"codeguard/internal/gate"
	"codeguard/internal/scan"
)

const (
	Developer = "developer"
	Security  = "security"
	Admin     = "admin"
)

var RoleName = map[string]string{Developer: "Разработчик", Security: "Специалист по ИБ", Admin: "Администратор"}

type User struct {
	Login string `json:"login"`
	Role  string `json:"role"`
	Salt  []byte `json:"salt"`
	Hash  []byte `json:"hash"`
}

type Scan struct {
	ID       int           `json:"id"`
	Project  string        `json:"project"`
	Author   string        `json:"author"`
	Time     time.Time     `json:"time"`
	Result   scan.Result   `json:"result"`
	Decision gate.Decision `json:"decision"`
}

type data struct {
	Users      []User           `json:"users"`
	Scans      []Scan           `json:"scans"`
	Exceptions []gate.Exception `json:"exceptions"`
	Disabled   map[string]bool  `json:"disabledRules"`
	NextScan   int              `json:"nextScan"`
	NextExc    int              `json:"nextException"`
}

type Store struct {
	mu   sync.Mutex
	path string
	d    data
}

var ErrNotFound = errors.New("запись не найдена")

func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{path: filepath.Join(dir, "store.json")}
	b, err := os.ReadFile(s.path)
	if err == nil {
		err = json.Unmarshal(b, &s.d)
	} else if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	if s.d.Disabled == nil {
		s.d.Disabled = map[string]bool{}
	}
	return s, err
}

func (s *Store) save() error {
	b, err := json.Marshal(s.d)
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// ---- пользователи

func derive(password string, salt []byte) []byte {
	k, err := pbkdf2.Key(sha256.New, password, salt, 600_000, 32)
	if err != nil {
		panic(err)
	}
	return k
}

const alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789"

func NewPassword() string {
	b := make([]byte, 12)
	rand.Read(b)
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b)
}

func (s *Store) SetUser(login, role, password string) error {
	if RoleName[role] == "" || login == "" {
		return errors.New("неизвестная роль или пустой логин")
	}
	if len([]rune(password)) < 8 {
		return errors.New("пароль короче 8 символов")
	}
	salt := make([]byte, 16)
	rand.Read(salt)
	u := User{login, role, salt, derive(password, salt)}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.d.Users {
		if s.d.Users[i].Login == login {
			s.d.Users[i] = u
			return s.save()
		}
	}
	s.d.Users = append(s.d.Users, u)
	return s.save()
}

func (s *Store) DeleteUser(login string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, u := range s.d.Users {
		if u.Login == login {
			s.d.Users = append(s.d.Users[:i], s.d.Users[i+1:]...)
			return s.save()
		}
	}
	return ErrNotFound
}

func (s *Store) Users() []User {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]User{}, s.d.Users...)
}

func (s *Store) User(login string) (User, bool) {
	for _, u := range s.Users() {
		if u.Login == login {
			return u, true
		}
	}
	return User{}, false
}

func (s *Store) Check(login, password string) bool {
	u, ok := s.User(login)
	if !ok {
		u.Salt = make([]byte, 16) // одинаковое время ответа для неизвестного логина
	}
	h := derive(password, u.Salt)
	return subtle.ConstantTimeCompare(h, u.Hash) == 1 && ok
}

// ---- проверки

func (s *Store) Disabled() map[string]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := map[string]bool{}
	for k, v := range s.d.Disabled {
		m[k] = v
	}
	return m
}

func (s *Store) SetRule(id string, on bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.d.Disabled, id)
	if !on {
		s.d.Disabled[id] = true
	}
	return s.save()
}

// AddScan сохраняет проверку и сразу вычисляет решение о слиянии.
func (s *Store) AddScan(project, author string, r scan.Result) (Scan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.d.NextScan++
	now := time.Now()
	c := Scan{ID: s.d.NextScan, Project: project, Author: author, Time: now, Result: r, Decision: gate.Evaluate(project, r, s.d.Exceptions, now)}
	s.d.Scans = append(s.d.Scans, c)
	if len(s.d.Scans) > 200 {
		s.d.Scans = s.d.Scans[len(s.d.Scans)-200:]
	}
	return c, s.save()
}

func (s *Store) Scans() []Scan {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := append([]Scan{}, s.d.Scans...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	return out
}

func (s *Store) Scan(id int) (Scan, error) {
	for _, c := range s.Scans() {
		if c.ID == id {
			return c, nil
		}
	}
	return Scan{}, ErrNotFound
}

// ---- исключения

func (s *Store) Exceptions() []gate.Exception {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := append([]gate.Exception{}, s.d.Exceptions...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	return out
}

func (s *Store) Request(e gate.Exception) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, o := range s.d.Exceptions {
		if o.Project == e.Project && o.Finding == e.Finding && (o.Status == gate.Requested || o.Active(time.Now())) {
			return errors.New("исключение для этой уязвимости уже запрошено или действует")
		}
	}
	s.d.NextExc++
	e.ID, e.Status, e.Created = s.d.NextExc, gate.Requested, time.Now()
	s.d.Exceptions = append(s.d.Exceptions, e)
	return s.save()
}

// Decide принимает решение и пересчитывает последнюю проверку проекта.
func (s *Store) Decide(id int, by string, approve bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.d.Exceptions {
		e := &s.d.Exceptions[i]
		if e.ID != id {
			continue
		}
		now := time.Now()
		if err := e.Decide(by, approve, now); err != nil {
			return err
		}
		for j := len(s.d.Scans) - 1; j >= 0; j-- {
			if c := &s.d.Scans[j]; c.Project == e.Project {
				c.Decision = gate.Evaluate(c.Project, c.Result, s.d.Exceptions, now)
				break
			}
		}
		return s.save()
	}
	return ErrNotFound
}
