// Package gate принимает решение о слиянии: правила BR-01, BR-02 и BR-03.
package gate

import (
	"errors"
	"fmt"
	"time"

	"codeguard/internal/rules"
	"codeguard/internal/scan"
)

const (
	Requested = "запрошено"
	Approved  = "утверждено"
	Rejected  = "отклонено"
	// Days — сколько календарных дней действует исключение (BR-02).
	Days = 30
)

type Exception struct {
	ID        int       `json:"id"`
	Project   string    `json:"project"`
	Finding   string    `json:"finding"`
	Title     string    `json:"title"`
	Where     string    `json:"where"`
	Reason    string    `json:"reason"`
	Author    string    `json:"author"`    // автор изменения
	Requester string    `json:"requester"` // кто просит
	Created   time.Time `json:"created"`
	Status    string    `json:"status"`
	DecidedBy string    `json:"decidedBy,omitempty"`
	DecidedAt time.Time `json:"decidedAt,omitzero"`
}

func day(t time.Time) time.Time {
	y, m, d := t.Local().Date()
	return time.Date(y, m, d, 12, 0, 0, 0, time.UTC)
}

// Active: исключение действует с 1-го по 30-й день, считая день утверждения.
func (e Exception) Active(now time.Time) bool {
	if e.Status != Approved {
		return false
	}
	n := int(day(now).Sub(day(e.DecidedAt)).Hours() / 24)
	return n >= 0 && n < Days
}

func (e Exception) LastDay() time.Time { return e.DecidedAt.Local().AddDate(0, 0, Days-1) }

// State — состояние с учётом срока.
func (e Exception) State(now time.Time) string {
	if e.Status == Approved && !e.Active(now) {
		return "истекло"
	}
	return e.Status
}

var (
	ErrOwn     = errors.New("нельзя утвердить исключение для собственного изменения")
	ErrDecided = errors.New("решение по этому исключению уже принято")
)

// Decide утверждает или отклоняет исключение (BR-03).
func (e *Exception) Decide(by string, approve bool, now time.Time) error {
	if e.Status != Requested {
		return ErrDecided
	}
	if approve && (by == e.Author || by == e.Requester) {
		return ErrOwn
	}
	e.Status = Rejected
	if approve {
		e.Status = Approved
	}
	e.DecidedBy, e.DecidedAt = by, now
	return nil
}

type Decision struct {
	Passed   bool            `json:"passed"`
	Reasons  []string        `json:"reasons,omitempty"`
	Blocking map[string]bool `json:"blocking,omitempty"`
	Excused  map[string]bool `json:"excused,omitempty"`
}

func (d Decision) Status() string {
	if d.Passed {
		return "пройдено"
	}
	return "не пройдено"
}

// Evaluate: слияние запрещено, если есть уязвимость High или Critical
// без действующего исключения либо если проверка не завершена полностью.
func Evaluate(project string, r scan.Result, ex []Exception, now time.Time) Decision {
	d := Decision{Passed: true, Blocking: map[string]bool{}, Excused: map[string]bool{}}
	active := map[string]bool{}
	for _, e := range ex {
		if e.Project == project && e.Active(now) {
			active[e.Finding] = true
		}
	}
	for _, f := range r.Findings {
		if f.Severity != rules.High && f.Severity != rules.Critical {
			continue
		}
		if active[f.ID] {
			d.Excused[f.ID] = true
		} else {
			d.Blocking[f.ID] = true
		}
	}
	if n := len(d.Blocking); n > 0 {
		d.Passed = false
		d.Reasons = append(d.Reasons, fmt.Sprintf("Уязвимостей уровня High и Critical без исключения: %d", n))
	}
	if n := len(r.Errors); n > 0 { // NFR-04: неполная проверка не считается пройденной
		d.Passed = false
		d.Reasons = append(d.Reasons, fmt.Sprintf("Проверка не завершена, ошибок анализаторов: %d", n))
	}
	return d
}
