// Package taint отслеживает путь недоверенных данных от источника
// (HTTP-запрос, файл, командная строка) до опасной операции.
//
// Анализ чувствителен к порядку операторов и ветвлениям: он понимает
// проверку по белому списку, приведение к числу, экранирование и заходит
// внутрь функций проекта.
package taint

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"codeguard/internal/ir"
)

// Bits — набор классов уязвимостей, для которых данные уже безопасны.
type Bits uint16

const (
	SQL Bits = 1 << iota
	CMD
	XSS   // HTML: текст и значение атрибута в кавычках
	XSSJS // остальные места страницы: скрипт, стиль, имя тега
	PATH
	SSRF
	DESER
	HASH
	Quote   // экранированы кавычки: безопасно для SQL только внутри кавычек
	NoQuote // одинарной кавычки нет: в оболочке безопасно внутри '...'
	All     = SQL | CMD | XSS | XSSJS | PATH | SSRF | DESER
)

type Step struct {
	File string `json:"file"`
	Line int    `json:"line"`
	Text string `json:"text"`
}

type Hit struct {
	Class  Bits
	File   string
	Line   int
	Sink   string
	Local  bool // источник — командная строка или окружение
	Weak   bool // слабый хеш не для пароля
	Path   []Step
	Source string
}

type mark struct {
	src   string
	safe  Bits
	local bool
	path  []Step
}

type val struct {
	marks  []mark
	shape  string // текст, где неизвестные части заменены на \x00
	fields map[string]val
	class  string
	fn     *ir.Func
	env    *state
	dyn    bool
}

type state struct {
	vars   map[string]val
	guards map[string]Bits
	conds  map[string]*ir.Expr
	origin map[string][]string // u получен из x
	html   string
	plain  bool // ответ не HTML (JSON, текст)
	dead   bool
}

func newState() *state {
	return &state{vars: map[string]val{}, guards: map[string]Bits{}, conds: map[string]*ir.Expr{}, origin: map[string][]string{}}
}

func (s *state) clone() *state {
	n := newState()
	for k, v := range s.vars {
		n.vars[k] = v
	}
	for k, v := range s.guards {
		n.guards[k] = v
	}
	for k, v := range s.conds {
		n.conds[k] = v
	}
	for k, v := range s.origin {
		n.origin[k] = v
	}
	n.html, n.plain, n.dead = s.html, s.plain, s.dead
	return n
}

// Engine анализирует все файлы проекта одного языка.
type Engine struct {
	funcs  map[string]*ir.Func
	byName map[string][]*ir.Func
	consts map[string]val
	hits   map[string]Hit
	order  []string
	file   string
	fname  string
	stack  []*ir.Func
	budget int
	ret    []val
	lang   string
	memo   map[string]memo
	valid  map[string]Bits
	lower  map[string]*ir.Func
	stop   func() bool
}

const maxDepth = 6

// Run останавливается досрочно, когда stop возвращает true.
func Run(files []*ir.File, stop func() bool) []Hit {
	e := &Engine{funcs: map[string]*ir.Func{}, byName: map[string][]*ir.Func{}, consts: map[string]val{}, hits: map[string]Hit{}, memo: map[string]memo{}, valid: map[string]Bits{}, lower: map[string]*ir.Func{}, stop: stop}
	for _, f := range files {
		for _, fn := range f.Funcs {
			e.funcs[fn.Name] = fn
			e.lower[strings.ToLower(fn.Name)] = fn
			n := fn.Name[strings.LastIndex(fn.Name, ".")+1:]
			e.byName[n] = append(e.byName[n], fn)
		}
	}
	tops := map[string]*state{}
	for pass := 0; pass < 2; pass++ { // второй проход видит константы всех файлов
		for _, f := range files {
			e.file, e.lang, e.budget = f.Path, f.Lang, 100000
			clear(e.memo)
			st := newState()
			e.block(st, f.Top)
			for k, v := range st.vars {
				if len(v.marks) == 0 {
					e.consts[k] = v
				}
			}
			tops[f.Path] = st
		}
	}
	for _, f := range files {
		for _, fn := range f.Funcs {
			if e.stop() {
				return nil
			}
			e.file, e.lang, e.budget = f.Path, f.Lang, 20000
			st := newState()
			st.vars = map[string]val{}
			if fn.Recv != "" {
				st.vars[fn.Recv] = val{class: owner(fn.Name)}
				if f.Lang == "PHP" {
					st.vars[fn.Recv] = e.props(owner(fn.Name))
				}
			}
			e.runBody(fn, st)
		}
	}
	out := make([]Hit, 0, len(e.order))
	for _, k := range e.order {
		out = append(out, e.hits[k])
	}
	return out
}

func owner(n string) string {
	if i := strings.LastIndex(n, "."); i > 0 {
		return n[:i]
	}
	return ""
}

func (e *Engine) props(class string) val {
	v := val{class: class, fields: map[string]val{}}
	if p := e.funcs[class+".$props"]; p != nil {
		st := newState()
		st.vars["$this"] = v
		e.runBody(p, st)
		return st.vars["$this"]
	}
	return v
}

func (e *Engine) runBody(fn *ir.Func, st *state) val {
	of, on, or := e.file, e.fname, e.ret
	e.file, e.fname, e.ret = fn.File, fn.Name, nil
	e.stack = append(e.stack, fn)
	e.block(st, fn.Body)
	e.stack = e.stack[:len(e.stack)-1]
	var r val
	for i, x := range e.ret {
		if i == 0 {
			r = x
		} else {
			r = join(r, x)
		}
	}
	e.file, e.fname, e.ret = of, on, or
	return r
}

func join(a, b val) val {
	out := val{class: a.class, fn: a.fn, env: a.env}
	if out.class == "" {
		out.class = b.class
	}
	if out.fn == nil {
		out.fn, out.env = b.fn, b.env
	}
	out.marks = append(out.marks, a.marks...)
	for _, m := range b.marks {
		found := false
		for i := range out.marks {
			if out.marks[i].src == m.src {
				out.marks[i] = mark{out.marks[i].src, out.marks[i].safe & m.safe, out.marks[i].local && m.local, out.marks[i].path}
				found = true
			}
		}
		if !found && len(out.marks) < 8 {
			out.marks = append(out.marks, m)
		}
	}
	if a.shape == b.shape {
		out.shape = a.shape
	} else {
		out.shape = "\x00"
	}
	if a.fields != nil || b.fields != nil {
		out.fields = map[string]val{}
		for k, v := range a.fields {
			out.fields[k] = v
		}
		for k, v := range b.fields {
			if o, ok := out.fields[k]; ok {
				out.fields[k] = join(o, v)
			} else {
				out.fields[k] = v
			}
		}
	}
	return out
}

// bake переносит результат проверок в сами значения: после слияния ветвей
// проверка из одной ветви уже не действует на переменную из другой.
func (s *state) bake() {
	for k, g := range s.guards {
		if v, ok := s.vars[k]; ok {
			s.vars[k] = v.withSafe(g)
		}
	}
}

func merge(a, b *state) *state {
	if a.dead {
		return b
	}
	if b.dead {
		return a
	}
	n := a.clone()
	n.bake()
	b = b.clone()
	b.bake()
	for k, v := range b.vars {
		if o, ok := n.vars[k]; ok {
			n.vars[k] = join(o, v)
		} else {
			n.vars[k] = v
		}
	}
	for k := range n.guards {
		if g := n.guards[k] & b.guards[k]; g != 0 {
			n.guards[k] = g
		} else {
			delete(n.guards, k)
		}
	}
	n.plain = a.plain && b.plain
	if len(b.html) > len(n.html) {
		n.html = b.html
	}
	return n
}

func (e *Engine) block(st *state, l []*ir.Stmt) {
	for _, s := range l {
		if st.dead || e.budget <= 0 {
			return
		}
		e.budget--
		if e.budget%256 == 0 && e.stop() {
			e.budget = 0
			return
		}
		e.stmt(st, s)
	}
}

func (e *Engine) branch(st *state, g map[string]Bits, body []*ir.Stmt) *state {
	n := st.clone()
	for k, b := range g {
		n.guards[k] |= b
	}
	e.block(n, body)
	return n
}

func (e *Engine) stmt(st *state, s *ir.Stmt) {
	switch s.Kind {
	case ir.SExpr:
		e.eval(st, s.E)
	case ir.SHTML:
		st.html += s.Text
	case ir.SReturn:
		if s.E != nil {
			e.ret = append(e.ret, e.eval(st, s.E))
		}
		st.dead = true
	case ir.STerm:
		st.dead = true
	case ir.SBlock:
		e.block(st, s.Then)
	case ir.SIf:
		e.eval(st, s.E)
		a := e.branch(st, e.refine(st, s.E, true, 0), s.Then)
		b := e.branch(st, e.refine(st, s.E, false, 0), s.Else)
		*st = *merge(a, b)
	case ir.SLoop:
		if s.E != nil {
			e.eval(st, s.E)
		}
		g := map[string]Bits{}
		if s.E != nil {
			g = e.refine(st, s.E, true, 0)
		}
		for i := 0; i < 2; i++ {
			n := e.branch(st, g, s.Then)
			n.dead = false
			*st = *merge(st, n)
		}
	case ir.SSwitch:
		var tag string
		if s.E != nil {
			e.eval(st, s.E)
			tag = key(s.E)
		}
		var out *state
		hasDefault := false
		for _, c := range s.Cases {
			g := map[string]Bits{}
			lits := len(c.Vals) > 0
			for _, v := range c.Vals {
				if v.Kind != ir.Const && v.Kind != ir.Var {
					lits = false
				}
				if s.E == nil && len(c.Vals) == 1 {
					e.eval(st, v)
					g = e.refine(st, v, true, 0)
				}
			}
			if len(c.Vals) == 0 {
				hasDefault = true
			}
			if s.E != nil && lits && tag != "" {
				g[tag] = All
			}
			n := e.branch(st, g, c.Body)
			if out == nil {
				out = n
			} else {
				out = merge(out, n)
			}
		}
		if out == nil {
			return
		}
		if !hasDefault {
			out = merge(out, st.clone())
		}
		*st = *out
	}
}

// key — имя выражения, по которому запоминаются проверки.
func key(x *ir.Expr) string {
	if x == nil {
		return ""
	}
	switch x.Kind {
	case ir.Var:
		return x.Name
	case ir.Source:
		return x.Name
	case ir.Field:
		if k := key(x.X); k != "" {
			return k + "." + x.Name
		}
	case ir.Index:
		if k := key(x.X); k != "" && x.Args[0].Kind == ir.Const {
			return k + "[" + x.Args[0].Str + "]"
		}
	case ir.Call:
		if x.X != nil && len(x.Args) == 0 {
			if k := key(x.X); k != "" {
				return k + "." + x.Name[strings.LastIndex(x.Name, ".")+1:] + "()"
			}
		}
	}
	return ""
}

func root(k string) string {
	if i := strings.IndexAny(k, ".["); i > 0 {
		return k[:i]
	}
	return k
}

// опасные образцы: если проверка их не пропускает, данные безопасны
var payloads = []struct {
	b Bits
	s []string
}{
	{SQL, []string{"a' OR '1", `a" OR "1`, "1 OR 1=1", "a'", "1;x"}},
	{CMD, []string{"a;ls", "a|ls", "a`ls`", "$(ls)", "a&ls", "a'x", "a\nls"}},
	{XSS | XSSJS, []string{"<b>", `a"b`, "a'b", "a<", "a(b)"}},
	{PATH, []string{"../a", "a/b", `..\a`, "/etc"}},
	{SSRF, []string{"http://a/b", "//a", "a:80", "a@b"}},
	{DESER, []string{`O:1:"a"`, "a:1:{"}},
}

func compile(s string, php bool) *regexp.Regexp {
	fl := ""
	if php && len(s) > 2 {
		d := s[0]
		end := d
		switch d {
		case '(':
			end = ')'
		case '{':
			end = '}'
		case '[':
			end = ']'
		}
		i := strings.LastIndexByte(s, end)
		if i <= 0 {
			return nil
		}
		for _, m := range s[i+1:] {
			if m == 'i' || m == 's' || m == 'm' {
				fl += string(m)
			}
		}
		s = s[1:i]
	}
	if fl != "" {
		s = "(?" + fl + ")" + s
	}
	r, err := regexp.Compile(s)
	if err != nil {
		return nil
	}
	return r
}

func regexSafe(r *regexp.Regexp) Bits {
	var b Bits
	if r == nil {
		return 0
	}
	for _, p := range payloads {
		ok := true
		for _, s := range p.s {
			if r.MatchString(s) {
				ok = false
			}
		}
		if ok {
			b |= p.b
		}
	}
	return b
}

func replaceSafe(r *regexp.Regexp, to string) Bits {
	var b Bits
	if r == nil || strings.ContainsAny(to, "'\"<>;|&$/`") {
		return 0
	}
	bad := map[Bits]string{SQL: `'";= `, CMD: ";|&$`'\n<>", XSS | XSSJS: `<>"'()`, PATH: `/\`, SSRF: `/:@`, DESER: `:{`, NoQuote: `'`}
	for c, chars := range bad {
		ok := true
		for _, ch := range chars {
			if strings.ContainsRune(r.ReplaceAllString("a"+string(ch)+"b", to), ch) {
				ok = false
			}
		}
		if ok {
			b |= c
		}
	}
	return b
}

func (e *Engine) lit(st *state, x *ir.Expr) string {
	v := e.eval(st, x)
	if strings.Contains(v.shape, "\x00") {
		return ""
	}
	return v.shape
}

// refine: что можно считать безопасным, если условие выполнено (pos) или нет.
func (e *Engine) refine(st *state, c *ir.Expr, pos bool, depth int) map[string]Bits {
	g := map[string]Bits{}
	add := func(x *ir.Expr, b Bits) {
		k := key(x)
		if k == "" || b == 0 {
			return
		}
		g[k] |= b
		r := root(k)
		if r != k {
			if d := st.conds[r]; len(st.origin[r]) > 0 || d != nil && derive[d.Name] {
				g[r] |= b & SSRF
			}
		}
		for _, o := range st.origin[r] {
			g[o] |= b & (PATH | SSRF)
		}
	}
	if c == nil || depth > 4 {
		return g
	}
	switch c.Kind {
	case ir.Var:
		if d := st.conds[c.Name]; d != nil {
			return e.refine(st, d, pos, depth+1)
		}
	case ir.Index: // if allowed[x]
		if pos {
			add(c.Args[0], All)
		}
	case ir.Bin:
		switch c.Op {
		case "!":
			return e.refine(st, c.Args[0], !pos, depth)
		case "&&", "||":
			if (c.Op == "&&") == pos {
				for _, a := range c.Args {
					for k, b := range e.refine(st, a, pos, depth) {
						g[k] |= b
					}
				}
			}
		case "==", "!=":
			l, r := c.Args[0], c.Args[1]
			eq := (c.Op == "==") == pos
			for i := 0; i < 2; i++ {
				if r.Kind == ir.Const && (r.Str == "true" || r.Str == "1") {
					return e.refine(st, l, eq, depth)
				}
				if r.Kind == ir.Const && (r.Str == "false" || r.Str == "0") || r.Kind == ir.Var && strings.EqualFold(r.Name, "false") {
					if l.Kind == ir.Call && (l.Name == "strpos" || l.Name == "stripos" || l.Name == "strncmp") {
						if r.Str == "0" && eq {
							return e.refine(st, &ir.Expr{Kind: ir.Call, Name: "str_starts_with", Args: l.Args}, true, depth)
						}
						return g
					}
					return e.refine(st, l, !eq, depth)
				}
				if r.Kind == ir.Var && strings.EqualFold(r.Name, "true") {
					return e.refine(st, l, eq, depth)
				}
				if eq && r.Kind == ir.Const && r.Str != "" && r.Str != "nil" {
					add(l, All)
				} else if eq && r.Kind == ir.Var && len(e.eval(st, r).marks) == 0 && !strings.EqualFold(r.Name, "null") {
					add(l, All)
				}
				l, r = r, l
			}
		}
	case ir.Assign:
		return e.refine(st, c.Args[1], pos, depth)
	case ir.Call:
		if !pos {
			return g
		}
		a := c.Args
		switch c.Name {
		case "in_array", "slices.Contains", "strings.EqualFold":
			if c.Name == "in_array" && len(a) > 1 {
				add(a[0], All)
			} else if len(a) > 1 {
				add(a[1], All)
				add(a[0], All)
			}
		case "array_key_exists":
			add(a[0], All)
		case "isset":
			for _, x := range a {
				if x.Kind == ir.Index && key(x.X) != "" {
					add(x.Args[0], All)
				}
			}
		case "is_numeric", "ctype_digit", "is_int", "ctype_alnum", "ctype_alpha", "ctype_xdigit":
			add(a[0], All)
		case "filter_var":
			if len(a) > 1 {
				switch a[1].Name {
				case "FILTER_VALIDATE_INT", "FILTER_VALIDATE_FLOAT", "FILTER_VALIDATE_BOOLEAN", "FILTER_VALIDATE_BOOL", "FILTER_VALIDATE_IP":
					add(a[0], All)
				}
			}
		case "preg_match":
			if len(a) > 1 {
				add(a[1], regexSafe(compile(e.lit(st, a[0]), true)))
			}
		case "regexp.MatchString":
			add(a[1], regexSafe(compile(e.lit(st, a[0]), false)))
		case "regexp.Regexp.MatchString", "regexp.Regexp.Match":
			add(a[0], regexSafe(compile(e.lit(st, c.X), false)))
		case "strings.HasPrefix", "str_starts_with":
			if len(a) > 1 {
				if p := e.eval(st, a[1]); len(p.marks) == 0 {
					b := PATH
					if urlHost.MatchString(p.shape) {
						b = SSRF
					}
					if b == PATH && !e.cleaned(st, a[0]) {
						return g // «/base/../../etc» тоже начинается с /base
					}
					add(a[0], b)
				}
			}
		case "path/filepath.IsLocal", "fs.ValidPath", "io/fs.ValidPath":
			add(a[0], PATH)
		default:
			if fn := e.lookup(c); fn != nil {
				for i, p := range fn.Params {
					if i < len(a) {
						if b := e.validator(fn, p.Name, depth); b != 0 {
							add(a[i], b)
						}
					}
				}
			}
		}
	}
	return g
}

// cleaned: путь уже приведён к каноническому виду (Clean, Abs, realpath).
func (e *Engine) cleaned(st *state, x *ir.Expr) bool {
	if x.Kind == ir.Call {
		return canonical[x.Name]
	}
	if d := st.conds[key(x)]; d != nil && d.Kind == ir.Call {
		return canonical[d.Name]
	}
	return false
}

var canonical = map[string]bool{"path/filepath.Clean": true, "path/filepath.Join": true, "path/filepath.Abs": true, "path/filepath.EvalSymlinks": true, "path.Clean": true, "path.Join": true, "realpath": true}
var urlHost = regexp.MustCompile(`^https?://[^/\x00]+/`)

// validator: функция возвращает true только для безопасного параметра.
func (e *Engine) validator(fn *ir.Func, p string, depth int) Bits {
	k := fmt.Sprintf("%p|%s", fn, p)
	if b, ok := e.valid[k]; ok {
		return b
	}
	e.valid[k] = 0 // защита от рекурсии
	e.valid[k] = e.validator1(fn, p, depth)
	return e.valid[k]
}

func (e *Engine) validator1(fn *ir.Func, p string, depth int) Bits {
	if len(fn.Body) == 0 || depth > 3 {
		return 0
	}
	st := newState()
	last := fn.Body[len(fn.Body)-1]
	if last.Kind != ir.SReturn || last.E == nil {
		return 0
	}
	isTrue := func(x *ir.Expr) bool {
		return x != nil && strings.EqualFold(x.Str+x.Name, "true")
	}
	isFalse := func(x *ir.Expr) bool {
		return x != nil && strings.EqualFold(x.Str+x.Name, "false")
	}
	if !isFalse(last.E) && !isTrue(last.E) {
		return e.refine(st, last.E, true, depth+1)[p]
	}
	if !isFalse(last.E) {
		return 0
	}
	res := All
	found := false
	var walk func(l []*ir.Stmt, g Bits)
	walk = func(l []*ir.Stmt, g Bits) {
		for _, s := range l {
			switch s.Kind {
			case ir.SReturn:
				if !isFalse(s.E) {
					found = true
					res &= g
				}
			case ir.SIf:
				walk(s.Then, g|e.refine(st, s.E, true, depth+1)[p])
				walk(s.Else, g)
			default:
				walk(s.Then, g)
				for _, c := range s.Cases {
					b := g
					if s.E != nil && key(s.E) == p && len(c.Vals) > 0 {
						b = All
					}
					walk(c.Body, b)
				}
			}
		}
	}
	walk(fn.Body, 0)
	if !found {
		return 0
	}
	return res
}

func (v val) all() []mark {
	out := v.marks
	for _, f := range v.fields {
		out = join(val{marks: out}, val{marks: f.all()}).marks
	}
	return out
}

func (v val) withSafe(b Bits) val {
	if b == 0 {
		return v
	}
	n := v
	n.marks = make([]mark, len(v.marks))
	for i, m := range v.marks {
		m.safe |= b
		n.marks[i] = m
	}
	if v.fields != nil {
		n.fields = map[string]val{}
		for k, f := range v.fields {
			n.fields[k] = f.withSafe(b)
		}
	}
	return n
}

func (e *Engine) step(line int, text string) Step { return Step{e.file, line, text} }

func (v val) addStep(s Step) val {
	n := v
	n.marks = make([]mark, len(v.marks))
	for i, m := range v.marks {
		if len(m.path) < 12 && (len(m.path) == 0 || m.path[len(m.path)-1] != s) {
			m.path = append(append([]Step{}, m.path...), s)
		}
		n.marks[i] = m
	}
	return n
}

func (e *Engine) eval(st *state, x *ir.Expr) val {
	if x == nil {
		return val{}
	}
	v := e.eval0(st, x)
	if len(st.guards) > 0 {
		if k := key(x); k != "" {
			if g := st.guards[k]; g != 0 {
				v = v.withSafe(g)
			}
		}
	}
	return v
}

func (e *Engine) eval0(st *state, x *ir.Expr) val {
	switch x.Kind {
	case ir.Const:
		return val{shape: x.Str}
	case ir.Source:
		for _, a := range x.Args {
			e.eval(st, a)
		}
		return val{shape: "\x00", marks: []mark{{src: x.Str, local: x.Op == "local", path: []Step{e.step(x.Line, "Источник: "+x.Str)}}}}
	case ir.Var:
		if v, ok := st.vars[x.Name]; ok {
			return v
		}
		if v, ok := e.consts[x.Name]; ok {
			return v
		}
		return val{shape: "\x00", class: x.Type}
	case ir.Num:
		for _, a := range x.Args {
			e.eval(st, a)
		}
		return val{shape: "0"}
	case ir.Field:
		b := e.eval(st, x.X)
		if f, ok := b.fields[x.Name]; ok {
			return f
		}
		return val{marks: b.marks, shape: "\x00", class: x.Type}
	case ir.Index:
		b := e.eval(st, x.X)
		k := e.eval(st, x.Args[0])
		if x.Args[0].Kind == ir.Const {
			if f, ok := b.fields[x.Args[0].Str]; ok {
				return f
			}
		}
		if b.fields != nil && len(b.marks) == 0 {
			_ = k
			return val{marks: b.all(), shape: "\x00"}
		}
		return val{marks: b.marks, shape: "\x00", class: b.class}
	case ir.Union:
		var r val
		for i, a := range x.Args {
			if i == 0 {
				r = e.eval(st, a)
			} else {
				r = join(r, e.eval(st, a))
			}
		}
		return r
	case ir.Ternary:
		e.eval(st, x.Args[0])
		a := st.clone()
		for k, b := range e.refine(st, x.Args[0], true, 0) {
			a.guards[k] |= b
		}
		b := st.clone()
		for k, g := range e.refine(st, x.Args[0], false, 0) {
			b.guards[k] |= g
		}
		return join(e.eval(a, x.Args[1]), e.eval(b, x.Args[2]))
	case ir.Bin:
		for _, a := range x.Args {
			e.eval(st, a)
		}
		return val{shape: "0"}
	case ir.List:
		v := val{class: x.Type, fields: map[string]val{}, shape: "\x00"}
		for i, a := range x.Args {
			v.fields[x.Keys[i]] = e.eval(st, a)
		}
		return v
	case ir.Closure:
		v := val{fn: x.Fn, env: st}
		if len(e.stack) < maxDepth && !e.active(x.Fn) {
			e.callFn(x.Fn, val{}, nil, st, x.Line, false)
		}
		return v
	case ir.Concat:
		parts := make([]val, len(x.Args))
		for i, a := range x.Args {
			parts[i] = e.eval(st, a)
		}
		return concat(parts)
	case ir.Assign:
		return e.assign(st, x)
	case ir.Call:
		return e.call(st, x)
	}
	return val{}
}

func inQuotes(s string) rune {
	var q rune
	esc := false
	for _, c := range s {
		switch {
		case esc:
			esc = false
		case c == '\\':
			esc = true
		case q == 0 && (c == '\'' || c == '"'):
			q = c
		case q == c:
			q = 0
		}
	}
	return q
}

// concat склеивает строки и учитывает, куда попадает недоверенная часть.
func concat(parts []val) val {
	var out val
	for _, p := range parts {
		pv := val{marks: p.all(), shape: p.shape}
		if pv.shape == "\x00" {
			var b Bits
			if q := inQuotes(out.shape); q != 0 {
				pv.marks = append([]mark{}, pv.marks...)
				for i, m := range pv.marks {
					if m.safe&Quote != 0 {
						pv.marks[i].safe |= SQL
					}
					if m.safe&NoQuote != 0 && q == '\'' {
						pv.marks[i].safe |= CMD
					}
				}
			}
			if urlHost.MatchString(out.shape) {
				b |= SSRF
			}
			pv = pv.withSafe(b)
		}
		j := join(val{marks: out.marks}, val{marks: pv.marks})
		out.marks = j.marks
		out.shape += pv.shape
		if len(out.shape) > 4000 {
			out.shape = out.shape[:4000]
		}
	}
	return out
}

func mentions(x *ir.Expr, n string) bool {
	if x == nil {
		return false
	}
	if x.Kind == ir.Var && x.Name == n {
		return true
	}
	for _, a := range x.Args {
		if mentions(a, n) {
			return true
		}
	}
	return mentions(x.X, n)
}

func (e *Engine) assign(st *state, x *ir.Expr) val {
	l, rx := x.Args[0], x.Args[1]
	if l.Kind == ir.Var && strings.HasPrefix(l.Name, "$ok:") {
		st.conds[l.Name[4:]] = rx
		return val{}
	}
	r := e.eval(st, rx)
	if len(r.marks) > 0 {
		r = r.addStep(e.step(x.Line, "Передано в "+show(l)))
	}
	switch x.Op {
	case "+":
		r = concat([]val{e.eval(st, l), r})
	case "?":
		r = join(e.eval(st, l), r)
	}
	e.store(st, l, r)
	if l.Kind == ir.Var {
		st.conds[l.Name] = nil
		delete(st.origin, l.Name)
		if rx.Kind == ir.Call || rx.Kind == ir.Bin || rx.Kind == ir.Index {
			st.conds[l.Name] = rx
		}
		if rx.Kind == ir.Call && derive[rx.Name] {
			var o []string
			for _, a := range rx.Args {
				o = append(o, names(a)...)
			}
			st.origin[l.Name] = o
		}
	}
	return r
}

var derive = map[string]bool{"net/url.Parse": true, "net/url.ParseRequestURI": true, "parse_url": true, "realpath": true, "path/filepath.Clean": true, "path/filepath.Join": true, "path/filepath.Abs": true, "path/filepath.EvalSymlinks": true, "path/filepath.Rel": true}

func names(x *ir.Expr) []string {
	if x == nil {
		return nil
	}
	if k := key(x); k != "" {
		return []string{k}
	}
	var o []string
	for _, a := range x.Args {
		o = append(o, names(a)...)
	}
	return append(o, names(x.X)...)
}

func show(x *ir.Expr) string {
	if k := key(x); k != "" {
		return k
	}
	return "переменную"
}

func (e *Engine) store(st *state, l *ir.Expr, r val) {
	switch l.Kind {
	case ir.Var:
		for k := range st.guards {
			if root(k) == l.Name {
				delete(st.guards, k)
			}
		}
		for k, c := range st.conds {
			if k != l.Name && mentions(c, l.Name) {
				delete(st.conds, k)
			}
		}
		st.vars[l.Name] = r
	case ir.Field, ir.Index:
		k := l.Name
		weak := false
		if l.Kind == ir.Index {
			if len(l.Args) > 0 && l.Args[0].Kind == ir.Const {
				k = l.Args[0].Str
			} else {
				k, weak = "*", true
			}
		}
		b := e.eval(st, l.X)
		n := val{marks: b.marks, class: b.class, shape: "\x00", fields: map[string]val{}}
		for f, v := range b.fields {
			n.fields[f] = v
		}
		if weak {
			n.marks = join(n, val{marks: r.all()}).marks
		} else {
			n.fields[k] = r
		}
		if l.X.Kind == ir.Var || l.X.Kind == ir.Field || l.X.Kind == ir.Index {
			e.store(st, l.X, n)
		}
	}
}

func (e *Engine) active(f *ir.Func) bool {
	for _, s := range e.stack {
		if s == f {
			return true
		}
	}
	return false
}

func (e *Engine) lookup(x *ir.Expr) *ir.Func {
	if f := e.funcs[x.Name]; f != nil {
		return f
	}
	n := x.Name[strings.LastIndex(x.Name, ".")+1:]
	if e.lang == "PHP" && x.X == nil && !strings.Contains(x.Name, ".") {
		if f := e.lower[x.Name]; f != nil { // имена функций PHP не зависят от регистра
			return f
		}
	}
	if strings.HasPrefix(x.Name, "?.") && len(e.byName[n]) == 1 && strings.Contains(e.byName[n][0].Name, ".") {
		return e.byName[n][0]
	}
	return nil
}

// signature описывает входные данные вызова: одинаковые вызовы не анализируются повторно.
func signature(vs ...val) (string, bool) {
	var b strings.Builder
	dirty := false
	var walk func(v val, d int)
	walk = func(v val, d int) {
		for _, m := range v.marks {
			dirty = true
			fmt.Fprintf(&b, "%s/%d,", m.src, m.safe)
		}
		if d > 4 {
			return
		}
		ks := make([]string, 0, len(v.fields))
		for k := range v.fields {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		for _, k := range ks {
			b.WriteString(k + ":")
			walk(v.fields[k], d+1)
		}
		if v.fn != nil {
			fmt.Fprintf(&b, "fn%p", v.fn)
		}
	}
	for _, v := range vs {
		walk(v, 0)
		b.WriteByte(';')
	}
	if dirty {
		for _, v := range vs {
			b.WriteString(v.shape + ";")
		}
	}
	return b.String(), dirty
}

type memo struct {
	ret val
	st  *state
}

func (e *Engine) callFn(f *ir.Func, recv val, args []val, env *state, line int, note bool) (val, *state) {
	if env != nil { // замыкание зависит от внешних переменных
		return e.callFn1(f, recv, args, env, line, note)
	}
	k, _ := signature(append([]val{recv}, args...)...)
	k = fmt.Sprintf("%p|%s", f, k)
	if m, ok := e.memo[k]; ok {
		return m.ret, m.st
	}
	r, st := e.callFn1(f, recv, args, env, line, note)
	if e.budget > 0 {
		e.memo[k] = memo{r, st}
	}
	return r, st
}

func (e *Engine) callFn1(f *ir.Func, recv val, args []val, env *state, line int, note bool) (val, *state) {
	st := newState()
	if env != nil { // замыкание видит переменные внешней функции
		st = env.clone()
		st.dead = false
	}
	if f.Recv != "" {
		st.vars[f.Recv] = recv
	}
	for i, p := range f.Params {
		v := val{shape: "\x00"}
		if i < len(args) {
			v = args[i]
			if note && len(v.marks) > 0 {
				v = v.addStep(e.step(line, "Передано в функцию "+f.Name[strings.LastIndex(f.Name, ".")+1:]+"()"))
			}
		}
		delete(st.guards, p.Name)
		st.vars[p.Name] = v
	}
	return e.runBody(f, st), st
}

func (e *Engine) report(b Bits, line int, sink string, v val, need Bits) {
	for _, m := range v.all() {
		if m.safe&need != 0 {
			continue
		}
		e.add(Hit{Class: b, File: e.file, Line: line, Sink: sink, Local: m.local, Source: m.src,
			Path: append(append([]Step{}, m.path...), e.step(line, "Опасная операция: "+sink))})
	}
}

func (e *Engine) add(h Hit) {
	k := fmt.Sprintf("%d|%s|%d", h.Class, h.File, h.Line)
	old, ok := e.hits[k]
	if !ok {
		e.order = append(e.order, k)
	} else if !old.Local || h.Local {
		return
	}
	e.hits[k] = h
}
