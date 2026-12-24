package taint

import (
	"regexp"
	"strings"

	"codeguard/internal/ir"
)

type sink struct {
	b    Bits
	arg  int
	name string
}

// опасные операции: имя функции -> класс и номер опасного аргумента
var sinks = map[string][]sink{
	// Go
	"os/exec.Command": {{CMD, 0, "exec.Command"}}, "os/exec.CommandContext": {{CMD, 1, "exec.CommandContext"}},
	"syscall.Exec": {{CMD, 0, "syscall.Exec"}}, "os.StartProcess": {{CMD, 0, "os.StartProcess"}},
	"os.Open": {{PATH, 0, "os.Open"}}, "os.OpenFile": {{PATH, 0, "os.OpenFile"}}, "os.ReadFile": {{PATH, 0, "os.ReadFile"}},
	"os.Create": {{PATH, 0, "os.Create"}}, "os.WriteFile": {{PATH, 0, "os.WriteFile"}}, "os.Remove": {{PATH, 0, "os.Remove"}},
	"os.RemoveAll": {{PATH, 0, "os.RemoveAll"}}, "os.ReadDir": {{PATH, 0, "os.ReadDir"}}, "os.Mkdir": {{PATH, 0, "os.Mkdir"}}, "os.MkdirAll": {{PATH, 0, "os.MkdirAll"}},
	"os.Rename": {{PATH, 0, "os.Rename"}, {PATH, 1, "os.Rename"}}, "os.Stat": {{PATH, 0, "os.Stat"}},
	"io/ioutil.ReadFile": {{PATH, 0, "ioutil.ReadFile"}}, "io/ioutil.WriteFile": {{PATH, 0, "ioutil.WriteFile"}}, "io/ioutil.ReadDir": {{PATH, 0, "ioutil.ReadDir"}},
	"net/http.ServeFile": {{PATH, 2, "http.ServeFile"}},
	"net/http.Get":       {{SSRF, 0, "http.Get"}}, "net/http.Head": {{SSRF, 0, "http.Head"}}, "net/http.Post": {{SSRF, 0, "http.Post"}}, "net/http.PostForm": {{SSRF, 0, "http.PostForm"}},
	"net/http.Client.Get": {{SSRF, 0, "Client.Get"}}, "net/http.Client.Post": {{SSRF, 0, "Client.Post"}}, "net/http.Client.Head": {{SSRF, 0, "Client.Head"}}, "net/http.Client.PostForm": {{SSRF, 0, "Client.PostForm"}},
	"net/http.NewRequest": {{SSRF, 1, "http.NewRequest"}}, "net/http.NewRequestWithContext": {{SSRF, 2, "http.NewRequestWithContext"}},
	"net.Dial": {{SSRF, 1, "net.Dial"}}, "net.DialTimeout": {{SSRF, 1, "net.DialTimeout"}},
	"html/template.HTML": {{XSS, 0, "template.HTML"}}, "html/template.JS": {{XSS, 0, "template.JS"}}, "html/template.URL": {{XSS, 0, "template.URL"}}, "html/template.HTMLAttr": {{XSS, 0, "template.HTMLAttr"}},
	// PHP
	"exec": {{CMD, 0, "exec"}}, "shell_exec": {{CMD, 0, "shell_exec"}}, "system": {{CMD, 0, "system"}}, "passthru": {{CMD, 0, "passthru"}}, "popen": {{CMD, 0, "popen"}}, "proc_open": {{CMD, 0, "proc_open"}}, "pcntl_exec": {{CMD, 0, "pcntl_exec"}},
	"mysql_query": {{SQL, 0, "mysql_query"}}, "mysqli_query": {{SQL, 1, "mysqli_query"}}, "mysqli_multi_query": {{SQL, 1, "mysqli_multi_query"}}, "mysqli_prepare": {{SQL, 1, "mysqli_prepare"}}, "pg_query": {{SQL, 0, "pg_query"}, {SQL, 1, "pg_query"}}, "sqlite_query": {{SQL, 1, "sqlite_query"}},
	"include": {{PATH, 0, "include"}}, "fopen": {{PATH, 0, "fopen"}}, "file_get_contents": {{PATH, 0, "file_get_contents"}}, "file_put_contents": {{PATH, 0, "file_put_contents"}}, "readfile": {{PATH, 0, "readfile"}}, "file": {{PATH, 0, "file"}}, "unlink": {{PATH, 0, "unlink"}}, "copy": {{PATH, 0, "copy"}, {PATH, 1, "copy"}}, "rename": {{PATH, 0, "rename"}, {PATH, 1, "rename"}}, "move_uploaded_file": {{PATH, 1, "move_uploaded_file"}}, "mkdir": {{PATH, 0, "mkdir"}}, "rmdir": {{PATH, 0, "rmdir"}}, "scandir": {{PATH, 0, "scandir"}}, "opendir": {{PATH, 0, "opendir"}}, "show_source": {{PATH, 0, "show_source"}}, "highlight_file": {{PATH, 0, "highlight_file"}},
	"curl_init": {{SSRF, 0, "curl_init"}}, "get_headers": {{SSRF, 0, "get_headers"}}, "fsockopen": {{SSRF, 0, "fsockopen"}},
}

var sqlMethods = map[string]int{"Query": 0, "QueryRow": 0, "Exec": 0, "Prepare": 0, "QueryContext": 1, "QueryRowContext": 1, "ExecContext": 1, "PrepareContext": 1, "Raw": 0, "Queryx": 0, "MustExec": 0,
	"query": 0, "exec": 0, "prepare": 0, "multi_query": 0, "real_query": 0, "whereRaw": 0, "raw": 0, "selectRaw": 0, "orderByRaw": 0, "statement": 0, "querySingle": 0, "executeQuery": 0}

// очистка данных: функция -> для каких классов результат безопасен
var sanitizers = map[string]Bits{
	"html.EscapeString": XSS, "html/template.HTMLEscapeString": XSS, "text/template.HTMLEscapeString": XSS, "html/template.JSEscapeString": XSSJS,
	"net/url.QueryEscape": XSS | XSSJS | CMD | PATH | SSRF | Quote, "net/url.PathEscape": XSS | PATH | SSRF,
	"path/filepath.Base": PATH, "path.Base": PATH, "strconv.Quote": 0, "encoding/hex.EncodeToString": All, "encoding/base64.Encoding.EncodeToString": All,
	"github.com/lib/pq.QuoteLiteral": SQL, "github.com/lib/pq.QuoteIdentifier": SQL, "github.com/google/uuid.Parse": All, "github.com/google/uuid.MustParse": All,
	"crypto/sha256.Sum256": All, "crypto/sha512.Sum512": All, "crypto/md5.Sum": All, "crypto/sha1.Sum": All, "encoding/json.Marshal": XSS | XSSJS,
	"htmlspecialchars": XSS, "htmlentities": XSS, "strip_tags": XSS, "escapeshellarg": CMD, "escapeshellcmd": 0,
	"addslashes": Quote, "mysql_real_escape_string": Quote, "mysqli_real_escape_string": Quote, "mysql_escape_string": Quote, "pg_escape_string": Quote, "pg_escape_literal": SQL, "sqlite_escape_string": Quote,
	"basename": PATH, "intval": All, "floatval": All, "doubleval": All, "boolval": All, "count": All, "strlen": All, "abs": All, "round": All, "strtotime": All, "number_format": All,
	"urlencode": XSS | XSSJS | CMD | PATH | SSRF | Quote, "rawurlencode": XSS | XSSJS | CMD | PATH | SSRF | Quote, "http_build_query": XSS | CMD | PATH | SSRF | Quote,
	"md5": All, "sha1": All, "crc32": All, "bin2hex": All, "base64_encode": All, "hash": All, "password_hash": All, "uniqid": All, "is_numeric": All, "in_array": All, "preg_match": All,
}

var cleanMethods = map[string]Bits{"real_escape_string": Quote, "escape_string": Quote, "quote": SQL, "MatchString": All, "Match": All, "EncodeToString": All, "RemoteAddr": All, "Len": All, "Unix": All,
	"Lookup": All, "Scan": All, "RowsAffected": All, "LastInsertId": All, "Close": All, "Err": All, "Error": All, "fetch": All, "fetchAll": All, "fetch_assoc": All, "bind_param": All, "execute": All, "bindValue": All, "bindParam": All}

// чтение внешних данных в PHP
var phpSources = map[string]string{"fgets": "содержимое файла fgets()", "fread": "содержимое файла fread()", "stream_get_contents": "внешний поток stream_get_contents()", "shell_exec": "вывод внешней команды shell_exec()", "system": "вывод внешней команды system()", "unserialize": "восстановленный объект unserialize()", "getallheaders": "заголовки запроса getallheaders()", "file_get_contents": "содержимое файла file_get_contents()", "curl_exec": "ответ внешнего сервера curl_exec()", "fgetcsv": "содержимое файла fgetcsv()"}

var undo = map[string]bool{"net/url.PathUnescape": true, "net/url.QueryUnescape": true, "html.UnescapeString": true, "urldecode": true, "rawurldecode": true, "html_entity_decode": true, "htmlspecialchars_decode": true, "stripslashes": true, "base64_decode": true, "hex2bin": true}

var passName = regexp.MustCompile(`(?i)(pass(wd|word)?|pwd|парол)`)
var numericResult = map[string]bool{"len": true, "strconv.Atoi": true, "strconv.ParseInt": true, "strconv.ParseUint": true, "strconv.ParseFloat": true, "strconv.ParseBool": true, "strconv.Itoa": true, "time.Parse": true, "strpos": true, "strings.Index": true, "strings.Contains": true, "strings.HasPrefix": true, "strings.HasSuffix": true, "strings.Count": true, "cap": true, "make": true, "new": true, "errors.New": true, "date": true, "time": true, "mysqli_connect": true, "mysql_connect": true, "mysql_fetch_array": true, "mysqli_fetch_assoc": true, "curl_setopt": true, "fclose": true, "bcrypt.GenerateFromPassword": true, "golang.org/x/crypto/bcrypt.GenerateFromPassword": true, "password_verify": true}

func hasPassName(x *ir.Expr) bool {
	if x == nil {
		return false
	}
	if x.Kind != ir.Const && passName.MatchString(x.Name) || x.Kind == ir.Source && passName.MatchString(x.Str) {
		return true
	}
	if x.Kind == ir.Index && x.Args[0].Kind == ir.Const && passName.MatchString(x.Args[0].Str) {
		return true
	}
	for _, a := range x.Args {
		if a.Kind != ir.Const && hasPassName(a) {
			return true
		}
	}
	return hasPassName(x.X)
}

func (e *Engine) hash(x *ir.Expr, arg *ir.Expr, fast bool, name string) {
	pw := hasPassName(arg) || passName.MatchString(e.fname) && arg != nil && arg.Kind != ir.Const
	if fast && !pw {
		return
	}
	e.add(Hit{Class: HASH, File: e.file, Line: x.Line, Sink: name, Weak: !pw, Source: "пароль",
		Path: []Step{e.step(x.Line, "Опасная операция: "+name)}})
}

func short(n string) string { return n[strings.LastIndex(n, "/")+1:] }

func (e *Engine) call(st *state, x *ir.Expr) val {
	var recv val
	if x.X != nil {
		recv = e.eval(st, x.X)
	}
	args := make([]val, len(x.Args))
	for i, a := range x.Args {
		args[i] = e.eval(st, a)
	}
	arg := func(i int) val {
		if i < len(args) {
			return args[i]
		}
		return val{}
	}
	ax := func(i int) *ir.Expr {
		if i < len(x.Args) {
			return x.Args[i]
		}
		return nil
	}
	m := x.Name[strings.LastIndex(x.Name, ".")+1:]
	method := x.X != nil
	php := e.lang == "PHP"

	// вызов замыкания
	if recv.fn != nil && (x.Name == "" || m == "ServeHTTP") {
		if !e.active(recv.fn) && len(e.stack) < maxDepth {
			r, _ := e.callFn(recv.fn, val{}, args, recv.env, x.Line, true)
			return r
		}
		return val{}
	}
	if x.Op == "new" {
		if x.Type == "PDO" || strings.EqualFold(x.Type, "mysqli") {
			return val{class: x.Type, shape: "\x00"}
		}
		o := e.props(x.Type)
		if f := e.funcs[x.Type+".__construct"]; f != nil && !e.active(f) && len(e.stack) < maxDepth {
			_, s := e.callFn(f, o, args, nil, x.Line, true)
			return s.vars["$this"]
		}
		for _, a := range args {
			o.marks = join(o, val{marks: a.all()}).marks
		}
		return o
	}
	// функция проекта
	if f := e.lookup(x); f != nil {
		if e.active(f) || len(e.stack) >= maxDepth {
			var r val
			for _, a := range args {
				r = join(r, val{marks: a.all()})
			}
			return r
		}
		r, s := e.callFn(f, recv, args, nil, x.Line, true)
		if f.Recv != "" && x.X != nil && x.X.Kind == ir.Var {
			st.vars[x.X.Name] = s.vars[f.Recv]
		}
		return r
	}

	// опасные операции
	hit := false
	for _, s := range sinks[x.Name] {
		if method != (strings.Count(x.Name, ".") > 1 && strings.HasPrefix(x.Name, "net/http.Client")) {
			continue
		}
		if s.arg >= len(args) {
			continue
		}
		v, b := args[s.arg], s.b
		if b == PATH && php && regexp.MustCompile(`^https?://`).MatchString(v.shape) {
			b = SSRF
		}
		if b == CMD && !php {
			sh := short(v.shape)
			if sh == "sh" || sh == "bash" || sh == "zsh" || sh == "cmd" || sh == "cmd.exe" || sh == "powershell" {
				for _, a := range args[s.arg+1:] {
					e.report(CMD, x.Line, s.name, a, CMD)
				}
			}
		}
		if b == XSS && m != "HTML" {
			e.report(XSS, x.Line, s.name, v, XSSJS)
		} else {
			e.report(b, x.Line, s.name, v, b)
		}
		hit = true
	}
	if i, ok := sqlMethods[m]; ok && (method || x.Name == "DB."+m) && i < len(args) {
		cl := owner(x.Name)
		if cl == "?" || cl == "DB" || strings.Contains(cl, "sql") || strings.Contains(cl, "PDO") || strings.Contains(cl, "gorm") || strings.Contains(cl, "SQLite") || strings.Contains(strings.ToLower(cl), "conn") {
			e.report(SQL, x.Line, m, args[i], SQL)
			hit = true
		}
	}

	switch {
	case x.Name == "echo", x.Name == "printf", x.Name == "print_r", x.Name == "var_dump":
		if x.Name == "print_r" && len(args) > 1 {
			break
		}
		if x.Name == "printf" {
			args = []val{format(args)}
		}
		for _, a := range args {
			if !st.plain {
				e.html(st, x, a)
			}
		}
		return val{}
	case x.Name == "header" && len(args) > 0:
		s := strings.ToLower(args[0].shape)
		if strings.HasPrefix(s, "content-type:") && !strings.Contains(s, "html") {
			st.plain = true
		}
		return val{}
	case m == "Set" && len(args) == 2 && strings.EqualFold(args[0].shape, "Content-Type") && !strings.Contains(args[1].shape, "html"):
		st.plain = true
		return val{}
	case x.Name == "net/http.ResponseWriter.Write" && !st.plain:
		e.report(XSS, x.Line, "ResponseWriter.Write", arg(0), XSS)
		return val{}
	case x.Name == "fmt.Fprintf" || x.Name == "fmt.Fprint" || x.Name == "fmt.Fprintln" || x.Name == "io.WriteString" || x.Name == "io.Copy":
		if t := x.Args[0].Type; t == "net/http.ResponseWriter" && !st.plain {
			for _, a := range args[1:] {
				e.report(XSS, x.Line, short(x.Name), a, XSS)
			}
		} else if (t == "weakhash" || t == "fasthash") && len(args) > 1 {
			e.hash(x, x.Args[1], t == "fasthash", "хеш "+short(x.Name))
		}
		return val{}
	case x.Name == "text/template.Template.Execute" || x.Name == "text/template.Template.ExecuteTemplate":
		if x.Args[0].Type == "net/http.ResponseWriter" {
			e.report(XSS, x.Line, "text/template Execute", args[len(args)-1], XSS)
		}
		return val{}
	case x.Name == "encoding/gob.Decoder.Decode":
		e.report(DESER, x.Line, "gob.Decode", recv, DESER)
	case x.Name == "unserialize":
		safe := false
		if o, ok := arg(1).fields["allowed_classes"]; ok && len(o.marks) == 0 {
			if a := ax(1); a != nil {
				for i, k := range a.Keys {
					if k == "allowed_classes" && !strings.EqualFold(a.Args[i].Name, "true") {
						safe = true
					}
				}
			}
		}
		if !safe {
			e.report(DESER, x.Line, "unserialize", arg(0), DESER)
		}
	case x.Name == "crypto/md5.Sum" || x.Name == "crypto/sha1.Sum":
		e.hash(x, ax(0), false, short(x.Name))
	case x.Name == "crypto/sha256.Sum256" || x.Name == "crypto/sha512.Sum512":
		e.hash(x, ax(0), true, short(x.Name))
	case x.Name == "weakhash.Write" || x.Name == "fasthash.Write":
		e.hash(x, ax(0), m == "Write" && x.Name[0] == 'f', "хеш Write")
		return val{}
	case php && (x.Name == "md5" || x.Name == "sha1"):
		e.hash(x, ax(0), false, x.Name)
	case php && x.Name == "hash" && len(args) > 1:
		a := strings.ToLower(args[0].shape)
		e.hash(x, ax(1), a != "md5" && a != "sha1", "hash('"+a+"')")
	case x.Name == "curl_setopt" && len(args) > 2:
		if x.Args[1].Name == "CURLOPT_URL" {
			e.report(SSRF, x.Line, "curl_setopt CURLOPT_URL", args[2], SSRF)
		}
		return val{}
	case php && m == "request" && method && len(args) > 1:
		e.report(SSRF, x.Line, "HTTP-клиент request", args[1], SSRF)
		return val{}
	case x.Name == "settype" && len(args) > 1:
		switch args[1].shape {
		case "int", "integer", "float", "double", "bool", "boolean":
			e.store(st, x.Args[0], val{shape: "0"})
		}
		return val{}
	case x.Name == "exec" && php:
		src := val{shape: "\x00", marks: []mark{{src: "вывод внешней команды exec()", path: []Step{e.step(x.Line, "Источник: вывод внешней команды exec()")}}}}
		if len(x.Args) > 1 {
			e.store(st, x.Args[1], src)
		}
		return src
	case m == "Decode" || m == "Unmarshal" || m == "Bind" || strings.HasPrefix(m, "ShouldBind") || m == "BindJSON" || m == "ReadAll" && false:
		in := recv
		if len(args) > 1 {
			in = join(val{marks: recv.marks}, val{marks: args[0].marks})
		}
		if strings.Contains(x.Name, "gin") || strings.Contains(x.Name, "echo") {
			in = val{marks: []mark{{src: "тело HTTP-запроса", path: []Step{e.step(x.Line, "Источник: тело HTTP-запроса")}}}}
		}
		if n := len(x.Args); n > 0 && len(in.marks) > 0 && (x.Args[n-1].Kind == ir.Var || x.Args[n-1].Kind == ir.Field) {
			e.store(st, x.Args[n-1], val{marks: in.marks, shape: "\x00", class: x.Args[n-1].Type}.addStep(e.step(x.Line, "Записано в "+show(x.Args[n-1]))))
		}
		return val{}
	case m == "WriteString" && strings.HasSuffix(owner(x.Name), "Builder") || m == "WriteString" && strings.HasSuffix(owner(x.Name), "Buffer"):
		if x.X.Kind == ir.Var {
			st.vars[x.X.Name] = concat([]val{recv, arg(0)})
		}
		return val{}
	}
	if php {
		if s, ok := phpSources[x.Name]; ok {
			return val{shape: "\x00", marks: []mark{{src: s, path: []Step{e.step(x.Line, "Источник: "+s)}}}}
		}
	}
	if hit {
		if strings.HasPrefix(x.Name, "os/exec.") { // вывод команды зависит от её аргументов
			r := val{shape: "\x00", class: "os/exec.Cmd"}
			for _, a := range args {
				r.marks = join(r, val{marks: a.all()}).marks
			}
			return r
		}
		return val{shape: "\x00"}
	}
	if undo[x.Name] { // обратное преобразование отменяет очистку
		v := val{shape: "\x00", marks: append([]mark{}, arg(0).all()...)}
		for i := range v.marks {
			v.marks[i].safe = 0
		}
		return v
	}

	// строковые функции
	switch x.Name {
	case "fmt.Sprintf", "sprintf", "fmt.Errorf", "vsprintf":
		return format(args)
	case "fmt.Sprint", "fmt.Sprintln":
		return concat(args)
	case "strings.Join", "implode", "join":
		var r val
		for _, a := range args {
			r = join(r, val{marks: a.all()})
		}
		r.shape = "\x00"
		return r
	case "path/filepath.Clean", "path.Clean":
		v := arg(0)
		if strings.HasPrefix(v.shape, "/\x00") || v.shape == "/" { // Clean("/" + x) не выходит за корень
			return val{marks: v.withSafe(PATH).marks, shape: "\x00"}
		}
		return val{marks: v.marks, shape: "\x00"}
	case "regexp.MustCompile", "regexp.Compile":
		return arg(0)
	case "filter_var":
		if len(x.Args) > 1 {
			switch x.Args[1].Name {
			case "FILTER_VALIDATE_INT", "FILTER_VALIDATE_FLOAT", "FILTER_VALIDATE_BOOLEAN", "FILTER_VALIDATE_BOOL", "FILTER_VALIDATE_IP", "FILTER_SANITIZE_NUMBER_INT", "FILTER_SANITIZE_NUMBER_FLOAT":
				return args[0].withSafe(All)
			case "FILTER_SANITIZE_SPECIAL_CHARS", "FILTER_SANITIZE_FULL_SPECIAL_CHARS":
				return args[0].withSafe(XSS)
			case "FILTER_SANITIZE_MAGIC_QUOTES", "FILTER_SANITIZE_ADD_SLASHES":
				return args[0].withSafe(Quote)
			case "FILTER_SANITIZE_ENCODED":
				return args[0].withSafe(sanitizers["urlencode"])
			}
		}
		return arg(0)
	case "preg_replace":
		if len(args) > 2 {
			return val{marks: args[2].withSafe(replaceSafe(compile(args[0].shape, true), args[1].shape)).marks, shape: "\x00"}
		}
	case "regexp.Regexp.ReplaceAllString":
		return val{marks: arg(0).withSafe(replaceSafe(compile(recv.shape, false), arg(1).shape)).marks, shape: "\x00"}
	}
	if numericResult[x.Name] || strings.HasPrefix(x.Name, "log.") || strings.HasPrefix(x.Name, "fmt.Print") {
		return val{shape: "0"}
	}
	b, ok := sanitizers[x.Name]
	if !ok && method {
		b, ok = cleanMethods[m]
	}
	// по умолчанию результат зависит от всех входных данных
	r := val{marks: recv.all()}
	for _, a := range args {
		if a.fn != nil {
			continue
		}
		r = join(r, val{marks: a.all()})
	}
	r.shape = "\x00"
	r.class = ""
	r = val{marks: r.marks, shape: "\x00"}
	if ok {
		r = r.withSafe(b)
	}
	return r
}

var verb = regexp.MustCompile(`%(\[\d+\])?[-+# 0']*[\d.]*(\$)?[a-zA-Z%]`)

// format разбирает шаблон: %d безопасен, %s вставляет данные как есть.
func format(args []val) val {
	if len(args) == 0 {
		return val{}
	}
	f := args[0].shape
	parts := []val{}
	pos, n := 0, 1
	for _, loc := range verb.FindAllStringIndex(f, -1) {
		parts = append(parts, val{shape: f[pos:loc[0]]})
		v := f[loc[1]-1]
		pos = loc[1]
		if v == '%' {
			parts = append(parts, val{shape: "%"})
			continue
		}
		if n < len(args) {
			a := val{marks: args[n].all(), shape: args[n].shape}
			if strings.ContainsRune("duxXfFeEgGbBoct", rune(v)) {
				a = val{shape: "0"}
			}
			parts = append(parts, a)
		}
		n++
	}
	parts = append(parts, val{shape: f[pos:], marks: args[0].marks})
	return concat(parts)
}

// html определяет место страницы, куда выводятся данные.
func (e *Engine) html(st *state, x *ir.Expr, v val) {
	ctx := context(st.html + strings.SplitN(v.shape, "\x00", 2)[0])
	need := XSS
	if ctx != "" {
		need = XSSJS
	}
	name := "вывод на страницу"
	if ctx != "" {
		name += " (" + ctx + ")"
	}
	e.report(XSS, x.Line, name, v, need)
	st.html += strings.ReplaceAll(v.shape, "\x00", "x")
	if len(st.html) > 60000 {
		st.html = st.html[len(st.html)-30000:]
	}
}

// context: пустая строка — обычный текст или атрибут в кавычках,
// где достаточно htmlspecialchars.
func context(h string) string {
	low := strings.ToLower(h)
	for _, t := range []string{"script", "style"} {
		o := strings.LastIndex(low, "<"+t)
		if o >= 0 && !strings.Contains(low[o:], "</"+t) && strings.Contains(low[o:], ">") {
			if t == "script" {
				return "внутри скрипта"
			}
			return "внутри стиля"
		}
	}
	if o := strings.LastIndex(h, "<!--"); o >= 0 && !strings.Contains(h[o:], "-->") {
		return "внутри комментария"
	}
	o := strings.LastIndex(h, "<")
	if o < 0 {
		return ""
	}
	tag := h[o+1:]
	var q rune
	for _, c := range tag {
		switch {
		case q == 0 && (c == '"' || c == '\''):
			q = c
		case q == c:
			q = 0
		case q == 0 && c == '>':
			return ""
		}
	}
	if tag == "" || tag[0] == ' ' {
		return "имя тега"
	}
	if q != 0 {
		i := strings.LastIndexByte(tag, byte(q))
		at := strings.ToLower(tag[:i])
		at = strings.TrimRight(at, " =")
		at = at[strings.LastIndexAny(at, " \t\n")+1:]
		if strings.HasPrefix(at, "on") {
			return "обработчик события"
		}
		if at == "style" {
			return "стиль"
		}
		return ""
	}
	if strings.HasSuffix(strings.TrimRight(tag, " "), "=") {
		return "атрибут без кавычек"
	}
	return "имя атрибута"
}
