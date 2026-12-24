// Package golang переводит код Go в единое представление ir.
package golang

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"codeguard/internal/ir"
)

type conv struct {
	fset    *token.FileSet
	imports map[string]string            // локальное имя -> путь пакета
	pkg     string                       // каталог пакета, чтобы не путать одноимённые функции
	types   map[string]string            // переменная -> тип
	fields  map[string]map[string]string // структура -> поле -> тип
	file    *ir.File
	consts  map[string]string
}

// Parse разбирает файлы одного проекта. Ошибка разбора возвращается сразу:
// непроверенный код не должен считаться безопасным.
func Parse(name string, src []byte) (*ir.File, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	c := &conv{fset: fset, imports: map[string]string{}, types: map[string]string{}, fields: map[string]map[string]string{},
		pkg: filepath.ToSlash(filepath.Dir(name)), file: &ir.File{Path: name, Lang: "Go"}, consts: map[string]string{}}
	for _, im := range f.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		n := path.Base(p)
		if len(n) > 1 && n[0] == 'v' && n[1] >= '0' && n[1] <= '9' {
			n = path.Base(path.Dir(p))
		}
		if im.Name != nil {
			n = im.Name.Name
		}
		c.imports[n] = p
	}
	for _, d := range f.Decls {
		if g, ok := d.(*ast.GenDecl); ok {
			for _, s := range g.Specs {
				if t, ok := s.(*ast.TypeSpec); ok {
					if st, ok := t.Type.(*ast.StructType); ok {
						m := map[string]string{}
						for _, fl := range st.Fields.List {
							for _, n := range fl.Names {
								m[n.Name] = c.typeName(fl.Type)
							}
						}
						c.fields[t.Name.Name] = m
					}
				}
			}
		}
	}
	global := map[string]string{}
	for _, d := range f.Decls {
		if g, ok := d.(*ast.GenDecl); ok && (g.Tok == token.VAR || g.Tok == token.CONST) {
			c.file.Top = append(c.file.Top, c.genDecl(g)...)
		}
	}
	for k, v := range c.types {
		global[k] = v
	}
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Body == nil {
			continue
		}
		c.types = map[string]string{}
		for k, v := range global {
			c.types[k] = v
		}
		fn := &ir.Func{Name: c.pkg + "." + fd.Name.Name, File: name, Line: c.line(fd.Pos())}
		if fd.Recv != nil && len(fd.Recv.List) > 0 {
			t := c.typeName(fd.Recv.List[0].Type)
			fn.Name = t + "." + fd.Name.Name
			if len(fd.Recv.List[0].Names) > 0 {
				fn.Recv = fd.Recv.List[0].Names[0].Name
				c.types[fn.Recv] = t
			}
		}
		fn.Params = c.params(fd.Type)
		fn.Body = c.block(fd.Body)
		c.file.Funcs = append(c.file.Funcs, fn)
	}
	return c.file, nil
}

func (c *conv) line(p token.Pos) int { return c.fset.Position(p).Line }

func (c *conv) typeName(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.StarExpr:
		return c.typeName(t.X)
	case *ast.ParenExpr:
		return c.typeName(t.X)
	case *ast.Ident:
		return t.Name
	case *ast.SelectorExpr:
		if id, ok := t.X.(*ast.Ident); ok {
			if p, ok := c.imports[id.Name]; ok {
				return p + "." + t.Sel.Name
			}
		}
		return t.Sel.Name
	case *ast.ArrayType:
		return "[]" + c.typeName(t.Elt)
	case *ast.MapType:
		return "map"
	case *ast.IndexExpr:
		return c.typeName(t.X)
	}
	return ""
}

func isNumeric(t string) bool {
	switch t {
	case "int", "int8", "int16", "int32", "int64", "uint", "uint8", "uint16", "uint32", "uint64", "float32", "float64", "bool", "time.Duration":
		return true
	}
	return false
}

func (c *conv) params(t *ast.FuncType) []ir.Param {
	var out []ir.Param
	if t.Params == nil {
		return nil
	}
	for _, f := range t.Params.List {
		tn := c.typeName(f.Type)
		names := f.Names
		if len(names) == 0 {
			names = []*ast.Ident{{Name: "_"}}
		}
		for _, n := range names {
			c.types[n.Name] = tn
			out = append(out, ir.Param{Name: n.Name})
		}
	}
	return out
}

func (c *conv) block(b *ast.BlockStmt) []*ir.Stmt {
	if b == nil {
		return nil
	}
	return c.stmts(b.List)
}

func (c *conv) stmts(l []ast.Stmt) []*ir.Stmt {
	var out []*ir.Stmt
	for _, s := range l {
		out = append(out, c.stmt(s)...)
	}
	return out
}

func (c *conv) one(e *ir.Expr, line int) []*ir.Stmt {
	return []*ir.Stmt{{Kind: ir.SExpr, E: e, Line: line}}
}

func (c *conv) stmt(s ast.Stmt) []*ir.Stmt {
	if s == nil {
		return nil
	}
	ln := c.line(s.Pos())
	switch t := s.(type) {
	case *ast.ExprStmt:
		e := c.expr(t.X)
		out := c.one(e, ln)
		if e.Kind == ir.Call && (e.Name == "panic" || e.Name == "os.Exit" || strings.HasPrefix(e.Name, "log.Fatal") || strings.HasPrefix(e.Name, "log.Panic")) {
			out = append(out, &ir.Stmt{Kind: ir.STerm, Line: ln})
		}
		return out
	case *ast.AssignStmt:
		return c.assign(t)
	case *ast.DeclStmt:
		if g, ok := t.Decl.(*ast.GenDecl); ok {
			return c.genDecl(g)
		}
	case *ast.ReturnStmt:
		r := &ir.Stmt{Kind: ir.SReturn, Line: ln}
		if len(t.Results) == 1 {
			r.E = c.expr(t.Results[0])
		} else if len(t.Results) > 1 {
			u := &ir.Expr{Kind: ir.Union, Line: ln}
			for _, x := range t.Results {
				u.Args = append(u.Args, c.expr(x))
			}
			r.E = u
		}
		return []*ir.Stmt{r}
	case *ast.BlockStmt:
		return []*ir.Stmt{{Kind: ir.SBlock, Then: c.block(t), Line: ln}}
	case *ast.IfStmt:
		var out []*ir.Stmt
		if t.Init != nil {
			out = append(out, c.stmt(t.Init)...)
		}
		return append(out, &ir.Stmt{Kind: ir.SIf, E: c.expr(t.Cond), Then: c.block(t.Body), Else: c.stmt(t.Else), Line: ln})
	case *ast.ForStmt:
		out := c.stmt(t.Init)
		body := c.block(t.Body)
		if t.Post != nil {
			body = append(body, c.stmt(t.Post)...)
		}
		return append(out, &ir.Stmt{Kind: ir.SLoop, E: c.expr(t.Cond), Then: body, Line: ln})
	case *ast.RangeStmt:
		x := c.expr(t.X)
		var pre []*ir.Stmt
		for i, v := range []ast.Expr{t.Key, t.Value} {
			id, ok := v.(*ast.Ident)
			if !ok || id.Name == "_" {
				continue
			}
			if i == 0 && t.Value != nil && c.types[rootName(t.X)] != "map" {
				c.types[id.Name] = "int"
				continue
			}
			if tn := c.typeOf(t.X); strings.HasPrefix(tn, "[]") {
				c.types[id.Name] = tn[2:]
			}
			pre = append(pre, c.one(&ir.Expr{Kind: ir.Assign, Args: []*ir.Expr{c.expr(v), {Kind: ir.Index, X: x, Args: []*ir.Expr{{Kind: ir.Const, Str: "*"}}, Line: ln}}, Line: ln}, ln)...)
		}
		return []*ir.Stmt{{Kind: ir.SLoop, Then: append(pre, c.block(t.Body)...), Line: ln}}
	case *ast.SwitchStmt:
		out := c.stmt(t.Init)
		sw := &ir.Stmt{Kind: ir.SSwitch, Line: ln}
		if t.Tag != nil {
			sw.E = c.expr(t.Tag)
		}
		for _, cl := range t.Body.List {
			cc := cl.(*ast.CaseClause)
			k := ir.Case{Body: c.stmts(cc.Body)}
			for _, v := range cc.List {
				k.Vals = append(k.Vals, c.expr(v))
			}
			sw.Cases = append(sw.Cases, k)
		}
		return append(out, sw)
	case *ast.TypeSwitchStmt:
		sw := &ir.Stmt{Kind: ir.SSwitch, Line: ln}
		pre := c.stmt(t.Assign)
		for _, cl := range t.Body.List {
			sw.Cases = append(sw.Cases, ir.Case{Vals: []*ir.Expr{{Kind: ir.Num}}, Body: c.stmts(cl.(*ast.CaseClause).Body)})
		}
		return append(pre, sw)
	case *ast.SelectStmt:
		sw := &ir.Stmt{Kind: ir.SSwitch, Line: ln}
		for _, cl := range t.Body.List {
			cc := cl.(*ast.CommClause)
			sw.Cases = append(sw.Cases, ir.Case{Vals: []*ir.Expr{{Kind: ir.Num}}, Body: append(c.stmt(cc.Comm), c.stmts(cc.Body)...)})
		}
		return []*ir.Stmt{sw}
	case *ast.BranchStmt:
		if t.Tok == token.FALLTHROUGH {
			return nil
		}
		return []*ir.Stmt{{Kind: ir.STerm, Line: ln}}
	case *ast.GoStmt:
		return c.one(c.expr(t.Call), ln)
	case *ast.DeferStmt:
		return c.one(c.expr(t.Call), ln)
	case *ast.LabeledStmt:
		return c.stmt(t.Stmt)
	case *ast.SendStmt:
		return c.one(&ir.Expr{Kind: ir.Assign, Op: "+", Args: []*ir.Expr{c.expr(t.Chan), c.expr(t.Value)}, Line: ln}, ln)
	}
	return nil
}

func rootName(e ast.Expr) string {
	for {
		switch t := e.(type) {
		case *ast.Ident:
			return t.Name
		case *ast.SelectorExpr:
			e = t.X
		case *ast.IndexExpr:
			e = t.X
		case *ast.StarExpr:
			e = t.X
		case *ast.ParenExpr:
			e = t.X
		default:
			return ""
		}
	}
}

func (c *conv) literal(name string, v ast.Expr) {
	if b, ok := v.(*ast.BasicLit); ok && b.Kind == token.STRING {
		s, _ := strconv.Unquote(b.Value)
		c.file.Literals = append(c.file.Literals, ir.Literal{Name: name, Value: s, Line: c.line(b.Pos())})
	}
	if call, ok := v.(*ast.CallExpr); ok && len(call.Args) == 1 { // []byte("...")
		if _, ok := call.Fun.(*ast.ArrayType); ok {
			c.literal(name, call.Args[0])
		}
	}
}

func (c *conv) genDecl(g *ast.GenDecl) []*ir.Stmt {
	var out []*ir.Stmt
	for _, s := range g.Specs {
		v, ok := s.(*ast.ValueSpec)
		if !ok {
			continue
		}
		for i, n := range v.Names {
			if v.Type != nil {
				c.types[n.Name] = c.typeName(v.Type)
			}
			var r *ir.Expr
			if i < len(v.Values) {
				c.literal(n.Name, v.Values[i])
				r = c.expr(v.Values[i])
				if v.Type == nil {
					c.types[n.Name] = c.typeOf(v.Values[i])
				}
			} else if len(v.Values) == 1 {
				r = c.expr(v.Values[0])
			} else {
				r = &ir.Expr{Kind: ir.Num}
			}
			ln := c.line(n.Pos())
			out = append(out, c.one(&ir.Expr{Kind: ir.Assign, Args: []*ir.Expr{{Kind: ir.Var, Name: n.Name, Line: ln}, r}, Line: ln}, ln)...)
		}
	}
	return out
}

func (c *conv) assign(t *ast.AssignStmt) []*ir.Stmt {
	var out []*ir.Stmt
	ln := c.line(t.Pos())
	var shared *ir.Expr
	if len(t.Rhs) == 1 && len(t.Lhs) > 1 {
		shared = c.expr(t.Rhs[0])
	}
	type pair struct{ l, r *ir.Expr }
	var ps []pair
	for i, l := range t.Lhs {
		id, isID := l.(*ast.Ident)
		if shared != nil {
			if i == 0 && isID {
				c.types[id.Name] = c.typeOf(t.Rhs[0])
			}
			r := shared
			if i > 0 {
				r = &ir.Expr{Kind: ir.Num, Line: ln}
				// before, after, found := strings.Cut(...) — все части недоверенные
				if shared.Kind == ir.Call && (shared.Name == "strings.Cut" || i < len(t.Lhs)-1) {
					r = shared
				}
				if isID && id.Name != "_" { // «ok» запоминаем: он участвует в проверках по списку
					ps = append(ps, pair{&ir.Expr{Kind: ir.Var, Name: "$ok:" + id.Name}, shared})
				}
			}
			if isID && id.Name == "_" {
				continue
			}
			ps = append(ps, pair{c.expr(l), r})
			continue
		}
		if isID && id.Name != "_" && t.Tok == token.DEFINE {
			c.types[id.Name] = c.typeOf(t.Rhs[i])
		}
		c.literal(exprText(l), t.Rhs[i])
		r := c.expr(t.Rhs[i])
		if isID && id.Name == "_" {
			out = append(out, c.one(r, ln)...)
			continue
		}
		ps = append(ps, pair{c.expr(l), r})
	}
	if shared != nil && len(ps) == 0 {
		return c.one(shared, ln)
	}
	for _, p := range ps {
		op := ""
		if t.Tok == token.ADD_ASSIGN {
			op = "+"
		}
		out = append(out, c.one(&ir.Expr{Kind: ir.Assign, Op: op, Args: []*ir.Expr{p.l, p.r}, Line: ln}, ln)...)
	}
	return out
}

func exprText(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.SelectorExpr:
		return exprText(t.X) + "." + t.Sel.Name
	case *ast.IndexExpr:
		if b, ok := t.Index.(*ast.BasicLit); ok {
			return strings.Trim(b.Value, `"`)
		}
		return exprText(t.X)
	}
	return ""
}

// известные конструкторы: что возвращает функция
var returns = map[string]string{
	"database/sql.Open": "database/sql.DB", "database/sql.DB.Begin": "database/sql.Tx", "database/sql.DB.BeginTx": "database/sql.Tx",
	"text/template.New": "text/template.Template", "text/template.Must": "text/template.Template", "text/template.ParseFiles": "text/template.Template",
	"html/template.New": "html/template.Template", "html/template.Must": "html/template.Template", "html/template.ParseFiles": "html/template.Template",
	"crypto/md5.New": "weakhash", "crypto/sha1.New": "weakhash", "crypto/sha256.New": "fasthash", "crypto/sha512.New": "fasthash",
	"encoding/gob.NewDecoder": "encoding/gob.Decoder", "net/url.Parse": "net/url.URL", "net/url.ParseRequestURI": "net/url.URL",
	"net/http.NewRequest": "clientrequest", "net/http.NewRequestWithContext": "clientrequest", "regexp.MustCompile": "regexp.Regexp", "regexp.Compile": "regexp.Regexp",
	"net/http.Get": "net/http.Response", "strconv.Atoi": "int", "strconv.ParseInt": "int64", "len": "int",
	"os.OpenRoot": "os.Root",
}

func (c *conv) typeOf(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.Ident:
		return c.types[t.Name]
	case *ast.ParenExpr:
		return c.typeOf(t.X)
	case *ast.StarExpr:
		return c.typeOf(t.X)
	case *ast.UnaryExpr:
		return c.typeOf(t.X)
	case *ast.CompositeLit:
		return c.typeName(t.Type)
	case *ast.BasicLit:
		if t.Kind == token.INT || t.Kind == token.FLOAT {
			return "int"
		}
		return "string"
	case *ast.SelectorExpr:
		if id, ok := t.X.(*ast.Ident); ok {
			if p, ok := c.imports[id.Name]; ok && c.types[id.Name] == "" {
				if p == "net/http" && t.Sel.Name == "DefaultClient" {
					return "net/http.Client"
				}
				return ""
			}
		}
		if m, ok := c.fields[c.typeOf(t.X)]; ok {
			return m[t.Sel.Name]
		}
	case *ast.CallExpr:
		if id, ok := t.Fun.(*ast.Ident); ok && isNumeric(id.Name) {
			return id.Name
		}
		if id, ok := t.Fun.(*ast.Ident); ok && id.Name == "new" && len(t.Args) == 1 {
			return c.typeName(t.Args[0])
		}
		n, _ := c.callName(t.Fun)
		if r, ok := returns[n]; ok {
			return r
		}
		if strings.HasPrefix(n, "text/template.Template.") || strings.HasPrefix(n, "html/template.Template.") {
			return n[:strings.LastIndex(n, ".")]
		}
	case *ast.IndexExpr:
		if tn := c.typeOf(t.X); strings.HasPrefix(tn, "[]") {
			return tn[2:]
		}
	}
	return ""
}

// callName возвращает полное имя функции и выражение объекта для метода.
func (c *conv) callName(f ast.Expr) (string, ast.Expr) {
	switch t := f.(type) {
	case *ast.Ident:
		if _, ok := c.types[t.Name]; ok {
			return "", nil
		}
		if ast.IsExported(t.Name) || !builtin[t.Name] {
			return c.pkg + "." + t.Name, nil
		}
		return t.Name, nil
	case *ast.SelectorExpr:
		if id, ok := t.X.(*ast.Ident); ok {
			if p, ok := c.imports[id.Name]; ok && c.types[id.Name] == "" {
				return p + "." + t.Sel.Name, nil
			}
		}
		tn := c.typeOf(t.X)
		if tn == "" {
			tn = "?"
		}
		return tn + "." + t.Sel.Name, t.X
	case *ast.ParenExpr:
		return c.callName(t.X)
	case *ast.IndexExpr:
		return c.callName(t.X)
	}
	return "", nil
}

var builtin = map[string]bool{"append": true, "cap": true, "close": true, "copy": true, "delete": true, "len": true, "make": true, "new": true, "panic": true, "print": true, "println": true, "recover": true, "string": true, "min": true, "max": true, "clear": true, "any": true, "error": true, "rune": true, "byte": true}

var cleanReq = map[string]bool{"Method": true, "Context": true, "ContentLength": true, "Proto": true, "RemoteAddr": true, "TLS": true, "WithContext": true, "ParseForm": true, "ParseMultipartForm": true}
var ctxSources = map[string]bool{"Query": true, "Param": true, "PostForm": true, "DefaultQuery": true, "DefaultPostForm": true, "GetHeader": true, "FormValue": true, "QueryParam": true, "QueryParams": true, "Cookie": true, "GetRawData": true, "Params": true}

func (c *conv) expr(e ast.Expr) *ir.Expr {
	if e == nil {
		return &ir.Expr{Kind: ir.Num}
	}
	ln := c.line(e.Pos())
	switch t := e.(type) {
	case *ast.BasicLit:
		if t.Kind == token.STRING {
			s, _ := strconv.Unquote(t.Value)
			c.file.Literals = append(c.file.Literals, ir.Literal{Value: s, Line: ln}) // пароль внутри строки подключения
			return &ir.Expr{Kind: ir.Const, Str: s, Line: ln}
		}
		return &ir.Expr{Kind: ir.Const, Str: t.Value, Op: "num", Line: ln}
	case *ast.Ident:
		if t.Name == "true" || t.Name == "false" || t.Name == "nil" {
			return &ir.Expr{Kind: ir.Const, Str: t.Name, Op: "num", Line: ln}
		}
		return &ir.Expr{Kind: ir.Var, Name: t.Name, Type: c.types[t.Name], Line: ln}
	case *ast.ParenExpr:
		return c.expr(t.X)
	case *ast.StarExpr:
		return c.expr(t.X)
	case *ast.UnaryExpr:
		if t.Op == token.NOT {
			return &ir.Expr{Kind: ir.Bin, Op: "!", Args: []*ir.Expr{c.expr(t.X)}, Line: ln}
		}
		return c.expr(t.X)
	case *ast.BinaryExpr:
		l, r := c.expr(t.X), c.expr(t.Y)
		if t.Op == token.ADD {
			if isNumeric(c.typeOf(t.X)) || isNumeric(c.typeOf(t.Y)) {
				return &ir.Expr{Kind: ir.Num, Args: []*ir.Expr{l, r}, Line: ln}
			}
			return &ir.Expr{Kind: ir.Concat, Args: []*ir.Expr{l, r}, Line: ln}
		}
		if t.Op == token.EQL || t.Op == token.NEQ {
			if t.Op == token.EQL {
				c.literal(exprText(t.X), t.Y)
			}
		}
		return &ir.Expr{Kind: ir.Bin, Op: t.Op.String(), Args: []*ir.Expr{l, r}, Line: ln}
	case *ast.SelectorExpr:
		if s := c.source(t); s != nil {
			return s
		}
		if id, ok := t.X.(*ast.Ident); ok {
			if p, ok := c.imports[id.Name]; ok && c.types[id.Name] == "" {
				if p == "os" && t.Sel.Name == "Args" {
					return &ir.Expr{Kind: ir.Source, Str: "аргумент командной строки os.Args", Op: "local", Line: ln}
				}
				if p == "os" && t.Sel.Name == "Stdin" {
					return &ir.Expr{Kind: ir.Source, Str: "стандартный ввод os.Stdin", Op: "local", Line: ln}
				}
				return &ir.Expr{Kind: ir.Var, Name: p + "." + t.Sel.Name, Line: ln}
			}
		}
		return &ir.Expr{Kind: ir.Field, X: c.expr(t.X), Name: t.Sel.Name, Type: c.typeOf(t), Line: ln}
	case *ast.IndexExpr:
		return &ir.Expr{Kind: ir.Index, X: c.expr(t.X), Args: []*ir.Expr{c.expr(t.Index)}, Line: ln}
	case *ast.SliceExpr:
		return &ir.Expr{Kind: ir.Index, X: c.expr(t.X), Args: []*ir.Expr{{Kind: ir.Const, Str: "*"}}, Line: ln}
	case *ast.TypeAssertExpr:
		return c.expr(t.X)
	case *ast.KeyValueExpr:
		return c.expr(t.Value)
	case *ast.CompositeLit:
		l := &ir.Expr{Kind: ir.List, Type: c.typeName(t.Type), Line: ln}
		_, isMap := t.Type.(*ast.MapType)
		for i, el := range t.Elts {
			k := strconv.Itoa(i)
			v := el
			if kv, ok := el.(*ast.KeyValueExpr); ok {
				v = kv.Value
				k = exprText(kv.Key)
				if b, ok := kv.Key.(*ast.BasicLit); ok {
					k, _ = strconv.Unquote(b.Value)
				}
				c.literal(k, v)
			}
			x := c.expr(v)
			if isMap && x.Kind != ir.Const {
				l.Op = "dyn"
			}
			l.Keys, l.Args = append(l.Keys, k), append(l.Args, x)
		}
		return l
	case *ast.FuncLit:
		saved := map[string]string{}
		for k, v := range c.types {
			saved[k] = v
		}
		fn := &ir.Func{Name: "func", File: c.file.Path, Line: ln, Params: c.params(t.Type)}
		fn.Body = c.block(t.Body)
		c.types = saved
		return &ir.Expr{Kind: ir.Closure, Fn: fn, Line: ln}
	case *ast.CallExpr:
		return c.call(t, ln)
	}
	return &ir.Expr{Kind: ir.Num, Line: ln}
}

func (c *conv) source(t *ast.SelectorExpr) *ir.Expr {
	tn := c.typeOf(t.X)
	ln := c.line(t.Pos())
	if tn == "net/http.Request" {
		if cleanReq[t.Sel.Name] {
			return &ir.Expr{Kind: ir.Num, Line: ln}
		}
		return &ir.Expr{Kind: ir.Source, Str: "данные HTTP-запроса " + exprText(t), Line: ln}
	}
	if (strings.HasSuffix(tn, "gin.Context") || strings.Contains(tn, "echo") && strings.HasSuffix(tn, ".Context") || strings.Contains(tn, "fiber") && strings.HasSuffix(tn, ".Ctx")) && ctxSources[t.Sel.Name] {
		return &ir.Expr{Kind: ir.Source, Str: "данные HTTP-запроса " + exprText(t), Line: ln}
	}
	return nil
}

func (c *conv) call(t *ast.CallExpr, ln int) *ir.Expr {
	// приведение типов
	if _, ok := t.Fun.(*ast.ArrayType); ok && len(t.Args) == 1 {
		return c.expr(t.Args[0])
	}
	if p, ok := t.Fun.(*ast.ParenExpr); ok && len(t.Args) == 1 {
		if _, ok := p.X.(*ast.StarExpr); ok {
			return c.expr(t.Args[0])
		}
	}
	if id, ok := t.Fun.(*ast.Ident); ok && len(t.Args) == 1 {
		if id.Name == "string" {
			return c.expr(t.Args[0])
		}
		if isNumeric(id.Name) {
			return &ir.Expr{Kind: ir.Num, Args: []*ir.Expr{c.expr(t.Args[0])}, Line: ln}
		}
	}
	name, recv := c.callName(t.Fun)
	out := &ir.Expr{Kind: ir.Call, Name: name, Line: ln}
	if sel, ok := t.Fun.(*ast.SelectorExpr); ok {
		if s := c.source(sel); s != nil {
			for _, a := range t.Args {
				s.Args = append(s.Args, c.expr(a))
			}
			if s.Kind == ir.Source {
				if len(t.Args) == 1 {
					if b, ok := t.Args[0].(*ast.BasicLit); ok {
						s.Str += "(" + b.Value + ")"
						s.Name = s.Str
						return s
					}
				}
				s.Str += "()"
			}
			return s
		}
	}
	if recv != nil {
		out.X = c.expr(recv)
	} else if name == "" {
		out.X = c.expr(t.Fun)
	}
	for _, a := range t.Args {
		out.Args = append(out.Args, c.expr(a))
	}
	// r.URL.Query().Get("name") — один источник с понятным именем
	if strings.HasSuffix(name, ".Get") && len(out.Args) == 1 && out.Args[0].Kind == ir.Const && out.X != nil {
		if q := out.X; q.Kind == ir.Call && strings.HasSuffix(q.Name, ".Query") && q.X != nil && q.X.Kind == ir.Source {
			q = q.X
			return &ir.Expr{Kind: ir.Source, Str: q.Str + ".Query().Get(" + strconv.Quote(out.Args[0].Str) + ")", Name: "query " + out.Args[0].Str, Line: ln}
		}
	}
	switch name {
	case "os.Getenv", "os.LookupEnv", "flag.String", "flag.Arg", "flag.Args":
		return &ir.Expr{Kind: ir.Source, Str: "настройка запуска " + name, Op: "local", Line: ln}
	case "github.com/gorilla/mux.Vars", "github.com/go-chi/chi/v5.URLParam", "github.com/go-chi/chi.URLParam":
		return &ir.Expr{Kind: ir.Source, Str: "параметр адреса " + path.Base(name), Line: ln}
	}
	return out
}
