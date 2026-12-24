// Package php переводит код PHP в единое представление ir.
package php

import (
	"fmt"
	"strconv"
	"strings"

	"codeguard/internal/ir"
	"codeguard/third_party/phpparser/pkg/ast"
	"codeguard/third_party/phpparser/pkg/conf"
	"codeguard/third_party/phpparser/pkg/errors"
	"codeguard/third_party/phpparser/pkg/parser"
	"codeguard/third_party/phpparser/pkg/position"
	"codeguard/third_party/phpparser/pkg/version"
)

type conv struct {
	file  *ir.File
	class string
	types map[string]string
}

// Parse разбирает файл как PHP 8.1, а при ошибке — как PHP 7.4.
func Parse(name string, src []byte) (*ir.File, error) {
	var first error
	for _, v := range []*version.Version{{Major: 8, Minor: 1}, {Major: 7, Minor: 4}} {
		root, err := parse(src, v)
		if err != nil {
			if first == nil {
				first = err
			}
			continue
		}
		c := &conv{file: &ir.File{Path: name, Lang: "PHP"}, types: map[string]string{}}
		c.file.Top = c.stmts(root.Stmts)
		return c.file, nil
	}
	return nil, first
}

func parse(src []byte, v *version.Version) (root *ast.Root, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("сбой разбора: %v", r)
		}
	}()
	var errs []*errors.Error
	n, err := parser.Parse(src, conf.Config{Version: v, ErrorHandlerFunc: func(e *errors.Error) { errs = append(errs, e) }})
	if err != nil {
		return nil, err
	}
	if len(errs) > 0 {
		if errs[0].Pos != nil {
			return nil, fmt.Errorf("строка %d: %s", errs[0].Pos.StartLine, errs[0].Msg)
		}
		return nil, fmt.Errorf("%s", errs[0].Msg)
	}
	r, ok := n.(*ast.Root)
	if !ok || r == nil {
		return nil, fmt.Errorf("файл не разобран")
	}
	return r, nil
}

func line(p *position.Position) int {
	if p == nil {
		return 0
	}
	return p.StartLine
}

func (c *conv) name(v ast.Vertex) string {
	var parts []ast.Vertex
	switch t := v.(type) {
	case *ast.Name:
		parts = t.Parts
	case *ast.NameFullyQualified:
		parts = t.Parts
	case *ast.NameRelative:
		parts = t.Parts
	case *ast.Identifier:
		return string(t.Value)
	case *ast.ExprVariable:
		if id, ok := t.Name.(*ast.Identifier); ok {
			return string(id.Value)
		}
		return ""
	case *ast.Nullable:
		return c.name(t.Expr)
	default:
		return ""
	}
	if len(parts) == 0 {
		return ""
	}
	if p, ok := parts[len(parts)-1].(*ast.NamePart); ok {
		return string(p.Value)
	}
	return ""
}

func (c *conv) stmts(l []ast.Vertex) []*ir.Stmt {
	var out []*ir.Stmt
	for _, s := range l {
		out = append(out, c.stmt(s)...)
	}
	return out
}

func ex(e *ir.Expr) []*ir.Stmt { return []*ir.Stmt{{Kind: ir.SExpr, E: e, Line: e.Line}} }

func (c *conv) params(ps []ast.Vertex) ([]ir.Param, []*ir.Stmt) {
	var out []ir.Param
	var init []*ir.Stmt
	for _, p := range ps {
		pp, ok := p.(*ast.Parameter)
		if !ok {
			continue
		}
		n := c.name(pp.Var)
		if t := c.name(pp.Type); t != "" {
			c.types[n] = t
		}
		out = append(out, ir.Param{Name: n})
		if len(pp.Modifiers) > 0 { // свойства, объявленные в конструкторе
			init = append(init, ex(&ir.Expr{Kind: ir.Assign, Args: []*ir.Expr{{Kind: ir.Field, X: &ir.Expr{Kind: ir.Var, Name: "$this"}, Name: strings.TrimPrefix(n, "$")}, {Kind: ir.Var, Name: n}}, Line: line(pp.Position)})...)
		}
	}
	return out, init
}

func (c *conv) function(name string, ps, body []ast.Vertex, pos *position.Position) *ir.Func {
	saved := c.types
	c.types = map[string]string{}
	for k, v := range saved {
		c.types[k] = v
	}
	p, init := c.params(ps)
	f := &ir.Func{Name: name, Params: p, Body: append(init, c.stmts(body)...), File: c.file.Path, Line: line(pos)}
	c.types = saved
	return f
}

func (c *conv) classBody(name string, l []ast.Vertex) {
	old := c.class
	c.class = name
	props := &ir.Func{Name: name + ".$props", File: c.file.Path}
	for _, s := range l {
		switch t := s.(type) {
		case *ast.StmtClassMethod:
			var body []ast.Vertex
			if b, ok := t.Stmt.(*ast.StmtStmtList); ok {
				body = b.Stmts
			}
			f := c.function(name+"."+c.name(t.Name), t.Params, body, t.Position)
			f.Recv = "$this"
			c.file.Funcs = append(c.file.Funcs, f)
		case *ast.StmtPropertyList:
			for _, p := range t.Props {
				pr := p.(*ast.StmtProperty)
				n := strings.TrimPrefix(c.name(pr.Var), "$")
				if ty := c.name(t.Type); ty != "" {
					c.types["$this->"+n] = ty
				}
				c.literal(n, pr.Expr)
				if pr.Expr != nil {
					props.Body = append(props.Body, ex(&ir.Expr{Kind: ir.Assign, Args: []*ir.Expr{{Kind: ir.Field, X: &ir.Expr{Kind: ir.Var, Name: "$this"}, Name: n}, c.expr(pr.Expr)}})...)
				}
			}
		case *ast.StmtClassConstList:
			for _, k := range t.Consts {
				c.literal(c.name(k.(*ast.StmtConstant).Name), k.(*ast.StmtConstant).Expr)
			}
		}
	}
	if len(props.Body) > 0 {
		c.file.Funcs = append(c.file.Funcs, props)
	}
	c.class = old
}

func (c *conv) body(v ast.Vertex) []*ir.Stmt {
	if v == nil {
		return nil
	}
	return c.stmt(v)
}

func (c *conv) stmt(v ast.Vertex) []*ir.Stmt {
	switch t := v.(type) {
	case nil:
		return nil
	case *ast.StmtExpression:
		e := c.expr(t.Expr)
		out := ex(e)
		switch t.Expr.(type) {
		case *ast.ExprExit, *ast.ExprThrow:
			out = append(out, &ir.Stmt{Kind: ir.STerm, Line: e.Line})
		}
		return out
	case *ast.StmtEcho:
		e := &ir.Expr{Kind: ir.Call, Name: "echo", Line: line(t.Position)}
		for _, x := range t.Exprs {
			e.Args = append(e.Args, c.expr(x))
		}
		return ex(e)
	case *ast.StmtInlineHtml:
		return []*ir.Stmt{{Kind: ir.SHTML, Text: string(t.Value), Line: line(t.Position)}}
	case *ast.StmtStmtList:
		return []*ir.Stmt{{Kind: ir.SBlock, Then: c.stmts(t.Stmts), Line: line(t.Position)}}
	case *ast.StmtNamespace:
		return c.stmts(t.Stmts)
	case *ast.StmtReturn:
		s := &ir.Stmt{Kind: ir.SReturn, Line: line(t.Position)}
		if t.Expr != nil {
			s.E = c.expr(t.Expr)
		}
		return []*ir.Stmt{s}
	case *ast.StmtIf:
		s := &ir.Stmt{Kind: ir.SIf, E: c.expr(t.Cond), Then: c.body(t.Stmt), Line: line(t.Position)}
		cur := s
		for _, ei := range t.ElseIf {
			x := ei.(*ast.StmtElseIf)
			n := &ir.Stmt{Kind: ir.SIf, E: c.expr(x.Cond), Then: c.body(x.Stmt), Line: line(x.Position)}
			cur.Else = []*ir.Stmt{n}
			cur = n
		}
		if el, ok := t.Else.(*ast.StmtElse); ok && el != nil {
			cur.Else = c.body(el.Stmt)
		}
		return []*ir.Stmt{s}
	case *ast.StmtWhile:
		return []*ir.Stmt{{Kind: ir.SLoop, E: c.expr(t.Cond), Then: c.body(t.Stmt), Line: line(t.Position)}}
	case *ast.StmtDo:
		return []*ir.Stmt{{Kind: ir.SBlock, Then: c.body(t.Stmt)}, {Kind: ir.SLoop, E: c.expr(t.Cond), Then: c.body(t.Stmt), Line: line(t.Position)}}
	case *ast.StmtFor:
		var out []*ir.Stmt
		for _, i := range t.Init {
			out = append(out, ex(c.expr(i))...)
		}
		l := &ir.Stmt{Kind: ir.SLoop, Then: c.body(t.Stmt), Line: line(t.Position)}
		if len(t.Cond) > 0 {
			l.E = c.expr(t.Cond[0])
		}
		for _, i := range t.Loop {
			l.Then = append(l.Then, ex(c.expr(i))...)
		}
		return append(out, l)
	case *ast.StmtForeach:
		x := c.expr(t.Expr)
		ln := line(t.Position)
		var pre []*ir.Stmt
		for _, k := range []ast.Vertex{t.Key, t.Var} {
			if k != nil {
				pre = append(pre, ex(&ir.Expr{Kind: ir.Assign, Args: []*ir.Expr{c.expr(k), {Kind: ir.Index, X: x, Args: []*ir.Expr{{Kind: ir.Const, Str: "*"}}, Line: ln}}, Line: ln})...)
			}
		}
		return []*ir.Stmt{{Kind: ir.SLoop, Then: append(pre, c.body(t.Stmt)...), Line: ln}}
	case *ast.StmtSwitch:
		s := &ir.Stmt{Kind: ir.SSwitch, E: c.expr(t.Cond), Line: line(t.Position)}
		var pending []*ir.Expr
		for _, k := range t.Cases {
			switch x := k.(type) {
			case *ast.StmtCase:
				pending = append(pending, c.expr(x.Cond))
				if len(x.Stmts) == 0 {
					continue
				}
				s.Cases = append(s.Cases, ir.Case{Vals: pending, Body: noBreak(c.stmts(x.Stmts))})
				pending = nil
			case *ast.StmtDefault:
				s.Cases = append(s.Cases, ir.Case{Body: noBreak(c.stmts(x.Stmts))})
				pending = nil
			}
		}
		return []*ir.Stmt{s}
	case *ast.StmtBreak:
		return []*ir.Stmt{{Kind: ir.STerm, Op2: "break", Line: line(t.Position)}}
	case *ast.StmtContinue, *ast.StmtGoto:
		return []*ir.Stmt{{Kind: ir.STerm}}
	case *ast.StmtThrow:
		return append(ex(c.expr(t.Expr)), &ir.Stmt{Kind: ir.STerm, Line: line(t.Position)})
	case *ast.StmtTry:
		s := &ir.Stmt{Kind: ir.SSwitch, Line: line(t.Position)}
		s.Cases = append(s.Cases, ir.Case{Vals: []*ir.Expr{{Kind: ir.Num}}, Body: c.stmts(t.Stmts)})
		for _, k := range t.Catches {
			s.Cases = append(s.Cases, ir.Case{Vals: []*ir.Expr{{Kind: ir.Num}}, Body: c.stmts(k.(*ast.StmtCatch).Stmts)})
		}
		out := []*ir.Stmt{s}
		if f, ok := t.Finally.(*ast.StmtFinally); ok && f != nil {
			out = append(out, c.stmts(f.Stmts)...)
		}
		return out
	case *ast.StmtFunction:
		c.file.Funcs = append(c.file.Funcs, c.function(c.name(t.Name), t.Params, t.Stmts, t.Position))
	case *ast.StmtClass:
		n := c.name(t.Name)
		c.classBody(n, t.Stmts)
	case *ast.StmtTrait:
		c.classBody(c.name(t.Name), t.Stmts)
	case *ast.StmtEnum:
		c.classBody(c.name(t.Name), t.Stmts)
	case *ast.StmtConstList:
		for _, k := range t.Consts {
			c.literal(c.name(k.(*ast.StmtConstant).Name), k.(*ast.StmtConstant).Expr)
		}
	case *ast.StmtDeclare:
		return c.body(t.Stmt)
	case *ast.StmtUnset:
		var out []*ir.Stmt
		for _, x := range t.Vars {
			out = append(out, ex(&ir.Expr{Kind: ir.Assign, Args: []*ir.Expr{c.expr(x), {Kind: ir.Num}}, Line: line(t.Position)})...)
		}
		return out
	case *ast.StmtStatic:
		var out []*ir.Stmt
		for _, x := range t.Vars {
			sv := x.(*ast.StmtStaticVar)
			if sv.Expr != nil {
				out = append(out, ex(&ir.Expr{Kind: ir.Assign, Args: []*ir.Expr{c.expr(sv.Var), c.expr(sv.Expr)}, Line: line(t.Position)})...)
			}
		}
		return out
	}
	return nil
}

// break в конце ветви switch завершает ветвь, а не функцию
func noBreak(l []*ir.Stmt) []*ir.Stmt {
	if n := len(l); n > 0 && l[n-1].Kind == ir.STerm && l[n-1].Op2 == "break" {
		return l[:n-1]
	}
	return l
}

func unquote(b []byte) string {
	s := string(b)
	if len(s) >= 2 && (s[0] == '\'' || s[0] == '"') && s[len(s)-1] == s[0] {
		if s[0] == '\'' {
			return strings.NewReplacer(`\\`, `\`, `\'`, `'`).Replace(s[1 : len(s)-1])
		}
		return dq(s[1 : len(s)-1])
	}
	return s
}

func dq(s string) string {
	return strings.NewReplacer(`\\`, `\`, `\"`, `"`, `\n`, "\n", `\t`, "\t", `\r`, "\r", `\$`, "$").Replace(s)
}

func (c *conv) literal(name string, v ast.Vertex) {
	if s, ok := v.(*ast.ScalarString); ok && name != "" {
		c.file.Literals = append(c.file.Literals, ir.Literal{Name: strings.TrimPrefix(name, "$"), Value: unquote(s.Value), Line: line(s.Position)})
	}
}

func (c *conv) lhsName(v ast.Vertex) string {
	switch t := v.(type) {
	case *ast.ExprVariable:
		return c.name(t)
	case *ast.ExprPropertyFetch:
		return c.name(t.Prop)
	case *ast.ExprStaticPropertyFetch:
		return c.name(t.Prop)
	case *ast.ExprArrayDimFetch:
		if s, ok := t.Dim.(*ast.ScalarString); ok {
			return unquote(s.Value)
		}
		return c.lhsName(t.Var)
	}
	return ""
}

func (c *conv) args(l []ast.Vertex) []*ir.Expr {
	var out []*ir.Expr
	for _, a := range l {
		if x, ok := a.(*ast.Argument); ok {
			out = append(out, c.expr(x.Expr))
		}
	}
	return out
}

func (c *conv) bin(op string, l, r ast.Vertex, p *position.Position) *ir.Expr {
	return &ir.Expr{Kind: ir.Bin, Op: op, Args: []*ir.Expr{c.expr(l), c.expr(r)}, Line: line(p)}
}

func (c *conv) set(l, r ast.Vertex, op string, p *position.Position) *ir.Expr {
	if op == "" {
		c.literal(c.lhsName(l), r)
	}
	if v, ok := l.(*ast.ExprVariable); ok && op == "" {
		if n, ok := r.(*ast.ExprNew); ok {
			c.types[c.name(v)] = c.name(n.Class)
		}
	}
	return &ir.Expr{Kind: ir.Assign, Op: op, Args: []*ir.Expr{c.expr(l), c.expr(r)}, Line: line(p)}
}

func (c *conv) num(p *position.Position, vs ...ast.Vertex) *ir.Expr {
	e := &ir.Expr{Kind: ir.Num, Line: line(p)}
	for _, v := range vs {
		if v != nil {
			e.Args = append(e.Args, c.expr(v))
		}
	}
	return e
}

var superglobals = map[string]bool{"$_GET": true, "$_POST": true, "$_REQUEST": true, "$_COOKIE": true, "$_FILES": true, "$_SESSION": true, "$HTTP_RAW_POST_DATA": true, "$argv": true}
var serverUser = []string{"HTTP_", "QUERY_STRING", "REQUEST_URI", "PATH_INFO", "PHP_SELF", "CONTENT_"}
var requestMethods = map[string]bool{"input": true, "get": true, "query": true, "post": true, "all": true, "cookie": true, "header": true, "getParsedBody": true, "getQueryParams": true, "getContent": true, "route": true}

func (c *conv) objType(v ast.Vertex) string {
	switch t := v.(type) {
	case *ast.ExprVariable:
		if c.name(t) == "$this" {
			return c.class
		}
		return c.types[c.name(t)]
	case *ast.ExprPropertyFetch:
		if c.name(t.Var) == "$this" {
			return c.types["$this->"+c.name(t.Prop)]
		}
		if r := c.objType(t.Var); strings.HasSuffix(r, "Request") {
			return r // $request->query->get('x')
		}
	case *ast.ExprNew:
		return c.name(t.Class)
	case *ast.ExprBrackets:
		return c.objType(t.Expr)
	}
	return ""
}

func (c *conv) method(obj, m ast.Vertex, args []ast.Vertex, p *position.Position) *ir.Expr {
	t := c.objType(obj)
	n := c.name(m)
	if strings.HasSuffix(t, "Request") && requestMethods[n] {
		s := "данные HTTP-запроса $request->" + n
		if len(args) > 0 {
			if a, ok := args[0].(*ast.Argument); ok {
				if q, ok := a.Expr.(*ast.ScalarString); ok {
					s += "(" + string(q.Value) + ")"
				}
			}
		}
		return &ir.Expr{Kind: ir.Source, Str: s, Line: line(p)}
	}
	if t == "" {
		t = "?"
	}
	return &ir.Expr{Kind: ir.Call, Name: t + "." + n, X: c.expr(obj), Args: c.args(args), Line: line(p)}
}

func (c *conv) encaps(parts []ast.Vertex, p *position.Position) *ir.Expr {
	e := &ir.Expr{Kind: ir.Concat, Line: line(p)}
	for _, x := range parts {
		e.Args = append(e.Args, c.expr(x))
	}
	return e
}

func (c *conv) expr(v ast.Vertex) *ir.Expr {
	switch t := v.(type) {
	case nil:
		return &ir.Expr{Kind: ir.Num}
	case *ast.ScalarString:
		c.file.Literals = append(c.file.Literals, ir.Literal{Value: unquote(t.Value), Line: line(t.Position)})
		return &ir.Expr{Kind: ir.Const, Str: unquote(t.Value), Line: line(t.Position)}
	case *ast.ScalarLnumber:
		return &ir.Expr{Kind: ir.Const, Op: "num", Str: string(t.Value), Line: line(t.Position)}
	case *ast.ScalarDnumber:
		return &ir.Expr{Kind: ir.Const, Op: "num", Str: string(t.Value), Line: line(t.Position)}
	case *ast.ScalarMagicConstant:
		return &ir.Expr{Kind: ir.Const, Str: string(t.Value), Line: line(t.Position)}
	case *ast.ScalarEncapsedStringPart:
		return &ir.Expr{Kind: ir.Const, Str: dq(string(t.Value)), Line: line(t.Position)}
	case *ast.ScalarEncapsed:
		return c.encaps(t.Parts, t.Position)
	case *ast.ScalarHeredoc:
		return c.encaps(t.Parts, t.Position)
	case *ast.ScalarEncapsedStringBrackets:
		return c.expr(t.Var)
	case *ast.ScalarEncapsedStringVar:
		return c.expr(t.Name)
	case *ast.ExprVariable:
		n := c.name(t)
		if superglobals[n] {
			return &ir.Expr{Kind: ir.Source, Str: "данные пользователя " + n, Name: n, Line: line(t.Position)}
		}
		return &ir.Expr{Kind: ir.Var, Name: n, Type: c.types[n], Line: line(t.Position)}
	case *ast.ExprArrayDimFetch:
		x := c.expr(t.Var)
		if x.Kind == ir.Var && x.Name == "$_SERVER" {
			if s, ok := t.Dim.(*ast.ScalarString); ok {
				k := unquote(s.Value)
				for _, u := range serverUser {
					if strings.HasPrefix(k, u) {
						return &ir.Expr{Kind: ir.Source, Str: "заголовок запроса $_SERVER['" + k + "']", Name: "$_SERVER." + k, Line: line(t.Position)}
					}
				}
			}
			return &ir.Expr{Kind: ir.Num}
		}
		if x.Kind == ir.Source && x.Op == "" && strings.HasPrefix(x.Name, "$_") && !strings.Contains(x.Name, ".") {
			if s, ok := t.Dim.(*ast.ScalarString); ok {
				k := unquote(s.Value)
				if x.Name == "$_FILES" {
					return &ir.Expr{Kind: ir.Source, Str: "загруженный файл $_FILES", Name: "$_FILES." + k, Line: line(t.Position)}
				}
				return &ir.Expr{Kind: ir.Source, Str: "данные пользователя " + x.Name + "['" + k + "']", Name: x.Name + "." + k, Line: line(t.Position)}
			}
			return x
		}
		return &ir.Expr{Kind: ir.Index, X: x, Args: []*ir.Expr{c.expr(t.Dim)}, Line: line(t.Position)}
	case *ast.ExprPropertyFetch:
		return &ir.Expr{Kind: ir.Field, X: c.expr(t.Var), Name: c.name(t.Prop), Line: line(t.Position)}
	case *ast.ExprNullsafePropertyFetch:
		return &ir.Expr{Kind: ir.Field, X: c.expr(t.Var), Name: c.name(t.Prop), Line: line(t.Position)}
	case *ast.ExprStaticPropertyFetch:
		return &ir.Expr{Kind: ir.Var, Name: c.name(t.Class) + "::" + c.name(t.Prop), Line: line(t.Position)}
	case *ast.ExprConstFetch:
		return &ir.Expr{Kind: ir.Var, Name: c.name(t.Const), Line: line(t.Position)}
	case *ast.ExprClassConstFetch:
		return &ir.Expr{Kind: ir.Var, Name: c.name(t.Class) + "::" + c.name(t.Const), Line: line(t.Position)}
	case *ast.ExprBrackets:
		return c.expr(t.Expr)
	case *ast.ExprErrorSuppress:
		return c.expr(t.Expr)
	case *ast.ExprClone:
		return c.expr(t.Expr)
	case *ast.ExprAssign:
		if l, ok := t.Var.(*ast.ExprList); ok {
			return c.destruct(l.Items, t.Expr, t.Position)
		}
		if l, ok := t.Var.(*ast.ExprArray); ok {
			return c.destruct(l.Items, t.Expr, t.Position)
		}
		return c.set(t.Var, t.Expr, "", t.Position)
	case *ast.ExprAssignReference:
		return c.set(t.Var, t.Expr, "", t.Position)
	case *ast.ExprAssignConcat:
		return c.set(t.Var, t.Expr, "+", t.Position)
	case *ast.ExprAssignCoalesce:
		return c.set(t.Var, t.Expr, "?", t.Position)
	case *ast.ExprAssignPlus, *ast.ExprAssignMinus, *ast.ExprAssignMul, *ast.ExprAssignDiv, *ast.ExprAssignMod:
		var l, r ast.Vertex // арифметика приводит переменную к числу
		switch a := v.(type) {
		case *ast.ExprAssignPlus:
			l, r = a.Var, a.Expr
		case *ast.ExprAssignMinus:
			l, r = a.Var, a.Expr
		case *ast.ExprAssignMul:
			l, r = a.Var, a.Expr
		case *ast.ExprAssignDiv:
			l, r = a.Var, a.Expr
		case *ast.ExprAssignMod:
			l, r = a.Var, a.Expr
		}
		return &ir.Expr{Kind: ir.Assign, Args: []*ir.Expr{c.expr(l), {Kind: ir.Num, Args: []*ir.Expr{c.expr(r)}}}}
	case *ast.ExprBinaryConcat:
		return &ir.Expr{Kind: ir.Concat, Args: []*ir.Expr{c.expr(t.Left), c.expr(t.Right)}, Line: line(t.Position)}
	case *ast.ExprBinaryCoalesce:
		return &ir.Expr{Kind: ir.Union, Args: []*ir.Expr{c.expr(t.Left), c.expr(t.Right)}, Line: line(t.Position)}
	case *ast.ExprBinaryBooleanAnd:
		return c.bin("&&", t.Left, t.Right, t.Position)
	case *ast.ExprBinaryLogicalAnd:
		return c.bin("&&", t.Left, t.Right, t.Position)
	case *ast.ExprBinaryBooleanOr:
		return c.bin("||", t.Left, t.Right, t.Position)
	case *ast.ExprBinaryLogicalOr:
		return c.bin("||", t.Left, t.Right, t.Position)
	case *ast.ExprBinaryEqual:
		return c.bin("==", t.Left, t.Right, t.Position)
	case *ast.ExprBinaryIdentical:
		c.literal(c.lhsName(t.Left), t.Right)
		return c.bin("==", t.Left, t.Right, t.Position)
	case *ast.ExprBinaryNotEqual:
		return c.bin("!=", t.Left, t.Right, t.Position)
	case *ast.ExprBinaryNotIdentical:
		return c.bin("!=", t.Left, t.Right, t.Position)
	case *ast.ExprBooleanNot:
		return &ir.Expr{Kind: ir.Bin, Op: "!", Args: []*ir.Expr{c.expr(t.Expr)}, Line: line(t.Position)}
	case *ast.ExprBinaryPlus: // сложение приводит к числу
		return c.num(t.Position, t.Left, t.Right)
	case *ast.ExprBinaryMinus:
		return c.num(t.Position, t.Left, t.Right)
	case *ast.ExprBinaryMul:
		return c.num(t.Position, t.Left, t.Right)
	case *ast.ExprBinaryDiv:
		return c.num(t.Position, t.Left, t.Right)
	case *ast.ExprBinaryMod:
		return c.num(t.Position, t.Left, t.Right)
	case *ast.ExprBinaryGreater:
		return c.bin(">", t.Left, t.Right, t.Position)
	case *ast.ExprBinaryGreaterOrEqual:
		return c.bin(">=", t.Left, t.Right, t.Position)
	case *ast.ExprBinarySmaller:
		return c.bin("<", t.Left, t.Right, t.Position)
	case *ast.ExprBinarySmallerOrEqual:
		return c.bin("<=", t.Left, t.Right, t.Position)
	case *ast.ExprCastInt:
		return c.num(t.Position, t.Expr)
	case *ast.ExprCastDouble:
		return c.num(t.Position, t.Expr)
	case *ast.ExprCastBool:
		return c.num(t.Position, t.Expr)
	case *ast.ExprUnaryMinus:
		return c.num(t.Position, t.Expr)
	case *ast.ExprUnaryPlus:
		return c.num(t.Position, t.Expr)
	case *ast.ExprCastString:
		return c.expr(t.Expr)
	case *ast.ExprCastArray:
		return c.expr(t.Expr)
	case *ast.ExprCastObject:
		return c.expr(t.Expr)
	case *ast.ExprTernary:
		cond := c.expr(t.Cond)
		a := cond
		if t.IfTrue != nil {
			a = c.expr(t.IfTrue)
		}
		return &ir.Expr{Kind: ir.Ternary, Args: []*ir.Expr{cond, a, c.expr(t.IfFalse)}, Line: line(t.Position)}
	case *ast.ExprMatch:
		e := &ir.Expr{Kind: ir.Union, Line: line(t.Position)}
		for _, a := range t.Arms {
			e.Args = append(e.Args, c.expr(a.(*ast.MatchArm).ReturnExpr))
		}
		return e
	case *ast.ExprArray:
		return c.array(t.Items, t.Position)
	case *ast.ExprIsset:
		e := &ir.Expr{Kind: ir.Call, Name: "isset", Line: line(t.Position)}
		for _, x := range t.Vars {
			e.Args = append(e.Args, c.expr(x))
		}
		return e
	case *ast.ExprEmpty:
		return c.num(t.Position, t.Expr)
	case *ast.ExprInclude:
		return &ir.Expr{Kind: ir.Call, Name: "include", Args: []*ir.Expr{c.expr(t.Expr)}, Line: line(t.Position)}
	case *ast.ExprIncludeOnce:
		return &ir.Expr{Kind: ir.Call, Name: "include", Args: []*ir.Expr{c.expr(t.Expr)}, Line: line(t.Position)}
	case *ast.ExprRequire:
		return &ir.Expr{Kind: ir.Call, Name: "include", Args: []*ir.Expr{c.expr(t.Expr)}, Line: line(t.Position)}
	case *ast.ExprRequireOnce:
		return &ir.Expr{Kind: ir.Call, Name: "include", Args: []*ir.Expr{c.expr(t.Expr)}, Line: line(t.Position)}
	case *ast.ExprPrint:
		return &ir.Expr{Kind: ir.Call, Name: "echo", Args: []*ir.Expr{c.expr(t.Expr)}, Line: line(t.Position)}
	case *ast.ExprExit:
		e := &ir.Expr{Kind: ir.Call, Name: "echo", Line: line(t.Position)}
		if t.Expr != nil {
			e.Args = []*ir.Expr{c.expr(t.Expr)}
		}
		return e
	case *ast.ExprThrow:
		return c.num(t.Position, t.Expr)
	case *ast.ExprShellExec:
		return &ir.Expr{Kind: ir.Call, Name: "shell_exec", Args: []*ir.Expr{c.encaps(t.Parts, t.Position)}, Line: line(t.Position)}
	case *ast.ExprEval:
		return c.num(t.Position, t.Expr)
	case *ast.ExprNew:
		return &ir.Expr{Kind: ir.Call, Op: "new", Name: "new " + c.name(t.Class), Type: c.name(t.Class), Args: c.args(t.Args), Line: line(t.Position)}
	case *ast.ExprFunctionCall:
		n := c.name(t.Function)
		if _, ok := t.Function.(*ast.ExprVariable); ok || n == "" {
			return &ir.Expr{Kind: ir.Call, X: c.expr(t.Function), Args: c.args(t.Args), Line: line(t.Position)}
		}
		if strings.EqualFold(n, "define") && len(t.Args) >= 2 {
			if a, ok := t.Args[0].(*ast.Argument); ok {
				if s, ok := a.Expr.(*ast.ScalarString); ok {
					c.literal(unquote(s.Value), t.Args[1].(*ast.Argument).Expr)
					return &ir.Expr{Kind: ir.Assign, Args: []*ir.Expr{{Kind: ir.Var, Name: unquote(s.Value)}, c.expr(t.Args[1].(*ast.Argument).Expr)}, Line: line(t.Position)}
				}
			}
		}
		return &ir.Expr{Kind: ir.Call, Name: strings.ToLower(n), Args: c.args(t.Args), Line: line(t.Position)}
	case *ast.ExprMethodCall:
		return c.method(t.Var, t.Method, t.Args, t.Position)
	case *ast.ExprNullsafeMethodCall:
		return c.method(t.Var, t.Method, t.Args, t.Position)
	case *ast.ExprStaticCall:
		cl := c.name(t.Class)
		if cl == "self" || cl == "static" {
			cl = c.class
		}
		return &ir.Expr{Kind: ir.Call, Name: cl + "." + c.name(t.Call), Args: c.args(t.Args), Line: line(t.Position)}
	case *ast.ExprClosure:
		f := c.function("closure", t.Params, t.Stmts, t.Position)
		return &ir.Expr{Kind: ir.Closure, Fn: f, Line: line(t.Position)}
	case *ast.ExprArrowFunction:
		p, _ := c.params(t.Params)
		return &ir.Expr{Kind: ir.Closure, Fn: &ir.Func{Name: "closure", Params: p, File: c.file.Path, Body: []*ir.Stmt{{Kind: ir.SReturn, E: c.expr(t.Expr), Line: line(t.Position)}}}, Line: line(t.Position)}
	case *ast.Argument:
		return c.expr(t.Expr)
	case *ast.Identifier:
		return &ir.Expr{Kind: ir.Const, Str: string(t.Value), Line: line(t.Position)}
	}
	return &ir.Expr{Kind: ir.Num}
}

func (c *conv) array(items []ast.Vertex, p *position.Position) *ir.Expr {
	e := &ir.Expr{Kind: ir.List, Line: line(p)}
	for i, it := range items {
		a, ok := it.(*ast.ExprArrayItem)
		if !ok || a.Val == nil {
			continue
		}
		k := strconv.Itoa(i)
		if s, ok := a.Key.(*ast.ScalarString); ok {
			k = unquote(s.Value)
			c.literal(k, a.Val)
		}
		x := c.expr(a.Val)
		e.Keys, e.Args = append(e.Keys, k), append(e.Args, x)
	}
	return e
}

func (c *conv) destruct(items []ast.Vertex, r ast.Vertex, p *position.Position) *ir.Expr {
	x := c.expr(r)
	u := &ir.Expr{Kind: ir.Union, Line: line(p)}
	for _, it := range items {
		if a, ok := it.(*ast.ExprArrayItem); ok && a.Val != nil {
			u.Args = append(u.Args, &ir.Expr{Kind: ir.Assign, Args: []*ir.Expr{c.expr(a.Val), {Kind: ir.Index, X: x, Args: []*ir.Expr{{Kind: ir.Const, Str: "*"}}, Line: line(p)}}, Line: line(p)})
		}
	}
	return u
}
