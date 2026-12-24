// Package ir описывает единое промежуточное представление, в которое
// переводится код Go и PHP. Анализ данных работает только с ним, поэтому
// правила OWASP для двух языков проверяются одним и тем же алгоритмом.
package ir

type Kind uint8

const (
	Const   Kind = iota // литерал, значение в Str
	Var                 // переменная, имя в Name
	Index               // X[Args[0]]
	Field               // X.Name
	Call                // вызов Name(Args), X — объект для метода
	Concat              // склейка строк
	Bin                 // условие или арифметика, операция в Op
	Ternary             // Args[0] ? Args[1] : Args[2]
	Union               // одно из значений
	List                // массив или структура, ключи в Keys
	Closure             // анонимная функция Fn
	Assign              // Args[0] = Args[1]; Op "+" — дописать
	Source              // недоверенные данные, описание в Str
	Num                 // приведение к числу: результат безопасен
)

type Expr struct {
	Kind Kind
	Name string // для Call — полное имя: "os.Open", "database/sql.DB.Query", "?.Query"
	Str  string
	Op   string
	Type string
	X    *Expr
	Args []*Expr
	Keys []string
	Fn   *Func
	Line int
}

type StmtKind uint8

const (
	SExpr StmtKind = iota
	SReturn
	SIf
	SLoop
	SSwitch
	STerm // break, continue, exit, panic: дальше код не выполняется
	SBlock
	SHTML // текст вне <?php ... ?>
)

type Case struct {
	Vals []*Expr // пусто для default
	Body []*Stmt
}

type Stmt struct {
	Kind  StmtKind
	E     *Expr
	Then  []*Stmt
	Else  []*Stmt
	Cases []Case
	Text  string
	Op2   string // "break" для PHP
	Line  int
}

type Param struct {
	Name string
	Src  string // не пусто, если параметр сам по себе недоверенный
}

type Func struct {
	Name   string // "pkg.Func" или "Type.Method"
	Params []Param
	Recv   string
	Body   []*Stmt
	File   string
	Line   int
}

// Literal — строковый литерал, присвоенный имени: нужен для поиска секретов.
type Literal struct {
	Name, Value string
	Line        int
}

type File struct {
	Path     string
	Lang     string
	Funcs    []*Func
	Top      []*Stmt // код верхнего уровня PHP и переменные пакета Go
	Literals []Literal
}
