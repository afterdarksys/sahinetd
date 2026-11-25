package serve

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Batch P recheck 2, finding 2, the structural half (the behavioural half,
// TestPrivilegeNeverDumpableWhileSwitched, samples a race): the dumpable
// flag is set only by redumpable, redumpable is called only in killAs, and
// there only after the euid switch back (euidStuck marks the failed way
// back), all under killMu. Any other call could set the flag while a kill
// thread is switched. Every non-test Go file of the package is read,
// whatever its build tags.
func TestDumpableOnlyAfterRestore(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var calls []string
	setters := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			var restore, lock token.Pos
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch v := n.(type) {
				case *ast.SelectorExpr:
					if v.Sel.Name == "PR_SET_DUMPABLE" {
						if fn.Name.Name != "redumpable" {
							t.Errorf("%s: PR_SET_DUMPABLE in %s", fset.Position(v.Pos()), fn.Name.Name)
						}
						setters++
					}
				case *ast.CallExpr:
					id, ok := v.Fun.(*ast.Ident)
					if sel, isSel := v.Fun.(*ast.SelectorExpr); isSel && sel.Sel.Name == "Lock" {
						if x, ok := sel.X.(*ast.Ident); ok && x.Name == "killMu" {
							lock = v.Pos()
						}
					}
					if !ok {
						return true
					}
					switch id.Name {
					case "euidStuck":
						restore = v.Pos()
					case "redumpable":
						where := fset.Position(v.Pos()).String()
						calls = append(calls, fn.Name.Name+" "+where)
						if fn.Name.Name != "killAs" || !lock.IsValid() || !restore.IsValid() || v.Pos() < restore {
							t.Errorf("%s: redumpable in %s, not after killMu and the euid restore in killAs", where, fn.Name.Name)
						}
					}
				}
				return true
			})
		}
	}
	if len(calls) != 1 || setters != 1 {
		t.Errorf("redumpable calls %v, PR_SET_DUMPABLE uses %d: want one each", calls, setters)
	}
}
