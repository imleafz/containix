package contract

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

var forbiddenHandlerImports = []string{
	"database/sql",
	"modernc.org/sqlite",
	"github.com/jackc/pgx/v5",
	"github.com/imleafz/containix/internal/store",
	// 授权规则必须留在 service/Authorizer/authzengine；handler 不得复制角色/权限判断。
	"github.com/imleafz/containix/internal/authz",
	"github.com/imleafz/containix/internal/authzengine",
}

// sqlLiteralPattern 仅匹配大写 SQL 关键字上下文，避免误伤普通英文文案（例如
// "Select a team from the list."）；真实 SQL 字面量（SELECT ... FROM table、
// INSERT INTO table、UPDATE table SET、DELETE FROM table）仍被拒绝。
var sqlLiteralPattern = regexp.MustCompile(`(?s)\b(?:SELECT\s+.+?\s+FROM\s+[A-Za-z0-9_."]+|INSERT\s+INTO\s+[A-Za-z0-9_."]+|UPDATE\s+[A-Za-z0-9_."]+\s+SET\b|DELETE\s+FROM\s+[A-Za-z0-9_."]+)\b`)

// CheckHandlerBoundaries 静态检查 handler/页面渲染包（internal/api、internal/web、
// internal/server 的页面/片段与组合根 handler）不直接导入 database/sql、数据库驱动、
// internal/store 具体实现、internal/authz 或 internal/authzengine（禁止复制授权规则），
// 也不内联 SQL（API 契约 §7.3/§8.3、issue #60 扩展）。
// root 为仓库根目录；不存在的 handler 包目录自动跳过。返回可定位的问题列表。
func CheckHandlerBoundaries(root string) []string {
	var problems []string
	for _, dir := range []string{"internal/api", "internal/web", "internal/server"} {
		abs := filepath.Join(root, dir)
		if _, err := os.Stat(abs); os.IsNotExist(err) {
			continue
		}
		err := filepath.WalkDir(abs, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			rel, _ := filepath.Rel(root, path)
			fset := token.NewFileSet()
			file, parseErr := parser.ParseFile(fset, path, nil, parser.ImportsOnly|parser.ParseComments)
			if parseErr != nil {
				problems = append(problems, fmt.Sprintf("%s: parse error: %v", rel, parseErr))
				return nil
			}
			for _, imp := range file.Imports {
				importPath, unquoteErr := strconv.Unquote(imp.Path.Value)
				if unquoteErr != nil {
					continue
				}
				for _, forbidden := range forbiddenHandlerImports {
					if importPath == forbidden || strings.HasPrefix(importPath, forbidden+"/") {
						problems = append(problems, fmt.Sprintf("%s: handler must not import %s", rel, importPath))
					}
				}
			}
			return nil
		})
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: walk error: %v", dir, err))
		}
		// SQL 字面量检查（非测试文件）。
		_ = filepath.WalkDir(abs, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			fset := token.NewFileSet()
			file, parseErr := parser.ParseFile(fset, path, nil, 0)
			if parseErr != nil {
				return nil
			}
			ast.Inspect(file, func(n ast.Node) bool {
				lit, ok := n.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					return true
				}
				val, unquoteErr := strconv.Unquote(lit.Value)
				if unquoteErr == nil && sqlLiteralPattern.MatchString(val) {
					rel, _ := filepath.Rel(root, path)
					problems = append(problems, fmt.Sprintf("%s: handler must not contain SQL: %q", rel, val))
				}
				return true
			})
			return nil
		})
	}
	return problems
}
