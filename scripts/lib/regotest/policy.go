// Package regotest は、Policy の木（conftest/plan）の Rego のテストの形の検査、件数の数え方、opa test の結果の判定、
// shard への割り当てと報告の突き合わせを持ちます。tf-policy の canary と policy-rego が共用します。
package regotest

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

var (
	// ruleLine は、Conftest が規則として評価する名前の行頭です。deny_list のような名前も含みます。
	ruleLine = regexp.MustCompile(`^(default +)?(deny|warn|violation)`)
	// planID は、違反の ID（[PLAN-<区分>-<番号>]）です。
	planID = regexp.MustCompile(`\[PLAN-[A-Z0-9]*-[0-9]*\]`)
)

// File は、Policy の木の .rego の1つです。Rel は木の root からの `/` 区切りの相対パスです。
type File struct {
	Rel  string
	Src  string
	Test bool
}

// ReadPolicy は、dir の下の .rego をすべて読み、相対パスの辞書順で返します。
func ReadPolicy(dir string) ([]File, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, xerrors.Wrapf(ErrRead, "%s: %v", dir, err)
	}
	defer func() { _ = root.Close() }()
	var files []File
	err = fs.WalkDir(root.FS(), ".", func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".rego") {
			return nil
		}
		raw, err := root.ReadFile(p)
		if err != nil {
			return err
		}
		files = append(files, File{Rel: p, Src: string(raw), Test: strings.HasSuffix(e.Name(), "_test.rego")})

		return nil
	})
	if err != nil {
		return nil, xerrors.Wrapf(ErrRead, "%s: %v", dir, err)
	}
	slices.SortFunc(files, func(a, b File) int { return strings.Compare(a.Rel, b.Rel) })

	return files, nil
}

// CheckRego は、Policy の木が ADR-0402 決定8・9 の形を持つかを見て、違反の文を返します。規則は deny contains の形
// だけを認め（warn は失敗にならず、下の検査も届かない）、deny を持つ Policy は違反する入力と違反しない入力の両方の
// テストを持ち、deny は違反の ID を持ち、各 ID はテストのどれかが名指します。
func CheckRego(files []File) []string {
	byRel := map[string]File{}
	var testSrc strings.Builder
	for _, f := range files {
		byRel[f.Rel] = f
		if f.Test {
			testSrc.WriteString(f.Src)
		}
	}
	var problems, otherForm, noTest, noID []string
	ids := map[string]bool{}
	for _, f := range files {
		if f.Test {
			continue
		}
		hasDeny := false
		lines := strings.Split(f.Src, "\n")
		for i, line := range lines {
			switch {
			case strings.HasPrefix(line, "deny contains "):
				hasDeny = true
				if !blockHasID(lines, i) {
					noID = append(noID, fmt.Sprintf("%s:%d", f.Rel, i+1))
				}
			case ruleLine.MatchString(line):
				otherForm = append(otherForm, f.Rel)
			}
		}
		for _, id := range planID.FindAllString(f.Src, -1) {
			ids[id] = true
		}
		if hasDeny {
			t, ok := byRel[strings.TrimSuffix(f.Rel, ".rego")+"_test.rego"]
			if !ok || !hasLinePrefix(t.Src, "test_violation_") || !hasLinePrefix(t.Src, "test_pass_") {
				noTest = append(noTest, f.Rel)
			}
		}
	}
	var untested []string
	for id := range ids {
		if !strings.Contains(testSrc.String(), `"`+id) {
			untested = append(untested, id)
		}
	}
	slices.Sort(untested)
	if len(otherForm) > 0 {
		problems = append(problems, "deny contains 以外の形で書かれた規則があります（warn は失敗にならず、下の検査も届かない）: "+strings.Join(slices.Compact(otherForm), " "))
	}
	if len(noTest) > 0 {
		problems = append(problems, "違反する入力と違反しない入力の両方のテストを持たない Policy（ADR-0402 決定8・9）: "+strings.Join(noTest, " "))
	}
	if len(noID) > 0 {
		problems = append(problems, "違反の ID（[PLAN-<区分>-<番号>]）を持たない deny 規則があります（ID ごとのテストの要求が届かない）: "+strings.Join(noID, " "))
	}
	if len(untested) > 0 {
		problems = append(problems, "テストが一度も名指ししない違反の ID（ADR-0402 決定8・9）: "+strings.Join(untested, " "))
	}

	return problems
}

// blockHasID は、lines[start] で始まる deny contains の規則が、違反の ID を持つかを返します。規則は行頭の `}` で
// 閉じるか、`{` で終わらない1行で閉じます。
func blockHasID(lines []string, start int) bool {
	if !strings.HasSuffix(strings.TrimRight(lines[start], " \t"), "{") {
		return planID.MatchString(lines[start])
	}
	for _, line := range lines[start:] {
		if planID.MatchString(line) {
			return true
		}
		if strings.HasPrefix(line, "}") {
			return false
		}
	}

	return false
}

func hasLinePrefix(src, prefix string) bool {
	for line := range strings.SplitSeq(src, "\n") {
		if strings.HasPrefix(line, prefix) {
			return true
		}
	}

	return false
}

// DeclName は、Policy の木の直下に置く宣言です。opa test は木の下の .json・.yaml・.yml をすべて data に読むが、
// 適用の conftest test が読むのは make が --data で渡す宣言だけです。
const DeclName = "decl.json"

// StrayData は、dir の下の、opa test が data に読むファイルのうち、木の直下の decl.json でないものを返します。
// それがあると、Rego のテストは適用が見ない data で通ります。
func StrayData(dir string) ([]string, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, xerrors.Wrapf(ErrRead, "%s: %v", dir, err)
	}
	defer func() { _ = root.Close() }()
	var stray []string
	err = fs.WalkDir(root.FS(), ".", func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() || p == DeclName {
			return err
		}
		switch path.Ext(e.Name()) {
		case ".json", ".yaml", ".yml":
			stray = append(stray, p)
		}

		return nil
	})
	if err != nil {
		return nil, xerrors.Wrapf(ErrRead, "%s: %v", dir, err)
	}
	slices.Sort(stray)

	return stray, nil
}

// CheckTree は、dir の Policy の木を読み、形の違反（CheckRego と、適用が読まない data のファイル）を返します。Policy
// が1つも無ければ ErrNoInput です。
func CheckTree(dir string) ([]File, []string, error) {
	files, err := ReadPolicy(dir)
	if err != nil {
		return nil, nil, err
	}
	if !slices.ContainsFunc(files, func(f File) bool { return !f.Test }) {
		return nil, nil, xerrors.Wrapf(ErrNoInput, "Rego のテストが0件です（Policy も無い: %s）", dir)
	}
	problems := CheckRego(files)
	stray, err := StrayData(dir)
	if err != nil {
		return nil, nil, err
	}
	if len(stray) > 0 {
		problems = append(problems, "opa test は data に読むが、適用の conftest test は読まないファイル（宣言は木の直下の "+DeclName+" に置く）: "+strings.Join(stray, " "))
	}

	return files, problems, nil
}
