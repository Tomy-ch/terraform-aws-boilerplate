package main

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/testenv"
)

const policyOK = "package infra_code\n\ndeny contains msg if {\n\tmsg := \"IC010 [未分類の型] x\"\n}\n"

const policyTestOK = "package infra_code\n\ntest_IC010_deny_unknown if { true }\n\ntest_IC010_allow_known if { true }\n"

const reportOK = `[{"package":"data.infra_code","name":"test_IC010_deny_unknown","duration":1},{"package":"data.infra_code","name":"test_IC010_allow_known","duration":1}]`

func Test_runRegoTests(t *testing.T) {
	t.Parallel()

	setup := func(t *testing.T, policy, test, report string) (string, string) {
		t.Helper()
		repo := t.TempDir()
		writeFile(t, filepath.Join(repo, "conftest/hcl/a.rego"), policy)
		writeFile(t, filepath.Join(repo, "conftest/hcl/a_test.rego"), test)
		p := filepath.Join(t.TempDir(), "verify.json")
		writeFile(t, p, report)
		return repo, p
	}

	t.Run("複数の置き場所の ID とテストを合わせて見る", func(t *testing.T) {
		t.Parallel()
		repo, p := setup(t, policyOK, "package infra_code\n", reportOK)
		writeFile(t, filepath.Join(repo, "conftest/other/a_test.rego"), policyTestOK)
		var out bytes.Buffer
		require.NoError(t, runRegoTests([]string{"-policy", "conftest/hcl,conftest/other", "-report", p, "-namespaces", "infra_code"}, repo, &out))
		assert.Contains(t, out.String(), "ID 1 件")
	})

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()
		repo, p := setup(t, policyOK, policyTestOK, reportOK)
		var out bytes.Buffer
		require.NoError(t, runRegoTests([]string{"-policy", "conftest/hcl", "-report", p, "-namespaces", "infra_code"}, repo, &out))
		assert.Contains(t, out.String(), "ID 1 件")
	})

	t.Run("IC 以外の区分の ID も、違反と非違反のテストの対を要求する", func(t *testing.T) {
		t.Parallel()
		policy := "package resource_order\n\ndeny contains msg if {\n\tmsg := \"RO001 [宣言の形] x\"\n}\n"
		test := "package resource_order\n\ntest_RO001_allow_ok if { true }\n"
		repo, p := setup(t, policy, test, `[{"package":"data.resource_order","name":"test_RO001_allow_ok"}]`)
		var out bytes.Buffer
		err := runRegoTests([]string{"-policy", "conftest/hcl", "-report", p, "-namespaces", "resource_order"}, repo, &out)
		require.ErrorIs(t, err, errViolations)
		assert.Contains(t, out.String(), "ID RO001 に test_RO001_deny_* のテストがありません")
	})

	t.Run("落ちたテストがあれば、名前と理由を写してから違反を出す", func(t *testing.T) {
		t.Parallel()
		report := `[{"package":"data.infra_code","name":"test_IC010_deny_unknown","fail":true},` +
			`{"package":"data.infra_code","name":"test_IC010_allow_known","error":{"code":"eval_cancel_error","message":"caller cancelled query execution"}}]`
		repo, p := setup(t, policyOK, policyTestOK, report)
		var out bytes.Buffer
		err := runRegoTests([]string{"-policy", "conftest/hcl", "-report", p, "-namespaces", "infra_code"}, repo, &out)
		require.ErrorIs(t, err, errViolations)
		assert.Contains(t, out.String(), "落ちた Rego のテスト（"+p+"）:\n"+
			"  data.infra_code.test_IC010_allow_known: ERROR: eval_cancel_error: caller cancelled query execution\n"+
			"  data.infra_code.test_IC010_deny_unknown: FAIL\n❌ infra-code-gate rego-tests")
		assert.Contains(t, out.String(), "テスト data.infra_code.test_IC010_allow_known が ERROR です")
	})

	t.Run("結果のファイルが無ければエラー", func(t *testing.T) {
		t.Parallel()
		repo, p := setup(t, policyOK, policyTestOK, reportOK)
		require.NoError(t, os.Remove(p))
		err := runRegoTests([]string{"-policy", "conftest/hcl", "-report", p, "-namespaces", "infra_code"}, repo, &bytes.Buffer{})
		require.ErrorIs(t, err, os.ErrNotExist)
	})

	t.Run("通れば落ちたテストの見出しを写さない", func(t *testing.T) {
		t.Parallel()
		repo, p := setup(t, policyOK, policyTestOK, reportOK)
		var out bytes.Buffer
		require.NoError(t, runRegoTests([]string{"-policy", "conftest/hcl", "-report", p, "-namespaces", "infra_code"}, repo, &out))
		assert.NotContains(t, out.String(), "落ちた Rego のテスト")
	})

	t.Run("テストの中の parse_config も違反", func(t *testing.T) {
		t.Parallel()
		repo, p := setup(t, policyOK, policyTestOK+"\nx := parse_config(\"hcl2\", \"\")\n", reportOK)
		var out bytes.Buffer
		err := runRegoTests([]string{"-policy", "conftest/hcl", "-report", p, "-namespaces", "infra_code"}, repo, &out)
		require.ErrorIs(t, err, errViolations)
		assert.Contains(t, out.String(), "conftest/hcl/a_test.rego\n    :7  parse_config で HCL を読んでいます")
	})

	t.Run("-allow-parse-config は無くなった", func(t *testing.T) {
		t.Parallel()
		repo, p := setup(t, policyOK, policyTestOK, reportOK)
		err := runRegoTests([]string{"-policy", "conftest/hcl", "-report", p, "-namespaces", "infra_code", "-allow-parse-config", "conftest/hcl"}, repo, &bytes.Buffer{})
		require.ErrorContains(t, err, "flag provided but not defined: -allow-parse-config")
	})

	t.Run("ID もテストも無い置き場所は違反", func(t *testing.T) {
		t.Parallel()
		repo, p := setup(t, policyOK, policyTestOK, reportOK)
		writeFile(t, filepath.Join(repo, "conftest/empty/a.rego"), "package lib\n\nx := 1\n")
		var out bytes.Buffer
		err := runRegoTests([]string{"-policy", "conftest/hcl,conftest/empty", "-report", p, "-namespaces", "infra_code"}, repo, &out)
		require.ErrorIs(t, err, errViolations)
		assert.Contains(t, out.String(), "Rego の置き場所に ID を持つ deny もテストも1件もありません")
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			policy, test, report string
			noReport, stray      bool
			args                 []string
			notMsg               string
			want                 error
			msg                  string
		}{
			"報告の指定が無ければ使い方のエラー":        {policy: policyOK, test: policyTestOK, noReport: true, want: errUsage},
			"-policy が無ければ使い方のエラー":     {policy: policyOK, test: policyTestOK, report: reportOK, args: []string{"-namespaces", "infra_code"}, want: errUsage},
			"-policy が空でも使い方のエラー":      {policy: policyOK, test: policyTestOK, report: reportOK, args: []string{"-policy", "", "-namespaces", "infra_code"}, want: errUsage},
			"-namespaces が無ければ使い方のエラー": {policy: policyOK, test: policyTestOK, report: reportOK, args: []string{"-policy", "conftest/hcl"}, want: errUsage},
			"Rego の置き場所が無ければエラー":       {policy: "", test: "", report: reportOK, want: os.ErrNotExist},
			"違反のテストの対が欠ければ違反": {
				policy: policyOK, test: "package infra_code\n\ntest_IC010_allow_known if { true }\n",
				report: `[{"package":"data.infra_code","name":"test_IC010_allow_known"}]`,
				want:   errViolations, msg: "ID IC010 に test_IC010_deny_* のテストがありません",
			},
			"外界に依存する組み込み関数を使えば違反": {
				policy: policyOK + "\nx := http.send({})\n", test: policyTestOK, report: reportOK,
				want: errViolations, msg: "判定を外界に依存させる組み込み関数 http.send",
			},
			"ID を持たない規則があれば違反": {
				policy: policyOK + "\nwarn contains \"no id\" if { true }\n", test: policyTestOK, report: reportOK,
				want: errViolations, msg: "規則 2 個に対し、メッセージの先頭の ID が 1 個です",
			},
			"検出が評価しない名前空間の規則は違反": {
				policy: strings.Replace(policyOK, "package infra_code", "package infra_code_typo", 1),
				test:   strings.Replace(policyTestOK, "package infra_code", "package infra_code_typo", 1),
				report: strings.ReplaceAll(reportOK, `"data.infra_code"`, `"data.infra_code_typo"`),
				want:   errViolations, msg: "package infra_code_typo の規則は、検出が評価する名前空間（infra_code）にありません",
			},
			"ID を持つ deny が無ければ0件のエラー": {
				policy: "package infra_code\n", test: policyTestOK, report: reportOK, want: errNoInput,
			},
			"結果が0件なら0件のエラー": {
				policy: policyOK, test: policyTestOK, report: "[]", want: errNoInput,
			},
			"結果が空（道具が何も書かずに終わった）ならエラー": {
				policy: policyOK, test: policyTestOK, report: "", want: errReport,
			},
			"結果が JSON でなければエラー": {
				policy: policyOK, test: policyTestOK, report: "1 error occurred during loading: rego_parse_error\n", want: errReport,
			},
			"宣言のほかの data のファイルがあれば違反": {
				policy: policyOK, test: policyTestOK, report: reportOK, stray: true,
				want: errViolations, msg: "conftest/hcl/extra.json", notMsg: "落ちた Rego のテスト",
			},
			"fail が真偽値でない結果はエラー": {
				policy: policyOK, test: policyTestOK,
				report: `[{"package":"data.infra_code","name":"test_IC010_deny_unknown","fail":null},{"package":"data.infra_code","name":"test_IC010_allow_known"}]`,
				want:   errReport,
			},
			"skip したテストがあれば違反": {
				policy: policyOK, test: policyTestOK,
				report: `[{"package":"data.infra_code","name":"test_IC010_deny_unknown"},{"package":"data.infra_code","name":"test_IC010_allow_known","skip":true}]`,
				want:   errViolations, msg: "テスト data.infra_code.test_IC010_allow_known が SKIP です",
			},
			"走っていないテストがあれば違反": {
				policy: policyOK, test: policyTestOK + "\ntest_extra if { true }\n", report: reportOK,
				want: errViolations, msg: "テスト data.infra_code.test_extra が走っていません",
			},
		}
		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				repo, p := setup(t, tt.policy, tt.test, tt.report)
				if tt.policy == "" {
					testenv.RemoveUnder(t, repo, "conftest")
				}
				if tt.stray {
					writeFile(t, filepath.Join(repo, "conftest/hcl/extra.json"), "{}\n")
				}
				args := []string{"-policy", "conftest/hcl", "-report", p, "-namespaces", "infra_code"}
				if tt.noReport {
					args = []string{"-policy", "conftest/hcl", "-namespaces", "infra_code"}
				}
				if tt.args != nil {
					args = append([]string{"-report", p}, tt.args...)
				}
				var out bytes.Buffer
				err := runRegoTests(args, repo, &out)
				require.ErrorIs(t, err, tt.want)
				if tt.msg != "" {
					assert.Contains(t, out.String(), tt.msg)
				}
				if tt.notMsg != "" {
					assert.NotContains(t, out.String(), tt.notMsg)
				}
			})
		}
	})
}

func Test_scanRego(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.rego"), policyOK+"deny contains \"IC011 [許可リストに無い] y\" if { false }\n")
	writeFile(t, filepath.Join(dir, "lib/b.rego"), "package lib\n\nx := http.send({})\n")
	writeFile(t, filepath.Join(dir, "a_test.rego"), policyTestOK+"# \"IC099 x\" はテストの中では ID として数えない\n")
	writeFile(t, filepath.Join(dir, "nopkg_test.rego"), "test_x if { true }\n")
	writeFile(t, filepath.Join(dir, "README.md"), "\"IC077 x\"")
	writeFile(t, filepath.Join(dir, "noid.rego"), "package infra_code\n\ndeny contains msg if {\n\tmsg := \"no id\"\n}\n")
	writeFile(t, filepath.Join(dir, "forms.rego"), "package infra_code_input\n\ndeny[msg] if { msg := \"x\" }\n\nviolation contains \"y\" if { true }\n\nwarn contains \"IC012 z\" if { true }\n\ndeny_extra contains \"w\" if { true }\n\ndenies(x) := x\n")
	writeFile(t, filepath.Join(dir, "other.rego"), "package elsewhere\n\ndeny contains \"IC013 a\" if { true }\n")
	writeFile(t, filepath.Join(dir, "net.rego"), "package lib\n\nx := net.cidr_contains(\"10.0.0.0/8\", \"10.0.0.1\")\n")
	writeFile(t, filepath.Join(dir, "runtime.rego"), "package lib\n\nx := opa.runtime()\n")
	writeFile(t, filepath.Join(dir, "extra_ids.rego"), "package infra_code\n\ndeny contains msg if {\n\tmsg := concat(\"\", [\"IC014 a\", \"IC015 b\"])\n}\n")

	suite, err := scanRego(dir, []string{"infra_code", "infra_code_input"})
	require.NoError(t, err)
	assert.Equal(t, []string{"IC010", "IC011", "IC012", "IC013", "IC014", "IC015"}, sortedKeys(suite.ids))
	assert.Equal(t, []string{"data.infra_code.test_IC010_allow_known", "data.infra_code.test_IC010_deny_unknown"}, sortedKeys(suite.tests))
	var msgs []string
	for _, f := range suite.findings {
		msgs = append(msgs, f.Message)
	}
	assert.ElementsMatch(t, []string{
		"判定を外界に依存させる組み込み関数 http.send を使っています",
		"判定を外界に依存させる組み込み関数 net.cidr_contains を使っています",
		"判定を外界に依存させる組み込み関数 opa.runtime を使っています",
		"規則 1 個に対し、メッセージの先頭の ID が 2 個です。各規則のメッセージを ID で始める",
		"package 宣言がありません",
		"規則 1 個に対し、メッセージの先頭の ID が 0 個です。各規則のメッセージを ID で始める",
		"規則 4 個に対し、メッセージの先頭の ID が 1 個です。各規則のメッセージを ID で始める",
		"package elsewhere の規則は、検出が評価する名前空間（infra_code, infra_code_input）にありません",
	}, msgs)

	_, err = scanRego(filepath.Join(dir, "none"), nil)
	require.ErrorIs(t, err, os.ErrNotExist)

	t.Run("読めないディレクトリと読めない Rego はエラー", func(t *testing.T) {
		t.Parallel()
		testenv.RequireNonRoot(t, "特権実行では権限の無いファイルも読めるため検証できない")
		for _, target := range []string{"sub", "sub/a.rego"} {
			d := t.TempDir()
			writeFile(t, filepath.Join(d, "sub/a.rego"), "package a\n")
			require.NoError(t, os.Chmod(filepath.Join(d, target), 0o000))
			t.Cleanup(func() { _ = os.Chmod(filepath.Join(d, target), 0o750) })
			_, err := scanRego(d, []string{"a"})
			require.ErrorIs(t, err, fs.ErrPermission, target)
		}
	})

	t.Run("テストの中の外界に依存する組み込み関数も違反", func(t *testing.T) {
		t.Parallel()
		d := t.TempDir()
		writeFile(t, filepath.Join(d, "a_test.rego"), "package infra_code\n\ntest_x if { http.send({}) }\n")
		suite, err := scanRego(d, []string{"infra_code"})
		require.NoError(t, err)
		require.Len(t, suite.findings, 1)
		assert.Equal(t, "判定を外界に依存させる組み込み関数 http.send を使っています", suite.findings[0].Message)
	})

}

func Test_checkPairs(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		ids   map[string]string
		tests []string
		want  []string
	}{
		"両方揃えば違反なし": {
			ids:   map[string]string{"IC010": "a.rego"},
			tests: []string{"data.p.test_IC010_deny_x", "data.p.test_IC010_allow_y", "data.p.test_helper"},
		},
		"違反のテストが欠ける": {
			ids:   map[string]string{"IC010": "a.rego"},
			tests: []string{"data.p.test_IC010_allow_y"},
			want:  []string{"ID IC010 に test_IC010_deny_* のテストがありません"},
		},
		"非違反のテストが欠ける": {
			ids:   map[string]string{"IC010": "a.rego"},
			tests: []string{"data.p.test_IC010_deny_y"},
			want:  []string{"ID IC010 に test_IC010_allow_* のテストがありません"},
		},
		"存在しない ID を名乗るテスト": {
			ids:   map[string]string{"IC010": "a.rego"},
			tests: []string{"data.p.test_IC010_deny_x", "data.p.test_IC010_allow_y", "data.p.test_IC099_deny_z"},
			want:  []string{"テスト test_IC099_deny_z の ID IC099 を出す deny がありません"},
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			suite := &regoSuite{ids: tt.ids, tests: map[string]string{}}
			for _, n := range tt.tests {
				suite.tests[n] = "a_test.rego"
			}
			got := checkPairs(suite)
			require.Len(t, got, len(tt.want), "%v", got)
			for i, w := range tt.want {
				assert.Contains(t, got[i].Message, w)
			}
		})
	}
}

func Test_testEntry_status(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		entry        testEntry
		want, reason string
	}{
		"何も立っていなければ PASS":            {entry: testEntry{}, want: "PASS"},
		"error が null なら PASS":       {entry: testEntry{Error: []byte("null")}, want: "PASS"},
		"fail は FAIL":                {entry: testEntry{Fail: true}, want: "FAIL"},
		"skip は SKIP":                {entry: testEntry{Skip: true}, want: "SKIP"},
		"fail と skip の両方なら FAIL":     {entry: testEntry{Fail: true, Skip: true}, want: "FAIL"},
		"error は fail と skip より先に見る": {entry: testEntry{Fail: true, Skip: true, Error: []byte(`{"code":"eval_cancel_error","message":"timed out"}`)}, want: "ERROR", reason: "eval_cancel_error: timed out"},
		"code の無い error は字面を理由にする":   {entry: testEntry{Error: []byte(`{"message":"x"}`)}, want: "ERROR", reason: `{"message":"x"}`},
		"オブジェクトでない error も ERROR":    {entry: testEntry{Error: []byte(`"broken"`)}, want: "ERROR", reason: `"broken"`},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, reason := tt.entry.status()
			assert.Equal(t, tt.want, got)
			assert.Equal(t, tt.reason, reason)
		})
	}
}

func Test_readReport(t *testing.T) {
	t.Parallel()

	read := func(t *testing.T, body string) (map[string]string, []string, error) {
		t.Helper()
		p := filepath.Join(t.TempDir(), "verify.json")
		writeFile(t, p, body)
		return readReport(p)
	}

	t.Run("テストごとの結果と、落ちたテストの理由を読む", func(t *testing.T) {
		t.Parallel()
		got, failed, err := read(t, `[
			{"location":{"file":"a_test.rego","row":3,"col":1},"package":"data.p","name":"test_a","duration":10},
			{"package":"data.p","name":"test_b","fail":true},
			{"package":"data.p","name":"test_c","error":{"code":"eval_cancel_error","message":"timed out"}},
			{"package":"data.p","name":"test_d","error":"broken"},
			{"package":"data.p.sub","name":"todo_test_e","skip":true},
			{"package":"data.p","name":"test_f","error":null}
		]`)
		require.NoError(t, err)
		assert.Equal(t, map[string]string{
			"data.p.test_a": "PASS", "data.p.test_b": "FAIL", "data.p.test_c": "ERROR", "data.p.test_d": "ERROR",
			"data.p.sub.todo_test_e": "SKIP", "data.p.test_f": "PASS",
		}, got)
		assert.Equal(t, []string{
			"data.p.sub.todo_test_e: SKIP",
			"data.p.test_b: FAIL",
			"data.p.test_c: ERROR: eval_cancel_error: timed out",
			`data.p.test_d: ERROR: "broken"`,
		}, failed)
	})

	t.Run("同じ名前の結果は、ERROR・FAIL・SKIP・PASS の順に重いものを残し、理由はその要素のものにする", func(t *testing.T) {
		t.Parallel()

		el := map[string]string{
			"PASS": `{"package":"data.p","name":"test_a"}`, "SKIP": `{"package":"data.p","name":"test_a","skip":true}`,
			"FAIL":  `{"package":"data.p","name":"test_a","fail":true}`,
			"ERROR": `{"package":"data.p","name":"test_a","error":{"code":"c1","message":"m1"}}`,
			"ERR2":  `{"package":"data.p","name":"test_a","error":{"code":"c2","message":"m2"}}`,
		}
		tests := map[string]struct {
			order []string
			want  string
			line  string
		}{
			"FAIL の後の PASS":      {order: []string{"FAIL", "PASS"}, want: "FAIL", line: "data.p.test_a: FAIL"},
			"PASS の後の FAIL":      {order: []string{"PASS", "FAIL"}, want: "FAIL", line: "data.p.test_a: FAIL"},
			"PASS の後の SKIP":      {order: []string{"PASS", "SKIP"}, want: "SKIP", line: "data.p.test_a: SKIP"},
			"SKIP の後の PASS":      {order: []string{"SKIP", "PASS"}, want: "SKIP", line: "data.p.test_a: SKIP"},
			"ERROR の後の PASS":     {order: []string{"ERROR", "PASS"}, want: "ERROR", line: "data.p.test_a: ERROR: c1: m1"},
			"PASS の後の ERROR":     {order: []string{"PASS", "ERROR"}, want: "ERROR", line: "data.p.test_a: ERROR: c1: m1"},
			"ERROR の後の FAIL":     {order: []string{"ERROR", "FAIL"}, want: "ERROR", line: "data.p.test_a: ERROR: c1: m1"},
			"FAIL の後の ERROR":     {order: []string{"FAIL", "ERROR"}, want: "ERROR", line: "data.p.test_a: ERROR: c1: m1"},
			"ERROR の後の SKIP":     {order: []string{"ERROR", "SKIP"}, want: "ERROR", line: "data.p.test_a: ERROR: c1: m1"},
			"SKIP の後の FAIL":      {order: []string{"SKIP", "FAIL"}, want: "FAIL", line: "data.p.test_a: FAIL"},
			"FAIL の後の SKIP":      {order: []string{"FAIL", "SKIP"}, want: "FAIL", line: "data.p.test_a: FAIL"},
			"ERROR が2つなら先の理由を残す": {order: []string{"ERROR", "ERR2"}, want: "ERROR", line: "data.p.test_a: ERROR: c1: m1"},
		}
		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				got, failed, err := read(t, "["+el[tt.order[0]]+","+el[tt.order[1]]+"]")
				require.NoError(t, err)
				assert.Equal(t, map[string]string{"data.p.test_a": tt.want}, got)
				assert.Equal(t, []string{tt.line}, failed)
			})
		}
	})

	t.Run("先頭と末尾に空白や改行のある配列も読む", func(t *testing.T) {
		t.Parallel()
		got, _, err := read(t, "\n  [{\"package\":\"data.p\",\"name\":\"test_a\",\"fail\":false,\"skip\":false}]\n")
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"data.p.test_a": "PASS"}, got)
	})

	t.Run("0件の配列は、0件の結果として返す", func(t *testing.T) {
		t.Parallel()
		got, failed, err := read(t, "[]\n")
		require.NoError(t, err)
		assert.Empty(t, got)
		assert.Empty(t, failed)
	})

	t.Run("読めない結果はエラー", func(t *testing.T) {
		t.Parallel()

		tests := map[string]string{
			"空":                    "",
			"空白だけ":                 " \n",
			"null":                 "null",
			"オブジェクト":               `{"package":"data.p","name":"test_a"}`,
			"JSON でない":             "FAIL: 1/2\n",
			"閉じていない配列":             `[{"package":"data.p","name":"test_a"}`,
			"配列の後ろに続きがある":          `[{"package":"data.p","name":"test_a"}] x`,
			"null の要素":             `[null]`,
			"空の要素":                 `[{}]`,
			"name の無い要素":           `[{"package":"data.p"}]`,
			"package の無い要素":        `[{"name":"test_a"}]`,
			"data. で始まらない package": `[{"package":"p","name":"test_a"}]`,
			"型の違う fail":            `[{"package":"data.p","name":"test_a","fail":"no"}]`,
			"null の fail":          `[{"package":"data.p","name":"test_a","fail":null}]`,
			"null の skip":          `[{"package":"data.p","name":"test_a","skip":null}]`,
			"数の skip":              `[{"package":"data.p","name":"test_a","skip":1}]`,
			"読めない fail の後に同じ鍵の false":   `[{"package":"data.p","name":"test_a","fail":"no","fail":false}]`,
			"null の skip の後に同じ鍵の false": `[{"package":"data.p","name":"test_a","skip":null,"skip":false}]`,
		}
		for name, body := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				_, _, err := read(t, body)
				require.ErrorIs(t, err, errReport)
			})
		}
	})

	t.Run("ファイルが無ければエラー", func(t *testing.T) {
		t.Parallel()
		_, _, err := readReport(filepath.Join(t.TempDir(), "none"))
		require.ErrorIs(t, err, os.ErrNotExist)
	})

	t.Run("読めないファイルはエラー", func(t *testing.T) {
		t.Parallel()
		testenv.RequireNonRoot(t, "特権実行では権限の無いファイルも読めるため検証できない")
		p := filepath.Join(t.TempDir(), "verify.json")
		writeFile(t, p, "[]")
		require.NoError(t, os.Chmod(p, 0o000))
		_, _, err := readReport(p)
		require.ErrorIs(t, err, fs.ErrPermission)
	})
}

func Test_strictBool_UnmarshalJSON(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		raw  string
		want strictBool
		bad  bool
	}{
		"true":       {raw: "true", want: true},
		"false":      {raw: "false", want: false},
		"null は読めない": {raw: "null", bad: true},
		"文字列は読めない":   {raw: `"true"`, bad: true},
		"数は読めない":     {raw: "1", bad: true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := strictBool(true)
			err := got.UnmarshalJSON([]byte(tt.raw))
			if tt.bad {
				require.ErrorIs(t, err, errReport)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func Test_printFailed(t *testing.T) {
	t.Parallel()

	t.Run("落ちたテストを見出しつきで写す", func(t *testing.T) {
		t.Parallel()
		var out bytes.Buffer
		printFailed(&out, "verify.json", []string{"data.p.test_a: FAIL", "data.p.test_b: SKIP"})
		assert.Equal(t, "落ちた Rego のテスト（verify.json）:\n  data.p.test_a: FAIL\n  data.p.test_b: SKIP\n", out.String())
	})

	t.Run("落ちたテストが無ければ何も写さない", func(t *testing.T) {
		t.Parallel()
		var out bytes.Buffer
		printFailed(&out, "verify.json", nil)
		assert.Empty(t, out.String())
	})
}

func Test_checkRan(t *testing.T) {
	t.Parallel()

	suite := &regoSuite{tests: map[string]string{"data.p.test_a": "a_test.rego", "data.p.test_b": "a_test.rego", "data.p.test_c": "a_test.rego"}}
	got := checkRan(suite, map[string]string{"data.p.test_a": "PASS", "data.p.test_b": "FAIL", "data.q.test_d": "ERROR", "data.q.test_e": "PASS", "data.q.todo_test_f": "SKIP"})
	skipped := checkRan(suite, map[string]string{"data.p.test_a": "SKIP", "data.p.test_b": "ERROR", "data.p.test_c": "PASS", "data.q.test_g": "FAIL"})
	require.Len(t, skipped, 3)
	assert.Equal(t, "テスト data.p.test_a が SKIP です", skipped[0].Message)
	assert.Equal(t, "テスト data.p.test_b が ERROR です", skipped[1].Message)
	assert.Equal(t, "テスト data.q.test_g が FAIL です", skipped[2].Message)
	assert.Equal(t, "data.q.test_g", skipped[2].File)
	require.Len(t, got, 4)
	assert.Equal(t, "テスト data.p.test_b が FAIL です", got[0].Message)
	assert.Equal(t, "テスト data.p.test_c が走っていません", got[1].Message)
	assert.Equal(t, "テスト data.q.test_d が ERROR です", got[2].Message)
	assert.Equal(t, "テスト data.q.todo_test_f が SKIP です", got[3].Message)
}

func Test_checkStrayData(t *testing.T) {
	t.Parallel()

	t.Run("宣言のほかの data のファイルは違反。宣言と txtar と Rego は違反にしない", func(t *testing.T) {
		t.Parallel()
		repo := t.TempDir()
		for _, f := range []string{"conftest/a/decl.json", "conftest/a/a.rego", "conftest/a/fixtures/x.txtar", "conftest/a/README.md",
			"conftest/a/extra.json", "conftest/a/sub/v.YAML", "conftest/b/w.yml", "conftest/b/sub/decl.json", "conftest/b/u.JSON"} {
			writeFile(t, filepath.Join(repo, f), "{}\n")
		}
		got, err := checkStrayData(repo, []string{"conftest/a", "conftest/b"})
		require.NoError(t, err)
		var files []string
		for _, f := range got {
			files = append(files, f.File)
			assert.Contains(t, f.Message, "Rego のテストが data に読むファイルです")
		}
		assert.Equal(t, []string{"conftest/a/extra.json", "conftest/a/sub/v.YAML", "conftest/b/u.JSON", "conftest/b/w.yml"}, files)
	})

	t.Run("置き場所が無ければエラー", func(t *testing.T) {
		t.Parallel()
		_, err := checkStrayData(t.TempDir(), []string{"conftest/none"})
		require.ErrorIs(t, err, os.ErrNotExist)
	})

	t.Run("読めないディレクトリはエラー", func(t *testing.T) {
		t.Parallel()
		testenv.RequireNonRoot(t, "特権実行では権限の無いディレクトリも読めるため検証できない")
		repo := t.TempDir()
		writeFile(t, filepath.Join(repo, "conftest/a/sub/x.json"), "{}\n")
		require.NoError(t, os.Chmod(filepath.Join(repo, "conftest/a/sub"), 0o000))
		t.Cleanup(func() { _ = os.Chmod(filepath.Join(repo, "conftest/a/sub"), 0o750) })
		_, err := checkStrayData(repo, []string{"conftest/a"})
		require.ErrorIs(t, err, fs.ErrPermission)
	})
}

func Test_checkParseConfig(t *testing.T) {
	t.Parallel()

	repo := t.TempDir()
	writeFile(t, filepath.Join(repo, "p/a.rego"), "package a\n")
	writeFile(t, filepath.Join(repo, "p/sub/b_test.rego"), "package a\n\n\nx := parse_config_bytes(\"hcl2\", \"\")\n")
	writeFile(t, filepath.Join(repo, "p/c.txt"), "parse_config(")
	writeFile(t, filepath.Join(repo, "q/d_test.rego"), "package q\nx := parse_config(\"hcl2\", \"\")\n")
	writeFile(t, filepath.Join(repo, "r/e.rego"), "package r\nx := parse_config(\"hcl2\", \"\")\n")
	for name, call := range map[string]string{"config": "parse_config (", "file": "parse_config_file(", "bytes": "parse_config_bytes(", "combined": "parse_combined_config_files("} {
		writeFile(t, filepath.Join(repo, "forms", name+".rego"), "package f\n"+call+"\"x\")\n")
	}

	tests := map[string]struct {
		policy []string
		want   []string
	}{
		"テストの中も違反":                       {policy: []string{"q"}, want: []string{"q/d_test.rego:2"}},
		"テストでない Rego も違反":                {policy: []string{"r"}, want: []string{"r/e.rego:2"}},
		"組み込み関数の形をすべて捕まえる":               {policy: []string{"forms"}, want: []string{"forms/bytes.rego:2", "forms/combined.rego:2", "forms/config.rego:2", "forms/file.rego:2"}},
		"入れ子の Rego の parse_config_bytes": {policy: []string{"p"}, want: []string{"p/sub/b_test.rego:4"}},
		"複数の置き場所":                        {policy: []string{"p", "q"}, want: []string{"p/sub/b_test.rego:4", "q/d_test.rego:2"}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := checkParseConfig(repo, tt.policy)
			require.NoError(t, err)
			var lines []string
			for _, f := range got {
				lines = append(lines, fmt.Sprintf("%s:%d %s", f.File, f.Line, f.Message))
			}
			require.Len(t, lines, len(tt.want), "%v", lines)
			for i, w := range tt.want {
				assert.Contains(t, lines[i], w)
			}
		})
	}

	t.Run("置き場所が無ければエラー", func(t *testing.T) {
		t.Parallel()
		_, err := checkParseConfig(repo, []string{"none"})
		require.ErrorIs(t, err, os.ErrNotExist)
	})
}

func Test_scanParseConfig(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.rego"), "package a\n\nx := parse_config(\"hcl2\", \"\")\n")
	writeFile(t, filepath.Join(dir, "sub/b_test.rego"), "package a\nx := parse_config(\"hcl2\", \"\")\n")

	tests := map[string]struct {
		want []string
	}{
		"テストも見る": {want: []string{"p/a.rego:3", "p/sub/b_test.rego:2"}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := scanParseConfig(dir, "p")
			require.NoError(t, err)
			var lines []string
			for _, f := range got {
				lines = append(lines, fmt.Sprintf("%s:%d", f.File, f.Line))
			}
			assert.Equal(t, tt.want, lines)
		})
	}

	t.Run("置き場所が無ければエラー", func(t *testing.T) {
		t.Parallel()
		_, err := scanParseConfig(filepath.Join(dir, "none"), "none")
		require.ErrorIs(t, err, os.ErrNotExist)
	})

	t.Run("読めないディレクトリと読めない Rego はエラー", func(t *testing.T) {
		t.Parallel()
		testenv.RequireNonRoot(t, "特権実行では権限の無いファイルも読めるため検証できない")
		for _, target := range []string{"sub", "sub/a.rego"} {
			d := t.TempDir()
			writeFile(t, filepath.Join(d, "sub/a.rego"), "package a\n")
			require.NoError(t, os.Chmod(filepath.Join(d, target), 0o000))
			t.Cleanup(func() { _ = os.Chmod(filepath.Join(d, target), 0o750) })
			_, err := scanParseConfig(d, "p")
			require.ErrorIs(t, err, fs.ErrPermission, target)
		}
	})

}
