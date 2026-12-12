package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// tree は files（`/` 区切りの相対パスから中身）を一時ディレクトリに置き、そのパスを返す。
func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	base := t.TempDir()
	for rel, body := range files {
		p := filepath.Join(base, filepath.FromSlash(rel))
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o750))
		require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
	}
	return base
}

const (
	conftestOut = "Conftest: 0.71.1\nOPA: 1.21.1\n"
	opaOut      = "Version: 1.21.1\nBuild Commit: x\n"
	policyOK    = "package plan.p\n\ndeny contains msg if {\n\tfalse\n\tmsg := \"[PLAN-IAM-01] x\"\n}\n"
	// 宣言は test_pass_a と test_violation_b。2本に割ると1本目が test_pass_a、2本目が test_violation_b になる。
	policyTestOK = "package plan.p_test\n\ntest_pass_a if { \"[PLAN-IAM-01]\" }\n\ntest_violation_b if true\n"
)

func pass(name string) string {
	return `{"package":"data.plan.p_test","name":"` + name + `","duration":1000000}`
}

// took は、所要 ns の通ったケースです。
func took(name string, ns int64) string {
	return fmt.Sprintf(`{"package":"data.plan.p_test","name":%q,"duration":%d}`, name, ns)
}

func report(entries ...string) string { return "[" + strings.Join(entries, ",") + "]" }

// fakeTools は、PATH の先頭に偽の opa と conftest を置く。opa version と conftest --version は環境変数の値を出し、opa test
// は引数を FAKE_OPA_LOG に書いて FAKE_OPA_REPORT の中身を出し、FAKE_OPA_EXIT で終わる。t.Setenv を使うので、呼ぶテストは
// 並行にしない。
func fakeTools(t *testing.T, opaReport string) string {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "opa.log")
	reportFile := filepath.Join(dir, "report.json")
	require.NoError(t, os.WriteFile(reportFile, []byte(opaReport), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "opa"), []byte(`#!/bin/sh
case "$1" in
version) printf '%s' "$FAKE_OPA_VERSION" ;;
test) echo "$@" > "$FAKE_OPA_LOG"; cat "$FAKE_OPA_REPORT"; exit "${FAKE_OPA_EXIT:-0}" ;;
*) exit 9 ;;
esac
`), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "conftest"), []byte("#!/bin/sh\nprintf '%s' \"$FAKE_CONFTEST_VERSION\"\n"), 0o700))
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("FAKE_OPA_VERSION", opaOut)
	t.Setenv("FAKE_CONFTEST_VERSION", conftestOut)
	t.Setenv("FAKE_OPA_LOG", log)
	t.Setenv("FAKE_OPA_REPORT", reportFile)
	t.Setenv("FAKE_OPA_EXIT", "0")
	return log
}
