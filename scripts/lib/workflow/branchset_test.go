package workflow_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/workflow"
)

func Test_StripComment(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		line, code, comment string
	}{
		"行末のコメントを分ける":             {"    branches: # branch-set: deploy", "    branches:", " # branch-set: deploy"},
		"行全体のコメント":                {"# c", "", "# c"},
		"字下げしたコメント":               {"  # c", "", "  # c"},
		"コメントが無ければ全体がコード":         {"    - main", "    - main", ""},
		"単引用符の中の # はコメントでない":      {"run: echo '# x' # c", "run: echo '# x'", " # c"},
		"二重引用符の中の # はコメントでない":     {`name: "a # b"`, `name: "a # b"`, ""},
		"二重引用符の中の \\\" は引用符を閉じない": {`name: "a \" # b" # c`, `name: "a \" # b"`, " # c"},
		"空白の前置の無い # はコメントでない":     {"url: a#b", "url: a#b", ""},
		"if: の行末の印を分ける":           {"    if: ${{ a && (startsWith(github.head_ref, 'r/')) }} # branch-set: lines", "    if: ${{ a && (startsWith(github.head_ref, 'r/')) }}", " # branch-set: lines"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			code, comment := workflow.StripComment(tc.line)
			assert.Equal(t, tc.code, code)
			assert.Equal(t, tc.comment, comment)
		})
	}
}

func Test_WithoutGenerated(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		value, set, want string
	}{
		"deploy の配列の項を true にする":     {"contains(fromJSON('[\"a\"]'), github.base_ref) && x", workflow.SetDeploy, "true && x"},
		"lines の群を true にする":         {"(startsWith(github.head_ref, 'a/') || startsWith(github.head_ref, 'b/')) && x", workflow.SetLines, "true && x"},
		"context の大文字小文字を区別しない":      {"(startsWith(GitHub.Head_Ref, 'a/')) && x", workflow.SetLines, "true && x"},
		"群の外の || は残す":                {"(startsWith(github.head_ref, 'a/')) || x", workflow.SetLines, "true || x"},
		"生成しない context の項は残す":        {"(startsWith(inputs.ref, 'a/')) && x", workflow.SetLines, "(startsWith(inputs.ref, 'a/')) && x"},
		"if: に置けない集合はそのまま返す":         {"(startsWith(github.head_ref, 'a/'))", "ruleset", "(startsWith(github.head_ref, 'a/'))"},
		"lines の印は deploy の項を置き換えない": {"contains(fromJSON('[\"a\"]'), github.base_ref)", workflow.SetLines, "contains(fromJSON('[\"a\"]'), github.base_ref)"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, workflow.WithoutGenerated(tc.value, tc.set))
		})
	}
}
