package main

import (
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"terraform-aws-boilerplate/scripts/lib/regotest"
)

// replaceLine は、行の並びの中の old とちょうど一致する行を news に置き換える。
func replaceLine(t *testing.T, ls []string, old string, news ...string) []string {
	t.Helper()
	i := slices.Index(ls, old)
	require.GreaterOrEqual(t, i, 0, old)
	return slices.Concat(ls[:i], news, ls[i+1:])
}

func Test_buildPaths(t *testing.T) {
	t.Parallel()

	// go -C <dir> build -o <out> の <out> は <dir> からの相対。ビルドした置き場と起動する置き場がずれると、CI の
	// 新しい作業ディレクトリで起動の step が「無い」と落ちる。
	t.Run("ビルドの -o を -C の置き場から解いた先が、起動する置き場と一致する", func(t *testing.T) {
		t.Parallel()
		for build, runLine := range map[string]string{buildCheck: runCheck, buildCommand: runShard, buildCommand + " ": runVerify} {
			f := strings.Fields(build)
			require.Equal(t, "-C", f[1])
			require.Equal(t, "-o", f[4])
			built := path.Join(f[2], f[5])
			assert.Equal(t, "./"+built, strings.Fields(runLine)[0], build)
		}
	})
}

func Test_checkWorkflow(t *testing.T) {
	t.Parallel()

	wf := func(t *testing.T, ls []string) []string {
		t.Helper()
		v, err := checkWorkflow(fixture(t, map[string]string{".github/workflows/terraform-gates.yaml": lines(ls...)}))
		require.NoError(t, err)
		return v
	}
	base := fixtureWorkflowLines()

	t.Run("決めた形なら違反なし（hardening の再試行と uses: の step は並びに数えない）", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, wf(t, base))
	})

	for name, c := range map[string]struct {
		ls   []string
		want string
	}{
		"run: を足す": {append(slices.Clone(base), "      - name: More", "        run: terraform init"),
			"job tf-policy の run: は"},
		"検査の起動を外す": {replaceLine(t, replaceLine(t, base, "        run: ./tmp/bin/policy-rego-check"), "      - name: Check"),
			"job tf-policy-rego の run: は"},
		"ビルドの置き場を変える": {replaceLine(t, base, "        run: go -C scripts build -o ../tmp/bin/policy-rego ./policy-rego", "        run: go -C scripts build -o tmp/bin/policy-rego ./policy-rego"),
			"job tf-policy-rego の run: は"},
		"run: の step に条件を付ける": {replaceLine(t, base, "      - name: Entry", "      - name: Entry", "        if: false"),
			"この step の if: は使えません"},
		"run: の step の env を足す": {replaceLine(t, base, "          SHARD: ${{ matrix.shard }}/${{ strategy.job-total }}", "          SHARD: ${{ matrix.shard }}/${{ strategy.job-total }}", "          PATH: /tmp/evil"),
			"決めた env だけ"},
		"集約の本数を matrix とずらす": {replaceLine(t, base, "          TF_POLICY_SHARDS: 2", "          TF_POLICY_SHARDS: 1"),
			"job tf-policy の run: は"},
		"集約の結果の取得元を変える": {replaceLine(t, base, "          REGO: ${{ needs.tf-policy-rego.result }}", "          REGO: success"),
			"job tf-policy の run: は"},
		"複数行の run:": {replaceLine(t, base, "        run: ./tmp/bin/policy-rego-check", "        run: |", "          ./tmp/bin/policy-rego-check"),
			"run: は1行に限ります"},
		"引用した鍵で shell: を足す": {replaceLine(t, base, "      - name: Check", "      - name: Check", `        "shell": python`),
			"この step の shell: は使えません"},
		"決めていない action を置く": {replaceLine(t, base, "        uses: actions/checkout@x", "        uses: evil/action@x"),
			"に evil/action@x は置けません"},
		"集約の job に upload-artifact を置く": {append(slices.Clone(base), "      - uses: actions/upload-artifact@x"),
			"job tf-policy に actions/upload-artifact@x は置けません"},
		"job の env:": {replaceLine(t, base, "    runs-on: ubuntu-24.04", "    env:", "      GOFLAGS: -toolexec=/tmp/x", "    runs-on: ubuntu-24.04"),
			"job tf-policy-rego の env: は置けません"},
		"workflow の defaults:": {replaceLine(t, base, "on: push", "on: push", "defaults:", "  run:", "    shell: python"),
			"workflow の defaults: は置けません"},
		"集約の needs を変える": {replaceLine(t, base, "    needs: [tf-policy-rego, tf-policy-plan]", "    needs: [tf-policy-rego]"),
			"needs: は [tf-policy-rego, tf-policy-plan] に限ります"},
		"集約の if を変える": {replaceLine(t, base, "    if: ${{ always() }}", "    if: ${{ success() }}"),
			"if: は ${{ always() }} に限ります"},
		"matrix の shard を 1 から並べない": {replaceLine(t, base, "        shard: [1, 2]", "        shard: [1, 3]"),
			"strategy.matrix.shard は 1 から本数までの並びに限ります"},
		"uses: と run: の両方を持つ step": {replaceLine(t, base, "        run: ./tmp/bin/policy-rego-check", "        run: ./tmp/bin/policy-rego-check", "        uses: x@y"),
			"step は uses: と run: のどちらか1つを持ちます"},
	} {
		t.Run(name+"は違反", func(t *testing.T) {
			t.Parallel()
			v := wf(t, c.ls)
			assert.True(t, contains(v, c.want), "%q に %q が無い", v, c.want)
		})
	}

	for name, src := range map[string]string{
		"アンカーとエイリアス":    lines(replaceLine(t, base, "    runs-on: ubuntu-24.04", "    runs-on: &r ubuntu-24.04")...),
		"文書が2つ":         lines(base...) + "---\nname: y\n",
		"jobs: が無い":     "name: x\n",
		"2つの job が無い":   "name: x\njobs:\n  a:\n    runs-on: x\n",
		"mapping でない文書": "- a\n",
	} {
		t.Run(name+"は ErrRead", func(t *testing.T) {
			t.Parallel()
			_, err := checkWorkflow(fixture(t, map[string]string{".github/workflows/terraform-gates.yaml": src}))
			require.ErrorIs(t, err, regotest.ErrRead)
		})
	}

	t.Run("workflow が無ければ ErrRead", func(t *testing.T) {
		t.Parallel()
		_, err := checkWorkflow(t.TempDir())
		require.ErrorIs(t, err, regotest.ErrRead)
	})
}

func node(t *testing.T, src string) *yaml.Node {
	t.Helper()
	var doc yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte(src), &doc))
	return doc.Content[0]
}

func Test_readDoc(t *testing.T) {
	t.Parallel()

	t.Run("1つの mapping の文書を読む", func(t *testing.T) {
		t.Parallel()
		n, err := readDoc(tree(t, map[string]string{"w.yaml": "a: 1\n"}) + "/w.yaml")
		require.NoError(t, err)
		assert.Equal(t, []string{"a"}, keys(n))
	})

	t.Run("解釈できない YAML は ErrRead", func(t *testing.T) {
		t.Parallel()
		_, err := readDoc(tree(t, map[string]string{"w.yaml": "a: [\n"}) + "/w.yaml")
		require.ErrorIs(t, err, regotest.ErrRead)
	})
}

func Test_aliasLine(t *testing.T) {
	t.Parallel()

	t.Run("アンカー・エイリアス・マージキーの最初の行を返し、無ければ 0", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, 2, aliasLine(node(t, "a: 1\nb: &x 2\nc: *x\n")))
		assert.Equal(t, 3, aliasLine(node(t, "a: {k: 1}\nb:\n  <<: {k: 2}\n")))
		assert.Zero(t, aliasLine(node(t, "a: 1\n")))
	})
}

func Test_lookup(t *testing.T) {
	t.Parallel()

	t.Run("鍵の値を返し、無ければ nil", func(t *testing.T) {
		t.Parallel()
		n := node(t, "a: 1\nb: 2\n")
		assert.Equal(t, "2", lookup(n, "b").Value)
		assert.Nil(t, lookup(n, "c"))
	})
}

func Test_keys(t *testing.T) {
	t.Parallel()

	t.Run("鍵を並びのまま返す", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, []string{"b", "a"}, keys(node(t, "b: 1\na: 2\n")))
	})
}

func Test_scalarMap(t *testing.T) {
	t.Parallel()

	t.Run("値がすべて scalar なら写しを返す", func(t *testing.T) {
		t.Parallel()
		m, ok := scalarMap(node(t, "a: 1\nb: x\n"))
		assert.True(t, ok)
		assert.Equal(t, map[string]string{"a": "1", "b": "x"}, m)
	})

	t.Run("scalar でない値か mapping でなければ読めない", func(t *testing.T) {
		t.Parallel()
		_, ok := scalarMap(node(t, "a: [1]\n"))
		assert.False(t, ok)
		_, ok = scalarMap(node(t, "[1]\n"))
		assert.False(t, ok)
	})
}

func Test_scalars(t *testing.T) {
	t.Parallel()

	t.Run("並びの値を返す", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, []string{"a", "b"}, scalars(node(t, "[a, b]\n")))
	})
}

func Test_matrixShards(t *testing.T) {
	t.Parallel()

	t.Run("1 から N の並びなら N", func(t *testing.T) {
		t.Parallel()
		n, v := matrixShards(node(t, "strategy:\n  matrix:\n    shard: [1, 2, 3]\n"))
		assert.Empty(t, v)
		assert.Equal(t, 3, n)
	})

	for name, src := range map[string]string{
		"strategy が無い":         "runs-on: x\n",
		"matrix にほかの鍵がある":      "strategy:\n  matrix:\n    shard: [1]\n    os: [a]\n",
		"空の並び":                 "strategy:\n  matrix:\n    shard: []\n",
		"1 から始まらない":            "strategy:\n  matrix:\n    shard: [2]\n",
		"並びでない":                "strategy:\n  matrix:\n    shard: 1\n",
		"matrix が mapping でない": "strategy:\n  matrix: [1]\n",
	} {
		t.Run(name+"は違反", func(t *testing.T) {
			t.Parallel()
			_, v := matrixShards(node(t, src))
			assert.NotEmpty(t, v)
		})
	}
}

func Test_checkJob(t *testing.T) {
	t.Parallel()

	t.Run("steps が並びでなければ違反", func(t *testing.T) {
		t.Parallel()
		assert.NotEmpty(t, checkJob(regoJob, node(t, "steps: x\n"), nil))
	})

	t.Run("mapping でない step は違反", func(t *testing.T) {
		t.Parallel()
		assert.True(t, contains(checkJob(regoJob, node(t, "steps:\n  - x\n"), nil), "step を mapping として読めません"))
	})

	t.Run("env を読めなければ違反", func(t *testing.T) {
		t.Parallel()
		v := checkJob(regoJob, node(t, "steps:\n  - run: a\n    env: [x]\n"), []runStep{{run: "a"}})
		assert.True(t, contains(v, "env: を読めません"), "%q", v)
	})
}

func Test_unknownKeys(t *testing.T) {
	t.Parallel()

	t.Run("許していない鍵を名指す", func(t *testing.T) {
		t.Parallel()
		st := node(t, "run: a\nshell: b\n")
		assert.Equal(t, []string{workflowFile + ":2: この step の shell: は使えません"}, unknownKeys(st, keys(st), runKeys))
	})
}

func Test_mapsEqual(t *testing.T) {
	t.Parallel()

	t.Run("a の鍵と値がすべて b にあれば真（長さは呼び出し側が比べる）", func(t *testing.T) {
		t.Parallel()
		assert.True(t, mapsEqual(map[string]string{"a": "1"}, map[string]string{"a": "1", "b": "2"}))
		assert.False(t, mapsEqual(map[string]string{"a": "1"}, map[string]string{"a": "2"}))
		assert.False(t, mapsEqual(map[string]string{"a": "1"}, map[string]string{}))
	})
}

func Test_runs(t *testing.T) {
	t.Parallel()

	t.Run("run: の値を並べる", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, []string{"a", "b"}, runs([]runStep{{run: "a"}, {run: "b"}}))
	})
}
