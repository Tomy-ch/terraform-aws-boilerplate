package main

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/testenv"
)

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()

	for rel, body := range files {
		path := filepath.Join(root, rel)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
		require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
	}
}

// wantForbiddenNames は forbiddenNames の名前の期待。本体の一覧から作らないのは、本体から名前を
// 消したときにテストが緑のまま残らないようにするためである。
var wantForbiddenNames = []string{
	"bootstrap-check-account",
	"bootstrap-verify",
	"enable-workflows",
	"host-tools-install",
	"sso-login",
}

// namesDecls は、errUnknownName を避けるために run のフィクスチャが持つ wantForbiddenNames の宣言。
func namesDecls() string {
	var b bytes.Buffer
	for _, name := range wantForbiddenNames {
		b.WriteString(".PHONY: " + name + " ## 説明\n")
	}

	return b.String()
}

// soundTree は、run が通る最小の木です。
func soundTree(t *testing.T) string {
	t.Helper()

	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"Makefile":            "include .makefiles/a.mk\ninclude .makefiles/names.mk\n",
		".makefiles/a.mk":     ".PHONY: apply-x ## x を適用\napply-x:\n\t@true\n.PHONY: egress-apply ## 宣言を反映\n",
		".makefiles/names.mk": namesDecls(),
	})

	return root
}

func Test_run(t *testing.T) {
	t.Parallel()

	rulesPath := func(root string) string { return filepath.Join(root, rulesFile) }

	t.Run("apply は rules を書き、続く check は一致を報告する", func(t *testing.T) {
		t.Parallel()
		root := soundTree(t)
		var out bytes.Buffer

		require.NoError(t, run([]string{"apply"}, root, &out))
		assert.Contains(t, out.String(), "✅ codex-rules: 宣言")

		got, err := os.ReadFile(rulesPath(root))
		require.NoError(t, err)
		assert.Contains(t, string(got), `"apply-x",`)
		assert.NotContains(t, string(got), `"egress-apply"`)

		out.Reset()
		require.NoError(t, run([]string{"check"}, root, &out))
		assert.Contains(t, out.String(), "✅ codex-rules: "+rulesFile)
	})

	t.Run("check は rules が無ければ errDrift", func(t *testing.T) {
		t.Parallel()
		var out bytes.Buffer

		require.ErrorIs(t, run([]string{"check"}, soundTree(t), &out), errDrift)
		assert.NotContains(t, out.String(), "✅")
	})

	t.Run("check は rules が手で変えられていれば errDrift で、書き換えない", func(t *testing.T) {
		t.Parallel()
		root := soundTree(t)
		require.NoError(t, run([]string{"apply"}, root, &bytes.Buffer{}))
		require.NoError(t, os.WriteFile(rulesPath(root), []byte("# 手で書いた\n"), 0o600))

		require.ErrorIs(t, run([]string{"check"}, root, &bytes.Buffer{}), errDrift)
		got, err := os.ReadFile(rulesPath(root))
		require.NoError(t, err)
		assert.Equal(t, "# 手で書いた\n", string(got))
	})

	t.Run("check は target が足されて禁止が欠ければ errDrift", func(t *testing.T) {
		t.Parallel()
		root := soundTree(t)
		require.NoError(t, run([]string{"apply"}, root, &bytes.Buffer{}))
		writeTree(t, root, map[string]string{".makefiles/a.mk": ".PHONY: apply-x ## x\n.PHONY: tag-y ## y\n"})

		require.ErrorIs(t, run([]string{"check"}, root, &bytes.Buffer{}), errDrift)
	})

	t.Run("変数で書いた prerequisite を辿って禁止へ届く target も禁止する", func(t *testing.T) {
		t.Parallel()
		root := soundTree(t)
		writeTree(t, root, map[string]string{
			".makefiles/a.mk": ".PHONY: apply-x ## x\n.PHONY: lint ## 検査\nDEP := apply-x\nlint: \\\n\t$(DEP)\n",
		})

		require.NoError(t, run([]string{"apply"}, root, &bytes.Buffer{}))
		got, err := os.ReadFile(rulesPath(root))
		require.NoError(t, err)
		assert.Contains(t, string(got), `"lint",`)
	})

	t.Run("forbiddenNames は期待の名前をちょうど持つ", func(t *testing.T) {
		t.Parallel()

		got := make([]string, 0, len(forbiddenNames))
		for name := range forbiddenNames {
			got = append(got, name)
		}
		sort.Strings(got)
		assert.Equal(t, wantForbiddenNames, got)
	})

	for _, name := range wantForbiddenNames {
		t.Run("名前で挙げた "+name+" は apply が書く rules に出る", func(t *testing.T) {
			t.Parallel()
			root := soundTree(t)

			require.NoError(t, run([]string{"apply"}, root, &bytes.Buffer{}))
			got, err := os.ReadFile(rulesPath(root))
			require.NoError(t, err)
			assert.Contains(t, string(got), strconv.Quote(name)+",")
		})
	}

	usages := []struct {
		name string
		args []string
	}{
		{name: "サブコマンドが無ければ errUsage", args: nil},
		{name: "知らないサブコマンドは errUsage", args: []string{"lint"}},
		{name: "サブコマンドが2つなら errUsage", args: []string{"apply", "check"}},
	}
	for _, tc := range usages {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			require.ErrorIs(t, run(tc.args, soundTree(t), &bytes.Buffer{}), errUsage)
		})
	}

	t.Run("既存の rules がある木で、宣言が壊れた apply は rules を1バイトも変えない", func(t *testing.T) {
		t.Parallel()
		root := soundTree(t)
		require.NoError(t, run([]string{"apply"}, root, &bytes.Buffer{}))
		before, err := os.ReadFile(rulesPath(root))
		require.NoError(t, err)
		writeTree(t, root, map[string]string{".makefiles/a.mk": ".PHONY: apply-x ## x\n.PHONY: tag-y ## y\nlint: $(NONE)\n"})
		var out bytes.Buffer

		require.ErrorIs(t, run([]string{"apply"}, root, &out), errShape)
		assert.NotContains(t, out.String(), "✅")
		got, err := os.ReadFile(rulesPath(root))
		require.NoError(t, err)
		assert.Equal(t, before, got)
	})

	t.Run("既存の rules がある木で、書き込めない apply は rules を1バイトも変えない", func(t *testing.T) {
		t.Parallel()
		testenv.RequireNonRoot(t, "特権実行では読み取り専用ディレクトリへも書けるため検証できない")
		root := soundTree(t)
		require.NoError(t, run([]string{"apply"}, root, &bytes.Buffer{}))
		before, err := os.ReadFile(rulesPath(root))
		require.NoError(t, err)
		writeTree(t, root, map[string]string{".makefiles/a.mk": ".PHONY: apply-x ## x\n.PHONY: tag-y ## y\n"})
		dir := filepath.Dir(rulesPath(root))
		require.NoError(t, os.Chmod(dir, 0o500))
		t.Cleanup(func() { _ = os.Chmod(dir, 0o750) })
		var out bytes.Buffer

		require.ErrorIs(t, run([]string{"apply"}, root, &out), fs.ErrPermission)
		assert.NotContains(t, out.String(), "✅")
		got, err := os.ReadFile(rulesPath(root))
		require.NoError(t, err)
		assert.Equal(t, before, got)
	})

	t.Run("apply は rules のディレクトリを作れなければその誤りを返し、何も書かない", func(t *testing.T) {
		t.Parallel()
		root := soundTree(t)
		writeTree(t, root, map[string]string{".codex": "ディレクトリでない\n"})
		var out bytes.Buffer

		err := run([]string{"apply"}, root, &out)
		require.ErrorIs(t, err, syscall.ENOTDIR)
		assert.NotContains(t, out.String(), "✅")
		assert.NoFileExists(t, rulesPath(root))
	})

	t.Run("check は rules を読めなければ、errDrift ではなくその誤りを返す", func(t *testing.T) {
		t.Parallel()
		root := soundTree(t)
		require.NoError(t, os.MkdirAll(rulesPath(root), 0o750))
		var out bytes.Buffer

		err := run([]string{"check"}, root, &out)
		require.ErrorIs(t, err, syscall.EISDIR)
		require.NotErrorIs(t, err, errDrift)
		assert.NotContains(t, out.String(), "✅")
	})

	failures := []struct {
		name  string
		files map[string]string
		want  error
	}{
		{
			name:  "宣言が1件も無ければ errNoTargets で、何も書かない",
			files: map[string]string{".makefiles/a.mk": "apply-x:\n", ".makefiles/names.mk": ""},
			want:  errNoTargets,
		},
		{
			name:  "読めない include があれば errRead で、何も書かない",
			files: map[string]string{"Makefile": "include .makefiles/a.mk\ninclude .makefiles/missing.mk\ninclude .makefiles/names.mk\n"},
			want:  errRead,
		},
		{
			name:  "形の違う宣言があれば errShape で、何も書かない",
			files: map[string]string{".makefiles/a.mk": ".PHONY: apply-x ## x\n.PHONY: tag-y tag-z ## y\n"},
			want:  errShape,
		},
		{
			name:  "名前の一覧の target が宣言に無ければ errUnknownName で、何も書かない",
			files: map[string]string{".makefiles/names.mk": ".PHONY: other ## 説明\n"},
			want:  errUnknownName,
		},
	}
	for _, tc := range failures {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := soundTree(t)
			writeTree(t, root, tc.files)
			var out bytes.Buffer

			require.ErrorIs(t, run([]string{"apply"}, root, &out), tc.want)
			assert.NotContains(t, out.String(), "✅")
			assert.NoFileExists(t, rulesPath(root))
		})
	}
}

func Test_readMakefiles(t *testing.T) {
	t.Parallel()

	t.Run("include を入れ子まで辿り、同じファイルは1度だけ読み、行末のコメントを除く", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeTree(t, root, map[string]string{
			"Makefile":          "include .makefiles/a.mk # sample:line\ninclude .makefiles/b.mk\n",
			".makefiles/a.mk":   "A\ninclude .makefiles/x/c.mk\n",
			".makefiles/b.mk":   "B\ninclude .makefiles/x/c.mk\n",
			".makefiles/x/c.mk": "C\n",
		})

		got, err := readMakefiles(root)
		require.NoError(t, err)
		require.Len(t, got, 4)
		assert.Equal(t, makefile{name: ".makefiles/x/c.mk", content: "C\n"}, got[3])
	})

	t.Run(".makefiles が無くても Makefile だけを読む", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeTree(t, root, map[string]string{"Makefile": ".PHONY: a ## x\n"})

		got, err := readMakefiles(root)
		require.NoError(t, err)
		assert.Equal(t, []makefile{{name: "Makefile", content: ".PHONY: a ## x\n"}}, got)
	})

	failures := []struct {
		name  string
		files map[string]string
		want  error
	}{
		{name: "Makefile が無ければ errRead", files: map[string]string{}, want: errRead},
		{
			name:  "include 先が無ければ errRead",
			files: map[string]string{"Makefile": "include .makefiles/missing.mk\n"},
			want:  errRead,
		},
		{
			name:  "読めなくても進む -include は errShape",
			files: map[string]string{"Makefile": "-include .makefiles/a.mk\n", ".makefiles/a.mk": ""},
			want:  errShape,
		},
		{
			name:  "sinclude は errShape",
			files: map[string]string{"Makefile": "sinclude .makefiles/a.mk\n", ".makefiles/a.mk": ""},
			want:  errShape,
		},
		{
			name:  "変数を展開する include は errShape",
			files: map[string]string{"Makefile": "include $(DIR)/a.mk\n"},
			want:  errShape,
		},
		{
			name:  "glob の include は errShape",
			files: map[string]string{"Makefile": "include .makefiles/*.mk\n"},
			want:  errShape,
		},
		{
			name:  "木の外を指す include は errShape",
			files: map[string]string{"Makefile": "include ../a.mk\n"},
			want:  errShape,
		},
		{
			name:  "親そのものを指す include は errShape",
			files: map[string]string{"Makefile": "include ..\n"},
			want:  errShape,
		},
		{
			name:  "絶対パスの include は errShape",
			files: map[string]string{"Makefile": "include /etc/a.mk\n"},
			want:  errShape,
		},
		{
			name:  "名前の無い include は errShape",
			files: map[string]string{"Makefile": "include  # 空\n"},
			want:  errShape,
		},
		{
			name:  "tab で始まる include は errShape",
			files: map[string]string{"Makefile": "\tinclude .makefiles/a.mk\n", ".makefiles/a.mk": ""},
			want:  errShape,
		},
		{
			name:  "tab で始まる -include も errShape",
			files: map[string]string{"Makefile": "\t-include .makefiles/a.mk\n", ".makefiles/a.mk": ""},
			want:  errShape,
		},
		{
			name:  "空白で字下げした -include も errShape",
			files: map[string]string{"Makefile": "  -include .makefiles/a.mk\n", ".makefiles/a.mk": ""},
			want:  errShape,
		},
		{
			name:  "空白で字下げした include の先が無ければ errRead",
			files: map[string]string{"Makefile": "  include .makefiles/missing.mk\n"},
			want:  errRead,
		},
		{
			name:  "include されていない .mk があれば errUnincluded",
			files: map[string]string{"Makefile": "include .makefiles/a.mk\n", ".makefiles/a.mk": "", ".makefiles/x/b.mk": ""},
			want:  errUnincluded,
		},
	}
	for _, tc := range failures {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			writeTree(t, root, tc.files)

			_, err := readMakefiles(root)
			require.ErrorIs(t, err, tc.want)
		})
	}

	t.Run("`\\` で継続した include の名前も辿る", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeTree(t, root, map[string]string{
			"Makefile":        "include .makefiles/a.mk \\\n\t.makefiles/b.mk\n",
			".makefiles/a.mk": "A\n",
			".makefiles/b.mk": "B\n",
		})

		got, err := readMakefiles(root)
		require.NoError(t, err)
		require.Len(t, got, 3)
		assert.Equal(t, ".makefiles/b.mk", got[2].name)
	})

	t.Run("空白で字下げした include も辿る", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeTree(t, root, map[string]string{
			"Makefile":        "ifeq ($(X),y)\n  include .makefiles/a.mk\nendif\n",
			".makefiles/a.mk": "A\n",
		})

		got, err := readMakefiles(root)
		require.NoError(t, err)
		require.Len(t, got, 2)
		assert.Equal(t, ".makefiles/a.mk", got[1].name)
	})

	t.Run(".makefiles を読めなければ、無いとは扱わず errRead", func(t *testing.T) {
		t.Parallel()
		testenv.RequireNonRoot(t, "特権実行では権限の無いディレクトリも読めるため検証できない")
		root := t.TempDir()
		writeTree(t, root, map[string]string{"Makefile": ".PHONY: a ## x\n", ".makefiles/a.mk": ""})
		dir := filepath.Join(root, makefilesDir)
		require.NoError(t, os.Chmod(dir, 0o000))
		t.Cleanup(func() { _ = os.Chmod(dir, 0o750) })

		_, err := readMakefiles(root)
		require.ErrorIs(t, err, errRead)
	})

	t.Run("root が無ければ errRead", func(t *testing.T) {
		t.Parallel()

		_, err := readMakefiles(filepath.Join(t.TempDir(), "missing"))
		require.ErrorIs(t, err, errRead)
	})

	t.Run("木の外を指す symlink の include は errRead", func(t *testing.T) {
		t.Parallel()
		outside := t.TempDir()
		writeTree(t, outside, map[string]string{"a.mk": ".PHONY: a ## x\n"})
		root := t.TempDir()
		writeTree(t, root, map[string]string{"Makefile": "include .makefiles/a.mk\n"})
		require.NoError(t, os.MkdirAll(filepath.Join(root, makefilesDir), 0o750))
		require.NoError(t, os.Symlink(filepath.Join(outside, "a.mk"), filepath.Join(root, makefilesDir, "a.mk")))

		_, err := readMakefiles(root)
		require.ErrorIs(t, err, errRead)
	})
}

func Test_logicalLines(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		content string
		want    []line
	}{
		{name: "空なら空の1行", content: "", want: []line{{no: 1, text: ""}}},
		{
			name:    "継続の無い行はそのまま、行番号は1から",
			content: "a\nb",
			want:    []line{{no: 1, text: "a"}, {no: 2, text: "b"}},
		},
		{
			name:    "`\\` で終わる行は次の行とつなぎ、前後の空白を1つの空白にし、始まりの行番号を持つ",
			content: "x\na:  \\\n\t b \\\n  c\nd",
			want:    []line{{no: 1, text: "x"}, {no: 2, text: "a: b c"}, {no: 5, text: "d"}},
		},
		{
			name:    "偶数個の `\\` で終わる行は継続しない",
			content: "a \\\\\nb",
			want:    []line{{no: 1, text: "a \\\\"}, {no: 2, text: "b"}},
		},
		{
			name:    "最後の行の `\\` はつなぐ先が無いので残す",
			content: "a \\",
			want:    []line{{no: 1, text: "a \\"}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.want, logicalLines(tc.content))
		})
	}
}

func Test_collectVars(t *testing.T) {
	t.Parallel()

	files := []makefile{
		{name: "a.mk", content: "" +
			"A := a # コメント\n" +
			"B = b\n" +
			"export C ?= c\n" +
			"override D ::= d\n" +
			"E := e1 \\\n  e2\n" +
			"\tR := recipe\n" +
			"S := s\n" +
			"S := s\n" +
			"T := t1\n" +
			"P := p\n" +
			"P += q\n" +
			"H != echo h\n" +
			"define M\n" +
			"N := in-define\n" +
			"endef\n" +
			"x: export V = y\n" +
			"  I := i\n" +
			".DG := g\n" +
			"J := $(subst #,x,y) # コメント\n" +
			"define O\n" +
			"define Q\n" +
			"endef\n" +
			"K := in-nested-define\n" +
			"endef\n"},
		{name: "b.mk", content: "T := t2\n"},
	}

	got := collectVars(files)
	assert.Equal(t, map[string]varDef{
		"A":   {value: "a", ok: true},
		"B":   {value: "b", ok: true},
		"C":   {value: "c", ok: true},
		"D":   {value: "d", ok: true},
		"E":   {value: "e1 e2", ok: true},
		"S":   {value: "s", ok: true},
		"T":   {},
		"P":   {},
		"H":   {},
		"M":   {},
		"I":   {value: "i", ok: true},
		".DG": {value: "g", ok: true},
		"J":   {value: "$(subst #,x,y)", ok: true},
		"O":   {},
	}, got)
}

func Test_expand(t *testing.T) {
	t.Parallel()

	vars := map[string]varDef{
		"A":     {value: "a", ok: true},
		"B":     {value: "pre-${A}-$(A)", ok: true},
		"MULTI": {value: "x y", ok: true},
		"AMB":   {},
		"LOOP":  {value: "$(LOOP2)", ok: true},
		"LOOP2": {value: "$(LOOP)", ok: true},
		"BAD":   {value: "$(shell echo x)", ok: true},
	}

	t.Run("参照の無い文字列はそのまま", func(t *testing.T) {
		t.Parallel()

		got, err := expand(" d e ", vars, map[string]bool{})
		require.NoError(t, err)
		assert.Equal(t, " d e ", got)
	})

	t.Run("$(VAR) と ${VAR} を、値の中の参照まで展開する", func(t *testing.T) {
		t.Parallel()

		got, err := expand("$(B) $(MULTI) ${A}", vars, map[string]bool{})
		require.NoError(t, err)
		assert.Equal(t, "pre-a-a x y a", got)
	})

	failures := []struct {
		name string
		s    string
	}{
		{name: "関数の呼び出しは errShape", s: "$(call f,x)"},
		{name: "入れ子の参照は errShape", s: "$(A$(A))"},
		{name: "括弧で囲まない参照は errShape", s: "$@"},
		{name: "`$$` は errShape", s: "$$A"},
		{name: "末尾の `$` は errShape", s: "a$"},
		{name: "閉じていない参照は errShape", s: "$(A"},
		{name: "定義の無い変数は errShape", s: "$(NONE)"},
		{name: "値が1つに決まらない変数は errShape", s: "$(AMB)"},
		{name: "循環する参照は errShape", s: "$(LOOP)"},
		{name: "値の中の展開できない参照も errShape", s: "$(BAD)"},
	}
	for _, tc := range failures {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := expand(tc.s, vars, map[string]bool{})
			require.ErrorIs(t, err, errShape)
		})
	}
}

func Test_parseDecls(t *testing.T) {
	t.Parallel()

	t.Run("make help と同じ形の宣言と、規則の行の prerequisite を集める", func(t *testing.T) {
		t.Parallel()
		files := []makefile{
			{name: "a.mk", content: ".PHONY: a ## 説明 A \n" +
				".PHONY: help\n" +
				"a b: d $(FILE) | e # コメント f\n" +
				"z:\n" +
				"\tg: h\n" +
				"x: export V = y\n" +
				"V := w\n" +
				"y: \\\n\tk \\\n\tl\n"},
			{name: "b.mk", content: ".PHONY: d ##説明 D\nFILE := tmp-$(SUB).txt\nSUB := s\n"},
		}

		targets, prereqs, err := parseDecls(files)
		require.NoError(t, err)
		assert.Equal(t, []target{{name: "a", desc: "説明 A"}, {name: "d", desc: "説明 D"}}, targets)
		assert.Equal(t, map[string][]string{
			"a": {"d", "tmp-s.txt", "e"},
			"b": {"d", "tmp-s.txt", "e"},
			"z": nil,
			"y": {"k", "l"},
		}, prereqs)
	})

	t.Run("形を問わない target・`;` の recipe・target 固有の変数・パターン規則を読み分ける", func(t *testing.T) {
		t.Parallel()
		files := []makefile{{name: "a.mk", content: "" +
			".PHONY: run-x ## 走らせる\n" +
			"TGZ := tmp/rules-$(C).tar.gz\n" +
			"C := c1\n" +
			"$(TGZ): dl.sh\n" +
			"lint: apply-x ; @X=1 true\n" +
			"w: a b=c\n" +
			"v1: VAR = x\n" +
			"v2: VAR := x\n" +
			"v3: export VAR = x\n" +
			"v4: override VAR += x\n" +
			"v5: VAR ?= a;b\n" +
			"v6-%: export VAR = $(call f,x)\n" +
			"run-%: apply-% ; @true\n" +
			"dc:: e\n" +
			"g1 g2 &: h\n" +
			".SUFFIXES:\n" +
			"ifeq ($(C),c1)\n" +
			"  IND := i\n" +
			"else ifdef C\n" +
			"endif\n" +
			"export E\n" +
			"vpath %.c src:lib\n" +
			"define BODY\n" +
			"hidden: apply-y\n" +
			"endef\n" +
			"include x.mk\n"}}

		_, prereqs, err := parseDecls(files)
		require.NoError(t, err)
		assert.Equal(t, map[string][]string{
			"tmp/rules-c1.tar.gz": {"dl.sh"},
			"lint":                {"apply-x"},
			"w":                   {"a", "b=c"},
			"run-x":               {"apply-x"},
			"dc":                  {"e"},
			"g1":                  {"h"},
			"g2":                  {"h"},
		}, prereqs)
	})

	t.Run("同じ名前を2度宣言すれば errDuplicate", func(t *testing.T) {
		t.Parallel()

		_, _, err := parseDecls([]makefile{{name: "a.mk", content: ".PHONY: a ## x\n"}, {name: "b.mk", content: ".PHONY: a ## y\n"}})
		require.ErrorIs(t, err, errDuplicate)
		assert.Contains(t, err.Error(), "b.mk:1")
	})

	empties := []struct {
		name  string
		files []makefile
	}{
		{name: "ファイルが無ければ errNoTargets", files: nil},
		{name: "空のファイルだけなら errNoTargets", files: []makefile{{name: "a.mk"}}},
		{name: "`##` を持たない .PHONY と規則だけなら errNoTargets", files: []makefile{{name: "a.mk", content: ".PHONY: help\nhelp:\n"}}},
	}
	for _, tc := range empties {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, _, err := parseDecls(tc.files)
			require.ErrorIs(t, err, errNoTargets)
		})
	}

	shapes := []struct {
		name    string
		content string
		at      string
	}{
		{name: "名前を2つ並べた宣言は errShape", content: ".PHONY: a b ## x\n", at: "a.mk:2"},
		{name: "`:` の後の空白が2つの宣言は errShape", content: ".PHONY:  a ## x\n", at: "a.mk:2"},
		{name: "`##` の前に空白の無い宣言は errShape", content: ".PHONY: a## x\n", at: "a.mk:2"},
		{name: "`:` の前に空白のある宣言は errShape", content: ".PHONY : a ## x\n", at: "a.mk:2"},
		{name: "行頭に空白のある宣言は errShape", content: " .PHONY: a ## x\n", at: "a.mk:2"},
		{name: "継続でつないだ宣言も形が違えば errShape", content: ".PHONY: a \\\n b ## x\n", at: "a.mk:2"},
		{name: "展開できない prerequisite は errShape", content: "a: $(call f,x)\n", at: "a.mk:2"},
		{name: "定義の無い変数の prerequisite は errShape", content: "a: $(NONE)\n", at: "a.mk:2"},
		{name: "値の決まらない変数の prerequisite は errShape", content: "X := 1\nX := 2\na: $(X)\n", at: "a.mk:4"},
		{name: "継続した行の prerequisite の展開できない参照も errShape", content: "a: b \\\n\t$@\n", at: "a.mk:2"},
		{name: "規則でも代入でも指令でもない行は errShape", content: "apply-x\n", at: "a.mk:2"},
		{name: "行の関数の呼び出しは errShape", content: "$(eval x: apply-x)\n", at: "a.mk:2"},
		{name: "展開できない target は errShape", content: "$(NONE): apply-x\n", at: "a.mk:2"},
		{name: "`.` と `/` を含む target の展開できない prerequisite は errShape", content: "tmp/x.txt: $(NONE)\n", at: "a.mk:2"},
		{name: "パターン規則の展開できない prerequisite は errShape", content: "x-%: $(NONE)\n", at: "a.mk:2"},
		{name: "静的パターン規則は errShape", content: "a b: %: %.c\n", at: "a.mk:2"},
		{name: "関数の中の `=` は target 固有の変数とせず、関数を errShape", content: "safe: $(filter-out a=b,$(LIST))\n", at: "a.mk:2"},
		{name: "`;` の後に `=` を持つ規則も prerequisite を展開し、errShape", content: "lint: $(NONE) ; @X=1 true\n", at: "a.mk:2"},
		{name: "target の無い規則は errShape", content: ": apply-x\n", at: "a.mk:2"},
	}
	for _, tc := range shapes {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, _, err := parseDecls([]makefile{{name: "a.mk", content: ".PHONY: ok ## 説明\n" + tc.content}})
			require.ErrorIs(t, err, errShape)
			assert.Contains(t, err.Error(), tc.at)
		})
	}
}

func Test_statements(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		content string
		want    []line
	}{
		{
			name:    "recipe の行を除き、空白で字下げした行は残す",
			content: "a:\n\t@b: c\n  d := e",
			want:    []line{{no: 1, text: "a:"}, {no: 3, text: "  d := e"}},
		},
		{
			name:    "define の始まりの行は残し、本文と endef を除く",
			content: "define X\nx: y\nendef\nz:",
			want:    []line{{no: 1, text: "define X"}, {no: 4, text: "z:"}},
		},
		{
			name:    "入れ子の define は数えて閉じる",
			content: "define X\ndefine Y\nendef\nx: y\nendef\nz:",
			want:    []line{{no: 1, text: "define X"}, {no: 6, text: "z:"}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.want, statements(tc.content))
		})
	}
}

func Test_scanTop(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		s    string
		want int
	}{
		{name: "参照の外の最初の文字の位置", s: "a: b: c", want: 1},
		{name: "無ければ -1", s: "a b", want: -1},
		{name: "$(...) の中は飛ばす", s: "$(x:a=b): c", want: 8},
		{name: "${...} の中は飛ばす", s: "${x:a=b}: c", want: 8},
		{name: "入れ子の括弧も数える", s: "$(f (a:b)):", want: 10},
		{name: "`$$` は参照の始まりとしない", s: "$$(a:b", want: 4},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.want, scanTop(tc.s, ":"))
		})
	}
}

func Test_stripComment(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		s    string
		want string
	}{
		{name: "`#` から行末を除く", s: "a: b # c", want: "a: b "},
		{name: "参照の中の `#` は残す", s: "a: $(subst #,x,y) # c", want: "a: $(subst #,x,y) "},
		{name: "`#` が無ければそのまま", s: "a: b", want: "a: b"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.want, stripComment(tc.s))
		})
	}
}

func Test_parseRule(t *testing.T) {
	t.Parallel()

	vars := map[string]varDef{"T": {value: "tmp/x.json", ok: true}, "P": {value: "p1 p2", ok: true}}
	cases := []struct {
		name  string
		text  string
		names []string
		deps  []string
		ok    bool
	}{
		{name: "target と prerequisite を返す", text: "a b: c | d", names: []string{"a", "b"}, deps: []string{"c", "d"}, ok: true},
		{name: "prerequisite の無い規則は空の prerequisite", text: "a:", names: []string{"a"}, deps: []string{}, ok: true},
		{name: "target と prerequisite の参照を展開する", text: "$(T): $(P)", names: []string{"tmp/x.json"}, deps: []string{"p1", "p2"}, ok: true},
		{name: "`;` より後は recipe として捨てる", text: "a: b ; @X=1 c", names: []string{"a"}, deps: []string{"b"}, ok: true},
		{name: "`::` の規則も読む", text: "a:: b", names: []string{"a"}, deps: []string{"b"}, ok: true},
		{name: "`&:` の規則も読む", text: "a b &: c", names: []string{"a", "b"}, deps: []string{"c"}, ok: true},
		{name: "最初の語の後に `=` の無い右辺は規則", text: "a: b c=d", names: []string{"a"}, deps: []string{"b", "c=d"}, ok: true},
		{name: "`=` の target 固有の変数は規則としない", text: "a: V = x"},
		{name: "`:=` の target 固有の変数は規則としない", text: "a: V := x"},
		{name: "`::=` の target 固有の変数は規則としない", text: "a: V ::= x"},
		{name: "`?=` の target 固有の変数は規則としない", text: "a: V ?= x"},
		{name: "`+=` の target 固有の変数は規則としない", text: "a: V += x"},
		{name: "`!=` の target 固有の変数は規則としない", text: "a: V != x"},
		{name: "export を前に置いた target 固有の変数は規則としない", text: "a: export V = $(call f,x)"},
		{name: "`;` を値に持つ target 固有の変数は規則としない", text: "a: V = x;y"},
		{name: "特別な target は規則としない", text: ".SUFFIXES: .c"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			names, deps, ok, err := parseRule(tc.text, vars)
			require.NoError(t, err)
			assert.Equal(t, tc.ok, ok)
			assert.Equal(t, tc.names, names)
			assert.Equal(t, tc.deps, deps)
		})
	}

	failures := []struct {
		name string
		text string
	}{
		{name: "`:` の無い行は errShape", text: "apply-x"},
		{name: "参照の中にしか `:` の無い行は errShape", text: "$(eval a: b)"},
		{name: "静的パターン規則は errShape", text: "a: %: %.c"},
		{name: "target の無い規則は errShape", text: ": a"},
		{name: "展開できない target は errShape", text: "$(NONE): a"},
		{name: "展開できない prerequisite は errShape", text: "a: $(filter-out a=b,$(P))"},
	}
	for _, tc := range failures {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, _, _, err := parseRule(tc.text, vars)
			require.ErrorIs(t, err, errShape)
		})
	}
}

func Test_applyPatterns(t *testing.T) {
	t.Parallel()

	t.Run("宣言・規則・prerequisite の名前に当たるパターン規則の prerequisite を、連鎖まで足す", func(t *testing.T) {
		t.Parallel()
		patterns := []patternRule{
			{target: "run-%", prereqs: []string{"step-%"}},
			{target: "step-%", prereqs: []string{"apply-%", "plain"}},
		}
		prereqs := map[string][]string{"lint": {"run-b"}}

		require.NoError(t, applyPatterns(patterns, []target{{name: "run-a"}}, prereqs))
		assert.Equal(t, map[string][]string{
			"lint":   {"run-b"},
			"run-a":  {"step-a"},
			"run-b":  {"step-b"},
			"step-a": {"apply-a", "plain"},
			"step-b": {"apply-b", "plain"},
		}, prereqs)
	})

	t.Run("1つの連鎖に同じパターン規則を2度使わない", func(t *testing.T) {
		t.Parallel()
		prereqs := map[string][]string{}

		require.NoError(t, applyPatterns([]patternRule{{target: "%", prereqs: []string{"%.x"}}}, []target{{name: "a"}}, prereqs))
		assert.Equal(t, map[string][]string{"a": {"a.x"}}, prereqs)
	})

	t.Run("パターン規則が無ければ何も足さない", func(t *testing.T) {
		t.Parallel()
		prereqs := map[string][]string{"a": nil}

		require.NoError(t, applyPatterns(nil, []target{{name: "b"}}, prereqs))
		assert.Equal(t, map[string][]string{"a": nil}, prereqs)
	})

	t.Run("得る prerequisite が上限を超えれば errShape", func(t *testing.T) {
		t.Parallel()
		var patterns []patternRule
		for _, s := range []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n"} {
			patterns = append(patterns, patternRule{target: "%", prereqs: []string{"%." + s + "1", "%." + s + "2"}})
		}

		err := applyPatterns(patterns, []target{{name: "x"}}, map[string][]string{})
		require.ErrorIs(t, err, errShape)
	})
}

func Test_matchPattern(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		pattern string
		s       string
		stem    string
		ok      bool
	}{
		{name: "接頭辞と接尾辞に当たれば stem を返す", pattern: "run-%.log", s: "run-a.log", stem: "a", ok: true},
		{name: "`%` だけなら名前全体が stem", pattern: "%", s: "a", stem: "a", ok: true},
		{name: "stem が空なら当たらない", pattern: "run-%", s: "run-"},
		{name: "接頭辞が違えば当たらない", pattern: "run-%", s: "go-a"},
		{name: "接尾辞が違えば当たらない", pattern: "%.log", s: "a.txt"},
		{name: "接頭辞と接尾辞が重なる名前は当たらない", pattern: "ab%ba", s: "aba"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			stem, ok := matchPattern(tc.pattern, tc.s)
			assert.Equal(t, tc.ok, ok)
			assert.Equal(t, tc.stem, stem)
		})
	}
}

func Test_classify(t *testing.T) {
	t.Parallel()

	names := map[string]string{"enable-workflows": "理由"}
	cases := []struct {
		name string
		t    target
		want bool
	}{
		{name: "説明が [CI] で始まれば禁止", t: target{name: "x", desc: "[CI] plan する"}, want: true},
		{name: "説明が [所有者] で始まれば禁止", t: target{name: "x", desc: "[所有者] apply する"}, want: true},
		{name: "説明が 管理者 を含めば禁止", t: target{name: "x", desc: "作る（管理者が1回）"}, want: true},
		{name: "説明の途中の [CI] は禁止しない", t: target{name: "x", desc: "結果を [CI] へ"}, want: false},
		{name: "名前の一覧に在れば禁止", t: target{name: "enable-workflows", desc: "有効化"}, want: true},
		{name: "apply- で始まれば禁止", t: target{name: "apply-environments"}, want: true},
		{name: "branch- で始まれば禁止", t: target{name: "branch-minor"}, want: true},
		{name: "hotfix- で始まれば禁止", t: target{name: "hotfix-patch"}, want: true},
		{name: "tag- で始まれば禁止", t: target{name: "tag-version"}, want: true},
		{name: "create- で始まれば禁止", t: target{name: "create-default-labels"}, want: true},
		{name: "delete- で始まれば禁止", t: target{name: "delete-all-labels"}, want: true},
		{name: "setup- で始まれば禁止", t: target{name: "setup-repo"}, want: true},
		{name: "local-apply- で始まれば禁止", t: target{name: "local-apply-admin-identity"}, want: true},
		{name: "local-bpa- で始まれば禁止", t: target{name: "local-bpa-reimport-admin"}, want: true},
		{name: "local-plan- で始まれば禁止", t: target{name: "local-plan-admin-identity"}, want: true},
		{name: "local-check- で始まれば禁止", t: target{name: "local-check-admin"}, want: true},
		{name: "ci- で始まれば禁止", t: target{name: "ci-trail"}, want: true},
		{name: "init- で始まれば禁止", t: target{name: "init-admin-identity"}, want: true},
		{name: "aws-login は禁止", t: target{name: "aws-login"}, want: true},
		{name: "gh-login は禁止", t: target{name: "gh-login"}, want: true},
		{name: "ファイルだけを書く egress-apply は許す", t: target{name: "egress-apply", desc: "反映"}, want: false},
		{name: "ファイルだけを書く pin-actions-apply は許す", t: target{name: "pin-actions-apply"}, want: false},
		{name: "ファイルだけを書く tf-lock-apply は許す", t: target{name: "tf-lock-apply"}, want: false},
		{name: "ファイルだけを書く repo-settings-apply は許す", t: target{name: "repo-settings-apply"}, want: false},
		{name: "接頭辞が途中に在るだけなら許す", t: target{name: "x-ci-apply-y"}, want: false},
		{name: "local- の残りの名前は許す", t: target{name: "local-other"}, want: false},
		{name: "名前の一覧に無ければ許す", t: target{name: "sso-login"}, want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.want, classify(tc.t, names))
		})
	}
}

func Test_forbiddenSet(t *testing.T) {
	t.Parallel()

	names := map[string]string{"enable-workflows": "理由"}

	t.Run("分類に当たる target と、prerequisite を辿って届く target を昇順で返す", func(t *testing.T) {
		t.Parallel()
		targets := []target{
			{name: "tag-x"}, {name: "enable-workflows"}, {name: "plan-y"}, {name: "go-test"}, {name: "lint"},
			{name: "init-z"},
		}
		prereqs := map[string][]string{
			"plan-y":  {"hidden"},
			"hidden":  {"init-z"},
			"init-z":  nil,
			"lint":    {"go-test"},
			"go-test": {"file.txt"},
		}

		got, err := forbiddenSet(targets, prereqs, names)
		require.NoError(t, err)
		assert.Equal(t, []string{"enable-workflows", "hidden", "init-z", "plan-y", "tag-x"}, got)
	})

	t.Run("宣言の無い規則も名前で分類に当たれば禁止し、宣言の無い許す規則は出さない", func(t *testing.T) {
		t.Parallel()
		targets := []target{{name: "enable-workflows"}, {name: "go-test"}}
		prereqs := map[string][]string{"ci-hidden": nil, "tf-init": {"go-test"}}

		got, err := forbiddenSet(targets, prereqs, names)
		require.NoError(t, err)
		assert.Equal(t, []string{"ci-hidden", "enable-workflows"}, got)
	})

	t.Run("名前の一覧の target が宣言に無ければ errUnknownName", func(t *testing.T) {
		t.Parallel()

		_, err := forbiddenSet([]target{{name: "tag-x"}}, nil, names)
		require.ErrorIs(t, err, errUnknownName)
	})

	t.Run("禁止が1件も無ければ errNoForbidden", func(t *testing.T) {
		t.Parallel()

		_, err := forbiddenSet([]target{{name: "go-test"}}, map[string][]string{"go-test": {"lint"}}, nil)
		require.ErrorIs(t, err, errNoForbidden)
	})
}

func Test_render(t *testing.T) {
	t.Parallel()

	want := strings.ReplaceAll(`# このファイルは make codex-rules-apply が生成する。手で編集しない。
# 正本は Makefile と .makefiles/ の `+"`.PHONY: <name> ## <説明>`"+` の宣言で、分類は scripts/codex-rules が持つ。

prefix_rule(
	pattern = ["make", [
		"apply-x",
		"tag-y",
	]],
	decision = "forbidden",
	justification = "`+justification+`",
	match = [["make", "apply-x"]],
)

prefix_rule(
	pattern = ["make", ["--silent", "-k", "-s"], [
		"apply-x",
		"tag-y",
	]],
	decision = "forbidden",
	justification = "`+justification+`",
	match = [["make", "--silent", "apply-x"]],
)
`, "\t", "    ")

	assert.Equal(t, want, render([]string{"apply-x", "tag-y"}))
}
