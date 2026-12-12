package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"terraform-aws-boilerplate/scripts/lib/testenv"
	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

const randomBlock = "provider \"registry.terraform.io/hashicorp/random\" {\n  version = \"3.6.0\"\n}\n"

func awsBlock(version, hash string) string {
	return fmt.Sprintf("provider %q {\n  version     = %q\n  constraints = \">= 6.0.0\"\n  hashes = [\n    %q,\n  ]\n}\n", awsProvider, version, hash)
}

// awsLock は、AWS Provider の block を別の Provider の block で挟んだ lock を返す。
func awsLock(version, hash string) string {
	return "# This file is maintained automatically by \"terraform init\".\n\n" + randomBlock + "\n" + awsBlock(version, hash) + "\n" + randomBlock
}

func Test_providerAddr_source(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		addr providerAddr
		want string
	}{
		"既定のレジストリはホストを省く": {
			addr: providerAddr{full: awsProvider, host: "registry.terraform.io", namespace: "hashicorp", name: "aws"}, want: "hashicorp/aws",
		},
		"ほかのホストはアドレスのまま": {
			addr: providerAddr{full: "example.com/acme/aws", host: "example.com", namespace: "acme", name: "aws"}, want: "example.com/acme/aws",
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, tt.addr.source())
		})
	}
}

func Test_parseProvider(t *testing.T) {
	t.Parallel()

	t.Run("3段に分ける", func(t *testing.T) {
		t.Parallel()
		got, err := parseProvider(awsProvider)
		require.NoError(t, err)
		assert.Equal(t, providerAddr{full: awsProvider, host: "registry.terraform.io", namespace: "hashicorp", name: "aws"}, got)
	})

	t.Run("形の違うアドレスは errUsage", func(t *testing.T) {
		t.Parallel()
		for name, addr := range map[string]string{
			"段が足りない":   "hashicorp/aws",
			"段が多い":     "registry.terraform.io/hashicorp/aws/x",
			"空の段":      "registry.terraform.io//aws",
			"引用符を含む":   `registry.terraform.io/hashicorp/a"ws`,
			"改行を含む":    "registry.terraform.io/hashicorp/aws\n",
			"親を指す段":    "registry.terraform.io/../aws",
			"空のアドレス":   "",
			"空白を含む段":   "registry.terraform.io/hashi corp/aws",
			"区切りで始まる段": "registry.terraform.io/-hashicorp/aws",
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				_, err := parseProvider(addr)
				require.ErrorIs(t, err, errUsage)
			})
		}
	})
}

func Test_parseLock(t *testing.T) {
	t.Parallel()

	t.Run("指定の Provider の block だけを版とともに取り出す", func(t *testing.T) {
		t.Parallel()
		got, err := parseLock("l.hcl", []byte(awsLock("6.2.0", "h1:a=")), awsProvider)
		require.NoError(t, err)
		assert.Equal(t, lockResult{found: true, version: "6.2.0", block: []byte(awsBlock("6.2.0", "h1:a="))}, got)
	})

	t.Run("pre-release の版を受ける", func(t *testing.T) {
		t.Parallel()
		got, err := parseLock("l.hcl", []byte(awsBlock("6.0.0-beta.1", "h1:a=")), awsProvider)
		require.NoError(t, err)
		assert.Equal(t, "6.0.0-beta.1", got.version)
	})

	t.Run("Provider の block を持たなければ found が false", func(t *testing.T) {
		t.Parallel()
		for name, src := range map[string]string{
			"別の Provider だけ": randomBlock,
			"空の lock":        "",
			"ラベルの数が違う block": "provider \"registry.terraform.io/hashicorp/aws\" \"x\" {\n  version = \"6.2.0\"\n}\n",
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				got, err := parseLock("l.hcl", []byte(src), awsProvider)
				require.NoError(t, err)
				assert.Equal(t, lockResult{}, got)
			})
		}
	})

	t.Run("読めない lock はエラー", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			src  string
			want error
		}{
			"構文の誤り":           {src: "provider \"" + awsProvider + "\" {\n", want: errLockSyntax},
			"block が2つ":       {src: awsBlock("6.2.0", "h1:a=") + awsBlock("6.3.0", "h1:b="), want: errDuplicateBlock},
			"version が無い":     {src: "provider \"" + awsProvider + "\" {\n  constraints = \">= 6.0.0\"\n}\n", want: errVersion},
			"version が参照":     {src: "provider \"" + awsProvider + "\" {\n  version = var.v\n}\n", want: errVersion},
			"version が補間":     {src: "provider \"" + awsProvider + "\" {\n  version = \"${var.v}\"\n}\n", want: errVersion},
			"version が数":      {src: "provider \"" + awsProvider + "\" {\n  version = 6\n}\n", want: errVersion},
			"version が版の形でない": {src: awsBlock("6.2", "h1:a="), want: errVersion},
			"version がパスを含む":  {src: awsBlock("../6.2.0", "h1:a="), want: errVersion},
			"version が空":      {src: awsBlock("", "h1:a="), want: errVersion},
		}
		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				_, err := parseLock("l.hcl", []byte(tt.src), awsProvider)
				require.ErrorIs(t, err, tt.want)
			})
		}
	})
}

func Test_readListed(t *testing.T) {
	t.Parallel()

	t.Run("lock の名前の行だけを正規化して読む", func(t *testing.T) {
		t.Parallel()
		p := writeFile(t, t.TempDir(), "found.txt", "./a/.terraform.lock.hcl\na/main.tf\nb//.terraform.lock.hcl\nc/x.terraform.lock.hcl\n")
		got, err := readListed(p)
		require.NoError(t, err)
		assert.Equal(t, []string{"a/.terraform.lock.hcl", "b/.terraform.lock.hcl"}, got)
	})

	t.Run("末尾の改行が無くても読む", func(t *testing.T) {
		t.Parallel()
		p := writeFile(t, t.TempDir(), "found.txt", "a/.terraform.lock.hcl")
		got, err := readListed(p)
		require.NoError(t, err)
		assert.Equal(t, []string{"a/.terraform.lock.hcl"}, got)
	})

	t.Run("空のファイルと lock の無い一覧は空の一覧", func(t *testing.T) {
		t.Parallel()
		got, err := readListed(writeFile(t, t.TempDir(), "found.txt", ""))
		require.NoError(t, err)
		assert.Empty(t, got)
		got, err = readListed(writeFile(t, t.TempDir(), "found.txt", "a/main.tf\n"))
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("形の誤りは errLockList", func(t *testing.T) {
		t.Parallel()
		for name, body := range map[string]string{
			"途中の空行":   "a\n\nb\n",
			"末尾の空行":   "a\n\n",
			"改行だけ":    "\n",
			"重複":      "a\nb\na\n",
			"正規化して重複": "a\n./a\n",
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				_, err := readListed(writeFile(t, t.TempDir(), "found.txt", body))
				require.ErrorIs(t, err, errLockList)
			})
		}
	})

	t.Run("読めなければエラー", func(t *testing.T) {
		t.Parallel()
		_, err := readListed(filepath.Join(t.TempDir(), "missing.txt"))
		require.ErrorIs(t, err, fs.ErrNotExist)
	})
}

func Test_gitLocks(t *testing.T) {
	t.Parallel()

	t.Run("root の下で追跡している lock だけを返す", func(t *testing.T) {
		t.Parallel()
		repo := t.TempDir()
		writeFile(t, repo, "usecases/a/.terraform.lock.hcl", "")
		writeFile(t, repo, "usecases/a/sub/.terraform.lock.hcl", "")
		writeFile(t, repo, "usecases/a/main.tf", "")
		writeFile(t, repo, "env/x/.terraform.lock.hcl", "")
		writeFile(t, repo, "other/.terraform.lock.hcl", "")
		writeFile(t, repo, "usecases/b/.terraform.lock.hcl", "")
		gitIn(t, repo, "init", "-q")
		gitIn(t, repo, "add", "usecases/a", "env", "other")
		got, err := gitLocks(repo, []string{"usecases", "env"})
		require.NoError(t, err)
		assert.Equal(t, []string{"env/x/.terraform.lock.hcl", "usecases/a/.terraform.lock.hcl", "usecases/a/sub/.terraform.lock.hcl"}, got)
	})

	t.Run("git のリポジトリでなければエラー", func(t *testing.T) {
		t.Parallel()
		_, err := gitLocks(filepath.Join(t.TempDir(), "none"), []string{"usecases"})
		require.Error(t, err)
	})
}

// noIgnore は、どのパスも無視されないと答える照会である。
var noIgnore ignoreChecker = func(string, []string) (map[string]bool, error) { return map[string]bool{}, nil }

// ignoreRepo は、lock の .gitignore の形（root でない lock を無視し、reference の lock を戻す）を持つ git のリポジトリを作る。
func ignoreRepo(t *testing.T) string {
	t.Helper()
	repo := t.TempDir()
	writeFile(t, repo, ".gitignore", "usecases/**/.terraform.lock.hcl\n!usecases/*/reference/.terraform.lock.hcl\n")
	gitIn(t, repo, "init", "-q")

	return repo
}

func Test_gitIgnored(t *testing.T) {
	t.Parallel()

	t.Run("直下の .gitignore の肯定の規則が無視するパスだけを返す", func(t *testing.T) {
		t.Parallel()
		repo := ignoreRepo(t)
		for _, rel := range []string{"usecases/a/m/.terraform.lock.hcl", "usecases/a/reference/.terraform.lock.hcl", "usecases/a/t/.terraform.lock.hcl", "env/x/.terraform.lock.hcl", "env/p/.terraform.lock.hcl"} {
			writeFile(t, repo, rel, "")
		}
		// 追跡しているファイルは、ignore の規則に当たっても無視の対象として答えられない（--no-index を付けない）。
		gitIn(t, repo, "add", "-f", "usecases/a/t/.terraform.lock.hcl")
		// 個人の除外（.git/info/exclude）だけに当たるパスは採らない。
		writeFile(t, repo, ".git/info/exclude", "env/p/.terraform.lock.hcl\n")
		got, err := gitIgnored(repo, []string{
			"usecases/a/m/.terraform.lock.hcl", "usecases/a/reference/.terraform.lock.hcl", "usecases/a/t/.terraform.lock.hcl",
			"env/x/.terraform.lock.hcl", "env/p/.terraform.lock.hcl",
		})
		require.NoError(t, err)
		assert.Equal(t, map[string]bool{"usecases/a/m/.terraform.lock.hcl": true}, got)
	})

	t.Run("否定の規則だけに当たる未追跡のパスは、終了コード 0 で出力されても無視としない", func(t *testing.T) {
		t.Parallel()
		repo := t.TempDir()
		writeFile(t, repo, ".gitignore", "usecases/**/.terraform.lock.hcl\n!usecases/a/keep/.terraform.lock.hcl\n")
		gitIn(t, repo, "init", "-q")
		writeFile(t, repo, "usecases/a/keep/.terraform.lock.hcl", "")
		cmd := exec.CommandContext(context.Background(), "git", "check-ignore", "-v", "-z", "--stdin")
		cmd.Dir = repo
		cmd.Stdin = strings.NewReader("usecases/a/keep/.terraform.lock.hcl\x00")
		raw, err := cmd.Output()
		require.NoError(t, err, "否定の規則に当たると、git は終了コード 0 で答える")
		assert.Equal(t, ".gitignore\x002\x00!usecases/a/keep/.terraform.lock.hcl\x00usecases/a/keep/.terraform.lock.hcl\x00", string(raw))
		got, err := gitIgnored(repo, []string{"usecases/a/keep/.terraform.lock.hcl"})
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("どれも無視されなければ空で、照会は失敗しない", func(t *testing.T) {
		t.Parallel()
		repo := ignoreRepo(t)
		writeFile(t, repo, "env/x/.terraform.lock.hcl", "")
		got, err := gitIgnored(repo, []string{"env/x/.terraform.lock.hcl"})
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("照会するパスが無ければ git を起動せずに空を返す", func(t *testing.T) {
		t.Parallel()
		got, err := gitIgnored(filepath.Join(t.TempDir(), "none"), nil)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("git のリポジトリでなければ errIgnoreQuery", func(t *testing.T) {
		t.Parallel()
		_, err := gitIgnored(filepath.Join(t.TempDir(), "none"), []string{"usecases/a/m/.terraform.lock.hcl"})
		require.ErrorIs(t, err, errIgnoreQuery)
	})
}

func Test_parseIgnored(t *testing.T) {
	t.Parallel()

	asked := []string{"a/l", "b/l", "c/l", "d/l"}
	t.Run("出所が直下の .gitignore で、否定でない規則の行だけを採る", func(t *testing.T) {
		t.Parallel()
		raw := ".gitignore\x001\x00a/**\x00a/l\x00" +
			".gitignore\x002\x00!b/l\x00b/l\x00" +
			".git/info/exclude\x001\x00c/l\x00c/l\x00" +
			"sub/.gitignore\x001\x00d/l\x00d/l\x00"
		got, err := parseIgnored([]byte(raw), asked)
		require.NoError(t, err)
		assert.Equal(t, map[string]bool{"a/l": true}, got)
	})

	t.Run("出力が空なら空", func(t *testing.T) {
		t.Parallel()
		got, err := parseIgnored(nil, asked)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	for name, raw := range map[string]string{
		"行番号が数字でない":            ".gitignore\x00x\x00a/**\x00a/l\x00",
		"行番号が0":                ".gitignore\x000\x00a/**\x00a/l\x00",
		"出所が空":                 "\x001\x00a/**\x00a/l\x00",
		"4つ揃っていて NUL で終わらない":   ".gitignore\x001\x00a/**\x00a/l",
		"4つずつに割り切れない":          ".gitignore\x001\x00a/**\x00",
		"正しい組の後ろに照会していないパスが続く": ".gitignore\x001\x00a/**\x00a/l\x00.gitignore\x001\x00a/**\x00z/l\x00",
		"照会していないパスを返す":         ".gitignore\x001\x00a/**\x00z/l\x00",
		"NUL で終わらず欠けている":       ".gitignore\x001\x00a/**",
	} {
		t.Run(name+"なら errIgnoreQuery", func(t *testing.T) {
			t.Parallel()
			_, err := parseIgnored([]byte(raw), asked)
			require.ErrorIs(t, err, errIgnoreQuery)
		})
	}
}

// exitError は、終了コード code で終わった子の *exec.ExitError を返す。
func exitError(t *testing.T, code int) error {
	t.Helper()
	err := exec.CommandContext(context.Background(), "sh", "-c", fmt.Sprintf("exit %d", code)).Run()
	require.Error(t, err)

	return err
}

func Test_checkIgnoreResult(t *testing.T) {
	t.Parallel()

	paths := []string{"a/l"}
	t.Run("終了コード 1 で出力が空なら、どれも無視されない", func(t *testing.T) {
		t.Parallel()
		got, err := checkIgnoreResult(nil, exitError(t, 1), paths)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("終了コード 0 なら出力を読む", func(t *testing.T) {
		t.Parallel()
		got, err := checkIgnoreResult([]byte(".gitignore\x001\x00a/**\x00a/l\x00"), nil, paths)
		require.NoError(t, err)
		assert.Equal(t, map[string]bool{"a/l": true}, got)
	})

	for name, tt := range map[string]struct {
		raw  []byte
		code int
	}{
		"終了コード 1 で出力を返す": {raw: []byte(".gitignore\x001\x00a/**\x00a/l\x00"), code: 1},
		"終了コード 128":      {code: 128},
	} {
		t.Run(name+"なら errIgnoreQuery", func(t *testing.T) {
			t.Parallel()
			_, err := checkIgnoreResult(tt.raw, exitError(t, tt.code), paths)
			require.ErrorIs(t, err, errIgnoreQuery)
		})
	}

	t.Run("起動できなければ errIgnoreQuery", func(t *testing.T) {
		t.Parallel()
		_, err := checkIgnoreResult(nil, exec.ErrNotFound, paths)
		require.ErrorIs(t, err, errIgnoreQuery)
	})
}

func Test_reconcile(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		args, listed []string
		want         string
	}{
		"一致":           {args: []string{"a", "b"}, listed: []string{"b", "a"}},
		"正規化で一致する":     {args: []string{"./a", "b/../c"}, listed: []string{"a", "c"}},
		"git の追跡にだけある": {args: []string{"a", "c", "b"}, listed: []string{"a"}, want: "git の追跡にだけある: [b c]、独立の走査にだけある: []"},
		"listed にだけある": {args: []string{"a"}, listed: []string{"a", "c", "b"}, want: "git の追跡にだけある: []、独立の走査にだけある: [b c]"},
		"両向き":          {args: []string{"a", "b"}, listed: []string{"a", "c"}, want: "git の追跡にだけある: [b]、独立の走査にだけある: [c]"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := reconcile(tt.args, tt.listed, "/base", noIgnore)
			if tt.want == "" {
				require.NoError(t, err)

				return
			}
			require.ErrorIs(t, err, errCountMismatch)
			assert.Contains(t, err.Error(), tt.want)
		})
	}

	t.Run("独立の走査にだけある lock のうち、無視されるものだけを数えない", func(t *testing.T) {
		t.Parallel()
		var asked []string
		ignored := func(base string, paths []string) (map[string]bool, error) {
			assert.Equal(t, "/base", base)
			asked = paths

			return map[string]bool{"c": true}, nil
		}
		err := reconcile([]string{"a", "b"}, []string{"a", "c", "d"}, "/base", ignored)
		require.ErrorIs(t, err, errCountMismatch)
		assert.Contains(t, err.Error(), "git の追跡にだけある: [b]、独立の走査にだけある: [d]")
		assert.Equal(t, []string{"c", "d"}, asked)
	})

	t.Run("root の lock は無視されても数え、照会にも渡さない", func(t *testing.T) {
		t.Parallel()
		var asked []string
		ignored := func(_ string, paths []string) (map[string]bool, error) {
			asked = paths

			return map[string]bool{"env/dev/.terraform.lock.hcl": true, "usecases/x/m/.terraform.lock.hcl": true}, nil
		}
		err := reconcile([]string{"env/stg/.terraform.lock.hcl"},
			[]string{"env/stg/.terraform.lock.hcl", "env/dev/.terraform.lock.hcl", "env/dev/identity/.terraform.lock.hcl", "usecases/x/reference/.terraform.lock.hcl", "usecases/x/m/.terraform.lock.hcl"},
			"/base", ignored)
		require.ErrorIs(t, err, errCountMismatch)
		assert.Contains(t, err.Error(), "独立の走査にだけある: [env/dev/.terraform.lock.hcl env/dev/identity/.terraform.lock.hcl usecases/x/reference/.terraform.lock.hcl]")
		assert.Equal(t, []string{"usecases/x/m/.terraform.lock.hcl"}, asked)
	})

	t.Run("無視される lock だけが独立の走査にあれば一致", func(t *testing.T) {
		t.Parallel()
		ignored := func(string, []string) (map[string]bool, error) { return map[string]bool{"c": true}, nil }
		require.NoError(t, reconcile([]string{"a"}, []string{"a", "c"}, "/base", ignored))
	})

	t.Run("独立の走査の側がすべて無視されても、git の追跡にだけある lock で落ちる", func(t *testing.T) {
		t.Parallel()
		ignored := func(string, []string) (map[string]bool, error) { return map[string]bool{"c": true}, nil }
		err := reconcile([]string{"a", "b"}, []string{"a", "c"}, "/base", ignored)
		require.ErrorIs(t, err, errCountMismatch)
		assert.Contains(t, err.Error(), "git の追跡にだけある: [b]、独立の走査にだけある: []")
	})

	t.Run("無視の照会は git の追跡にだけある lock を外さない", func(t *testing.T) {
		t.Parallel()
		ignored := func(string, []string) (map[string]bool, error) { return map[string]bool{"b": true}, nil }
		err := reconcile([]string{"a", "b"}, []string{"a"}, "/base", ignored)
		require.ErrorIs(t, err, errCountMismatch)
		assert.Contains(t, err.Error(), "git の追跡にだけある: [b]")
	})

	t.Run("独立の走査にだけある lock が無ければ照会しない", func(t *testing.T) {
		t.Parallel()
		ignored := func(string, []string) (map[string]bool, error) {
			t.Error("照会してはならない")

			return nil, nil
		}
		require.NoError(t, reconcile([]string{"a"}, []string{"a"}, "/base", ignored))
		require.ErrorIs(t, reconcile([]string{"a", "b"}, []string{"a"}, "/base", ignored), errCountMismatch)
	})

	t.Run("照会に失敗すれば、その失敗を返す", func(t *testing.T) {
		t.Parallel()
		boom := xerrors.Wrap(errIgnoreQuery, "boom")
		err := reconcile([]string{"a"}, []string{"a", "c"}, "/base", func(string, []string) (map[string]bool, error) { return nil, boom })
		require.ErrorIs(t, err, errIgnoreQuery)
		assert.NotErrorIs(t, err, errCountMismatch)
	})
}

func Test_versionsTF(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		addr   string
		source string
	}{
		"既定のレジストリはホストを省いた source": {addr: awsProvider, source: "hashicorp/aws"},
		"ほかのホストはアドレスのままの source":  {addr: "example.com/acme/aws", source: "example.com/acme/aws"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p, err := parseProvider(tt.addr)
			require.NoError(t, err)
			assert.Equal(t, `terraform {
	required_providers {
		aws = {
			source  = "`+tt.source+`"
			version = "6.2.0"
		}
	}
}
`, versionsTF(p, "6.2.0"))
		})
	}
}

func Test_needsFetch(t *testing.T) {
	t.Parallel()
	lock := []byte(awsBlock("6.2.0", "h1:a="))

	tests := map[string]struct {
		files map[string]string
		want  bool
	}{
		"何も無い":              {files: nil, want: true},
		"lock も schema も同じ": {files: map[string]string{lockName: string(lock), rawName: "{}"}, want: false},
		"lock が違う":          {files: map[string]string{lockName: awsBlock("6.2.0", "h1:b="), rawName: "{}"}, want: true},
		"schema が空":         {files: map[string]string{lockName: string(lock), rawName: ""}, want: true},
		"schema が無い":        {files: map[string]string{lockName: string(lock)}, want: true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			for n, body := range tt.files {
				writeFile(t, dir, n, body)
			}
			got, err := needsFetch(dir, lock)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}

	t.Run("既存の lock を読めなければエラー", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		require.NoError(t, os.Mkdir(filepath.Join(dir, lockName), 0o750))
		_, err := needsFetch(dir, lock)
		require.ErrorIs(t, err, syscall.EISDIR)
	})
}

// lockFixture は base に lock を置き、prepare の引数（-base・-listed・root）と、追跡している lock を返す偽の
// lister を返す。tracked が nil なら、置いた lock のすべてを追跡しているとする。
func lockFixture(t *testing.T, base string, locks map[string]string, tracked []string) ([]string, lockLister) {
	t.Helper()
	var listed []string
	for rel, body := range locks {
		writeFile(t, base, rel, body)
		listed = append(listed, rel)
	}
	if tracked == nil {
		tracked = listed
	}
	found := writeFile(t, base, "found.txt", strings.Join(append(listed, "a/main.tf"), "\n")+"\n")

	return []string{"-base", base, "-listed", found, "a", "b", "c", "d"}, func(string, []string) ([]string, error) { return tracked, nil }
}

func Test_prepare(t *testing.T) {
	t.Parallel()

	t.Run("版ごとに lock と versions.tf を置き、取り直す版を fetch.txt に書く", func(t *testing.T) {
		t.Parallel()
		base := t.TempDir()
		args, ls := lockFixture(t, base, map[string]string{
			"a/.terraform.lock.hcl": awsLock("6.2.0", "h1:a="),
			"b/.terraform.lock.hcl": randomBlock,
			"c/.terraform.lock.hcl": awsLock("6.2.0", "h1:other="),
			"d/.terraform.lock.hcl": awsLock("5.9.0", "h1:d="),
		}, []string{"a/.terraform.lock.hcl", "b/.terraform.lock.hcl", "c/.terraform.lock.hcl", "d/.terraform.lock.hcl"})
		dir := filepath.Join(base, "schema")
		var stderr bytes.Buffer
		require.NoError(t, prepare(append([]string{"-provider", awsProvider, "-out", dir}, args...), &stderr, ls, noIgnore))

		assert.Equal(t, filepath.Join(dir, "6.2.0")+"\n"+filepath.Join(dir, "5.9.0")+"\n", readFile(t, filepath.Join(dir, fetchName)))
		assert.Equal(t, "6.2.0\n5.9.0\n", readFile(t, filepath.Join(dir, versionsName)))
		assert.Equal(t, awsBlock("6.2.0", "h1:a="), readFile(t, filepath.Join(dir, "6.2.0", lockName)), "その版を持つ最初の lock の block")
		assert.Equal(t, awsBlock("5.9.0", "h1:d="), readFile(t, filepath.Join(dir, "5.9.0", lockName)))
		assert.Contains(t, readFile(t, filepath.Join(dir, "5.9.0", "versions.tf")), `version = "5.9.0"`)
		assert.Equal(t, "provider-schema prepare: "+awsProvider+" の版 6.2.0 5.9.0（lock 4 件、うち Provider の無い lock 1 件）、schema の取り直し 2 版\n", stderr.String())
	})

	t.Run("lock が同じで schema があれば取り直さず、lock が変われば schema を消す", func(t *testing.T) {
		t.Parallel()
		base := t.TempDir()
		locks := map[string]string{"a/.terraform.lock.hcl": awsLock("6.2.0", "h1:a="), "b/.terraform.lock.hcl": awsLock("5.9.0", "h1:b=")}
		rest, ls := lockFixture(t, base, locks, []string{"a/.terraform.lock.hcl", "b/.terraform.lock.hcl"})
		dir := filepath.Join(base, "schema")
		args := append([]string{"-provider", awsProvider, "-out", dir}, rest...)
		require.NoError(t, prepare(args, &bytes.Buffer{}, ls, noIgnore))
		writeFile(t, dir, "6.2.0/raw.json", "{}")
		writeFile(t, dir, "5.9.0/raw.json", "{}")

		require.NoError(t, prepare(args, &bytes.Buffer{}, ls, noIgnore))
		assert.Empty(t, readFile(t, filepath.Join(dir, fetchName)))
		assert.FileExists(t, filepath.Join(dir, "6.2.0", rawName))

		writeFile(t, base, "a/.terraform.lock.hcl", awsLock("6.2.0", "h1:changed="))
		require.NoError(t, prepare(args, &bytes.Buffer{}, ls, noIgnore))
		assert.Equal(t, filepath.Join(dir, "6.2.0")+"\n", readFile(t, filepath.Join(dir, fetchName)))
		assert.NoFileExists(t, filepath.Join(dir, "6.2.0", rawName))
		assert.Equal(t, awsBlock("6.2.0", "h1:changed="), readFile(t, filepath.Join(dir, "6.2.0", lockName)))
		assert.FileExists(t, filepath.Join(dir, "5.9.0", rawName))
	})

	t.Run("引数が足りなければ errUsage", func(t *testing.T) {
		t.Parallel()
		for name, args := range map[string][]string{
			"-provider が無い":   {"-out", "d", "-base", ".", "-listed", "f", "r"},
			"-out が無い":        {"-provider", awsProvider, "-base", ".", "-listed", "f", "r"},
			"-base が無い":       {"-provider", awsProvider, "-out", "d", "-listed", "f", "r"},
			"-listed が無い":     {"-provider", awsProvider, "-out", "d", "-base", ".", "r"},
			"root が無い":        {"-provider", awsProvider, "-out", "d", "-base", ".", "-listed", "f"},
			"-provider の形が違う": {"-provider", "aws", "-out", "d", "-base", ".", "-listed", "f", "r"},
			"知らないフラグ":         {"-x", "-provider", awsProvider, "-out", "d", "-base", ".", "-listed", "f", "r"},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				require.ErrorIs(t, prepare(args, &bytes.Buffer{}, func(string, []string) ([]string, error) { return []string{"x"}, nil }, noIgnore), errUsage)
			})
		}
	})

	t.Run("失敗した実行は何も書かない", func(t *testing.T) {
		t.Parallel()

		good := awsLock("6.2.0", "h1:a=")
		tests := map[string]struct {
			locks map[string]string
			want  error
		}{
			"追跡している lock が0件":   {want: errNoLocks},
			"構文の誤り":             {locks: map[string]string{"a": good, "b": "provider \"x\" {\n"}, want: errLockSyntax},
			"version の無い block": {locks: map[string]string{"a": good, "b": "provider \"" + awsProvider + "\" {\n}\n"}, want: errVersion},
			"版の形でない version":    {locks: map[string]string{"a": good, "b": awsBlock("6.2.0/../../x", "h1:a=")}, want: errVersion},
			"Provider の版が1つも無い": {locks: map[string]string{"a": randomBlock, "b": ""}, want: errNoVersions},
		}
		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				base := t.TempDir()
				locks := map[string]string{}
				tracked := []string{}
				for _, n := range []string{"a", "b"} {
					if body, ok := tt.locks[n]; ok {
						locks[n+"/.terraform.lock.hcl"] = body
						tracked = append(tracked, n+"/.terraform.lock.hcl")
					}
				}
				rest, ls := lockFixture(t, base, locks, tracked)
				dir := filepath.Join(base, "schema")
				err := prepare(append([]string{"-provider", awsProvider, "-out", dir}, rest...), &bytes.Buffer{}, ls, noIgnore)
				require.ErrorIs(t, err, tt.want)
				assert.NoDirExists(t, dir)
			})
		}
	})

	t.Run("git の一覧を取れなければ失敗し、何も書かない", func(t *testing.T) {
		t.Parallel()
		base := t.TempDir()
		rest, _ := lockFixture(t, base, map[string]string{"a/.terraform.lock.hcl": awsLock("6.2.0", "h1:a=")}, nil)
		dir := filepath.Join(base, "schema")
		boom := errors.New("git が無い")
		err := prepare(append([]string{"-provider", awsProvider, "-out", dir}, rest...), &bytes.Buffer{}, func(string, []string) ([]string, error) { return nil, boom }, noIgnore)
		require.ErrorIs(t, err, boom)
		assert.NoDirExists(t, dir)
	})

	t.Run("追跡している lock を読めなければ失敗し、何も書かない", func(t *testing.T) {
		t.Parallel()
		base := t.TempDir()
		found := writeFile(t, base, "found.txt", "a/.terraform.lock.hcl\n")
		dir := filepath.Join(base, "schema")
		err := prepare([]string{"-provider", awsProvider, "-out", dir, "-base", base, "-listed", found, "a"}, &bytes.Buffer{},
			func(string, []string) ([]string, error) { return []string{"a/.terraform.lock.hcl"}, nil }, noIgnore)
		require.ErrorIs(t, err, fs.ErrNotExist)
		assert.NoDirExists(t, dir)
	})

	t.Run("-listed を読めなければ失敗し、何も書かない", func(t *testing.T) {
		t.Parallel()
		base := t.TempDir()
		_, ls := lockFixture(t, base, map[string]string{"a/.terraform.lock.hcl": awsLock("6.2.0", "h1:a=")}, nil)
		dir := filepath.Join(base, "schema")
		err := prepare([]string{"-provider", awsProvider, "-out", dir, "-base", base, "-listed", filepath.Join(base, "missing.txt"), "a"}, &bytes.Buffer{}, ls, noIgnore)
		require.ErrorIs(t, err, fs.ErrNotExist)
		assert.NoDirExists(t, dir)
	})

	t.Run("lock の一覧が git の追跡と食い違えば失敗し、何も書かない", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			tracked []string
			want    error
		}{
			"git の追跡にだけある": {tracked: []string{"a/.terraform.lock.hcl", "b/.terraform.lock.hcl", "c/.terraform.lock.hcl"}, want: errCountMismatch},
			"独立の走査にだけある":   {tracked: []string{"a/.terraform.lock.hcl"}, want: errCountMismatch},
		}
		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				base := t.TempDir()
				rest, ls := lockFixture(t, base, map[string]string{
					"a/.terraform.lock.hcl": awsLock("6.2.0", "h1:a="),
					"b/.terraform.lock.hcl": awsLock("5.9.0", "h1:b="),
				}, tt.tracked)
				dir := filepath.Join(base, "schema")
				err := prepare(append([]string{"-provider", awsProvider, "-out", dir}, rest...), &bytes.Buffer{}, ls, noIgnore)
				require.ErrorIs(t, err, tt.want)
				assert.NoDirExists(t, dir)
			})
		}
	})

	t.Run("git が無視する lock が作業ツリーに残っていても、追跡している lock から版を取り出す", func(t *testing.T) {
		t.Parallel()
		repo := ignoreRepo(t)
		writeFile(t, repo, "usecases/a/reference/.terraform.lock.hcl", awsLock("6.2.0", "h1:a="))
		writeFile(t, repo, "usecases/a/internal/m/.terraform.lock.hcl", awsLock("5.9.0", "h1:m="))
		gitIn(t, repo, "add", ".gitignore", "usecases/a/reference/.terraform.lock.hcl")
		found := writeFile(t, t.TempDir(), "found.txt", "usecases/a/internal/m/.terraform.lock.hcl\nusecases/a/reference/.terraform.lock.hcl\n")
		dir := filepath.Join(t.TempDir(), "schema")
		require.NoError(t, prepare([]string{"-provider", awsProvider, "-out", dir, "-base", repo, "-listed", found, "usecases"}, &bytes.Buffer{}, gitLocks, gitIgnored))
		assert.Equal(t, "6.2.0\n", readFile(t, filepath.Join(dir, versionsName)))
	})

	t.Run("否定の規則が戻す lock が追跡されていなければ、無視の照会を経ても errCountMismatch", func(t *testing.T) {
		t.Parallel()
		repo := ignoreRepo(t)
		writeFile(t, repo, "usecases/a/reference/.terraform.lock.hcl", awsLock("6.2.0", "h1:a="))
		writeFile(t, repo, "usecases/b/reference/.terraform.lock.hcl", awsLock("6.2.0", "h1:b="))
		gitIn(t, repo, "add", ".gitignore", "usecases/a/reference/.terraform.lock.hcl")
		found := writeFile(t, t.TempDir(), "found.txt", "usecases/a/reference/.terraform.lock.hcl\nusecases/b/reference/.terraform.lock.hcl\n")
		dir := filepath.Join(t.TempDir(), "schema")
		err := prepare([]string{"-provider", awsProvider, "-out", dir, "-base", repo, "-listed", found, "usecases"}, &bytes.Buffer{}, gitLocks, gitIgnored)
		require.ErrorIs(t, err, errCountMismatch)
		assert.Contains(t, err.Error(), "独立の走査にだけある: [usecases/b/reference/.terraform.lock.hcl]")
		assert.NoDirExists(t, dir)
	})

	t.Run(".gitignore から root の lock の例外が消えて追跡から外れれば、無視の照会を経ても errCountMismatch", func(t *testing.T) {
		t.Parallel()
		repo := t.TempDir()
		// `!env/*/.terraform.lock.hcl` を消した形。env/dev の lock は無視され、追跡されていない。
		writeFile(t, repo, ".gitignore", "env/**/.terraform.lock.hcl\n!env/stg/.terraform.lock.hcl\n")
		gitIn(t, repo, "init", "-q")
		writeFile(t, repo, "env/stg/.terraform.lock.hcl", awsLock("6.2.0", "h1:s="))
		writeFile(t, repo, "env/dev/.terraform.lock.hcl", awsLock("6.2.0", "h1:d="))
		gitIn(t, repo, "add", ".gitignore", "env/stg/.terraform.lock.hcl")
		found := writeFile(t, t.TempDir(), "found.txt", "env/dev/.terraform.lock.hcl\nenv/stg/.terraform.lock.hcl\n")
		dir := filepath.Join(t.TempDir(), "schema")
		err := prepare([]string{"-provider", awsProvider, "-out", dir, "-base", repo, "-listed", found, "env"}, &bytes.Buffer{}, gitLocks, gitIgnored)
		require.ErrorIs(t, err, errCountMismatch)
		assert.Contains(t, err.Error(), "独立の走査にだけある: [env/dev/.terraform.lock.hcl]")
		assert.NoDirExists(t, dir)
	})

	t.Run("否定の規則が戻す root でない lock が追跡されていなければ errCountMismatch", func(t *testing.T) {
		t.Parallel()
		repo := t.TempDir()
		writeFile(t, repo, ".gitignore", "usecases/**/.terraform.lock.hcl\n!usecases/a/keep/.terraform.lock.hcl\n")
		gitIn(t, repo, "init", "-q")
		writeFile(t, repo, "usecases/a/reference/.terraform.lock.hcl", awsLock("6.2.0", "h1:a="))
		writeFile(t, repo, "usecases/a/keep/.terraform.lock.hcl", awsLock("6.2.0", "h1:k="))
		gitIn(t, repo, "add", ".gitignore")
		gitIn(t, repo, "add", "-f", "usecases/a/reference/.terraform.lock.hcl")
		found := writeFile(t, t.TempDir(), "found.txt", "usecases/a/keep/.terraform.lock.hcl\nusecases/a/reference/.terraform.lock.hcl\n")
		dir := filepath.Join(t.TempDir(), "schema")
		err := prepare([]string{"-provider", awsProvider, "-out", dir, "-base", repo, "-listed", found, "usecases"}, &bytes.Buffer{}, gitLocks, gitIgnored)
		require.ErrorIs(t, err, errCountMismatch)
		assert.Contains(t, err.Error(), "独立の走査にだけある: [usecases/a/keep/.terraform.lock.hcl]")
		assert.NoDirExists(t, dir)
	})

	t.Run("無視される写しだけがあって追跡している lock が0件なら errNoLocks", func(t *testing.T) {
		t.Parallel()
		repo := ignoreRepo(t)
		writeFile(t, repo, "usecases/a/m/.terraform.lock.hcl", awsLock("6.2.0", "h1:m="))
		gitIn(t, repo, "add", ".gitignore")
		found := writeFile(t, t.TempDir(), "found.txt", "usecases/a/m/.terraform.lock.hcl\n")
		dir := filepath.Join(t.TempDir(), "schema")
		err := prepare([]string{"-provider", awsProvider, "-out", dir, "-base", repo, "-listed", found, "usecases"}, &bytes.Buffer{}, gitLocks, gitIgnored)
		require.ErrorIs(t, err, errNoLocks)
		assert.NoDirExists(t, dir)
	})

	t.Run("無視の照会に失敗すれば失敗し、何も書かない", func(t *testing.T) {
		t.Parallel()
		base := t.TempDir()
		rest, ls := lockFixture(t, base, map[string]string{
			"a/.terraform.lock.hcl": awsLock("6.2.0", "h1:a="),
			"b/.terraform.lock.hcl": awsLock("5.9.0", "h1:b="),
		}, []string{"a/.terraform.lock.hcl"})
		dir := filepath.Join(base, "schema")
		err := prepare(append([]string{"-provider", awsProvider, "-out", dir}, rest...), &bytes.Buffer{}, ls,
			func(string, []string) (map[string]bool, error) { return nil, xerrors.Wrap(errIgnoreQuery, "boom") })
		require.ErrorIs(t, err, errIgnoreQuery)
		assert.NoDirExists(t, dir)
	})

	t.Run("書き込めなければ失敗し、取り直す版を書かない", func(t *testing.T) {
		t.Parallel()
		testenv.RequireNonRoot(t, "特権実行では読み取り専用ディレクトリへも書けるため検証できない")
		base := t.TempDir()
		rest, ls := lockFixture(t, base, map[string]string{"a/.terraform.lock.hcl": awsLock("6.2.0", "h1:a=")}, nil)
		dir := filepath.Join(base, "schema")
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "6.2.0"), 0o750))
		require.NoError(t, os.Chmod(dir, 0o500))
		t.Cleanup(func() { _ = os.Chmod(dir, 0o750) })
		err := prepare(append([]string{"-provider", awsProvider, "-out", dir}, rest...), &bytes.Buffer{}, ls, noIgnore)
		require.ErrorIs(t, err, fs.ErrPermission)
		assert.NoFileExists(t, filepath.Join(dir, versionsName))
		assert.NoFileExists(t, filepath.Join(dir, fetchName))
	})
}

// gitIn は dir で git を走らせる。
func gitIn(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.CommandContext(context.Background(), "git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
}
