package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/misetoml"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/testenv"
)

const (
	shaA = "0a3f8f12f4d894ba5013c7d445136eec5260dcffb63477247ca9b1c23d4fe27f"
	shaB = "57f5f13647270dd55f4c463b5ad8e6e9157fc0463bb1ac62216da7c18531cb5b"
	shaC = "1111111111111111111111111111111111111111111111111111111111111111"
	shaD = "2222222222222222222222222222222222222222222222222222222222222222"
)

const soundMise = `min_version = "2026.11.7"

[tools]
go = "1.27.4"
`

// editorconfig-checker-disable -- raw string の fixture は埋め込んだシェルと YAML の字下げを持つ。撤回: fixture を外部ファイルへ移したとき

// soundDockerfile は写しを持つ Dockerfile。**レシピの継続行の字下げと行末の `; \` を含める** —— 置換で前置きや
// 後置きが落ちる欠陥は、そこにしか現れない。
const soundDockerfile = `# mise_version="0.0.0" はコメントであって写しではない
RUN set -eu; \
    mise_version="2026.11.7"; \
    mise_sha256_amd64="` + shaA + `"; \
    mise_sha256_arm64="` + shaB + `"; \
    true
`

const soundAction = `    - uses: actions/cache@0000000000000000000000000000000000000000 # v6.1.0
      with:
        key: mise-${{ runner.os }}-${{ runner.arch }}-2026.11.7-0a3f8f12
    - env:
        MISE_VERSION: 2026.11.7
        MISE_SHA256: ` + shaA + `
`

// editorconfig-checker-enable

func newRepo(t *testing.T, mise, dockerfileBody, actionBody string) string {
	t.Helper()
	root := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, miseFile), []byte(mise), 0o600))
	require.NoError(t, os.MkdirAll(filepath.Join(root, "docker", "tools"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(root, dockerfile), []byte(dockerfileBody), 0o600))
	require.NoError(t, os.MkdirAll(filepath.Join(root, ".github", "actions", "setup-mise"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(root, actionFile), []byte(actionBody), 0o600))

	return root
}

func readFile(t *testing.T, root, rel string) string {
	t.Helper()
	got, err := os.ReadFile(filepath.Join(root, rel))
	require.NoError(t, err)

	return string(got)
}

type requests struct {
	mu    sync.Mutex
	paths []string
	auths []string
}

func (r *requests) snapshot() ([]string, []string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	return append([]string(nil), r.paths...), append([]string(nil), r.auths...)
}

func releaseServer(t *testing.T, tag string, assets map[string]string) (*httptest.Server, *requests) {
	t.Helper()
	rec := &requests{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.mu.Lock()
		rec.paths = append(rec.paths, r.URL.Path)
		rec.auths = append(rec.auths, r.Header.Get("Authorization"))
		rec.mu.Unlock()
		if r.URL.Path != "/repos/jdx/mise/releases/tags/"+tag {
			http.NotFound(w, r)

			return
		}
		var parts []string
		for name, digest := range assets {
			parts = append(parts, fmt.Sprintf(`{"name":%q,"digest":%q}`, name, digest))
		}
		_, _ = fmt.Fprintf(w, `{"assets":[%s]}`, strings.Join(parts, ","))
	}))
	t.Cleanup(srv.Close)

	return srv, rec
}

func ghFor(srv *httptest.Server) githubAPI {
	return githubAPI{base: srv.URL, client: srv.Client()}
}

func bothAssets(version, amd, arm string) map[string]string {
	return map[string]string{
		"mise-v" + version + "-linux-x64":      "sha256:" + amd,
		"mise-v" + version + "-linux-arm64":    "sha256:" + arm,
		"mise-v" + version + "-linux-x64-musl": "sha256:" + shaD,
	}
}

func Test_shellVarRe(t *testing.T) {
	t.Parallel()

	t.Run("継続行のシェル変数の値を第2群に取り、コメント行は取らない", func(t *testing.T) {
		t.Parallel()

		m := shellVarRe("mise_version").FindAllStringSubmatch(soundDockerfile, -1)

		require.Len(t, m, 1)
		assert.Equal(t, "2026.11.7", m[0][2])
		assert.Equal(t, "    mise_version=\"", m[0][1])
	})

	t.Run("名前の一部が一致するだけの変数は取らない", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, shellVarRe("mise_version").FindAllString(`x_mise_version="1"`, -1))
	})
}

func Test_envVarRe(t *testing.T) {
	t.Parallel()

	t.Run("env の値を第2群に取る", func(t *testing.T) {
		t.Parallel()

		m := envVarRe("MISE_SHA256").FindAllStringSubmatch(soundAction, -1)

		require.Len(t, m, 1)
		assert.Equal(t, shaA, m[0][2])
	})

	t.Run("名前の後ろに続く別の名前は取らない", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, envVarRe("MISE_VERSION").FindAllString("  MISE_VERSION_X: 1\n", -1))
	})
}

func Test_run(t *testing.T) {
	t.Parallel()

	t.Run("check は写しが揃っていれば成功し、照合した写しを名乗る", func(t *testing.T) {
		t.Parallel()
		root := newRepo(t, soundMise, soundDockerfile, soundAction)
		var out bytes.Buffer

		err := run(context.Background(), []string{"check"}, root, githubAPI{}, &out)

		require.NoError(t, err)
		assert.Contains(t, out.String(), "mise 2026.11.7")
		assert.Contains(t, out.String(), "Dockerfile（2件）")
	})

	t.Run("check は Dockerfile の版のずれを errDrift にする", func(t *testing.T) {
		t.Parallel()
		root := newRepo(t, soundMise, strings.Replace(soundDockerfile, `mise_version="2026.11.7"`, `mise_version="2026.11.6"`, 1), soundAction)
		var out bytes.Buffer

		err := run(context.Background(), []string{"check"}, root, githubAPI{}, &out)

		require.ErrorIs(t, err, errDrift)
		assert.Contains(t, out.String(), "❌ pin-mise: ")
		assert.Contains(t, out.String(), `mise_version="2026.11.6"（宣言は 2026.11.7）`)
		assert.Contains(t, out.String(), "make pin-mise-resolve")
	})

	t.Run("check は複数のずれを1行に並べる", func(t *testing.T) {
		t.Parallel()
		root := newRepo(t, soundMise,
			strings.Replace(soundDockerfile, `mise_version="2026.11.7"`, `mise_version="2026.11.6"`, 1),
			strings.Replace(soundAction, "MISE_VERSION: 2026.11.7", "MISE_VERSION: 2026.11.5", 1))
		var out bytes.Buffer

		err := run(context.Background(), []string{"check"}, root, githubAPI{}, &out)

		require.ErrorIs(t, err, errDrift)
		assert.Contains(t, out.String(), `mise_version="2026.11.6"（宣言は 2026.11.7）, `)
		assert.Contains(t, out.String(), `MISE_VERSION="2026.11.5"`)
	})

	t.Run("check は setup-mise の版のずれを errDrift にする", func(t *testing.T) {
		t.Parallel()
		root := newRepo(t, soundMise, soundDockerfile, strings.Replace(soundAction, "MISE_VERSION: 2026.11.7", "MISE_VERSION: 2026.11.6", 1))

		var out bytes.Buffer

		err := run(context.Background(), []string{"check"}, root, githubAPI{}, &out)

		require.ErrorIs(t, err, errDrift)
		assert.Contains(t, out.String(), `MISE_VERSION="2026.11.6"（宣言は 2026.11.7）`)
	})

	t.Run("resolve は2つの写しを宣言の版と Release の digest で書く", func(t *testing.T) {
		t.Parallel()
		root := newRepo(t, strings.Replace(soundMise, "2026.11.7", "2026.12.0", 1), soundDockerfile, soundAction)
		srv, _ := releaseServer(t, "v2026.12.0", bothAssets("2026.12.0", shaC, shaD))
		var out bytes.Buffer

		err := run(context.Background(), []string{"resolve"}, root, ghFor(srv), &out)

		require.NoError(t, err)
		docker := readFile(t, root, dockerfile)
		action := readFile(t, root, actionFile)
		assert.Contains(t, docker, `    mise_version="2026.12.0"; \`)
		assert.Contains(t, docker, `    mise_sha256_amd64="`+shaC+`"; \`)
		assert.Contains(t, docker, `    mise_sha256_arm64="`+shaD+`"; \`)
		assert.Contains(t, action, "        MISE_VERSION: 2026.12.0\n")
		assert.Contains(t, action, "        MISE_SHA256: "+shaC+"\n")
		assert.Contains(t, action, "-2026.12.0-11111111\n")
		assert.Contains(t, out.String(), "書きました")
		assert.NotContains(t, out.String(), "固定済み")
		require.NoError(t, run(context.Background(), []string{"check"}, root, githubAPI{}, &bytes.Buffer{}))
	})

	t.Run("resolve は action だけがずれていれば、Dockerfile を変えずに action だけを書く", func(t *testing.T) {
		t.Parallel()
		stale := strings.Replace(soundAction, "MISE_VERSION: 2026.11.7", "MISE_VERSION: 2026.11.6", 1)
		root := newRepo(t, soundMise, soundDockerfile, stale)
		srv, _ := releaseServer(t, "v2026.11.7", bothAssets("2026.11.7", shaA, shaB))

		require.NoError(t, run(context.Background(), []string{"resolve"}, root, ghFor(srv), &bytes.Buffer{}))

		assert.Equal(t, soundDockerfile, readFile(t, root, dockerfile))
		assert.Equal(t, soundAction, readFile(t, root, actionFile))
	})

	t.Run("resolve は Dockerfile だけがずれていれば、action を変えずに Dockerfile だけを書く", func(t *testing.T) {
		t.Parallel()
		stale := strings.Replace(soundDockerfile, `mise_version="2026.11.7"`, `mise_version="2026.11.6"`, 1)
		root := newRepo(t, soundMise, stale, soundAction)
		srv, _ := releaseServer(t, "v2026.11.7", bothAssets("2026.11.7", shaA, shaB))

		require.NoError(t, run(context.Background(), []string{"resolve"}, root, ghFor(srv), &bytes.Buffer{}))

		assert.Equal(t, soundDockerfile, readFile(t, root, dockerfile))
		assert.Equal(t, soundAction, readFile(t, root, actionFile))
	})

	// rename はファイルの権限を見ないので、親ディレクトリを読み取り専用にする（Test Strategy）。
	for name, dir := range map[string][]string{
		"Dockerfile の置き場": {"docker", "tools"},
		"setup-mise の置き場": {".github", "actions", "setup-mise"},
	} {
		t.Run("resolve は"+name+"に書けなければエラーにし、どちらのファイルも書き換えない", func(t *testing.T) {
			t.Parallel()
			testenv.RequireNonRoot(t, "root は読み取り専用のディレクトリにも書ける")
			root := newRepo(t, strings.Replace(soundMise, "2026.11.7", "2026.12.0", 1), soundDockerfile, soundAction)
			srv, _ := releaseServer(t, "v2026.12.0", bothAssets("2026.12.0", shaC, shaD))
			locked := filepath.Join(append([]string{root}, dir...)...)
			require.NoError(t, os.Chmod(locked, 0o500))
			t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
			var out bytes.Buffer

			err := run(context.Background(), []string{"resolve"}, root, ghFor(srv), &out)

			require.Error(t, err)
			assert.Equal(t, soundDockerfile, readFile(t, root, dockerfile))
			assert.Equal(t, soundAction, readFile(t, root, actionFile))
			assert.NotContains(t, out.String(), "✅")
		})
	}

	t.Run("resolve は写しの形が崩れていれば Release を取らず、どちらのファイルも書かない", func(t *testing.T) {
		t.Parallel()
		broken := "ARG MISE_VERSION=v2026.11.7\n" + soundDockerfile
		root := newRepo(t, soundMise, broken, soundAction)
		srv, rec := releaseServer(t, "v2026.11.7", bothAssets("2026.11.7", shaA, shaB))

		err := run(context.Background(), []string{"resolve"}, root, ghFor(srv), &bytes.Buffer{})

		require.ErrorIs(t, err, errShape)
		paths, _ := rec.snapshot()
		assert.Empty(t, paths)
		assert.Equal(t, broken, readFile(t, root, dockerfile))
	})

	t.Run("resolve は min_version が x.y.z でなければ Release を取らない", func(t *testing.T) {
		t.Parallel()
		root := newRepo(t, strings.Replace(soundMise, "2026.11.7", "2026.11", 1), soundDockerfile, soundAction)
		srv, rec := releaseServer(t, "v2026.11", nil)

		err := run(context.Background(), []string{"resolve"}, root, ghFor(srv), &bytes.Buffer{})

		require.ErrorIs(t, err, errShape)
		paths, _ := rec.snapshot()
		assert.Empty(t, paths)
	})

	t.Run("引数が2つなら errUsage", func(t *testing.T) {
		t.Parallel()

		require.ErrorIs(t, run(context.Background(), []string{"check", "extra"}, t.TempDir(), githubAPI{}, &bytes.Buffer{}), errUsage)
	})

	t.Run("resolve は変化が無ければ書かずに成功する", func(t *testing.T) {
		t.Parallel()
		root := newRepo(t, soundMise, soundDockerfile, soundAction)
		srv, _ := releaseServer(t, "v2026.11.7", bothAssets("2026.11.7", shaA, shaB))
		var out bytes.Buffer

		err := run(context.Background(), []string{"resolve"}, root, ghFor(srv), &out)

		require.NoError(t, err)
		assert.Contains(t, out.String(), "固定済み")
		assert.Equal(t, soundDockerfile, readFile(t, root, dockerfile))
		assert.Equal(t, soundAction, readFile(t, root, actionFile))
	})

	t.Run("resolve は同じ版の digest の差し替えを errReplaced にし、どちらのファイルも書かない", func(t *testing.T) {
		t.Parallel()
		root := newRepo(t, soundMise, soundDockerfile, soundAction)
		srv, _ := releaseServer(t, "v2026.11.7", bothAssets("2026.11.7", shaC, shaB))

		err := run(context.Background(), []string{"resolve"}, root, ghFor(srv), &bytes.Buffer{})

		require.ErrorIs(t, err, errReplaced)
		assert.Equal(t, soundDockerfile, readFile(t, root, dockerfile))
		assert.Equal(t, soundAction, readFile(t, root, actionFile))
	})

	t.Run("resolve は Release の失敗を errRelease にし、どちらのファイルも書かない", func(t *testing.T) {
		t.Parallel()
		root := newRepo(t, strings.Replace(soundMise, "2026.11.7", "2026.12.0", 1), soundDockerfile, soundAction)
		srv, _ := releaseServer(t, "v9.9.9", nil)

		err := run(context.Background(), []string{"resolve"}, root, ghFor(srv), &bytes.Buffer{})

		require.ErrorIs(t, err, errRelease)
		assert.Equal(t, soundDockerfile, readFile(t, root, dockerfile))
		assert.Equal(t, soundAction, readFile(t, root, actionFile))
	})

	t.Run("引数が無ければ errUsage", func(t *testing.T) {
		t.Parallel()

		require.ErrorIs(t, run(context.Background(), nil, t.TempDir(), githubAPI{}, &bytes.Buffer{}), errUsage)
	})

	t.Run("知らない subcommand は errUsage", func(t *testing.T) {
		t.Parallel()

		require.ErrorIs(t, run(context.Background(), []string{"apply"}, t.TempDir(), githubAPI{}, &bytes.Buffer{}), errUsage)
	})

	t.Run("mise.toml が読めなければエラー", func(t *testing.T) {
		t.Parallel()

		err := run(context.Background(), []string{"check"}, t.TempDir(), githubAPI{}, &bytes.Buffer{})

		require.ErrorIs(t, err, os.ErrNotExist)
	})

	t.Run("Dockerfile が読めなければエラー", func(t *testing.T) {
		t.Parallel()
		root := newRepo(t, soundMise, soundDockerfile, soundAction)
		require.NoError(t, os.Remove(filepath.Join(root, dockerfile)))

		err := run(context.Background(), []string{"check"}, root, githubAPI{}, &bytes.Buffer{})

		require.ErrorIs(t, err, os.ErrNotExist)
	})

	t.Run("setup-mise が読めなければエラー", func(t *testing.T) {
		t.Parallel()
		root := newRepo(t, soundMise, soundDockerfile, soundAction)
		require.NoError(t, os.Remove(filepath.Join(root, actionFile)))

		err := run(context.Background(), []string{"check"}, root, githubAPI{}, &bytes.Buffer{})

		require.ErrorIs(t, err, os.ErrNotExist)
	})

	t.Run("Dockerfile の写しが読めなければ errShape", func(t *testing.T) {
		t.Parallel()
		root := newRepo(t, soundMise, "RUN true\n", soundAction)

		err := run(context.Background(), []string{"check"}, root, githubAPI{}, &bytes.Buffer{})

		require.ErrorIs(t, err, errShape)
	})

	t.Run("setup-mise の写しが読めなければ errShape", func(t *testing.T) {
		t.Parallel()
		root := newRepo(t, soundMise, soundDockerfile, "runs: {}\n")

		err := run(context.Background(), []string{"check"}, root, githubAPI{}, &bytes.Buffer{})

		require.ErrorIs(t, err, errShape)
	})
}

func Test_declaredVersion(t *testing.T) {
	t.Parallel()

	write := func(t *testing.T, body string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), miseFile)
		require.NoError(t, os.WriteFile(path, []byte(body), 0o600))

		return path
	}

	t.Run("最上位の min_version を返す", func(t *testing.T) {
		t.Parallel()

		got, err := declaredVersion(write(t, soundMise))

		require.NoError(t, err)
		assert.Equal(t, "2026.11.7", got)
	})

	t.Run("min_version が無ければ errShape", func(t *testing.T) {
		t.Parallel()

		_, err := declaredVersion(write(t, "[tools]\ngo = \"1\"\n"))

		require.ErrorIs(t, err, errShape)
	})

	t.Run("節の中にしか min_version が無ければ errShape", func(t *testing.T) {
		t.Parallel()

		_, err := declaredVersion(write(t, "[tools]\nmin_version = \"2026.11.7\"\n"))

		require.ErrorIs(t, err, errShape)
	})

	for name, v := range map[string]string{
		"2桁の版は errShape":    "2026.11",
		"前置きの v は errShape": "v2026.11.7",
		"4つ組の版は errShape":   "2026.11.7.1",
		"接尾辞付きの版は errShape": "2026.11.7-rc1",
		"下限の幅は errShape":    ">=2026.11.7",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := declaredVersion(write(t, fmt.Sprintf("min_version = %q\n", v)))

			require.ErrorIs(t, err, errShape)
		})
	}

	t.Run("空の版は misetoml.ErrInvalidMinVersion", func(t *testing.T) {
		t.Parallel()

		_, err := declaredVersion(write(t, "min_version = \"\"\n"))

		require.ErrorIs(t, err, misetoml.ErrInvalidMinVersion)
	})

	t.Run("表の形は misetoml.ErrInvalidMinVersion", func(t *testing.T) {
		t.Parallel()

		_, err := declaredVersion(write(t, "min_version = { hard = \"2026.11.7\" }\n"))

		require.ErrorIs(t, err, misetoml.ErrInvalidMinVersion)
	})
}

func Test_findOne(t *testing.T) {
	t.Parallel()

	re := envVarRe("MISE_VERSION")

	t.Run("ちょうど1件なら捕獲群を返す", func(t *testing.T) {
		t.Parallel()

		m, err := findOne(re, "  MISE_VERSION: 1.2.3\n", "x")

		require.NoError(t, err)
		assert.Equal(t, "1.2.3", m[2])
	})

	t.Run("0件は errShape", func(t *testing.T) {
		t.Parallel()

		_, err := findOne(re, "", "x")

		require.ErrorIs(t, err, errShape)
		assert.Contains(t, err.Error(), "一致が 0 件")
	})

	t.Run("2件は errShape", func(t *testing.T) {
		t.Parallel()

		_, err := findOne(re, "  MISE_VERSION: 1\n  MISE_VERSION: 2\n", "x")

		require.ErrorIs(t, err, errShape)
		assert.Contains(t, err.Error(), "一致が 2 件")
	})
}

func Test_readDockerfile(t *testing.T) {
	t.Parallel()

	t.Run("3つのシェル変数を読む", func(t *testing.T) {
		t.Parallel()

		got, err := readDockerfile(soundDockerfile)

		require.NoError(t, err)
		assert.Equal(t, dockerPins{version: "2026.11.7", amd64: shaA, arm64: shaB}, got)
	})

	t.Run("ARG MISE_VERSION が残っていれば errShape", func(t *testing.T) {
		t.Parallel()

		_, err := readDockerfile("ARG MISE_VERSION=v2026.11.7\n" + soundDockerfile)

		require.ErrorIs(t, err, errShape)
		assert.Contains(t, err.Error(), "ARG MISE_VERSION")
	})

	for _, name := range []string{"mise_version", "mise_sha256_amd64", "mise_sha256_arm64"} {
		t.Run(name+" が無ければ errShape", func(t *testing.T) {
			t.Parallel()

			var kept []string
			for _, line := range strings.Split(soundDockerfile, "\n") {
				if !strings.Contains(line, "    "+name+"=") {
					kept = append(kept, line)
				}
			}
			_, err := readDockerfile(strings.Join(kept, "\n"))

			require.ErrorIs(t, err, errShape)
			assert.Contains(t, err.Error(), name)
		})
	}

	t.Run("引用符の無い後からの上書きがあれば errShape", func(t *testing.T) {
		t.Parallel()

		_, err := readDockerfile(soundDockerfile + "RUN mise_version=1.2.3; true\n")

		require.ErrorIs(t, err, errShape)
		assert.Contains(t, err.Error(), "代入が 2 件")
	})

	t.Run("同じ行の2つ目の代入があれば errShape", func(t *testing.T) {
		t.Parallel()

		_, err := readDockerfile(strings.Replace(soundDockerfile, `mise_version="2026.11.7"; \`, `mise_version="2026.11.7"; mise_version="1"; \`, 1))

		require.ErrorIs(t, err, errShape)
	})

	t.Run("引用符の無い唯一の代入は errShape で、一致 0 件を名指す", func(t *testing.T) {
		t.Parallel()

		_, err := readDockerfile(strings.Replace(soundDockerfile, `mise_version="2026.11.7"`, `mise_version=2026.11.7`, 1))

		require.ErrorIs(t, err, errShape)
		assert.Contains(t, err.Error(), "一致が 0 件")
	})

	t.Run("行末のコメントの中の代入は数えない", func(t *testing.T) {
		t.Parallel()

		got, err := readDockerfile(soundDockerfile + "RUN true # mise_version=\"1\"\n")

		require.NoError(t, err)
		assert.Equal(t, "2026.11.7", got.version)
	})

	t.Run("同じ変数が2件あれば errShape", func(t *testing.T) {
		t.Parallel()

		_, err := readDockerfile(soundDockerfile + "RUN mise_sha256_arm64=\"" + shaC + "\"\n")

		require.ErrorIs(t, err, errShape)
	})
}

func Test_countAssignments(t *testing.T) {
	t.Parallel()

	t.Run("書き方を問わず数える", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, 2, countAssignments("RUN mise_version=\"1\"; mise_version=2\n", "mise_version"))
	})

	t.Run("接頭辞付きの別名の代入は数えない", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, 0, countAssignments("RUN my_mise_version=2; x_mise_version=\"1\"\n", "mise_version"))
	})

	t.Run("コメント行と行末のコメントは数えない", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, 0, countAssignments("# mise_version=\"0\"\nRUN true # mise_version=1\n", "mise_version"))
	})
}

func Test_readAction(t *testing.T) {
	t.Parallel()

	t.Run("版と照合値とキャッシュキーを読む", func(t *testing.T) {
		t.Parallel()

		got, err := readAction(soundAction)

		require.NoError(t, err)
		assert.Equal(t, actionPins{version: "2026.11.7", sha256: shaA, keyVersion: "2026.11.7", keyDigest: "0a3f8f12"}, got)
	})

	for name, body := range map[string]string{
		"MISE_VERSION が2件": soundAction + "        MISE_VERSION: 2026.11.7\n",
		"MISE_SHA256 が2件":  soundAction + "        MISE_SHA256: " + shaA + "\n",
		"キャッシュキーが2件":       soundAction + "        key: mise-${{ runner.os }}-${{ runner.arch }}-2026.11.7-0a3f8f12\n",
		"引用符付きのキー":         strings.Replace(soundAction, "MISE_VERSION: 2026.11.7", `"MISE_VERSION": 2026.11.7`, 1),
		"引用符付きのキャッシュキー":    strings.Replace(soundAction, "key: mise-${{ runner.os }}-${{ runner.arch }}-2026.11.7-0a3f8f12", `key: "mise-${{ runner.os }}-${{ runner.arch }}-2026.11.7-0a3f8f12"`, 1),
		"区切りの足りないキャッシュキー":  strings.Replace(soundAction, "mise-${{ runner.os }}-${{ runner.arch }}-2026.11.7-0a3f8f12", "mise-2026.11.7", 1),
	} {
		t.Run(name+"なら errShape", func(t *testing.T) {
			t.Parallel()

			_, err := readAction(body)

			require.ErrorIs(t, err, errShape)
		})
	}

	for name, drop := range map[string]string{
		"MISE_VERSION": "MISE_VERSION:",
		"MISE_SHA256":  "MISE_SHA256:",
		"キャッシュキー":      "key:",
	} {
		t.Run(name+" が無ければ errShape", func(t *testing.T) {
			t.Parallel()

			var kept []string
			for _, line := range strings.Split(soundAction, "\n") {
				if !strings.Contains(line, drop) {
					kept = append(kept, line)
				}
			}
			_, err := readAction(strings.Join(kept, "\n"))

			require.ErrorIs(t, err, errShape)
			assert.Contains(t, err.Error(), name)
		})
	}
}

func Test_check(t *testing.T) {
	t.Parallel()

	soundD := dockerPins{version: "2026.11.7", amd64: shaA, arm64: shaB}
	soundA := actionPins{version: "2026.11.7", sha256: shaA, keyVersion: "2026.11.7", keyDigest: shaA[:8]}

	t.Run("揃っていれば何も返さない", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, check("2026.11.7", soundD, soundA))
	})

	cases := map[string]struct {
		d    dockerPins
		a    actionPins
		want string
	}{
		"Dockerfile の版のずれ":                    {d: dockerPins{version: "2026.11.6", amd64: shaA, arm64: shaB}, a: soundA, want: "mise_version"},
		"action の版のずれ":                        {d: soundD, a: actionPins{version: "2026.11.6", sha256: shaA, keyVersion: "2026.11.7", keyDigest: shaA[:8]}, want: "MISE_VERSION"},
		"キャッシュキーの版のずれ":                        {d: soundD, a: actionPins{version: "2026.11.7", sha256: shaA, keyVersion: "2026.11.6", keyDigest: shaA[:8]}, want: "キャッシュキーの版"},
		"arm64 が sha256 の形ではない":               {d: dockerPins{version: "2026.11.7", amd64: shaA, arm64: "abc"}, a: soundA, want: "mise_sha256_arm64"},
		"Dockerfile の amd64 と action の照合値が違う": {d: dockerPins{version: "2026.11.7", amd64: shaC, arm64: shaB}, a: soundA, want: "同じ linux-x64 の配布物"},
		"キャッシュキーが照合値の先頭ではない":                  {d: soundD, a: actionPins{version: "2026.11.7", sha256: shaA, keyVersion: "2026.11.7", keyDigest: "ffffffff"}, want: "先頭 8 桁"},
		"照合値が 63 桁":                           {d: dockerPins{version: "2026.11.7", amd64: shaA[:63], arm64: shaB}, a: actionPins{version: "2026.11.7", sha256: shaA[:63], keyVersion: "2026.11.7", keyDigest: shaA[:8]}, want: "sha256 の形ではない"},
		"照合値が 65 桁":                           {d: dockerPins{version: "2026.11.7", amd64: shaA + "0", arm64: shaB}, a: actionPins{version: "2026.11.7", sha256: shaA + "0", keyVersion: "2026.11.7", keyDigest: shaA[:8]}, want: "sha256 の形ではない"},
		"照合値が大文字の hex":                        {d: dockerPins{version: "2026.11.7", amd64: strings.ToUpper(shaA), arm64: shaB}, a: actionPins{version: "2026.11.7", sha256: strings.ToUpper(shaA), keyVersion: "2026.11.7", keyDigest: strings.ToUpper(shaA)[:8]}, want: "sha256 の形ではない"},
		"キャッシュキーが先頭 7 桁":                      {d: soundD, a: actionPins{version: "2026.11.7", sha256: shaA, keyVersion: "2026.11.7", keyDigest: shaA[:7]}, want: "先頭 8 桁"},
		"キャッシュキーが先頭 9 桁":                      {d: soundD, a: actionPins{version: "2026.11.7", sha256: shaA, keyVersion: "2026.11.7", keyDigest: shaA[:9]}, want: "先頭 8 桁"},
		"action の照合値が短い":                      {d: dockerPins{version: "2026.11.7", amd64: "ab", arm64: shaB}, a: actionPins{version: "2026.11.7", sha256: "ab", keyVersion: "2026.11.7", keyDigest: "ab"}, want: "MISE_SHA256=\"ab\""},
	}
	for name, tc := range cases {
		t.Run(name+"を並べる", func(t *testing.T) {
			t.Parallel()

			got := check("2026.11.7", tc.d, tc.a)

			assert.NotEmpty(t, got)
			assert.Contains(t, strings.Join(got, "\n"), tc.want)
		})
	}
}

func Test_fetchDigests(t *testing.T) {
	t.Parallel()

	t.Run("linux-x64 と linux-arm64 の digest を返し、token を Bearer で送る", func(t *testing.T) {
		t.Parallel()
		srv, rec := releaseServer(t, "v2026.11.7", bothAssets("2026.11.7", shaA, shaB))
		gh := ghFor(srv)
		gh.token = "tok"

		amd, arm, err := fetchDigests(context.Background(), gh, "2026.11.7")

		require.NoError(t, err)
		assert.Equal(t, shaA, amd)
		assert.Equal(t, shaB, arm)
		paths, auths := rec.snapshot()
		assert.Equal(t, []string{"/repos/jdx/mise/releases/tags/v2026.11.7"}, paths)
		assert.Equal(t, []string{"Bearer tok"}, auths)
	})

	t.Run("token が無ければ Authorization を送らない", func(t *testing.T) {
		t.Parallel()
		srv, rec := releaseServer(t, "v2026.11.7", bothAssets("2026.11.7", shaA, shaB))

		_, _, err := fetchDigests(context.Background(), ghFor(srv), "2026.11.7")

		require.NoError(t, err)
		_, auths := rec.snapshot()
		assert.Equal(t, []string{""}, auths)
	})

	t.Run("HTTP 200 以外は errRelease", func(t *testing.T) {
		t.Parallel()
		srv, _ := releaseServer(t, "v9.9.9", nil)

		_, _, err := fetchDigests(context.Background(), ghFor(srv), "2026.11.7")

		require.ErrorIs(t, err, errRelease)
		assert.Contains(t, err.Error(), "HTTP 404")
	})

	for name, assets := range map[string]map[string]string{
		"x64 の配布物が無ければ errRelease":               {"mise-v2026.11.7-linux-arm64": "sha256:" + shaB},
		"配布物が0件なら errRelease":                    {},
		"digest が空なら errRelease":                 {"mise-v2026.11.7-linux-x64": "", "mise-v2026.11.7-linux-arm64": "sha256:" + shaB},
		"sha256: の後が 64 桁の hex でなければ errRelease": {"mise-v2026.11.7-linux-x64": "sha256:abc", "mise-v2026.11.7-linux-arm64": "sha256:" + shaB},
		"sha256: の後が大文字の hex なら errRelease":      {"mise-v2026.11.7-linux-x64": "sha256:" + strings.ToUpper(shaA), "mise-v2026.11.7-linux-arm64": "sha256:" + shaB},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv, _ := releaseServer(t, "v2026.11.7", assets)

			_, _, err := fetchDigests(context.Background(), ghFor(srv), "2026.11.7")

			require.ErrorIs(t, err, errRelease)
		})
	}

	t.Run("同じ名前の配布物が2つあれば errRelease", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprintf(w, `{"assets":[{"name":"mise-v2026.11.7-linux-x64","digest":"sha256:%s"},{"name":"mise-v2026.11.7-linux-x64","digest":"sha256:%s"},{"name":"mise-v2026.11.7-linux-arm64","digest":"sha256:%s"}]}`, shaA, shaC, shaB)
		}))
		t.Cleanup(srv.Close)

		_, _, err := fetchDigests(context.Background(), ghFor(srv), "2026.11.7")

		require.ErrorIs(t, err, errRelease)
		assert.Contains(t, err.Error(), "同じ名前")
	})

	t.Run("arm64 の配布物が無ければ errRelease", func(t *testing.T) {
		t.Parallel()
		srv, _ := releaseServer(t, "v2026.11.7", map[string]string{"mise-v2026.11.7-linux-x64": "sha256:" + shaA})

		_, _, err := fetchDigests(context.Background(), ghFor(srv), "2026.11.7")

		require.ErrorIs(t, err, errRelease)
		assert.Contains(t, err.Error(), "linux-arm64")
	})

	t.Run("digest が sha256 でなければ errRelease", func(t *testing.T) {
		t.Parallel()
		assets := bothAssets("2026.11.7", shaA, shaB)
		assets["mise-v2026.11.7-linux-x64"] = "sha512:abc"
		srv, _ := releaseServer(t, "v2026.11.7", assets)

		_, _, err := fetchDigests(context.Background(), ghFor(srv), "2026.11.7")

		require.ErrorIs(t, err, errRelease)
	})

	t.Run("JSON でなければ errRelease", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("not json"))
		}))
		t.Cleanup(srv.Close)

		_, _, err := fetchDigests(context.Background(), ghFor(srv), "2026.11.7")

		require.ErrorIs(t, err, errRelease)
	})

	t.Run("接続できなければ errRelease", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.NotFoundHandler())
		gh := ghFor(srv)
		srv.Close()

		_, _, err := fetchDigests(context.Background(), gh, "2026.11.7")

		require.ErrorIs(t, err, errRelease)
	})
}

func Test_detectReplaced(t *testing.T) {
	t.Parallel()

	d := dockerPins{version: "2026.11.7", amd64: shaA, arm64: shaB}
	a := actionPins{version: "2026.11.7", sha256: shaA}

	t.Run("同じ版で digest が同じなら通す", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, detectReplaced(d, a, d))
	})

	t.Run("版が上がるなら digest が違っても通す", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, detectReplaced(d, a, dockerPins{version: "2026.12.0", amd64: shaC, arm64: shaD}))
	})

	t.Run("同じ版で amd64 の digest が変われば errReplaced", func(t *testing.T) {
		t.Parallel()

		err := detectReplaced(d, a, dockerPins{version: "2026.11.7", amd64: shaC, arm64: shaB})

		require.ErrorIs(t, err, errReplaced)
		assert.Contains(t, err.Error(), "mise_sha256_amd64")
	})

	t.Run("同じ版で arm64 の digest が変われば errReplaced", func(t *testing.T) {
		t.Parallel()

		err := detectReplaced(d, a, dockerPins{version: "2026.11.7", amd64: shaA, arm64: shaD})

		require.ErrorIs(t, err, errReplaced)
		assert.Contains(t, err.Error(), "mise_sha256_arm64")
	})

	t.Run("action だけが同じ版で別の digest を持てば errReplaced", func(t *testing.T) {
		t.Parallel()

		err := detectReplaced(dockerPins{version: "2026.11.6", amd64: shaC, arm64: shaD}, a, dockerPins{version: "2026.11.7", amd64: shaC, arm64: shaD})

		require.ErrorIs(t, err, errReplaced)
		assert.Contains(t, err.Error(), "MISE_SHA256")
	})

	t.Run("固定済みの値が sha256 の形でなければ差し替えとみなさない", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, detectReplaced(dockerPins{version: "2026.11.7", amd64: "", arm64: ""}, actionPins{version: "2026.11.7"}, d))
	})
}

func Test_render(t *testing.T) {
	t.Parallel()

	t.Run("値だけを書き換え、字下げ・行末・コメントを残す", func(t *testing.T) {
		t.Parallel()

		docker, action := render(soundDockerfile, soundAction, dockerPins{version: "2026.12.0", amd64: shaC, arm64: shaD})

		assert.Equal(t, strings.NewReplacer(
			`mise_version="2026.11.7"`, `mise_version="2026.12.0"`, shaA, shaC, shaB, shaD,
		).Replace(soundDockerfile), docker)
		assert.Equal(t, strings.NewReplacer(
			"2026.11.7-0a3f8f12", "2026.12.0-11111111", "MISE_VERSION: 2026.11.7", "MISE_VERSION: 2026.12.0", shaA, shaC,
		).Replace(soundAction), action)
	})

	t.Run("同じ値なら内容を変えない", func(t *testing.T) {
		t.Parallel()

		docker, action := render(soundDockerfile, soundAction, dockerPins{version: "2026.11.7", amd64: shaA, arm64: shaB})

		assert.Equal(t, soundDockerfile, docker)
		assert.Equal(t, soundAction, action)
	})
}

func Test_replaceGroups(t *testing.T) {
	t.Parallel()

	t.Run("名指した群だけを置き換え、値の $ を後方参照として読まない", func(t *testing.T) {
		t.Parallel()

		got := replaceGroups(cacheKeyRe, "  key: mise-a-1.0.0-abcd\n", map[int]string{2: "$1", 4: "ef"})

		assert.Equal(t, "  key: mise-a-$1-ef\n", got)
	})
}
