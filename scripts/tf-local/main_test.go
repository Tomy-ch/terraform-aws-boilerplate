package main

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/bootstrapclose"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/policyresult"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/tfoutput"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/toolrun"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/workdir"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	identityUser = "123456789012\tarn:aws:iam::123456789012:user/bootstrap\n"
	backendOK    = "terraform {\n  backend \"s3\" {\n    key    = \"identity/terraform.tfstate\"\n    region = \"ap-northeast-1\"\n  }\n}\n"
	providersOK  = "provider \"aws\" {\n  region = \"ap-northeast-1\"\n}\n"
	commitSHA    = "0123456789abcdef0123456789abcdef01234567"
)

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errWrite }

var (
	errWrite = errors.New("write failed")
	errExec  = errors.New("git failed")
)

func rootWith(t *testing.T, backend, providers string) string {
	t.Helper()

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "backend.tf"), []byte(backend), 0o600))

	if providers != "" {
		require.NoError(t, os.WriteFile(filepath.Join(dir, "providers.tf"), []byte(providers), 0o600))
	}

	return dir
}

func stubGit(status, failOn string) func(args ...string) (string, error) {
	return stubGitWith(commitSHA+"\n", status, failOn)
}

func stubGitWith(revParse, status, failOn string) func(args ...string) (string, error) {
	return func(args ...string) (string, error) {
		if args[0] == failOn {
			return "", errExec
		}

		switch {
		case slices.Equal(args, []string{"rev-parse", "HEAD"}):
			return revParse, nil
		case slices.Equal(args, []string{"status", "--porcelain"}):
			return status, nil
		}

		return "", xerrors.Newf("unexpected git %v", args)
	}
}

func testDeps(environ []string) deps {
	return deps{readFile: os.ReadFile, environ: environ, git: stubGit("", ""), now: time.Now}
}

func Test_run(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("region は backend.tf の region を1行で出す", func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer
			require.NoError(t, run([]string{"region", rootWith(t, backendOK, providersOK)}, &out, testDeps(nil)))
			assert.Equal(t, "ap-northeast-1\n", out.String())
		})

		t.Run("env-unset は外す名前を1行で出す", func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer
			require.NoError(t, run([]string{"env-unset"}, &out, testDeps([]string{"AWS_PROFILE=x", "HOME=/h"})))
			assert.Equal(t, "-u AWS_PROFILE\n", out.String())
		})

		t.Run("env-unset は外す変数が無ければ空行を出す", func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer
			require.NoError(t, run([]string{"env-unset"}, &out, testDeps([]string{"HOME=/h"})))
			assert.Equal(t, "\n", out.String())
		})

		t.Run("plan-header は commit の行を1行で出す", func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer
			require.NoError(t, run([]string{"plan-header"}, &out, testDeps(nil)))
			assert.Equal(t, "commit: "+commitSHA+"\n", out.String())
		})

		t.Run("policy-result は評価の件数を1行で出す", func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer
			path := fileWith(t, `[{"namespace":"plan.p","successes":2}]`)
			require.NoError(t, run([]string{"policy-result", "-namespace", "plan.p", "-rego", regoWith(t, 2), path}, &out, testDeps(nil)))
			assert.Equal(t, "✅ plan.p: 規則 2 件を評価し、違反はありません\n", out.String())
		})

		t.Run("policy-result -policy は名前空間ごとの件数を1行ずつ出す", func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer
			dir := policyDirWith(t, map[string]string{"p.rego": "package plan.p\n\ndeny contains msg if {\n\tfalse\n\tmsg := \"x\"\n}\n"})
			path := fileWith(t, `[{"namespace":"plan.p","successes":1}]`)
			require.NoError(t, run([]string{"policy-result", "-policy", dir, path}, &out, testDeps(nil)))
			assert.Equal(t, "✅ plan.p: 規則 1 件を評価し、違反はありません\n", out.String())
		})

	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		cases := map[string][]string{
			"引数が無ければ失敗する":             nil,
			"知らないサブコマンドは失敗する":         {"apply"},
			"region に root が無ければ失敗する": {"region"},
			"region に余分な引数があれば失敗する":   {"region", "a", "b"},
			"env-unset に引数があれば失敗する":   {"env-unset", "x"},
			"plan-header に引数があれば失敗する": {"plan-header", "x"},
		}
		for name, args := range cases {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				var out bytes.Buffer
				require.ErrorIs(t, run(args, &out, testDeps(nil)), errUsage)
				assert.Empty(t, out.String())
			})
		}

		t.Run("sso-login は profile が無ければ aws を起動せずに errSSONoProfile で、何も出力しない", func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer
			require.ErrorIs(t, run([]string{"sso-login"}, &out, testDeps(nil)), errSSONoProfile)
			assert.Empty(t, out.String())
		})

		t.Run("region を決められなければ何も出力しない", func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer
			root := rootWith(t, backendOK, "provider \"aws\" {\n  region = \"us-east-1\"\n}\n")
			require.ErrorIs(t, run([]string{"region", root}, &out, testDeps(nil)), errRegionMismatch)
			assert.Empty(t, out.String())
		})

		t.Run("外す変数の名前が不正なら何も出力しない", func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer
			require.ErrorIs(t, run([]string{"env-unset"}, &out, testDeps([]string{"AWS_X Y=1"})), errEnvName)
			assert.Empty(t, out.String())
		})

		t.Run("commit を決められなければ何も出力しない", func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer
			d := testDeps(nil)
			d.git = stubGit("", "rev-parse")
			require.ErrorIs(t, run([]string{"plan-header"}, &out, d), errGit)
			assert.Empty(t, out.String())
		})

		t.Run("出力に失敗すれば失敗する", func(t *testing.T) {
			t.Parallel()

			require.ErrorIs(t, run([]string{"plan-header"}, failingWriter{}, testDeps(nil)), errWrite)
		})
	})
}

func Test_accountOf(t *testing.T) {
	t.Parallel()

	t.Run("IAM user の identity からアカウント ID を返す", func(t *testing.T) {
		t.Parallel()

		got, err := accountOf(identityUser)
		require.NoError(t, err)
		assert.Equal(t, "123456789012", got)
	})

	t.Run("root の資格情報は値を落として errRootCredentials を返す", func(t *testing.T) {
		t.Parallel()

		_, err := accountOf("123456789012\tarn:aws:iam::123456789012:root\n")
		require.ErrorIs(t, err, errRootCredentials)
		assert.NotContains(t, err.Error(), "123456789012")
	})

	t.Run("読めない identity は値を落として errIdentity を返す", func(t *testing.T) {
		t.Parallel()

		_, err := accountOf("123456789012\tarn:aws:iam::123456789012:user/b\textra\n")
		require.ErrorIs(t, err, errIdentity)
		assert.NotContains(t, err.Error(), "123456789012")
	})
}

func Test_rootRegion(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("root の backend.tf を読む", func(t *testing.T) {
			t.Parallel()

			got, err := rootRegion(rootWith(t, backendOK, providersOK), os.ReadFile)
			require.NoError(t, err)
			assert.Equal(t, "ap-northeast-1", got)
		})

		t.Run("alias の provider が同じ region を持っても読む", func(t *testing.T) {
			t.Parallel()

			providers := providersOK + "provider \"aws\" {\n  alias  = \"security\"\n  region = \"ap-northeast-1\"\n}\n"
			got, err := rootRegion(rootWith(t, backendOK, providers), os.ReadFile)
			require.NoError(t, err)
			assert.Equal(t, "ap-northeast-1", got)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("backend.tf が無ければ失敗する", func(t *testing.T) {
			t.Parallel()

			_, err := rootRegion(t.TempDir(), os.ReadFile)
			require.ErrorIs(t, err, errBackendMissing)
		})

		t.Run("backend.tf を読めなければ失敗する", func(t *testing.T) {
			t.Parallel()

			deny := func(string) ([]byte, error) { return nil, fs.ErrPermission }
			_, err := rootRegion(t.TempDir(), deny)
			require.ErrorIs(t, err, errBackendMissing)
		})

		t.Run("backend の region が無ければ provider が正しくても backend.tf を名指しして失敗する", func(t *testing.T) {
			t.Parallel()

			root := rootWith(t, "terraform {\n  backend \"s3\" {}\n}\n", providersOK)
			_, err := rootRegion(root, os.ReadFile)
			require.ErrorIs(t, err, errRegionNotOne)
			assert.Contains(t, err.Error(), filepath.Join(root, "backend.tf"))
		})

		t.Run("backend の region の形が誤っていれば失敗する", func(t *testing.T) {
			t.Parallel()

			_, err := rootRegion(rootWith(t, "region = \"Tokyo\"\n", providersOK), os.ReadFile)
			require.ErrorIs(t, err, errRegionMalformed)
		})

		t.Run("provider の region の形が誤っていれば providers.tf を名指しして失敗する", func(t *testing.T) {
			t.Parallel()

			root := rootWith(t, backendOK, "provider \"aws\" {\n  region = \"Tokyo\"\n}\n")
			_, err := rootRegion(root, os.ReadFile)
			require.ErrorIs(t, err, errRegionMalformed)
			assert.Contains(t, err.Error(), filepath.Join(root, "providers.tf"))
		})

		t.Run("providers.tf が無ければ失敗する", func(t *testing.T) {
			t.Parallel()

			_, err := rootRegion(rootWith(t, backendOK, ""), os.ReadFile)
			require.ErrorIs(t, err, errProvidersMissing)
		})

		t.Run("provider と backend の region が違えば失敗する", func(t *testing.T) {
			t.Parallel()

			_, err := rootRegion(rootWith(t, backendOK, "provider \"aws\" {\n  region = \"us-east-1\"\n}\n"), os.ReadFile)
			require.ErrorIs(t, err, errRegionMismatch)
		})

		t.Run("provider の region が食い違えば、どれも選ばずに providers.tf を名指しして失敗する", func(t *testing.T) {
			t.Parallel()

			root := rootWith(t, backendOK, providersOK+"provider \"aws\" {\n  alias  = \"security\"\n  region = \"us-east-1\"\n}\n")
			_, err := rootRegion(root, os.ReadFile)
			require.ErrorIs(t, err, errRegionNotOne)
			assert.Contains(t, err.Error(), filepath.Join(root, "providers.tf"))
		})

		t.Run("provider の region を1つに決められなければ失敗する", func(t *testing.T) {
			t.Parallel()

			_, err := rootRegion(rootWith(t, backendOK, "provider \"aws\" {}\n"), os.ReadFile)
			require.ErrorIs(t, err, errRegionNotOne)
		})
	})
}

func Test_providersRegion(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		in   string
		want string
		err  error
	}{
		"1件を読む":             {"  region = \"ap-northeast-1\"\n", "ap-northeast-1", nil},
		"同じ値の複数件を読む":        {"  region = \"ap-northeast-1\"\n  region = \"ap-northeast-1\"\n", "ap-northeast-1", nil},
		"0件なら失敗する":          {"provider \"aws\" {}\n", "", errRegionNotOne},
		"値が食い違えば失敗する":       {"  region = \"ap-northeast-1\"\n  region = \"us-east-1\"\n", "", errRegionNotOne},
		"同じ値でも形が誤っていれば失敗する": {"  region = \"Tokyo\"\n  region = \"Tokyo\"\n", "", errRegionMalformed},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := providersRegion(tc.in)
			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func Test_backendRegion(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		for _, region := range []string{"ap-northeast-1", "us-gov-west-1", "cn-north-1"} {
			t.Run(region+" を受け入れる", func(t *testing.T) {
				t.Parallel()

				got, err := backendRegion("    region = \"" + region + "\"\n")
				require.NoError(t, err)
				assert.Equal(t, region, got)
			})
		}
	})

	t.Run("コメントの region は数えない", func(t *testing.T) {
		t.Parallel()

		got, err := backendRegion("# region = \"us-east-1\"\n  region = \"ap-northeast-1\"\n")
		require.NoError(t, err)
		assert.Equal(t, "ap-northeast-1", got)
	})

	t.Run("空白の無い書き方も読む", func(t *testing.T) {
		t.Parallel()

		got, err := backendRegion("\tregion=\"ap-northeast-1\"\n")
		require.NoError(t, err)
		assert.Equal(t, "ap-northeast-1", got)
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("空なら失敗する", func(t *testing.T) {
			t.Parallel()

			_, err := backendRegion("")
			require.ErrorIs(t, err, errRegionNotOne)
		})

		t.Run("コメントの region しか無ければ失敗する", func(t *testing.T) {
			t.Parallel()

			_, err := backendRegion("# region = \"ap-northeast-1\"\n")
			require.ErrorIs(t, err, errRegionNotOne)
		})

		t.Run("region が変数の参照なら失敗する", func(t *testing.T) {
			t.Parallel()

			_, err := backendRegion("region = var.region\n")
			require.ErrorIs(t, err, errRegionNotOne)
		})

		t.Run("region が無ければ失敗する", func(t *testing.T) {
			t.Parallel()

			_, err := backendRegion("terraform {\n  backend \"s3\" {}\n}\n")
			require.ErrorIs(t, err, errRegionNotOne)
		})

		t.Run("region が2つあればどちらも選ばない", func(t *testing.T) {
			t.Parallel()

			_, err := backendRegion("region = \"ap-northeast-1\"\nregion = \"us-east-1\"\n")
			require.ErrorIs(t, err, errRegionNotOne)
		})

		for _, region := range []string{"Tokyo", "ap-northeast", "ap-northeast-1; rm -rf /", ""} {
			t.Run("形の誤った region "+region+" を拒む", func(t *testing.T) {
				t.Parallel()

				_, err := backendRegion("region = \"" + region + "\"\n")
				require.ErrorIs(t, err, errRegionMalformed)
			})
		}
	})
}

func Test_unset(t *testing.T) {
	t.Parallel()

	cases := map[string]bool{
		"AWS_PROFILE": true, "TF_VAR_x": true, "ACTIONS_ID_TOKEN_REQUEST_URL": true, "ACTIONS_ID_TOKEN_REQUEST_TOKEN": true,
		"HOME": false, "TF_PLUGIN_CACHE_DIR": false, "ACTIONS_ID_TOKEN_REQUEST_URLX": false,
	}
	for name, want := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, want, unset(name))
		})
	}
}

func Test_callerAccount(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("IAM user の資格情報からアカウント ID を取り出す", func(t *testing.T) {
			t.Parallel()

			got, err := callerAccount(identityUser)
			require.NoError(t, err)
			assert.Equal(t, "123456789012", got)
		})

		t.Run("名前が root の IAM user は拒まない", func(t *testing.T) {
			t.Parallel()

			got, err := callerAccount("123456789012\tarn:aws:iam::123456789012:user/root\n")
			require.NoError(t, err)
			assert.Equal(t, "123456789012", got)
		})

		t.Run("assumed role の資格情報は受け入れる", func(t *testing.T) {
			t.Parallel()

			got, err := callerAccount("123456789012\tarn:aws:sts::123456789012:assumed-role/r/s\n")
			require.NoError(t, err)
			assert.Equal(t, "123456789012", got)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		cases := map[string]string{
			"空白だけなら失敗する":        "  \n\t\n",
			"空なら失敗する":           "",
			"11桁なら失敗する":         "12345678901\tarn:aws:iam::12345678901:user/b\n",
			"13桁なら失敗する":         "1234567890123\tarn:aws:iam::1234567890123:user/b\n",
			"Arn が無ければ失敗する":     "123456789012\n",
			"フィールドが多ければ失敗する":    "123456789012\tarn:aws:iam::123456789012:user/b\textra\n",
			"数字でなければ失敗する":       "None\tNone\n",
			"12文字でも数字でなければ失敗する": "12345678901a\tarn:aws:iam::12345678901a:user/b\n",
			"2行分の出力なら失敗する":      identityUser + identityUser,
		}
		for name, identity := range cases {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				_, err := callerAccount(identity)
				require.ErrorIs(t, err, errIdentity)
			})
		}

		for name, identity := range map[string]string{
			"root の資格情報は拒む":        "123456789012\tarn:aws:iam::123456789012:root\n",
			"CRLF の root の資格情報も拒む": "123456789012\tarn:aws:iam::123456789012:root\r\n",
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				_, err := callerAccount(identity)
				require.ErrorIs(t, err, errRootCredentials)
			})
		}
	})
}

func Test_bucketName(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("modules/s3 と usecases/state-backend の規則で組む", func(t *testing.T) {
			t.Parallel()

			got, err := bucketName("tabp", "admin", "tfstate", "123456789012", "ap-northeast-1")
			require.NoError(t, err)
			assert.Equal(t, "tabp-admin-tfstate-123456789012-ap-northeast-1-an", got)
		})

		t.Run("ハイフンでつないだ env も名前に入る", func(t *testing.T) {
			t.Parallel()

			got, err := bucketName("tabp", "log-archive", "tfstate", "123456789012", "ap-northeast-1")
			require.NoError(t, err)
			assert.Equal(t, "tabp-log-archive-tfstate-123456789012-ap-northeast-1-an", got)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		_, err := bucketName("tabp", "admin", "tflog", "123456789012", "ap-northeast-1")
		require.ErrorIs(t, err, errBucketKind)
	})

	t.Run("写しと正本のずれ", func(t *testing.T) {
		t.Parallel()

		t.Run("env/admin/identity のテストが期待する名前と一致する", func(t *testing.T) {
			t.Parallel()

			got, err := bucketName("tabp", "admin", "tfstate", "123456789012", "ap-northeast-1")
			require.NoError(t, err)

			tftest, err := os.ReadFile(filepath.Join("..", "..", "env", "admin", "identity", "tests", "imports.tftest.hcl"))
			require.NoError(t, err)
			assert.Contains(t, string(tftest), `== "`+got+`"`)
		})

		t.Run("Bucket の種類はどれも usecases/state-backend の名前の規則に在る", func(t *testing.T) {
			t.Parallel()

			src, err := os.ReadFile(filepath.Join("..", "..", "usecases", "state-backend", "main.tf"))
			require.NoError(t, err)
			require.NotEmpty(t, tfoutput.BucketKinds())
			for _, kind := range tfoutput.BucketKinds() {
				assert.Contains(t, string(src), "${var.project}-${var.env}-"+kind, kind)
			}
		})

		t.Run("docs/setup/bootstrap.md の make を使わない手順が同じ変数を外す", func(t *testing.T) {
			t.Parallel()

			doc, err := os.ReadFile(filepath.Join("..", "..", "docs", "setup", "bootstrap.md"))
			require.NoError(t, err)
			want := "grep -oE '^((" + strings.Join(unsetPrefixes, "|") + ")[A-Za-z0-9_]*|" + strings.Join(unsetNames, "|") + ")='"
			assert.Contains(t, string(doc), want)
		})

		t.Run("docs/setup/bootstrap.md の make を使わない terraform の実行がすべて CLI の設定を読ませない", func(t *testing.T) {
			t.Parallel()

			doc, err := os.ReadFile(filepath.Join("..", "..", "docs", "setup", "bootstrap.md"))
			require.NoError(t, err)
			all := strings.Count(string(doc), "env $unset_env AWS_PROFILE=tabp-bootstrap")
			require.Positive(t, all)
			assert.Equal(t, all, strings.Count(string(doc), "env $unset_env AWS_PROFILE=tabp-bootstrap TF_CLI_CONFIG_FILE=/dev/null "))
		})

		t.Run("docs/setup/bootstrap.md の段1 の組み立てと一致する", func(t *testing.T) {
			t.Parallel()

			doc, err := os.ReadFile(filepath.Join("..", "..", "docs", "setup", "bootstrap.md"))
			require.NoError(t, err)
			assert.Contains(t, string(doc), `BUCKET="`+tfoutput.BucketName("tabp", "admin", tfoutput.BucketState, "${ACCOUNT_ID}", "${REGION}")+`"`)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		for name, args := range map[string][2]string{
			"project が空なら失敗する":      {"", "admin"},
			"env が空なら失敗する":          {"tabp", ""},
			"project にハイフンがあれば失敗する": {"ta-bp", "admin"},
			"env に大文字があれば失敗する":      {"tabp", "Admin"},
			"env がハイフンで始まれば失敗する":    {"tabp", "-admin"},
			"env がハイフンで終われば失敗する":    {"tabp", "admin-"},
			"env に改行があれば失敗する":       {"tabp", "admin\n"},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				_, err := bucketName(args[0], args[1], "tfstate", "123456789012", "ap-northeast-1")
				require.ErrorIs(t, err, errToken)
			})
		}

		for _, region := range []string{"Tokyo", "ap-northeast-1\n"} {
			t.Run("region の形が誤っていれば失敗する "+region, func(t *testing.T) {
				t.Parallel()

				_, err := bucketName("tabp", "admin", "tfstate", "123456789012", region)
				require.ErrorIs(t, err, errRegionMalformed)
			})
		}
	})
}

func Test_envUnset(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("資格情報と振る舞いを変える変数を外し、ほかは残す", func(t *testing.T) {
			t.Parallel()

			got, err := envUnset([]string{
				"HOME=/h", "PATH=/bin", "TF_PLUGIN_CACHE_DIR=/c", "TF_IN_AUTOMATION=1",
				"AWS_PROFILE=other", "AWS_ACCESS_KEY_ID=x", "AWS_CONTAINER_CREDENTIALS_FULL_URI=http://127.0.0.1/",
				"TF_CLI_ARGS=-x", "TF_CLI_ARGS_plan=-target=a.b", "TF_VAR_a=b",
				"TF_LOG=trace", "TF_LOG_PATH=/tmp/x", "TF_LOG_PROVIDER=trace",
				"TF_WORKSPACE=w", "TF_DATA_DIR=/d", "TF_CLI_CONFIG_FILE=/f", "TF_REATTACH_PROVIDERS=x",
				"ACTIONS_ID_TOKEN_REQUEST_URL=https://x", "ACTIONS_ID_TOKEN_REQUEST_TOKEN=t",
			})
			require.NoError(t, err)
			assert.Equal(t, "-u ACTIONS_ID_TOKEN_REQUEST_TOKEN -u ACTIONS_ID_TOKEN_REQUEST_URL -u AWS_ACCESS_KEY_ID -u AWS_CONTAINER_CREDENTIALS_FULL_URI -u AWS_PROFILE"+
				" -u TF_CLI_ARGS -u TF_CLI_ARGS_plan -u TF_CLI_CONFIG_FILE -u TF_DATA_DIR"+
				" -u TF_LOG -u TF_LOG_PATH -u TF_LOG_PROVIDER -u TF_REATTACH_PROVIDERS -u TF_VAR_a -u TF_WORKSPACE", got)
		})

		for name, environ := range map[string][]string{
			"外す変数が無ければ空にする":     {"HOME=/h", "TF_PLUGIN_CACHE_DIR=/c"},
			"環境が空なら空にする":        nil,
			"名前が前方一致するだけの変数は残す": {"MY_AWS_PROFILE=x", "TF_WORKSPACE_X=y", "TF_DATA_DIRS=z", "ACTIONS_ID_TOKEN_REQUEST_URLX=w"},
			"名前が空のエントリは外さない":    {"=x"},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				got, err := envUnset(environ)
				require.NoError(t, err)
				assert.Empty(t, got)
			})
		}

		t.Run("= の無いエントリは全体を名前として扱う", func(t *testing.T) {
			t.Parallel()

			got, err := envUnset([]string{"AWS_PROFILE", "HOME"})
			require.NoError(t, err)
			assert.Equal(t, "-u AWS_PROFILE", got)
		})

		t.Run("接頭辞そのものの名前も外す", func(t *testing.T) {
			t.Parallel()

			got, err := envUnset([]string{"AWS_=x", "TF_VAR_=y"})
			require.NoError(t, err)
			assert.Equal(t, "-u AWS_ -u TF_VAR_", got)
		})

		t.Run("同じ名前が2度あっても1度だけ外す", func(t *testing.T) {
			t.Parallel()

			got, err := envUnset([]string{"AWS_PROFILE=a", "AWS_PROFILE=b"})
			require.NoError(t, err)
			assert.Equal(t, "-u AWS_PROFILE", got)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		for _, kv := range []string{"AWS_X Y=1", "TF_VAR_*=1", "TF_LOG;rm=1"} {
			t.Run("外す変数の名前が不正なら失敗する "+kv, func(t *testing.T) {
				t.Parallel()

				_, err := envUnset([]string{kv})
				require.ErrorIs(t, err, errEnvName)
			})
		}
	})
}

func Test_planHeader(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("作業ツリーが clean なら commit だけを書く", func(t *testing.T) {
			t.Parallel()

			got, err := planHeader(stubGit("", ""))
			require.NoError(t, err)
			assert.Equal(t, "commit: "+commitSHA, got)
		})

		t.Run("未コミットの変更があれば注記する", func(t *testing.T) {
			t.Parallel()

			got, err := planHeader(stubGit(" M x\n", ""))
			require.NoError(t, err)
			assert.Equal(t, "commit: "+commitSHA+" （作業ツリーに未コミットの変更あり）", got)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		for name, revParse := range map[string]string{
			"rev-parse が空なら失敗する":           "",
			"rev-parse が空白だけなら失敗する":        " \n",
			"rev-parse が commit でなければ失敗する": "HEAD\n",
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				_, err := planHeader(stubGitWith(revParse, "", ""))
				require.ErrorIs(t, err, errGit)
			})
		}

		for _, sub := range []string{"rev-parse", "status"} {
			t.Run(sub+" が失敗すれば失敗する", func(t *testing.T) {
				t.Parallel()

				_, err := planHeader(stubGit("", sub))
				require.ErrorIs(t, err, errGit)
			})
		}
	})
}

func Test_gitOutput(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("git の標準出力を返す", func(t *testing.T) {
			t.Parallel()

			got, err := gitOutput("--version")
			require.NoError(t, err)
			assert.True(t, strings.HasPrefix(got, "git version "), got)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("git が失敗すれば失敗する", func(t *testing.T) {
			t.Parallel()

			_, err := gitOutput("no-such-subcommand")

			var exitErr *exec.ExitError
			require.ErrorAs(t, err, &exitErr)
			assert.Contains(t, err.Error(), "git no-such-subcommand")
		})
	})
}

func Test_processAlive(t *testing.T) {
	t.Parallel()

	t.Run("走っているプロセスは生きている", func(t *testing.T) {
		t.Parallel()

		assert.True(t, processAlive(os.Getpid()))
	})

	t.Run("終わって回収されたプロセスは生きていない", func(t *testing.T) {
		t.Parallel()

		cmd := exec.CommandContext(t.Context(), "true")
		require.NoError(t, cmd.Run())
		assert.False(t, processAlive(cmd.Process.Pid))
	})
}

func Test_exitCode(t *testing.T) {
	t.Parallel()

	// verdicts とは独立に書いた、判定（1）になる失敗の一覧。verdicts から抜けても、余計なものが入っても落ちる。
	want := map[string]error{
		"root の資格情報":             errRootCredentials,
		"state の鍵が無い":            errStateKeyMissing,
		"state の鍵の食い違い":          errStateKeyMismatch,
		"plan の失敗":               errPlanFailed,
		"plan のエラー":              errPlanErrored,
		"手元の plan の失敗":           errLocalPlan,
		"Policy の違反（CI）":         errCIPolicy,
		"Policy の違反":             policyresult.ErrViolation,
		"権限が表と一致しない":             errCIPermissions,
		"立ち上げを閉じる順序":             bootstrapclose.ErrOrder,
		"手放す env の plan が数えられない": bootstrapclose.ErrUncounted,
		"取り込みの書き漏れ":              bootstrapclose.ErrImports,
		"取り込みの前の作成と削除":           bootstrapclose.ErrFirstImport,
		"メンバーの構成物の削除":            bootstrapclose.ErrMemberDelete,
		"apply の失敗":              errApplyFailed,
		"apply の打ち切り":            errApplyTimeout,
		"assume が通ってしまった":        errAssumeSucceeded,
		"新しい lock":               errLockFresh,
		"他人の lock":               errLockForeign,
		"lock が在る":               errLockExists,
		"CI の段の失敗":               errCIFailed,
		"CI の段の未完":               errCIUnfinish,
		"drift がある":              errDriftFound,
		"apply と重なった drift":      errDriftInconclusive,
		// 手元の apply の入口。 v1.0.0 で削除: #141
		"未コミットの変更":                errLocalDirty,
		"git が無視する Terraform の入力": errLocalIgnored,
		"線から辿れない HEAD":            errLocalUnreachable,
		"break-glass でない呼び出し元":    errLocalCaller,
		"plan の後の変化":              errLocalStale,
		"検証の器の env の手放しを手元で当てる":   errLocalValidation,
		"AWS 側の BPA の反映が終わっていない":  errBPANotReady,
		"取り込んだ BPA の state が違う":   errBPAState,
	}
	assert.Len(t, verdicts, len(want), "verdicts の件数が独立の一覧と合わない")
	for name, err := range want {
		t.Run("判定の失敗（"+name+"）は 1", func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, 1, exitCode(xerrors.Wrap(err, "x")))
		})
	}
	for name, err := range map[string]error{
		"道具を起動できないのは 2":               toolrun.ErrTool,
		"立ち上げを閉じる順序の入力を読めないのは 2":      bootstrapclose.ErrInput,
		"init の失敗は 2":                 errLocalInit,
		"aws の失敗は 2":                  errLocalAWS,
		"state を読めないのは 2":             errLocalState,
		"使い方の誤りは 2":                   errUsage,
		"作業ディレクトリの誤りは 2":              workdir.ErrInvalid,
		"plan の JSON の誤りは 2":          errPlanJSON,
		"plan が0件なのは 2":               errPlanEmpty,
		"CI の init の失敗は 2":            errCIInit,
		"region の不一致は 2":              errRegionMismatch,
		"Policy の規則の評価が0件なのは 2":       policyresult.ErrEmpty,
		"Policy の評価の件数の食い違いは 2":       policyresult.ErrCount,
		"判定に届かない CI の段は 2":            errCINotEstablished,
		"権限を評価できないのは 2":               errCIPermissionsRun,
		"drift の木を決められないのは 2":         errDriftTarget,
		"一覧を読めない drift の判定は 2":        errDriftOwned,
		"線とデプロイブランチの ref を決められないのは 2": errLocalRefs,     // v1.0.0 で削除: #141
		"作業ツリーを git から決められないのは 2":     errLocalGit,      // v1.0.0 で削除: #141
		"apply できる plan が無いのは 2":      errLocalNotReady, // v1.0.0 で削除: #141
		"drift の報告の入力を読めないのは 2":       errDriftReport,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, 2, exitCode(err))
		})
	}
	t.Run("成功は 0", func(t *testing.T) {
		t.Parallel()
		assert.Zero(t, exitCode(nil))
	})
}
