package replicatest_test

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

// recorder は、偽物がテストを失敗させたことを控える testing.TB。
type recorder struct {
	testing.TB

	failed   bool
	cleanups []func()
}

func (r *recorder) Helper() {}

func (r *recorder) Errorf(string, ...any) { r.failed = true }

// Cleanup は、後片付けを控える。テストが finish で呼ぶ。
func (r *recorder) Cleanup(f func()) { r.cleanups = append(r.cleanups, f) }

func (r *recorder) finish() {
	for _, f := range r.cleanups {
		f()
	}
}

func TestNewFakeAWS(t *testing.T) {
	t.Parallel()

	t.Run("応答が nil でも、応答の無い偽物を返す", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, nil)

		assert.Empty(t, f.Responses)
		assert.NotNil(t, f.Queue)
	})
}

func TestFakeAWS_Run(t *testing.T) {
	t.Parallel()

	t.Run("最初の2語と key の flag の値を繋いだ key の応答を返し、呼び出しを控える", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{"s3api head-object b k": {Out: "x"}})

		out, err := f.Run("s3api", "head-object", "--bucket", "b", "--key", "k", "--region", "r")
		require.NoError(t, err)
		assert.Equal(t, "x", string(out))
		assert.Equal(t, []string{"s3api head-object --bucket b --key k --region r"}, f.Calls)
	})

	t.Run("引数の列を、境界を保ったまま CallArgs に控え、呼び出し元の slice の書き換えに引きずられない", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{"s3api head-object b": {Out: "x"}, "kms list-keys": {Out: "y"}})

		first := []string{"s3api", "head-object", "--bucket", "b", "--query", "a b", ""}
		_, err := f.Run(first...)
		require.NoError(t, err)

		first[3] = "changed"

		_, err = f.Run("kms", "list-keys")
		require.NoError(t, err)

		assert.Equal(t, [][]string{{"s3api", "head-object", "--bucket", "b", "--query", "a b", ""}, {"kms", "list-keys"}}, f.CallArgs)
		assert.Equal(t, []string{"s3api head-object --bucket b --query a b ", "kms list-keys"}, f.Calls)
	})

	t.Run("key の flag は、どれも値を key に入れる", func(t *testing.T) {
		t.Parallel()

		for _, flag := range []string{"--key-id", "--bucket", "--key", "--version-id", "--prefix", "--endpoint-url", "--role-name"} {
			f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{"a b v": {Out: flag}})

			out, err := f.Run("a", "b", flag, "v", "--region", "r")
			require.NoError(t, err, flag)
			assert.Equal(t, flag, string(out))
		}
	})

	t.Run("Queue の応答を、先頭から先に返す", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{"kms list-keys": {Out: "last"}})
		f.Queue["kms list-keys"] = []replicatest.Result{{Out: "first"}}

		first, _ := f.Run("kms", "list-keys")
		second, _ := f.Run("kms", "list-keys")

		assert.Equal(t, []string{"first", "last"}, []string{string(first), string(second)})
	})

	t.Run("引数の全部を繋いだ key の応答は、filter・名指しの ID・region まで合う要求にだけ返す", func(t *testing.T) {
		t.Parallel()

		const tagged = "ec2 describe-subnets --filters Name=tag:tabp:usecase,Values=u --region r --output json"

		rec := &recorder{TB: t}
		f := replicatest.NewFakeAWS(rec, map[string]replicatest.Result{tagged: {Out: "tagged"}})

		out, err := f.Run(strings.Fields(tagged)...)
		require.NoError(t, err)
		assert.Equal(t, "tagged", string(out))
		assert.False(t, rec.failed)

		for name, args := range map[string]string{
			"filter の名前が違う": "ec2 describe-subnets --filters Name=vpc-id,Values=u --region r --output json",
			"filter の値が違う":  "ec2 describe-subnets --filters Name=tag:tabp:usecase,Values=x --region r --output json",
			"region が違う":    "ec2 describe-subnets --filters Name=tag:tabp:usecase,Values=u --region x --output json",
			"region が無い":    "ec2 describe-subnets --filters Name=tag:tabp:usecase,Values=u --output json",
			"名指しの要求":        "ec2 describe-subnets --subnet-ids u --region r --output json",
		} {
			miss := &recorder{TB: t}

			_, err := replicatest.NewFakeAWS(miss, map[string]replicatest.Result{tagged: {Out: "tagged"}}).Run(strings.Fields(args)...)
			require.ErrorIs(t, err, replica.ErrAWS, name)
			assert.True(t, miss.failed, name)
		}
	})

	t.Run("引数の全部の key は、最初の2語の key より先に引き、Queue も同じ順で引く", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{"ec2 describe-vpcs": {Out: "short"}, "ec2 describe-vpcs --vpc-ids v": {Out: "whole"}})
		f.Queue["ec2 describe-vpcs --vpc-ids v"] = []replicatest.Result{{Out: "queued"}}

		var got []string

		for _, args := range [][]string{{"ec2", "describe-vpcs", "--vpc-ids", "v"}, {"ec2", "describe-vpcs", "--vpc-ids", "v"}, {"ec2", "describe-vpcs", "--vpc-ids", "w"}} {
			out, err := f.Run(args...)
			require.NoError(t, err)

			got = append(got, string(out))
		}

		assert.Equal(t, []string{"queued", "whole", "short"}, got)
	})

	t.Run("要求の失敗は、呼び出しの最初の2語を持つ *replica.AWSError で返す", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{"iam get-role": replicatest.CLIFailure(replicatest.ExplicitDenyStderr("AccessDenied", "GetRole", "iam:GetRole", "identity-based"))})

		_, err := f.Run("iam", "get-role")

		var ae *replica.AWSError

		require.ErrorAs(t, err, &ae)
		assert.Equal(t, "iam get-role", ae.Call)
		assert.True(t, replica.ExplicitDeny(ae.Fields, replica.IdentityDeny))
	})

	t.Run("ほかの error は、そのまま返す", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{"kms list-keys": {Err: os.ErrClosed}})

		_, err := f.Run("kms", "list-keys")
		require.ErrorIs(t, err, os.ErrClosed)
	})

	t.Run("応答の無い呼び出しは、テストを失敗させ replica.ErrAWS を返す", func(t *testing.T) {
		t.Parallel()

		rec := &recorder{TB: t}

		_, err := replicatest.NewFakeAWS(rec, nil).Run("kms", "list-keys")
		require.ErrorIs(t, err, replica.ErrAWS)
		assert.True(t, rec.failed)
	})
}

func TestCLIFailure(t *testing.T) {
	t.Parallel()

	t.Run("stderr から、許可の文法の欄を持つ要求の失敗を組む", func(t *testing.T) {
		t.Parallel()

		var ae *replica.AWSError

		require.ErrorAs(t, replicatest.CLIFailure(replicatest.ExplicitDenyStderr("AccessDenied", "PutObject", "s3:PutObject", "resource-based")).Err, &ae)
		assert.Equal(t, "AccessDenied", replica.Field(ae.Fields, "code"))
	})
}

func TestExplicitDenyStderr(t *testing.T) {
	t.Parallel()

	t.Run("明示の Deny の stderr は、policy の種類を reason に持つ", func(t *testing.T) {
		t.Parallel()

		var ae *replica.AWSError

		require.ErrorAs(t, replicatest.CLIFailure(replicatest.ExplicitDenyStderr("AccessDenied", "GetRole", "iam:GetRole", "identity-based")).Err, &ae)
		assert.True(t, replica.ExplicitDeny(ae.Fields, replica.IdentityDeny))
		assert.False(t, replica.ExplicitDeny(ae.Fields, replica.ResourceDeny))
	})
}

func TestNewFakeTF(t *testing.T) {
	t.Parallel()

	t.Run("渡した起動の列を持つ", func(t *testing.T) {
		t.Parallel()

		rec := &recorder{TB: t}
		f := replicatest.NewFakeTF(rec, replicatest.TFStep{Args: []string{"init"}})

		assert.Len(t, f.Steps, 1)
		assert.Zero(t, f.Used())
	})

	t.Run("使われなかった起動が残れば、テストの終わりに失敗させる", func(t *testing.T) {
		t.Parallel()

		rec := &recorder{TB: t}
		replicatest.NewFakeTF(rec, replicatest.TFStep{Args: []string{"init"}})

		rec.finish()
		assert.True(t, rec.failed)
	})

	t.Run("2つの起動のうち後の1つが使われなければ、テストの終わりに失敗させる", func(t *testing.T) {
		t.Parallel()

		rec := &recorder{TB: t}
		f := replicatest.NewFakeTF(rec, replicatest.TFStep{Dir: "/d", DataDir: "/w", Args: []string{"init"}}, replicatest.TFStep{Dir: "/d", DataDir: "/w", Args: []string{"apply"}})
		_, _, _ = f.Run("/d", "/w", "init")

		assert.False(t, rec.failed)
		rec.finish()
		assert.True(t, rec.failed)
	})

	t.Run("すべての起動が使われれば、失敗させない", func(t *testing.T) {
		t.Parallel()

		rec := &recorder{TB: t}
		f := replicatest.NewFakeTF(rec, replicatest.TFStep{Dir: "/d", DataDir: "/w", Args: []string{"init"}})
		_, _, _ = f.Run("/d", "/w", "init")

		rec.finish()
		assert.False(t, rec.failed)
	})
}

func TestFakeTF_Run(t *testing.T) {
	t.Parallel()

	t.Run("列の順に、dir・TF_DATA_DIR・引数列の合う起動へ応答する", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeTF(t, replicatest.TFStep{Dir: "/d", DataDir: "/w/x", Args: []string{"plan"}, Out: "o", Code: 2})

		out, code, err := f.Run("/d", "/w/x", "plan")
		require.NoError(t, err)
		assert.Equal(t, "o", string(out))
		assert.Equal(t, 2, code)
	})

	for name, call := range map[string][]string{
		"dir が違う":         {"/x", "/w/x", "plan"},
		"TF_DATA_DIR が違う": {"/d", "/w/y", "plan"},
		"引数列が違う":          {"/d", "/w/x", "plan", "-json"},
	} {
		t.Run(name+"起動は、テストを失敗させる", func(t *testing.T) {
			t.Parallel()

			rec := &recorder{TB: t}
			f := replicatest.NewFakeTF(rec, replicatest.TFStep{Dir: "/d", DataDir: "/w/x", Args: []string{"plan"}})

			_, _, _ = f.Run(call[0], call[1], call[2:]...)
			assert.True(t, rec.failed)
		})
	}

	t.Run("列に無い起動は、テストを失敗させ replica.ErrTerraform を返す", func(t *testing.T) {
		t.Parallel()

		rec := &recorder{TB: t}

		_, _, err := replicatest.NewFakeTF(rec).Run("/d", "/w/x", "plan")
		require.ErrorIs(t, err, replica.ErrTerraform)
		assert.True(t, rec.failed)
	})
}

func TestFakeTF_Used(t *testing.T) {
	t.Parallel()

	t.Run("受けた起動の数を返す", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeTF(t, replicatest.TFStep{Dir: "/d", DataDir: "/w", Args: []string{"init"}})
		_, _, _ = f.Run("/d", "/w", "init")

		assert.Equal(t, 1, f.Used())
	})
}

func TestNewFakeFS(t *testing.T) {
	t.Parallel()

	t.Run("file が nil でも、書ける偽物を返す", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeFS(nil)

		require.NoError(t, f.WriteFile("/a", []byte("x"), 0o600))
		assert.Equal(t, os.FileMode(0o600), f.Perms["/a"])
	})
}

func TestFakeFS_ReadFile(t *testing.T) {
	t.Parallel()

	f := replicatest.NewFakeFS(map[string][]byte{"/a": []byte("x"), "/b": nil})
	f.FailRead["/b"] = true

	t.Run("在る file の中身を返す", func(t *testing.T) {
		t.Parallel()

		got, err := f.ReadFile("/a")
		require.NoError(t, err)
		assert.Equal(t, "x", string(got))
	})

	t.Run("無い file は os.ErrNotExist、FailRead の file は os.ErrPermission", func(t *testing.T) {
		t.Parallel()

		_, err := f.ReadFile("/none")
		require.ErrorIs(t, err, os.ErrNotExist)

		_, err = f.ReadFile("/b")
		require.ErrorIs(t, err, os.ErrPermission)
	})
}

func TestFakeFS_ReadDir(t *testing.T) {
	t.Parallel()

	f := replicatest.NewFakeFS(map[string][]byte{"/d/b": nil, "/d/a": nil, "/d/sub/c": nil})
	f.FailRead["/x"] = true

	t.Run("直下の file を名前の順に返す", func(t *testing.T) {
		t.Parallel()

		entries, err := f.ReadDir("/d")
		require.NoError(t, err)
		require.Len(t, entries, 2)
		assert.Equal(t, []string{"a", "b"}, []string{entries[0].Name(), entries[1].Name()})
	})

	t.Run("file の無い directory は os.ErrNotExist、FailRead の directory は os.ErrPermission", func(t *testing.T) {
		t.Parallel()

		_, err := f.ReadDir("/none")
		require.ErrorIs(t, err, os.ErrNotExist)

		_, err = f.ReadDir("/x")
		require.ErrorIs(t, err, os.ErrPermission)
	})
}

func TestFileEntry_Name(t *testing.T) {
	t.Parallel()

	t.Run("名前を返す", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, "a.tf", replicatest.FileEntry("a.tf").Name())
	})
}

func TestFileEntry_IsDir(t *testing.T) {
	t.Parallel()

	t.Run("directory でない", func(t *testing.T) {
		t.Parallel()

		assert.False(t, replicatest.FileEntry("a").IsDir())
	})
}

func TestFileEntry_Type(t *testing.T) {
	t.Parallel()

	t.Run("通常の file の型", func(t *testing.T) {
		t.Parallel()

		assert.True(t, replicatest.FileEntry("a").Type().IsRegular())
	})
}

func TestFileEntry_Info(t *testing.T) {
	t.Parallel()

	t.Run("情報を持たない", func(t *testing.T) {
		t.Parallel()

		_, err := replicatest.FileEntry("a").Info()
		require.ErrorIs(t, err, os.ErrNotExist)
	})
}

func TestFakeFS_WriteFile(t *testing.T) {
	t.Parallel()

	t.Run("中身と権限を控える", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeFS(nil)

		require.NoError(t, f.WriteFile("/a", []byte("x"), 0o644))
		assert.Equal(t, "x", string(f.Files["/a"]))
		assert.Equal(t, os.FileMode(0o644), f.Perms["/a"])
	})

	t.Run("FailWrite の file は os.ErrPermission で、何も書かない", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeFS(nil)
		f.FailWrite["/a"] = true

		require.ErrorIs(t, f.WriteFile("/a", []byte("x"), 0o600), os.ErrPermission)
		assert.NotContains(t, f.Files, "/a")
	})
}

func TestFakeFS_Remove(t *testing.T) {
	t.Parallel()

	t.Run("在る file を消す", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeFS(map[string][]byte{"/a": nil})

		require.NoError(t, f.Remove("/a"))
		assert.NotContains(t, f.Files, "/a")
	})

	t.Run("無い file は os.ErrNotExist、FailRemove なら os.ErrPermission で消さない", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeFS(map[string][]byte{"/a": nil})
		require.ErrorIs(t, f.Remove("/none"), os.ErrNotExist)

		f.FailRemove = true
		require.ErrorIs(t, f.Remove("/a"), os.ErrPermission)
		assert.Contains(t, f.Files, "/a")
	})
}

func TestFakeFS_MkdirAll(t *testing.T) {
	t.Parallel()

	t.Run("作った directory を控える", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeFS(nil)

		require.NoError(t, f.MkdirAll("/d", 0o700))
		assert.Equal(t, []string{"/d"}, f.Dirs)
	})

	t.Run("FailMkdir なら os.ErrPermission", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeFS(nil)
		f.FailMkdir = true

		require.ErrorIs(t, f.MkdirAll("/d", 0o700), os.ErrPermission)
		assert.Empty(t, f.Dirs)
	})
}

// failures は、AssertPublic が失敗させた数を控える testing.TB。
type failures struct {
	testing.TB

	n int
}

func (f *failures) Helper() {}

func (f *failures) Errorf(string, ...any) { f.n++ }

func TestAssertPublic(t *testing.T) {
	t.Parallel()

	t.Run("固定の文と、許可の文法の診断の行は通す", func(t *testing.T) {
		t.Parallel()

		f := &failures{TB: t}
		replicatest.AssertPublic(f, "✅ 確かめた\n診断: kind=core; exit=1\n", "secret")

		assert.Zero(t, f.n)
	})

	t.Run("許可の文法に当たらない診断の行を落とす", func(t *testing.T) {
		t.Parallel()

		f := &failures{TB: t}
		replicatest.AssertPublic(f, "診断: これは文法の外\n")

		assert.Equal(t, 1, f.n)
	})

	t.Run("禁じた語を含む出力を落とす", func(t *testing.T) {
		t.Parallel()

		f := &failures{TB: t}
		replicatest.AssertPublic(f, "✅ secret を含む\n", "secret")

		assert.Equal(t, 1, f.n)
	})
}
