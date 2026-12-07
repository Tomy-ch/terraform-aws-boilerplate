package replica_test

import (
	"bytes"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

func TestReport_OK(t *testing.T) {
	t.Parallel()

	t.Run("✅ の行と診断の行を出し、NG にしない", func(t *testing.T) {
		t.Parallel()

		out, err := runCheck(t, func(r *replica.Report) { r.OK("確かめた", residueFields("kms-key", "PendingDeletion", 1)...) })
		require.NoError(t, err)
		assert.Equal(t, "✅ 確かめた\n診断: kind=residue; resource=kms-key; state=PendingDeletion; count=1\n", out)
	})
}

func TestReport_Fail(t *testing.T) {
	t.Parallel()

	t.Run("❌ の行を出し、NG にする", func(t *testing.T) {
		t.Parallel()

		out, err := runCheck(t, func(r *replica.Report) { r.Fail("合わない") })
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Equal(t, "❌ 合わない\n", out)
	})
}

func TestReport_Note(t *testing.T) {
	t.Parallel()

	t.Run("⚠️ の行を出し、NG にしない", func(t *testing.T) {
		t.Parallel()

		out, err := runCheck(t, func(r *replica.Report) { r.Note("省いた") })
		require.NoError(t, err)
		assert.Equal(t, "⚠️ 省いた\n", out)
	})
}

func TestReport_Line(t *testing.T) {
	t.Parallel()

	t.Run("欄が無ければ診断の行を出さない", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		(replica.NewReport(&out)).Line("x", nil)
		assert.Equal(t, "x\n", out.String())
	})

	t.Run("文が空なら診断の行だけを出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		(replica.NewReport(&out)).Line("", replica.ExitFields(1))
		assert.Equal(t, "診断: kind=core; exit=1\n", out.String())
	})

	t.Run("名前や鍵 ID を受けた欄は伏せて数だけを出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		(replica.NewReport(&out)).Line("x", residueFields(thisRun+"-sandbox-tfstate", ownKey, 1)[:3])
		assert.Equal(t, "x\n診断: kind=residue\n診断: masked=2\n", out.String())
		assertPublic(t, out.String())
	})

	t.Run("どの欄も出せなければ伏せた数だけを出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		(replica.NewReport(&out)).Line("x", residueFields("s3-object", "", 0)[1:2])
		assert.Equal(t, "x\n診断: masked=1\n", out.String())
	})
}

func TestReport_Result(t *testing.T) {
	t.Parallel()

	t.Run("NG の行が無ければ nil", func(t *testing.T) {
		t.Parallel()

		r := replica.NewReport(&bytes.Buffer{})
		r.OK("a")
		r.Note("b")
		require.NoError(t, r.Result())
	})

	t.Run("NG の行が1つでもあれば、後に ✅ が続いても replica.ErrNG", func(t *testing.T) {
		t.Parallel()

		r := replica.NewReport(&bytes.Buffer{})
		r.Fail("b")
		r.OK("c")
		require.ErrorIs(t, r.Result(), replica.ErrNG)
	})
}

func TestReport_ExpectDenied(t *testing.T) {
	t.Parallel()

	call := func(t *testing.T, r replicatest.Result) (string, error, error) {
		t.Helper()

		var out bytes.Buffer

		rep := replica.NewReport(&out)
		err := rep.ExpectDenied(replicatest.NewFakeAWS(t, map[string]replicatest.Result{"iam get-role": r}).Run, "常駐の role の読み取り", replica.IdentityDeny, "iam", "get-role")
		assertPublic(t, out.String())

		return out.String(), err, rep.Result()
	}

	t.Run("明示の Deny は通し、その欄を出す", func(t *testing.T) {
		t.Parallel()

		out, err, res := call(t, replicatest.CLIFailure(replicatest.ExplicitDenyStderr("AccessDenied", "GetRole", "iam:GetRole", "identity-based")))
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, "✅ 常駐の role の読み取りが、明示の Deny で拒まれた\n"+
			"診断: kind=cli; operation=GetRole; code=AccessDenied; action=iam:GetRole; reason=explicit:identity-based\n", out)
	})

	t.Run("通ったら NG", func(t *testing.T) {
		t.Parallel()

		out, err, res := call(t, replicatest.Result{Out: "{}"})
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Equal(t, "❌ 常駐の role の読み取りが、拒まれなかった\n", out)
	})

	t.Run("期待と違う種類の policy の明示の Deny は NG", func(t *testing.T) {
		t.Parallel()

		out, err, res := call(t, replicatest.CLIFailure(replicatest.ExplicitDenyStderr("AccessDenied", "GetRole", "iam:GetRole", "permissions boundary")))
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "❌ 常駐の role の読み取りが、期待と違う種類の policy の明示の Deny で拒まれた\n")
	})

	t.Run("明示の Deny でない失敗は NG", func(t *testing.T) {
		t.Parallel()

		out, err, res := call(t, replicatest.CLIFailure("An error occurred (NoSuchEntity) when calling the GetRole operation: x"))
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "❌ 常駐の role の読み取りが、明示の Deny でない理由で失敗した\n診断: kind=cli; operation=GetRole; code=NoSuchEntity\n")
	})

	t.Run("起動の失敗は error で、行を出さない", func(t *testing.T) {
		t.Parallel()

		out, err, _ := call(t, replicatest.Result{Err: replica.ErrAWS})
		require.ErrorIs(t, err, replica.ErrAWS)
		assert.Empty(t, out)
	})
}

func TestReport_ExpectAllowed(t *testing.T) {
	t.Parallel()

	call := func(t *testing.T, r replicatest.Result) (string, []byte, bool, error, error) {
		t.Helper()

		var out bytes.Buffer

		rep := replica.NewReport(&out)
		got, ok, err := rep.ExpectAllowed(replicatest.NewFakeAWS(t, map[string]replicatest.Result{"kms untag-resource": r}).Run, "この run の鍵の要求", "kms", "untag-resource")

		return out.String(), got, ok, err, rep.Result()
	}

	t.Run("通れば stdout と true を返す", func(t *testing.T) {
		t.Parallel()

		out, got, ok, err, res := call(t, replicatest.Result{Out: "x"})
		require.NoError(t, err)
		require.NoError(t, res)
		assert.True(t, ok)
		assert.Equal(t, "x", string(got))
		assert.Equal(t, "✅ この run の鍵の要求が、通った（対照）\n", out)
	})

	t.Run("要求の失敗は NG で false", func(t *testing.T) {
		t.Parallel()

		out, _, ok, err, res := call(t, replicatest.CLIFailure(replicatest.ExplicitDenyStderr("AccessDeniedException", "UntagResource", "kms:UntagResource", "identity-based")))
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.False(t, ok)
		assert.Contains(t, out, "❌ この run の鍵の要求が、通らなかった（対照）\n診断: kind=cli")
	})

	t.Run("起動の失敗は error", func(t *testing.T) {
		t.Parallel()

		_, _, ok, err, _ := call(t, replicatest.Result{Err: replica.ErrAWS})
		require.ErrorIs(t, err, replica.ErrAWS)
		assert.False(t, ok)
	})
}

func TestNewReport(t *testing.T) {
	t.Parallel()

	t.Run("何も出していない Report は、NG でなく、確かめが0件", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		r := replica.NewReport(&out)

		require.NoError(t, r.Result())
		assert.Zero(t, r.Checks())
		assert.Empty(t, out.String())
	})
}

func TestReport_Checks(t *testing.T) {
	t.Parallel()

	t.Run("OK と Fail を数え、Note と診断だけの行を数えない", func(t *testing.T) {
		t.Parallel()

		r := replica.NewReport(&bytes.Buffer{})
		r.OK("a")
		r.Fail("b")
		r.Note("c")
		r.Line("", replica.ExitFields(1))

		assert.Equal(t, 2, r.Checks())
	})
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, os.ErrClosed }

func TestReport_Absorb(t *testing.T) {
	t.Parallel()

	t.Run("溜めた行を写し、NG と確かめの数を引き継ぐ", func(t *testing.T) {
		t.Parallel()

		var out, buf bytes.Buffer

		inner := replica.NewReport(&buf)
		inner.Fail("合わない")

		r := replica.NewReport(&out)
		r.OK("前")

		require.NoError(t, r.Absorb(inner, &buf))
		assert.Equal(t, "✅ 前\n❌ 合わない\n", out.String())
		require.ErrorIs(t, r.Result(), replica.ErrNG)
		assert.Equal(t, 2, r.Checks())
	})

	t.Run("NG でない Report を足しても、先に出した Fail を保つ", func(t *testing.T) {
		t.Parallel()

		var out, buf bytes.Buffer

		inner := replica.NewReport(&buf)
		inner.OK("合う")

		r := replica.NewReport(&out)
		r.Fail("先の合わない")

		require.NoError(t, r.Absorb(inner, &buf))
		require.ErrorIs(t, r.Result(), replica.ErrNG)
		assert.Equal(t, 2, r.Checks())
	})

	t.Run("NG でない Report を足しても、NG にしない", func(t *testing.T) {
		t.Parallel()

		var out, buf bytes.Buffer

		inner := replica.NewReport(&buf)
		inner.OK("合う")

		r := replica.NewReport(&out)

		require.NoError(t, r.Absorb(inner, &buf))
		require.NoError(t, r.Result())
	})

	t.Run("出力を書けなければ ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		var buf bytes.Buffer

		inner := replica.NewReport(&buf)
		inner.Fail("合わない")

		require.ErrorIs(t, replica.NewReport(failingWriter{}).Absorb(inner, &buf), replica.ErrPrecondition)
	})
}
