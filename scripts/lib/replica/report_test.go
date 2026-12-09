package replica_test

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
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

	t.Run("形に当たる文は固定の文に置き換え、診断の行を出さず、確かめに数える", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		r := replica.NewReport(&out)
		r.OK(roleARN+" を確かめた", residueFields("kms-key", "PendingDeletion", 1)...)

		assert.Equal(t, replica.Withheld+"\n", out.String())
		require.ErrorIs(t, r.Result(), replica.ErrUnpublishable)
		assert.Equal(t, 1, r.Checks())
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

	t.Run("形に当たる文は固定の文に置き換え、診断の行を出さず、ErrNG でなく ErrUnpublishable にする", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		r := replica.NewReport(&out)
		r.Fail("111111111111 が合わない", residueFields("kms-key", "PendingDeletion", 1)...)

		assert.Equal(t, replica.Withheld+"\n", out.String())
		require.ErrorIs(t, r.Result(), replica.ErrUnpublishable)
		require.NotErrorIs(t, r.Result(), replica.ErrNG)
		assert.Equal(t, 1, r.Checks())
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

	t.Run("形に当たる文は固定の文に置き換え、ErrUnpublishable にする", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		r := replica.NewReport(&out)
		r.Note("https://example.invalid/x を省いた")

		assert.Equal(t, replica.Withheld+"\n", out.String())
		require.ErrorIs(t, r.Result(), replica.ErrUnpublishable)
		assert.Zero(t, r.Checks())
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

	for name, text := range map[string]string{
		"ARN": "❌ " + roleARN + " が拒まれた", "URL": "応答 https://example.invalid/x", "12 桁の数字": "アカウント 111111111111",
		"種類の ID": "残った vpc-0a1b2c3d", "鍵の ID": "鍵 " + hexKeyID,
	} {
		t.Run("形に当たる文（"+name+"）は固定の文に置き換え、字面も診断の行も出さない", func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer

			r := replica.NewReport(&out)
			r.Line(text, residueFields("kms-key", "PendingDeletion", 1))

			assert.Equal(t, replica.Withheld+"\n", out.String())
			require.ErrorIs(t, r.Result(), replica.ErrUnpublishable)
		})
	}

	t.Run("伏せた行の後の、当たらない行は、そのまま出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		r := replica.NewReport(&out)
		r.Line("鍵 "+hexKeyID, nil)
		r.Line("x", replica.ExitFields(1))

		assert.Equal(t, replica.Withheld+"\nx\n診断: kind=core; exit=1\n", out.String())
		require.ErrorIs(t, r.Result(), replica.ErrUnpublishable)
	})

	t.Run("文が空の診断の行は、形の検査に通さず、Result を変えない", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		r := replica.NewReport(&out).Guard(thisRun)
		r.Line("", replica.ExitFields(1))

		assert.Equal(t, "診断: kind=core; exit=1\n", out.String())
		require.NoError(t, r.Result())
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

	t.Run("伏せた行が1つでもあれば、Fail を出していても、後に ✅ が続いても ErrUnpublishable", func(t *testing.T) {
		t.Parallel()

		for name, emit := range map[string]func(r *replica.Report){
			"Fail の後に伏せる": func(r *replica.Report) { r.Fail("b"); r.Note("鍵 " + hexKeyID); r.OK("c") },
			"伏せた後に Fail":  func(r *replica.Report) { r.Note("鍵 " + hexKeyID); r.Fail("b") },
			"伏せるだけ":       func(r *replica.Report) { r.OK("a"); r.Note("鍵 " + hexKeyID) },
		} {
			r := replica.NewReport(&bytes.Buffer{})
			emit(r)

			require.ErrorIs(t, r.Result(), replica.ErrUnpublishable, name)
			require.NotErrorIs(t, r.Result(), replica.ErrNG, name)
		}
	})
}

func TestReport_Guard(t *testing.T) {
	t.Parallel()

	t.Run("run の字面を含む文を伏せ、同じ Report を返す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		r := replica.NewReport(&out)
		require.Same(t, r, r.Guard(thisRun))

		r.OK("複製 " + thisRun + " を確かめた")

		assert.Equal(t, replica.Withheld+"\n", out.String())
		require.ErrorIs(t, r.Result(), replica.ErrUnpublishable)
	})

	t.Run("run の字面を含まない文は、そのまま出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		r := replica.NewReport(&out).Guard(thisRun)
		r.OK("複製を確かめた")

		assert.Equal(t, "✅ 複製を確かめた\n", out.String())
		require.NoError(t, r.Result())
	})

	t.Run("run を渡していない Report と、空の run を渡した Report は、run の字面を伏せず、ほかの形は伏せる", func(t *testing.T) {
		t.Parallel()

		for name, guard := range map[string]func(*replica.Report) *replica.Report{
			"渡していない": func(r *replica.Report) *replica.Report { return r },
			"空の run": func(r *replica.Report) *replica.Report { return r.Guard("") },
		} {
			var out bytes.Buffer

			r := guard(replica.NewReport(&out))
			r.OK("複製 " + thisRun + " を確かめた")
			require.NoError(t, r.Result(), name)

			r.Note("鍵 " + hexKeyID)
			assert.Equal(t, "✅ 複製 "+thisRun+" を確かめた\n"+replica.Withheld+"\n", out.String(), name)
			require.ErrorIs(t, r.Result(), replica.ErrUnpublishable, name)
		}
	})
}

func TestReport_Conclude(t *testing.T) {
	t.Parallel()

	withheld := func(r *replica.Report) { r.Note("鍵 " + hexKeyID) }
	failed := func(r *replica.Report) { r.Fail("合わない") }
	passed := func(r *replica.Report) { r.OK("合う") }

	for name, c := range map[string]struct {
		emit func(r *replica.Report)
		err  error
		want error
	}{
		"error が無く、Fail も無ければ nil":                   {passed, nil, nil},
		"error が無く、Fail が在れば ErrNG":                  {failed, nil, replica.ErrNG},
		"error が在れば、Fail が在ってもその error":              {failed, replica.ErrResponse, replica.ErrResponse},
		"error が在れば、Fail が無くてもその error":              {passed, replica.ErrNG, replica.ErrNG},
		"伏せた行が在れば、error が無くても ErrUnpublishable":      {withheld, nil, replica.ErrUnpublishable},
		"伏せた行が在れば、error が ErrNG でも ErrUnpublishable": {withheld, replica.ErrNG, replica.ErrUnpublishable},
		"伏せた行が在れば、別の error でも ErrUnpublishable":      {withheld, replica.ErrResponse, replica.ErrUnpublishable},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r := replica.NewReport(&bytes.Buffer{})
			c.emit(r)

			got := r.Conclude(c.err)
			if c.want == nil {
				require.NoError(t, got)

				return
			}

			require.ErrorIs(t, got, c.want)

			if c.err != nil && !errors.Is(c.want, c.err) {
				require.NotErrorIs(t, got, c.err)
			}
		})
	}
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

	t.Run("行を伏せた Report を足せば、自分が Fail を出していても ErrUnpublishable", func(t *testing.T) {
		t.Parallel()

		var out, buf bytes.Buffer

		inner := replica.NewReport(&buf)
		inner.Note("鍵 " + hexKeyID)

		r := replica.NewReport(&out)
		r.Fail("先の合わない")

		require.NoError(t, r.Absorb(inner, &buf))
		assert.Equal(t, "❌ 先の合わない\n"+replica.Withheld+"\n", out.String())
		require.ErrorIs(t, r.Result(), replica.ErrUnpublishable)
	})

	t.Run("写す行を、受け手の検査（Guard の run）に通し、当たった行だけを固定の文に置き換える", func(t *testing.T) {
		t.Parallel()

		const run = "itsb1a2b3c"

		var out, buf bytes.Buffer

		inner := replica.NewReport(&buf)
		inner.OK("合う", replica.ExitFields(1)...)
		inner.OK("複製 " + run + " を確かめた")
		inner.Note("省いた")
		require.NoError(t, inner.Result())

		r := replica.NewReport(&out).Guard(run)

		require.NoError(t, r.Absorb(inner, &buf))
		assert.Equal(t, "✅ 合う\n診断: kind=core; exit=1\n"+replica.Withheld+"\n⚠️ 省いた\n", out.String())
		require.ErrorIs(t, r.Result(), replica.ErrUnpublishable)
		assert.Equal(t, 2, r.Checks())
	})

	t.Run("Guard の無い受け手は、run の字面を含む行をそのまま写す", func(t *testing.T) {
		t.Parallel()

		var out, buf bytes.Buffer

		inner := replica.NewReport(&buf)
		inner.OK("複製 " + thisRun + " を確かめた")

		r := replica.NewReport(&out)

		require.NoError(t, r.Absorb(inner, &buf))
		assert.Equal(t, "✅ 複製 "+thisRun+" を確かめた\n", out.String())
		require.NoError(t, r.Result())
	})

	t.Run("許可の文法に当たる診断の行は、そのまま写す（末尾の改行が無い行も）", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		diag, masked := publicdiag.Format(publicdiag.Field{Name: "kind", Value: "residue"}, publicdiag.Field{Name: "resource", Value: "vpc"}, publicdiag.Field{Name: "count", Value: "2"})
		require.Zero(t, masked)
		require.True(t, publicdiag.Valid(diag))

		lines := "合う\n" + diag
		r := replica.NewReport(&out).Guard(thisRun)

		require.NoError(t, r.Absorb(replica.NewReport(&bytes.Buffer{}), strings.NewReader(lines)))
		assert.Equal(t, lines, out.String())
		require.NoError(t, r.Result())
	})

	for name, diag := range map[string]string{
		"operation の欄に run の字面": publicdiag.Prefix + "operation=" + thisRun,
		"file の欄に資源の ID の形":     publicdiag.Prefix + "file=vpc-deadbeef.tf",
	} {
		t.Run("許可の文法に当たる診断の行でも、"+name+"を持てば伏せる", func(t *testing.T) {
			t.Parallel()

			require.True(t, publicdiag.Valid(diag), "この入力は、文法には当たる行でなければ、接頭辞の偽物の確かめと同じになる")

			var out bytes.Buffer

			r := replica.NewReport(&out).Guard(thisRun)

			require.NoError(t, r.Absorb(replica.NewReport(&bytes.Buffer{}), strings.NewReader("合う\n"+diag+"\n")))
			assert.Equal(t, "合う\n"+replica.Withheld+"\n", out.String())
			require.ErrorIs(t, r.Result(), replica.ErrUnpublishable)
		})
	}

	t.Run("診断の行の接頭辞を名乗るだけの文は、ほかの行と同じ検査に通す", func(t *testing.T) {
		t.Parallel()

		var out, buf bytes.Buffer

		inner := replica.NewReport(&buf)
		inner.OK("確かめた\n" + publicdiag.Prefix + thisRun)

		r := replica.NewReport(&out).Guard(thisRun)

		require.NoError(t, r.Absorb(inner, &buf))
		assert.Equal(t, "✅ 確かめた\n"+replica.Withheld+"\n", out.String())
		assert.NotContains(t, out.String(), thisRun)
		require.ErrorIs(t, r.Result(), replica.ErrUnpublishable)
	})

	t.Run("改行で終わらない最後の行も検査し、当たれば固定の文の行にする", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		r := replica.NewReport(&out)

		require.NoError(t, r.Absorb(replica.NewReport(&bytes.Buffer{}), strings.NewReader("合う\n鍵 "+hexKeyID)))
		assert.Equal(t, "合う\n"+replica.Withheld+"\n", out.String())
		require.ErrorIs(t, r.Result(), replica.ErrUnpublishable)
	})

	t.Run("溜めた行を読めなければ ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		require.ErrorIs(t, replica.NewReport(&out).Absorb(replica.NewReport(&bytes.Buffer{}), iotest.ErrReader(os.ErrClosed)), replica.ErrPrecondition)
		assert.Empty(t, out.String())
	})

	t.Run("行を伏せていない Report を足しても、先に伏せたことを保つ", func(t *testing.T) {
		t.Parallel()

		var out, buf bytes.Buffer

		inner := replica.NewReport(&buf)
		inner.OK("合う")

		r := replica.NewReport(&out)
		r.Note("鍵 " + hexKeyID)

		require.NoError(t, r.Absorb(inner, &buf))
		require.ErrorIs(t, r.Result(), replica.ErrUnpublishable)
	})

	t.Run("出力を書けなければ ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		var buf bytes.Buffer

		inner := replica.NewReport(&buf)
		inner.Fail("合わない")

		require.ErrorIs(t, replica.NewReport(failingWriter{}).Absorb(inner, &buf), replica.ErrPrecondition)
	})
}

func TestReport_Scope(t *testing.T) {
	t.Parallel()

	east := publicdiag.Field{Name: "region", Value: "us-east-1"}

	t.Run("確かめの行に、診断の欄が無くても、Scope の欄を添える", func(t *testing.T) {
		t.Parallel()

		out, err := runCheck(t, func(r *replica.Report) {
			r.Scope(east)
			r.OK("確かめた")
			r.Fail("合わない", residueFields("kms-key", "", 1)...)
		})
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Equal(t, "✅ 確かめた\n診断: region=us-east-1\n❌ 合わない\n診断: kind=residue; resource=kms-key; region=us-east-1; count=1\n", out)
	})

	t.Run("Line は、診断の欄を持つ行にだけ添え、Note には添えない", func(t *testing.T) {
		t.Parallel()

		out, err := runCheck(t, func(r *replica.Report) {
			r.Scope(east)
			r.Line("⚠️ 数えない", residueFields("sns-topic", "", 0))
			r.Line("⚠️ 欄の無い行", nil)
			r.Note("省いた")
		})
		require.NoError(t, err)
		assert.Equal(t, "⚠️ 数えない\n診断: kind=residue; resource=sns-topic; region=us-east-1; count=0\n⚠️ 欄の無い行\n⚠️ 省いた\n", out)
	})

	t.Run("引数なしで外す", func(t *testing.T) {
		t.Parallel()

		out, err := runCheck(t, func(r *replica.Report) {
			r.Scope(east)
			r.Scope()
			r.OK("確かめた", residueFields("kms-key", "", 1)...)
		})
		require.NoError(t, err)
		assert.Equal(t, "✅ 確かめた\n診断: kind=residue; resource=kms-key; count=1\n", out)
	})

	t.Run("呼び出し元の欄の配列を書き換えない", func(t *testing.T) {
		t.Parallel()

		fields := make([]publicdiag.Field, 1, 4)
		fields[0] = publicdiag.Field{Name: "kind", Value: "residue"}

		_, err := runCheck(t, func(r *replica.Report) {
			r.Scope(east)
			r.OK("確かめた", fields...)
		})
		require.NoError(t, err)
		assert.Equal(t, []publicdiag.Field{{}, {}, {}}, fields[1:4])
	})

	t.Run("文法に当たらない Scope の値は伏せ、件数を出す", func(t *testing.T) {
		t.Parallel()

		out, err := runCheck(t, func(r *replica.Report) {
			r.Scope(publicdiag.Field{Name: "region", Value: "nowhere"})
			r.OK("確かめた")
		})
		require.NoError(t, err, "欄を伏せても、確かめの判定は変えない")
		assert.Equal(t, "✅ 確かめた\n診断: masked=1\n", out)
	})
}

func TestReport_scoped(t *testing.T) {
	t.Parallel()

	east := publicdiag.Field{Name: "region", Value: "us-east-1"}
	kind := publicdiag.Field{Name: "kind", Value: "residue"}

	t.Run("Scope の欄を、渡された欄の後ろに足した、別の配列を返す", func(t *testing.T) {
		t.Parallel()

		r := replica.NewReport(&bytes.Buffer{})
		r.Scope(east)

		fields := make([]publicdiag.Field, 1, 2)
		fields[0] = kind

		assert.Equal(t, []publicdiag.Field{kind, east}, r.Scoped(fields))
		assert.Equal(t, publicdiag.Field{}, fields[:2][1], "渡された配列の余りに書かない")
		assert.Equal(t, []publicdiag.Field{east}, r.Scoped(nil))
	})

	t.Run("Scope が無ければ、渡された欄と同じ", func(t *testing.T) {
		t.Parallel()

		r := replica.NewReport(&bytes.Buffer{})

		assert.Equal(t, []publicdiag.Field{kind}, r.Scoped([]publicdiag.Field{kind}))
		assert.Empty(t, r.Scoped(nil))
	})
}

func TestReport_line(t *testing.T) {
	t.Parallel()

	t.Run("渡された欄だけを出し、Scope の欄を足さない", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		r := replica.NewReport(&out)
		r.Scope(publicdiag.Field{Name: "region", Value: "us-east-1"})
		r.RawLine("⚠️ 行", residueFields("kms-key", "", 1))
		r.RawLine("", residueFields("kms-key", "", 2))
		r.RawLine("⚠️ 欄なし", nil)

		assert.Equal(t, "⚠️ 行\n診断: kind=residue; resource=kms-key; count=1\n診断: kind=residue; resource=kms-key; count=2\n⚠️ 欄なし\n", out.String())
		require.NoError(t, r.Result())
		assert.Zero(t, r.Checks())
	})

	t.Run("形に当たる文は固定の文に置き換え、診断の行を出さず、行を伏せたことにする", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		r := replica.NewReport(&out)
		r.RawLine(roleARN+" の行", residueFields("kms-key", "", 1))

		assert.Equal(t, replica.Withheld+"\n", out.String())
		require.ErrorIs(t, r.Result(), replica.ErrUnpublishable)
	})
}
