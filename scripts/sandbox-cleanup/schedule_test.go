package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/leftover"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
)

// describeKeyOut は、kms describe-key の応答。deletion が零値なら DeletionDate を持たない。
func describeKeyOut(id, account, manager, state string, multi bool, deletion time.Time) result {
	meta := map[string]any{"KeyId": id, "AWSAccountId": account, "KeyManager": manager, "KeyState": state, "MultiRegion": multi}
	if !deletion.IsZero() {
		meta["DeletionDate"] = deletion.Format(time.RFC3339)
	}

	raw, _ := json.Marshal(map[string]any{"KeyMetadata": meta})

	return result{out: string(raw)}
}

func scheduleOut(id, state string, window int, deletion time.Time) result {
	raw, _ := json.Marshal(map[string]any{
		"KeyId": "arn:aws:kms:" + region + ":" + sandbox + ":key/" + id, "KeyState": state, "PendingWindowInDays": window,
		"DeletionDate": deletion.Format(time.RFC3339),
	})

	return result{out: string(raw)}
}

// tagsOut は、kms list-resource-tags の応答。pairs は key と値の組。
func tagsOut(pairs ...[2]string) result {
	items := make([]map[string]string, 0, len(pairs))
	for _, p := range pairs {
		items = append(items, map[string]string{"TagKey": p[0], "TagValue": p[1]})
	}

	raw, _ := json.Marshal(map[string]any{"Tags": items, "Truncated": false})

	return result{out: string(raw)}
}

func bucketsOut(names ...string) result {
	items := make([]map[string]string, 0, len(names))
	for _, n := range names {
		items = append(items, map[string]string{"Name": n})
	}

	raw, _ := json.Marshal(map[string]any{"Buckets": items})

	return result{out: string(raw)}
}

func ownTags() result {
	return tagsOut([2]string{"tabp:run", "itsb1a2b3c4c1"}, [2]string{"tabp:usecase", "state-backend"}, [2]string{"Name", "x"})
}

func due() time.Time { return now.Add(pendingWindowDays * 24 * time.Hour) }

// scheduleResponses は、鍵 ids がどれも Enabled で、予約が30日後の予定日を返す応答。
func scheduleResponses(ids ...string) map[string]result {
	r := map[string]result{}
	for _, id := range ids {
		r["kms describe-key "+id] = describeKeyOut(id, sandbox, "CUSTOMER", "Enabled", false, time.Time{})
		r["kms list-resource-tags "+id] = ownTags()
		r["kms list-aliases "+id] = result{out: `{"Aliases":[]}`}
		r["kms schedule-key-deletion "+id] = scheduleOut(id, "PendingDeletion", pendingWindowDays, due())
	}

	return r
}

// scheduleCase は、guard が0で削除の結果が remove の作業ディレクトリで schedule-keys を起動する。
func scheduleCase(t *testing.T, s leftover.Set, remove string, responses map[string]result, setup func(t *testing.T, d *deps, work string)) (int, string, *fakeAWS, string) {
	t.Helper()

	if _, ok := responses["s3api list-buckets"]; !ok && responses != nil {
		responses["s3api list-buckets"] = bucketsOut(resBucket)
	}

	d, fa, fn, work := testDeps(t, responses)
	g := validGuard()
	g.LeftoversSHA256 = writeLeftovers(t, work, s)
	writeGuard(t, work, g)
	require.NoError(t, os.WriteFile(filepath.Join(work, resultsDir, stepGuard), []byte("0\n"), 0o600))

	if remove != "" {
		require.NoError(t, os.WriteFile(filepath.Join(work, resultsDir, stepRemove), []byte(remove+"\n"), 0o600))
	}

	if setup != nil {
		setup(t, &d, work)
	}

	var buf bytes.Buffer
	code := execute(scheduleCLIArgs(work), &buf, d)
	assertPublic(t, buf.String())
	assert.Empty(t, fn.calls, "schedule-keys は aws-nuke を起動しない")

	return code, buf.String(), fa, work
}

func twoKeys() leftover.Set {
	s := validSet()
	s.Deletable["kms-key"] = []string{keyID, otherKeyID}

	return s
}

func Test_job_scheduleKeys(t *testing.T) {
	t.Parallel()

	t.Run("削除の結果が 0 なら、鍵ごとに読んでから30日で予約し0", func(t *testing.T) {
		t.Parallel()

		code, out, fa, work := scheduleCase(t, twoKeys(), "0", scheduleResponses(keyID, otherKeyID), nil)
		assert.Equal(t, 0, code, out)
		assert.Equal(t, "0", readResult(t, work, "schedule-keys"))
		assert.Equal(t, []string{
			"s3api list-buckets --profile " + profile + " --region " + region + " --output json",
			"kms describe-key --key-id " + keyID + " --profile " + profile + " --region " + region + " --output json",
			"kms list-resource-tags --key-id " + keyID + " --profile " + profile + " --region " + region + " --output json",
			"kms list-aliases --key-id " + keyID + " --profile " + profile + " --region " + region + " --output json",
			"kms schedule-key-deletion --key-id " + keyID + " --pending-window-in-days 30 --profile " + profile + " --region " + region + " --output json",
			"kms describe-key --key-id " + otherKeyID + " --profile " + profile + " --region " + region + " --output json",
			"kms list-resource-tags --key-id " + otherKeyID + " --profile " + profile + " --region " + region + " --output json",
			"kms list-aliases --key-id " + otherKeyID + " --profile " + profile + " --region " + region + " --output json",
			"kms schedule-key-deletion --key-id " + otherKeyID + " --pending-window-in-days 30 --profile " + profile + " --region " + region + " --output json",
		}, fa.calls)
		assert.Contains(t, out, "✅ 鍵の削除を 30 日で予約した\n診断: kind=residue; resource=kms-key; state=PendingDeletion; count=2\n")
	})

	t.Run("余剰の鍵が0件なら aws を起動せず0", func(t *testing.T) {
		t.Parallel()

		code, out, fa, _ := scheduleCase(t, emptySet(), "0", nil, nil)
		assert.Equal(t, 0, code, out)
		assert.Empty(t, fa.calls)
		assert.Contains(t, out, "削除を予約する余剰の鍵が0件")
	})

	t.Run("既に削除待ちの鍵は予約し直さず、⚠️ で数えて0", func(t *testing.T) {
		t.Parallel()

		r := scheduleResponses(otherKeyID)
		r["kms describe-key "+keyID] = describeKeyOut(keyID, sandbox, "CUSTOMER", "PendingDeletion", false, due())

		code, out, fa, _ := scheduleCase(t, twoKeys(), "0", r, nil)
		assert.Equal(t, 0, code, out)
		assert.NotContains(t, strings.Join(fa.calls, "\n"), "schedule-key-deletion --key-id "+keyID)
		assert.Contains(t, out, "⚠️ 既に削除待ちの鍵は予約し直さない\n診断: kind=residue; resource=kms-key; state=PendingDeletion; count=1\n")
	})

	t.Run("予約してよくない鍵は予約せず1で、残りの鍵は予約する", func(t *testing.T) {
		t.Parallel()

		r := scheduleResponses(otherKeyID)
		r["kms describe-key "+keyID] = describeKeyOut(keyID, sandbox, "CUSTOMER", "Enabled", true, time.Time{})

		code, out, fa, work := scheduleCase(t, twoKeys(), "0", r, nil)
		assert.Equal(t, 1, code, out)
		assert.Equal(t, "1", readResult(t, work, "schedule-keys"))
		assert.Contains(t, strings.Join(fa.calls, "\n"), "schedule-key-deletion --key-id "+otherKeyID)
		assert.NotContains(t, strings.Join(fa.calls, "\n"), "schedule-key-deletion --key-id "+keyID)
	})

	t.Run("1本の要求の失敗では残りの鍵の予約を続け、2", func(t *testing.T) {
		t.Parallel()

		r := scheduleResponses(otherKeyID)
		fields, _ := publicdiag.CLI("\nAn error occurred (AccessDeniedException) when calling the DescribeKey operation: x\n")
		r["kms describe-key "+keyID] = result{err: &awsError{call: "kms describe-key", fields: fields}}

		code, out, fa, work := scheduleCase(t, twoKeys(), "0", r, nil)
		assert.Equal(t, 2, code, out)
		assert.Equal(t, "2", readResult(t, work, "schedule-keys"))
		assert.Contains(t, strings.Join(fa.calls, "\n"), "schedule-key-deletion --key-id "+otherKeyID)
		assert.Contains(t, out, "❌ 鍵の読み取りか予約の要求が失敗した\n診断: kind=cli; operation=DescribeKey; code=AccessDeniedException\n")
		assert.Contains(t, out, errSchedule.Error())
	})

	t.Run("予約の要求の失敗では残りの鍵の予約を続け、2", func(t *testing.T) {
		t.Parallel()

		r := scheduleResponses(keyID, otherKeyID)
		fields, _ := publicdiag.CLI("\nAn error occurred (AccessDeniedException) when calling the ScheduleKeyDeletion operation: x\n")
		r["kms schedule-key-deletion "+keyID] = result{err: &awsError{call: "kms schedule-key-deletion", fields: fields}}

		code, out, fa, work := scheduleCase(t, twoKeys(), "0", r, nil)
		assert.Equal(t, 2, code, out)
		assert.Equal(t, "2", readResult(t, work, "schedule-keys"))
		assert.Contains(t, strings.Join(fa.calls, "\n"), "schedule-key-deletion --key-id "+otherKeyID)
		assert.Contains(t, out, "❌ 鍵の読み取りか予約の要求が失敗した\n診断: kind=cli; operation=ScheduleKeyDeletion; code=AccessDeniedException\n")
		assert.Contains(t, out, "✅ 鍵の削除を 30 日で予約した\n診断: kind=residue; resource=kms-key; state=PendingDeletion; count=1\n")
	})

	for name, bad := range map[string]result{
		"予定日が窓の外":    scheduleOut(keyID, "PendingDeletion", pendingWindowDays, now.Add(7*24*time.Hour)),
		"状態が削除待ちでない": scheduleOut(keyID, "Enabled", pendingWindowDays, due()),
	} {
		t.Run("予約の応答の"+name+"鍵は、予約したと数えず1", func(t *testing.T) {
			t.Parallel()

			r := scheduleResponses(keyID, otherKeyID)
			r["kms schedule-key-deletion "+keyID] = bad

			code, out, _, work := scheduleCase(t, twoKeys(), "0", r, nil)
			assert.Equal(t, 1, code, out)
			assert.Equal(t, "1", readResult(t, work, "schedule-keys"))
			assert.Contains(t, out, "✅ 鍵の削除を 30 日で予約した\n診断: kind=residue; resource=kms-key; state=PendingDeletion; count=1\n")
		})
	}

	t.Run("どの鍵も予約できなければ、予約した鍵の ✅ の行を出さない", func(t *testing.T) {
		t.Parallel()

		r := scheduleResponses(otherKeyID)
		r["kms describe-key "+keyID] = describeKeyOut(keyID, sandbox, "CUSTOMER", "Enabled", true, time.Time{})
		r["kms schedule-key-deletion "+otherKeyID] = scheduleOut(otherKeyID, "PendingDeletion", pendingWindowDays, now.Add(7*24*time.Hour))

		code, out, _, _ := scheduleCase(t, twoKeys(), "0", r, nil)
		assert.Equal(t, 1, code, out)
		assert.NotContains(t, out, "✅ 鍵の削除を")
	})

	t.Run("どの鍵も既に削除待ちなら、予約した鍵の ✅ の行を出さず、⚠️ で数えて0", func(t *testing.T) {
		t.Parallel()

		r := map[string]result{}
		for _, id := range []string{keyID, otherKeyID} {
			r["kms describe-key "+id] = describeKeyOut(id, sandbox, "CUSTOMER", "PendingDeletion", false, due())
		}

		code, out, fa, _ := scheduleCase(t, twoKeys(), "0", r, nil)
		assert.Equal(t, 0, code, out)
		assert.Len(t, fa.calls, 3, "list-buckets と2本の describe-key")
		assert.NotContains(t, out, "✅ 鍵の削除を")
		assert.Contains(t, out, "⚠️ 既に削除待ちの鍵は予約し直さない\n診断: kind=residue; resource=kms-key; state=PendingDeletion; count=2\n")
	})

	tagCases := map[string]result{
		"run の tag が合わない":     tagsOut([2]string{"tabp:run", "tabp"}, [2]string{"tabp:usecase", "state-backend"}),
		"usecase の tag が合わない": tagsOut([2]string{"tabp:run", "itsb1a2b3c4c1"}, [2]string{"tabp:usecase", "finops"}),
		"tag のページの続きが在る":      {out: `{"Tags":[],"Truncated":true}`},
		"tag を読む要求が拒まれた":      {err: &awsError{call: "kms list-resource-tags"}},
	}

	for name, bad := range tagCases {
		t.Run(name+"鍵は予約せず、残りの鍵は予約して2", func(t *testing.T) {
			t.Parallel()

			r := scheduleResponses(keyID, otherKeyID)
			r["kms list-resource-tags "+keyID] = bad

			code, out, fa, work := scheduleCase(t, twoKeys(), "0", r, nil)
			assert.Equal(t, 2, code, out)
			assert.Equal(t, "2", readResult(t, work, "schedule-keys"))
			assert.NotContains(t, strings.Join(fa.calls, "\n"), "schedule-key-deletion --key-id "+keyID)
			assert.Contains(t, strings.Join(fa.calls, "\n"), "schedule-key-deletion --key-id "+otherKeyID)
			assert.NotContains(t, out, "itsb1a2b3c4c1")
			assert.NotContains(t, out, "finops")
		})
	}

	t.Run("既に削除待ちの鍵と予約してよくない鍵は tag を読まない", func(t *testing.T) {
		t.Parallel()

		r := map[string]result{
			"kms describe-key " + keyID:      describeKeyOut(keyID, sandbox, "CUSTOMER", "PendingDeletion", false, due()),
			"kms describe-key " + otherKeyID: describeKeyOut(otherKeyID, sandbox, "CUSTOMER", "Enabled", true, time.Time{}),
		}

		_, _, fa, _ := scheduleCase(t, twoKeys(), "0", r, nil)
		assert.NotContains(t, strings.Join(fa.calls, "\n"), "list-resource-tags")
	})

	t.Run("余剰の Bucket が削除の後も残っていれば、鍵を読まず予約もせずに2で、識別子を出さない", func(t *testing.T) {
		t.Parallel()

		r := scheduleResponses(keyID, otherKeyID)
		r["s3api list-buckets"] = bucketsOut(resBucket, bucket2)

		code, out, fa, work := scheduleCase(t, twoKeys(), "0", r, nil)
		assert.Equal(t, 2, code, out)
		assert.Equal(t, "2", readResult(t, work, "schedule-keys"))
		assert.Equal(t, []string{"s3api list-buckets --profile " + profile + " --region " + region + " --output json"}, fa.calls)
		assert.Contains(t, out, "❌ 複製の Bucket が削除の後も残っている（鍵を予約しない）\n診断: kind=residue; resource=s3-bucket; count=1\n")
	})

	t.Run("照合が消さない余剰とした Bucket が在れば、Bucket の一覧も鍵も読まず予約もせずに2", func(t *testing.T) {
		t.Parallel()

		s := twoKeys()
		s.Undeletable = map[string]int{"s3-bucket": 1}
		code, out, fa, work := scheduleCase(t, s, "0", scheduleResponses(keyID, otherKeyID), nil)
		assert.Equal(t, 2, code, out)
		assert.Equal(t, "2", readResult(t, work, "schedule-keys"))
		assert.Empty(t, fa.calls)
		assert.Contains(t, out, "❌ 照合が消さない余剰とした Bucket が在る（その Bucket が鍵を使いうるので、鍵を予約しない）\n診断: kind=residue; resource=s3-bucket; count=1\n")
		assertPublic(t, out)
	})

	t.Run("消さない余剰がほかの種類だけなら、鍵の予約に進む", func(t *testing.T) {
		t.Parallel()

		s := twoKeys()
		s.Undeletable = map[string]int{"iam-role": 1}
		code, out, fa, work := scheduleCase(t, s, "0", scheduleResponses(keyID, otherKeyID), nil)
		assert.Equal(t, 0, code, out)
		assert.Equal(t, "0", readResult(t, work, "schedule-keys"))
		assert.Equal(t, "✅ 鍵の削除を 30 日で予約した\n診断: kind=residue; resource=kms-key; state=PendingDeletion; count=2\n", out)

		var calls []string
		for _, c := range fa.calls {
			calls = append(calls, strings.Join(strings.Fields(c)[:2], " "))
		}

		assert.Equal(t, []string{
			"s3api list-buckets",
			"kms describe-key", "kms list-resource-tags", "kms list-aliases", "kms schedule-key-deletion",
			"kms describe-key", "kms list-resource-tags", "kms list-aliases", "kms schedule-key-deletion",
		}, calls)
	})

	t.Run("照合の余剰に無かった複製の Bucket が一覧に在れば、鍵を読まず予約もせずに2", func(t *testing.T) {
		t.Parallel()

		r := scheduleResponses(keyID, otherKeyID)
		r["s3api list-buckets"] = bucketsOut(resBucket, "itsb1a2b3c4d1-sandbox-tfapply-"+sandbox+"-"+region+"-an")

		code, out, fa, _ := scheduleCase(t, twoKeys(), "0", r, nil)
		assert.Equal(t, 2, code, out)
		assert.Len(t, fa.calls, 1)
	})

	t.Run("一覧に複製の Bucket が無ければ、鍵の予約に進む", func(t *testing.T) {
		t.Parallel()

		r := scheduleResponses(keyID, otherKeyID)
		r["s3api list-buckets"] = bucketsOut(resBucket)

		code, out, fa, _ := scheduleCase(t, twoKeys(), "0", r, nil)
		assert.Equal(t, 0, code, out)
		assert.Equal(t, "s3api list-buckets --profile "+profile+" --region "+region+" --output json", fa.calls[0])
		assert.Contains(t, strings.Join(fa.calls, "\n"), "schedule-key-deletion --key-id "+keyID)
	})

	t.Run("余剰の Bucket が0件でも一覧を読み、読めなければ予約しない", func(t *testing.T) {
		t.Parallel()

		s := twoKeys()
		s.Deletable["s3-bucket"] = []string{}
		r := scheduleResponses(keyID, otherKeyID)
		r["s3api list-buckets"] = result{err: errAWS}

		code, out, fa, _ := scheduleCase(t, s, "0", r, nil)
		assert.Equal(t, 2, code, out)
		assert.Len(t, fa.calls, 1)
	})

	for name, bad := range map[string]result{
		"一覧の要求が拒まれた":     {err: &awsError{call: "s3api list-buckets"}},
		"一覧が0件":          {out: `{"Buckets":[]}`},
		"Buckets の欄が無い":  {out: `{"Owner":{}}`},
		"Buckets が null": {out: `{"Buckets":null}`},
		"Name の欠けた要素":    {out: `{"Buckets":[{"CreationDate":"2026-12-01T00:00:00Z"}]}`},
		"Name が空の要素":     {out: `{"Buckets":[{"Name":""}]}`},
		"Name が空白の要素":    {out: `{"Buckets":[{"Name":" "}]}`},
		"続きの頁が在る":        {out: `{"Buckets":[{"Name":"x"}],"ContinuationToken":"t"}`},
		"JSON でない":       {out: `x`},
	} {
		t.Run("Bucket の"+name+"なら、鍵を読まず予約もせずに2", func(t *testing.T) {
			t.Parallel()

			r := scheduleResponses(keyID, otherKeyID)
			r["s3api list-buckets"] = bad

			code, out, fa, work := scheduleCase(t, twoKeys(), "0", r, nil)
			assert.Equal(t, 2, code, out)
			assert.Equal(t, "2", readResult(t, work, "schedule-keys"))
			assert.Len(t, fa.calls, 1)
		})
	}

	t.Run("読めない応答の鍵があれば2", func(t *testing.T) {
		t.Parallel()

		r := scheduleResponses(keyID)
		r["kms describe-key "+keyID] = result{out: `{"KeyMetadata":null}`}

		code, out, _, _ := scheduleCase(t, validSet(), "0", r, nil)
		assert.Equal(t, 2, code, out)
	})

	precondition := map[string]struct {
		remove string
		setup  func(t *testing.T, d *deps, work string)
	}{
		"削除の結果が1（消せないものが残った）": {"1", nil},
		"削除の結果が2":  {"2", nil},
		"削除の結果が無い": {"", nil},
		"guard の結果が1": {"0", func(t *testing.T, _ *deps, work string) {
			t.Helper()
			require.NoError(t, os.WriteFile(filepath.Join(work, resultsDir, stepGuard), []byte("1\n"), 0o600))
		}},
		"確認の記録が無い": {"0", func(t *testing.T, _ *deps, work string) {
			t.Helper()
			require.NoError(t, os.Remove(filepath.Join(work, guardFile)))
		}},
		"余剰が guard の後に差し替えられた": {"0", func(t *testing.T, _ *deps, work string) {
			t.Helper()
			writeLeftovers(t, work, validSet())
		}},
		"確認の記録が recordTTL より1秒古い": {"0", func(t *testing.T, d *deps, _ string) {
			t.Helper()
			d.now = func() time.Time { return validGuard().CheckedAt.Add(recordTTL + time.Second) }
		}},
	}

	for name, c := range precondition {
		t.Run(name+"なら2で、aws を起動しない", func(t *testing.T) {
			t.Parallel()

			code, out, fa, work := scheduleCase(t, twoKeys(), c.remove, scheduleResponses(keyID, otherKeyID), c.setup)
			assert.Equal(t, 2, code, out)
			assert.Empty(t, fa.calls)
			assert.Equal(t, "2", readResult(t, work, "schedule-keys"))
		})
	}
}

func scheduleJob(t *testing.T, responses map[string]result) (*job, *bytes.Buffer, *fakeAWS) {
	t.Helper()

	d, fa, _, work := testDeps(t, responses)

	var buf bytes.Buffer

	return &job{o: options{profile: profile, region: region, work: work}, d: d, r: &report{out: &buf}}, &buf, fa
}

func Test_job_keyHasNoAlias(t *testing.T) {
	t.Parallel()

	check := func(t *testing.T, r result) error {
		t.Helper()

		j, buf, _ := scheduleJob(t, map[string]result{"kms list-aliases " + keyID: r})
		err := j.keyHasNoAlias(keyID)
		assertPublic(t, buf.String())

		return err
	}

	t.Run("鍵を参照する alias が無ければ nil", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, check(t, result{out: `{"Aliases":[],"Truncated":false}`}))
	})

	t.Run("鍵を参照する alias が残っていれば errKeyAlias（接頭辞の外の alias も）", func(t *testing.T) {
		t.Parallel()

		require.ErrorIs(t, check(t, result{out: `{"Aliases":[{"AliasName":"alias/someone-else","TargetKeyId":"x"}]}`}), errKeyAlias)
	})

	for name, body := range map[string]string{
		"Aliases の欄が無い":    `{}`,
		"Aliases が null":   `{"Aliases":null}`,
		"続きの頁（Truncated）":  `{"Aliases":[],"Truncated":true}`,
		"続きの頁（NextMarker）": `{"Aliases":[],"NextMarker":"m"}`,
		"JSON でない":         `x`,
	} {
		t.Run(name+"なら errResponse", func(t *testing.T) {
			t.Parallel()

			require.ErrorIs(t, check(t, result{out: body}), errResponse)
		})
	}

	t.Run("要求の失敗はそのまま返す", func(t *testing.T) {
		t.Parallel()

		require.ErrorIs(t, check(t, result{err: errAWS}), errAWS)
	})
}

func Test_job_scheduleKey(t *testing.T) {
	t.Parallel()

	outcome := func(t *testing.T, r result) (int, bool, *fakeAWS, error) {
		t.Helper()

		responses := scheduleResponses(keyID)
		responses["kms describe-key "+keyID] = r
		j, buf, fa := scheduleJob(t, responses)
		got, err := j.scheduleKey(validGuard(), setTags(), keyID)
		assertPublic(t, buf.String())

		return got, j.r.ng, fa, err
	}

	for _, state := range []string{"Enabled", "Disabled"} {
		t.Run(state+" の顧客管理の単一リージョンの鍵は予約する", func(t *testing.T) {
			t.Parallel()

			got, ng, fa, err := outcome(t, describeKeyOut(keyID, sandbox, "CUSTOMER", state, false, time.Time{}))
			require.NoError(t, err)
			assert.Equal(t, keyScheduled, got)
			assert.False(t, ng)
			assert.Len(t, fa.calls, 4, "describe-key・list-resource-tags・list-aliases・schedule-key-deletion")
		})
	}

	t.Run("鍵を参照する alias が残っていれば予約せず errKeyAlias", func(t *testing.T) {
		t.Parallel()

		responses := scheduleResponses(keyID)
		responses["kms list-aliases "+keyID] = result{out: `{"Aliases":[{"AliasName":"alias/someone-else","TargetKeyId":"x"}]}`}
		j, buf, fa := scheduleJob(t, responses)
		got, err := j.scheduleKey(validGuard(), setTags(), keyID)
		assertPublic(t, buf.String())
		require.ErrorIs(t, err, errKeyAlias)
		assert.Equal(t, keyRefused, got)
		assert.NotContains(t, strings.Join(fa.calls, "\n"), "schedule-key-deletion")
	})

	t.Run("削除待ちの鍵は予約し直さない", func(t *testing.T) {
		t.Parallel()

		got, ng, fa, err := outcome(t, describeKeyOut(keyID, sandbox, "CUSTOMER", "PendingDeletion", false, due()))
		require.NoError(t, err)
		assert.Equal(t, keyPending, got)
		assert.False(t, ng)
		assert.Len(t, fa.calls, 1)
	})

	for name, r := range map[string]result{
		"別のアカウントの鍵":             describeKeyOut(keyID, management, "CUSTOMER", "Enabled", false, time.Time{}),
		"AWS 管理の鍵":              describeKeyOut(keyID, sandbox, "AWS", "Enabled", false, time.Time{}),
		"multi-Region の鍵":       describeKeyOut(keyID, sandbox, "CUSTOMER", "Enabled", true, time.Time{}),
		"取り込み待ちの鍵":              describeKeyOut(keyID, sandbox, "CUSTOMER", "PendingImport", false, time.Time{}),
		"複製の削除待ちの鍵":             describeKeyOut(keyID, sandbox, "CUSTOMER", "PendingReplicaDeletion", false, time.Time{}),
		"知らない状態の鍵":              describeKeyOut(keyID, sandbox, "CUSTOMER", "Exploded", false, time.Time{}),
		"削除待ちの別のアカウントの鍵":        describeKeyOut(keyID, management, "CUSTOMER", "PendingDeletion", false, due()),
		"削除待ちの AWS 管理の鍵":        describeKeyOut(keyID, sandbox, "AWS", "PendingDeletion", false, due()),
		"削除待ちの multi-Region の鍵": describeKeyOut(keyID, sandbox, "CUSTOMER", "PendingDeletion", true, due()),
	} {
		t.Run(name+"は予約せず NG", func(t *testing.T) {
			t.Parallel()

			got, ng, fa, err := outcome(t, r)
			require.NoError(t, err)
			assert.Equal(t, keyRefused, got)
			assert.True(t, ng)
			assert.Len(t, fa.calls, 1)
		})
	}

	t.Run("読めない応答は errResponse で予約しない", func(t *testing.T) {
		t.Parallel()

		_, _, fa, err := outcome(t, result{out: `{}`})
		require.ErrorIs(t, err, errResponse)
		assert.Len(t, fa.calls, 1)
	})
}

func Test_job_remainingBuckets(t *testing.T) {
	t.Parallel()

	remaining := func(t *testing.T, r result) (int, error) {
		t.Helper()

		j, _, _ := scheduleJob(t, map[string]result{"s3api list-buckets": r})

		return j.remainingBuckets(setTags().RunPrefix)
	}

	for name, c := range map[string]struct {
		r    result
		want int
	}{
		"どれも無い":  {bucketsOut(resBucket), 0},
		"1つ残る":   {bucketsOut(resBucket, bucket), 1},
		"2つとも残る": {bucketsOut(bucket2, resBucket, bucket), 2},
		"照合の余剰に無い複製の Bucket が在る": {bucketsOut(resBucket, bucket+"x"), 1},
		"複製の接頭辞を途中に含むだけ":         {bucketsOut(resBucket, "x"+bucket), 0},
	} {
		t.Run(name+"なら、複製の run の接頭辞で始まる Bucket の数を返す", func(t *testing.T) {
			t.Parallel()

			n, err := remaining(t, c.r)
			require.NoError(t, err)
			assert.Equal(t, c.want, n)
		})
	}

	for name, body := range map[string]string{
		"0件":             `{"Buckets":[]}`,
		"Buckets の欄が無い":  `{}`,
		"Buckets が null": `{"Buckets":null}`,
		"Name の欠けた要素":    `{"Buckets":[{}]}`,
		"Name が空の要素":     `{"Buckets":[{"Name":""}]}`,
		"続きの頁が在る":        `{"Buckets":[{"Name":"x"}],"ContinuationToken":"t"}`,
		"JSON でない":       `x`,
	} {
		t.Run(name+"なら errResponse", func(t *testing.T) {
			t.Parallel()

			_, err := remaining(t, result{out: body})
			require.ErrorIs(t, err, errResponse)
		})
	}

	t.Run("要求の失敗を返す", func(t *testing.T) {
		t.Parallel()

		_, err := remaining(t, result{err: &awsError{call: "s3api list-buckets"}})
		require.ErrorIs(t, err, errAWS)
	})
}

func Test_job_keyTagsMatch(t *testing.T) {
	t.Parallel()

	match := func(t *testing.T, r result) error {
		t.Helper()

		j, _, _ := scheduleJob(t, map[string]result{"kms list-resource-tags " + keyID: r})

		return j.keyTagsMatch(setTags(), keyID)
	}

	run := [2]string{"tabp:run", "itsb1a2b3c4c1"}
	usecase := [2]string{"tabp:usecase", "state-backend"}

	t.Run("run の tag の値が run の形で、usecase の tag の値が宣言の usecase なら通る", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, match(t, ownTags()))
		require.NoError(t, match(t, tagsOut(run, usecase)))
	})

	for name, r := range map[string]result{
		"run の tag の値が複製の形でない":        tagsOut([2]string{"tabp:run", "tabp"}, usecase),
		"run の tag の値が長さの上限を1超える":     tagsOut([2]string{"tabp:run", "itsb0123456789abc"}, usecase),
		"run の tag が無い":               tagsOut(usecase),
		"usecase の tag の値が別の usecase": tagsOut(run, [2]string{"tabp:usecase", "finops"}),
		"usecase の tag の値が空":          tagsOut(run, [2]string{"tabp:usecase", ""}),
		"usecase の tag が無い":           tagsOut(run),
		"tag が1つも無い":                  tagsOut(),
	} {
		t.Run(name+"なら errKeyTags", func(t *testing.T) {
			t.Parallel()

			require.ErrorIs(t, match(t, r), errKeyTags)
		})
	}

	for name, body := range map[string]string{
		"Tags の欄が無い":       `{"Truncated":false}`,
		"Tags が null":      `{"Tags":null}`,
		"ページの続きが在る":        `{"Tags":[{"TagKey":"tabp:run","TagValue":"itsb1a2b3c4c1"},{"TagKey":"tabp:usecase","TagValue":"state-backend"}],"Truncated":true}`,
		"NextMarker が在る":   `{"Tags":[{"TagKey":"tabp:run","TagValue":"itsb1a2b3c4c1"},{"TagKey":"tabp:usecase","TagValue":"state-backend"}],"NextMarker":"m"}`,
		"key の欠けた tag":     `{"Tags":[{"TagValue":"itsb1a2b3c4c1"},{"TagKey":"tabp:usecase","TagValue":"state-backend"}]}`,
		"値の欠けた tag":        `{"Tags":[{"TagKey":"tabp:run"},{"TagKey":"tabp:usecase","TagValue":"state-backend"}]}`,
		"同じ key の tag が2つ": `{"Tags":[{"TagKey":"tabp:run","TagValue":"itsb1a2b3c4c1"},{"TagKey":"tabp:run","TagValue":"itsb1a2b3c4c2"},{"TagKey":"tabp:usecase","TagValue":"state-backend"}]}`,
		"JSON でない":         `x`,
	} {
		t.Run(name+"なら errResponse", func(t *testing.T) {
			t.Parallel()

			require.ErrorIs(t, match(t, result{out: body}), errResponse)
		})
	}

	t.Run("要求の失敗（拒否）を返す", func(t *testing.T) {
		t.Parallel()

		fields, _ := publicdiag.CLI("\nAn error occurred (AccessDeniedException) when calling the ListResourceTags operation: x\n")
		require.ErrorIs(t, match(t, result{err: &awsError{call: "kms list-resource-tags", fields: fields}}), errAWS)
	})
}

func Test_job_describeKey(t *testing.T) {
	t.Parallel()

	describe := func(t *testing.T, r result) (keyMeta, error) {
		t.Helper()

		j, _, _ := scheduleJob(t, map[string]result{"kms describe-key " + keyID: r})

		return j.describeKey(keyID)
	}

	t.Run("鍵のアカウント・管理者・状態・multi-Region・予定日を読む", func(t *testing.T) {
		t.Parallel()

		m, err := describe(t, describeKeyOut(keyID, sandbox, "CUSTOMER", "PendingDeletion", true, due()))
		require.NoError(t, err)
		assert.Equal(t, keyMeta{account: sandbox, manager: "CUSTOMER", state: "PendingDeletion", multi: true, deletion: due()}, m)
	})

	for name, body := range map[string]string{
		"KeyMetadata が無い": `{}`,
		"KeyId が空":        `{"KeyMetadata":{"KeyId":"","AWSAccountId":"` + sandbox + `","KeyManager":"CUSTOMER","KeyState":"Enabled","MultiRegion":false}}`,
		"KeyManager が空":   `{"KeyMetadata":{"KeyId":"` + keyID + `","AWSAccountId":"` + sandbox + `","KeyManager":"","KeyState":"Enabled","MultiRegion":false}}`,
		"別の鍵の応答":          `{"KeyMetadata":{"KeyId":"` + otherKeyID + `","AWSAccountId":"` + sandbox + `","KeyManager":"CUSTOMER","KeyState":"Enabled","MultiRegion":false}}`,
		"MultiRegion が無い": `{"KeyMetadata":{"KeyId":"` + keyID + `","AWSAccountId":"` + sandbox + `","KeyManager":"CUSTOMER","KeyState":"Enabled"}}`,
		"アカウントの形でない":      `{"KeyMetadata":{"KeyId":"` + keyID + `","AWSAccountId":"x","KeyManager":"CUSTOMER","KeyState":"Enabled","MultiRegion":false}}`,
		"KeyState が空":     `{"KeyMetadata":{"KeyId":"` + keyID + `","AWSAccountId":"` + sandbox + `","KeyManager":"CUSTOMER","KeyState":"","MultiRegion":false}}`,
		"削除待ちで予定日が無い":     `{"KeyMetadata":{"KeyId":"` + keyID + `","AWSAccountId":"` + sandbox + `","KeyManager":"CUSTOMER","KeyState":"PendingDeletion","MultiRegion":false}}`,
		"予定日が読めない":        `{"KeyMetadata":{"KeyId":"` + keyID + `","AWSAccountId":"` + sandbox + `","KeyManager":"CUSTOMER","KeyState":"Enabled","MultiRegion":false,"DeletionDate":"x"}}`,
		"JSON でない":        `x`,
		"null":            `null`,
	} {
		t.Run(name+"なら errResponse", func(t *testing.T) {
			t.Parallel()

			_, err := describe(t, result{out: body})
			require.ErrorIs(t, err, errResponse)
		})
	}

	t.Run("要求の失敗を返す", func(t *testing.T) {
		t.Parallel()

		_, err := describe(t, result{err: &awsError{call: "kms describe-key"}})
		require.ErrorIs(t, err, errAWS)
	})
}

func Test_job_schedule(t *testing.T) {
	t.Parallel()

	schedule := func(t *testing.T, r result) (bool, string, error) {
		t.Helper()

		j, buf, _ := scheduleJob(t, map[string]result{"kms schedule-key-deletion " + keyID: r})
		got, err := j.schedule(keyID)
		assertPublic(t, buf.String())

		if err == nil {
			want := keyScheduled
			if j.r.ng {
				want = keyRefused
			}

			assert.Equal(t, want, got, "NG の行を出した応答だけを keyRefused にする")
		}

		return j.r.ng, buf.String(), err
	}

	t.Run("応答が削除待ちで30日・予定日が窓の内なら NG を出さず keyScheduled", func(t *testing.T) {
		t.Parallel()

		j, _, _ := scheduleJob(t, map[string]result{"kms schedule-key-deletion " + keyID: scheduleOut(keyID, "PendingDeletion", 30, due())})
		got, err := j.schedule(keyID)
		require.NoError(t, err)
		assert.Equal(t, keyScheduled, got)
		assert.False(t, j.r.ng)
	})

	t.Run("応答の予定日が窓の外なら NG を出し keyRefused", func(t *testing.T) {
		t.Parallel()

		j, _, _ := scheduleJob(t, map[string]result{"kms schedule-key-deletion " + keyID: scheduleOut(keyID, "PendingDeletion", 30, now.Add(7*24*time.Hour))})
		got, err := j.schedule(keyID)
		require.NoError(t, err)
		assert.Equal(t, keyRefused, got)
		assert.True(t, j.r.ng)
	})

	for name, c := range map[string]struct {
		deletion time.Time
		ok       bool
	}{
		"ちょうど窓の前の端":  {due().Add(-scheduleTolerance), true},
		"窓の前の端の1秒前":  {due().Add(-scheduleTolerance - time.Second), false},
		"ちょうど窓の後の端":  {due().Add(scheduleTolerance), true},
		"窓の後の端の1秒後":  {due().Add(scheduleTolerance + time.Second), false},
		"7日後（既定の待機）": {now.Add(7 * 24 * time.Hour), false},
	} {
		t.Run("予定日が"+name, func(t *testing.T) {
			t.Parallel()

			ng, out, err := schedule(t, scheduleOut(keyID, "PendingDeletion", 30, c.deletion))
			require.NoError(t, err)
			assert.Equal(t, !c.ok, ng, out)
		})
	}

	t.Run("状態が削除待ちでなければ NG", func(t *testing.T) {
		t.Parallel()

		ng, out, err := schedule(t, scheduleOut(keyID, "Enabled", 30, due()))
		require.NoError(t, err)
		assert.True(t, ng)
		assert.Contains(t, out, "state=Enabled")
	})

	t.Run("待機の日数が違えば NG", func(t *testing.T) {
		t.Parallel()

		ng, _, err := schedule(t, scheduleOut(keyID, "PendingDeletion", 7, due()))
		require.NoError(t, err)
		assert.True(t, ng)
	})

	for name, r := range map[string]result{
		"別の鍵の応答":   scheduleOut(otherKeyID, "PendingDeletion", 30, due()),
		"予定日が無い":   {out: `{"KeyId":"arn:aws:kms:` + region + `:` + sandbox + `:key/` + keyID + `","KeyState":"PendingDeletion","PendingWindowInDays":30}`},
		"待機の日数が無い": {out: `{"KeyId":"arn:aws:kms:` + region + `:` + sandbox + `:key/` + keyID + `","KeyState":"PendingDeletion","DeletionDate":"2027-01-05T00:00:00Z"}`},
		"状態が無い":    {out: `{"KeyId":"arn:aws:kms:` + region + `:` + sandbox + `:key/` + keyID + `","PendingWindowInDays":30,"DeletionDate":"2027-01-05T00:00:00Z"}`},
		"JSON でない": {out: `x`},
	} {
		t.Run(name+"なら errResponse", func(t *testing.T) {
			t.Parallel()

			_, _, err := schedule(t, r)
			require.ErrorIs(t, err, errResponse)
		})
	}
}

func Test_keyFields(t *testing.T) {
	t.Parallel()

	t.Run("状態の語彙に在る状態だけを欄に出す", func(t *testing.T) {
		t.Parallel()

		line, masked := publicdiag.Format(keyFields("Enabled", 2)...)
		assert.Zero(t, masked)
		assert.Equal(t, publicdiag.Prefix+"kind=residue; resource=kms-key; state=Enabled; count=2", line)

		line, masked = publicdiag.Format(keyFields("Exploded", 1)...)
		assert.Zero(t, masked)
		assert.Equal(t, publicdiag.Prefix+"kind=residue; resource=kms-key; count=1", line)

		line, _ = publicdiag.Format(keyFields("", 0)...)
		assert.Equal(t, publicdiag.Prefix+"kind=residue; resource=kms-key; count=0", line)
	})
}
