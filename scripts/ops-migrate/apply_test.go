package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go/middleware"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"terraform-aws-boilerplate/scripts/lib/branchdecl"
	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

func Test_runApply(t *testing.T) {
	t.Parallel()

	apply := func(t *testing.T, w *world, f applyFlags) (string, error) {
		t.Helper()
		var out bytes.Buffer
		err := runApply(context.Background(), f, w.dir, &out, w.deps())

		return out.String(), err
	}

	t.Run("承認を記録し、試行を取り、行ごとに意図・送信・結果を記録して、試行の終わりを書く", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		digest, version := w.plan(t)
		out, err := apply(t, w, w.applyFlags(digest, version))
		require.NoError(t, err)
		assert.Equal(t, "診断: service=kms; operation=ScheduleKeyDeletion\n診断: service=sns; operation=DeleteTopic\n", out, "公開の出力は行の要約だけ")
		assert.Equal(t, []string{"ScheduleKeyDeletion k1 7"}, w.kms.sends)
		assert.Equal(t, []string{"DeleteTopic " + testTopic}, w.sns.sends)
		assert.Equal(t, []string{
			testManifestKey, "stg/e-1/attempt-1/start.json", "stg/e-1/attempt-1/approval.json",
			"stg/e-1/attempt-1/line-1/read-1.json", "stg/e-1/attempt-1/line-1/read-1.result.json",
			"stg/e-1/attempt-1/line-1/intent.json", "stg/e-1/attempt-1/line-1/result.json",
			"stg/e-1/attempt-1/line-2/read-1.json", "stg/e-1/attempt-1/line-2/read-1.result.json",
			"stg/e-1/attempt-1/line-2/intent.json", "stg/e-1/attempt-1/line-2/result.json",
			"stg/e-1/attempt-1/end.json",
		}, w.ledger.keys())

		approvalBody := w.ledger.body(t, "stg/e-1/attempt-1/approval.json")
		var rec approvalRecord
		require.NoError(t, json.Unmarshal(approvalBody, &rec))
		ld, err := lineDigest(w.manifest(t).Lines[1])
		require.NoError(t, err)
		assert.Equal(t, approvalRecord{
			ManifestDigest: digest, VersionID: version, Environment: "stg-ops-apply", Basis: basisEnvironment, RunID: applyRun, Approver: "owner",
			Reconfirmations: []reconfirmation{{Line: 2, LineDigest: ld, RunID: approveRun, Approver: "owner"}},
		}, rec)
		var start attemptStartRecord
		require.NoError(t, json.Unmarshal(w.ledger.body(t, "stg/e-1/attempt-1/start.json"), &start))
		assert.Equal(t, attemptStartRecord{
			Attempt: 1, ManifestDigest: digest, RunID: applyRun, ApprovalDigest: digestOf(approvalBody),
			SessionARN:  "arn:aws:sts::" + testAccount + ":assumed-role/proj-stg-ci-ops-apply/e-1",
			AccessKeyID: "AK-proj-stg-ci-ops-apply", Started: "2026-12-15T00:00:00Z", CredentialExpiry: "2026-12-15T01:00:00Z",
		}, start)
		var res resultRecord
		require.NoError(t, json.Unmarshal(w.ledger.body(t, "stg/e-1/attempt-1/line-1/result.json"), &res))
		assert.Equal(t, resultRecord{Attempt: 1, Line: 1, Requests: 1, RequestIDs: []string{"req-kms"}, Written: "2026-12-15T00:00:00Z"}, res)
	})

	t.Run("書き込みの前の照合のどれかが違えば、承認も試行も記録せず、何も送らない", func(t *testing.T) {
		t.Parallel()

		for name, c := range map[string]struct {
			mutate func(*testing.T, *world, *applyFlags)
			want   error
		}{
			"起動の digest が違う": {func(_ *testing.T, _ *world, f *applyFlags) { f.Digest = strings.Repeat("0", 64) }, errMismatch},
			"版 ID が無い":       {func(_ *testing.T, _ *world, f *applyFlags) { f.VersionID = "v9" }, errRecord},
			"引き受けた role が期待する role と違う": {func(_ *testing.T, _ *world, f *applyFlags) {
				f.RoleARN = "arn:aws:iam::" + testAccount + ":role/proj-stg-ci-other"
			}, errMismatch},
			"機構の binary が違う": {nil, errMismatch},
			"制御ファイルが変わった":    {func(t *testing.T, w *world, _ *applyFlags) { w.write(t, "control.json", testControl+"\n") }, errMismatch},
			"制御ファイルの照合が変わった": {func(t *testing.T, w *world, _ *applyFlags) {
				w.write(t, "control.json", strings.Replace(testControl, `"action":"approve"`, `"action":"allow"`, 1))
			}, errMismatch},
			"region が違う": {func(_ *testing.T, _ *world, f *applyFlags) { f.Region = "us-east-1" }, errMismatch},
			"env が違う（token の environment と合わない）": {func(_ *testing.T, w *world, f *applyFlags) {
				f.Env = "admin"
				f.ManifestKey = strings.Replace(f.ManifestKey, w.name+"/", "admin/", 1)
			}, errNotApproved},
			"token の environment が別の env の apply": {func(_ *testing.T, w *world, _ *applyFlags) {
				w.claims["environment"] = "dev-ops-apply"
			}, errNotApproved},
			"token の environment が同じ env の plan": {func(_ *testing.T, w *world, _ *applyFlags) {
				w.claims["environment"] = w.name + "-ops-plan"
			}, errNotApproved},
			"manifest の env が起動の env と違う": {func(t *testing.T, w *world, f *applyFlags) {
				m := w.manifest(t)
				m.Env = "dev"
				f.Digest, f.VersionID = w.putManifest(t, m)
			}, errMismatch},
			"デプロイブランチの token の claim だけで、apply の承認が無い": {func(_ *testing.T, w *world, _ *applyFlags) {
				w.claims["ref"], w.claims["sha"], w.claims["actor"] = testDeployRef, testRunSHA, testActor
				w.github["/repos/o/r/actions/runs/"+applyRun+"/approvals"] = `[]`
			}, errNotApproved},
			"前の試行の承認の記録がデプロイブランチの形": {func(t *testing.T, w *world, f *applyFlags) {
				// approve の行の無い manifest にし、記録の形のほかに拒む理由を残さない。
				m := w.manifest(t)
				m.Lines = m.Lines[:1]
				f.Digest, f.VersionID = w.putManifest(t, m)
				f.ApproveRunID = ""
				w.setRun(applyRun, "ops-apply "+w.name+" "+testExecution+" "+f.Digest+" "+f.VersionID, "in_progress", "")
				w.putDeployBranchAttempt(t, f.Digest, f.VersionID)
			}, errNotApproved},
			"manifest の key が別の role の ID の下": {func(_ *testing.T, w *world, f *applyFlags) {
				f.ManifestKey = w.name + "/AROAOTHER:" + testExecution + "/manifest.json"
			}, errRecord},
			"失効した": {func(_ *testing.T, w *world, _ *applyFlags) { w.advance(manifestTTL) }, errManifestExpired},
			"apply の承認が無い": {func(_ *testing.T, w *world, _ *applyFlags) {
				w.github["/repos/o/r/actions/runs/"+applyRun+"/approvals"] = `[]`
			}, errNotApproved},
			"approve の行の再確認の run が無い": {func(_ *testing.T, _ *world, f *applyFlags) { f.ApproveRunID = "" }, errNotApproved},
			"再確認の run が正常終了しても承認が0件なら試行も書き込みも増えない": {func(t *testing.T, w *world, _ *applyFlags) {
				_, approve := w.titles(t)
				w.setRun(approveRun, approve, "completed", "success")
				w.github["/repos/o/r/actions/runs/"+approveRun+"/approvals"] = `[]`
			}, errNotApproved},
			"再確認の run の題の行の digest だけが違う": {func(t *testing.T, w *world, _ *applyFlags) {
				_, approve := w.titles(t)
				words := strings.Fields(approve)
				words[len(words)-1] = strings.Repeat("0", 64)
				w.setRun(approveRun, strings.Join(words, " "), "completed", "success")
			}, errNotApproved},
		} {
			for _, env := range []string{"stg", "prd"} {
				t.Run(env+"で"+name, func(t *testing.T) {
					t.Parallel()

					w := newWorldIn(t, env)
					digest, version := w.plan(t)
					f := w.applyFlags(digest, version)
					d := w.deps()
					if c.mutate == nil {
						d.selfDigest = func() (string, error) { return "other", nil }
					} else {
						c.mutate(t, w, &f)
					}
					before := w.ledger.keys()
					err := runApply(context.Background(), f, w.dir, &bytes.Buffer{}, d)
					require.ErrorIs(t, err, c.want)
					assert.Equal(t, before, w.ledger.keys(), "承認も試行も記録しない")
					assert.Empty(t, w.kms.sends)
					assert.Empty(t, w.sns.sends)
				})
			}
		}
	})

	t.Run("デプロイブランチの merge を承認とする env では、environment の承認を読まずに、token の claim を承認として記録して実行する", func(t *testing.T) {
		t.Parallel()

		w := newWorldIn(t, "dev")
		digest, version := w.plan(t)
		f := w.applyFlags(digest, version)
		require.Empty(t, f.ApproveRunID)
		_, err := apply(t, w, f)
		require.NoError(t, err)
		assert.Equal(t, []string{"ScheduleKeyDeletion k1 7"}, w.kms.sends)
		assert.Equal(t, []string{"DeleteTopic " + testTopic}, w.sns.sends)
		assert.Equal(t, []string{"/repos/o/r/actions/runs/" + applyRun}, w.githubPaths(), "environment の承認（/approvals）を読まない")

		approvalBody := w.ledger.body(t, "dev/e-1/attempt-1/approval.json")
		assert.JSONEq(t, `{"manifest_digest":"`+digest+`","version_id":"`+version+`","environment":"dev-ops-apply","basis":"deploy-branch",`+
			`"run_id":"`+applyRun+`","ref":"`+testDeployRef+`","sha":"`+testRunSHA+`","actor":"`+testActor+`"}`, string(approvalBody))
		var start attemptStartRecord
		require.NoError(t, json.Unmarshal(w.ledger.body(t, "dev/e-1/attempt-1/start.json"), &start))
		assert.Equal(t, digestOf(approvalBody), start.ApprovalDigest)
		assert.Contains(t, w.ledger.keys(), "dev/e-1/attempt-1/end.json")
	})

	t.Run("デプロイブランチの merge を承認とする env で、前の試行の承認の記録が宣言のデプロイブランチの ref なら、試行 2 として再開する", func(t *testing.T) {
		t.Parallel()

		w := newWorldIn(t, "dev")
		digest, version := w.plan(t)
		w.putDeployBranchAttempt(t, digest, version)
		const sha2, actor2 = "fedcba9876543210fedcba9876543210fedcba98", "other-owner"
		w.claims["sha"], w.claims["actor"] = sha2, actor2
		_, err := apply(t, w, w.applyFlags(digest, version))
		require.NoError(t, err)
		assert.Contains(t, w.ledger.keys(), "dev/e-1/attempt-2/end.json")
		assert.Equal(t, []string{"DeleteTopic " + testTopic}, w.sns.sends)

		approvalBody := w.ledger.body(t, "dev/e-1/attempt-2/approval.json")
		var rec approvalRecord
		require.NoError(t, strictJSON(approvalBody, &rec))
		assert.Equal(t, approvalRecord{
			ManifestDigest: digest, VersionID: version, Environment: "dev-ops-apply", Basis: basisDeployBranch, RunID: applyRun,
			Ref: testDeployRef, SHA: sha2, Actor: actor2,
		}, rec, "再開の試行は、前の試行の承認でなく、この run の claim を記録する")
		var start attemptStartRecord
		require.NoError(t, json.Unmarshal(w.ledger.body(t, "dev/e-1/attempt-2/start.json"), &start))
		assert.Equal(t, [2]string{applyRun, digestOf(approvalBody)}, [2]string{start.RunID, start.ApprovalDigest})
	})

	t.Run("デプロイブランチの merge を承認とする env で、照合のどれかが違えば、承認も試行も記録せず、何も送らない", func(t *testing.T) {
		t.Parallel()

		for name, c := range map[string]struct {
			mutate func(*testing.T, *world, *applyFlags)
			want   error
		}{
			"token の environment の claim が無い": {func(_ *testing.T, w *world, _ *applyFlags) { delete(w.claims, "environment") }, errNotApproved},
			"token の environment が別の env の apply": {func(_ *testing.T, w *world, _ *applyFlags) {
				w.claims["environment"] = "stg-ops-apply"
			}, errNotApproved},
			"token の environment が plan": {func(_ *testing.T, w *world, _ *applyFlags) { w.claims["environment"] = "dev-ops-plan" }, errNotApproved},
			"token の ref が別のデプロイブランチ":    {func(_ *testing.T, w *world, _ *applyFlags) { w.claims["ref"] = "refs/heads/staging" }, errNotApproved},
			"token の ref が線のブランチ":        {func(_ *testing.T, w *world, _ *applyFlags) { w.claims["ref"] = "refs/heads/release/v0.2.0" }, errNotApproved},
			"token の ref が tag":          {func(_ *testing.T, w *world, _ *applyFlags) { w.claims["ref"] = "refs/tags/develop" }, errNotApproved},
			"token の ref の claim が無い":    {func(_ *testing.T, w *world, _ *applyFlags) { delete(w.claims, "ref") }, errNotApproved},
			"token の sha が短い":            {func(_ *testing.T, w *world, _ *applyFlags) { w.claims["sha"] = testRunSHA[:39] }, errNotApproved},
			"token の sha が大文字":           {func(_ *testing.T, w *world, _ *applyFlags) { w.claims["sha"] = strings.ToUpper(testRunSHA) }, errNotApproved},
			"token の sha の claim が無い":    {func(_ *testing.T, w *world, _ *applyFlags) { delete(w.claims, "sha") }, errNotApproved},
			"token の actor が空":           {func(_ *testing.T, w *world, _ *applyFlags) { w.claims["actor"] = "" }, errNotApproved},
			"apply の run の題が別の manifest": {func(_ *testing.T, w *world, _ *applyFlags) {
				w.setRun(applyRun, "ops-apply dev "+testExecution+" "+strings.Repeat("0", 64)+" v1", "in_progress", "")
			}, errNotApproved},
			"apply の run が別の env の workflow": {func(t *testing.T, w *world, _ *applyFlags) {
				w.setRunField(t, applyRun, "path", opsWorkflowPath("stg"))
			}, errNotApproved},
			"apply の run が再実行の attempt": {func(t *testing.T, w *world, _ *applyFlags) {
				w.setRunField(t, applyRun, "run_attempt", 2)
			}, errNotApproved},
			"分岐のパターンの宣言が無い": {func(t *testing.T, w *world, _ *applyFlags) {
				require.NoError(t, os.Remove(filepath.Join(w.dir, branchdecl.File)))
			}, errRead},
			"再確認の run を渡す": {func(_ *testing.T, _ *world, f *applyFlags) { f.ApproveRunID = approveRun }, errUsage},
			"manifest に approve の行がある": {func(t *testing.T, w *world, f *applyFlags) {
				w.write(t, "control.json", testControl)
				m := w.manifest(t)
				m.Lines[1].Action, m.Lines[1].Rule = actionApprove, "del-topic"
				m.ControlDigest = digestOf([]byte(testControl))
				f.Digest, f.VersionID = w.putManifest(t, m)
			}, errMergeApprove},
			"前の試行の承認の記録が environment の形": {func(t *testing.T, w *world, f *applyFlags) {
				w.putEnvironmentAttempt(t, f.Digest, f.VersionID)
			}, errNotApproved},
			"前の試行の承認の記録が別のデプロイブランチの ref": {func(t *testing.T, w *world, f *applyFlags) {
				w.putDeployBranchAttemptOn(t, f.Digest, f.VersionID, "refs/heads/staging")
			}, errNotApproved},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				w := newWorldIn(t, "dev")
				digest, version := w.plan(t)
				f := w.applyFlags(digest, version)
				c.mutate(t, w, &f)
				before := w.ledger.keys()
				err := runApply(context.Background(), f, w.dir, &bytes.Buffer{}, w.deps())
				require.ErrorIs(t, err, c.want)
				assert.Equal(t, before, w.ledger.keys(), "承認も試行も記録しない")
				assert.Empty(t, w.kms.sends)
				assert.Empty(t, w.sns.sends)
				assert.NotContains(t, w.githubPaths(), "/repos/o/r/actions/runs/"+applyRun+"/approvals")
			})
		}
	})

	t.Run("試行の承認の記录が既に別の中身で在れば、送らない", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		digest, version := w.plan(t)
		other, _ := canonicalJSON(approvalRecord{ManifestDigest: strings.Repeat("1", 64), VersionID: version, Environment: "stg-ops-apply", RunID: "9", Approver: "x"})
		// 試行の承認の key を、別の中身でほかの起動が先に置いた形にする（偽物の Put は錠を持ったまま呼ぶ）。
		w.ledger.failPut = func(key string) error {
			if key == "stg/e-1/attempt-1/approval.json" {
				w.ledger.objects = append(w.ledger.objects, fakeObject{key: key, version: "v99", body: other})

				return apiErr{code: "PreconditionFailed", status: 412}
			}

			return nil
		}
		var err error
		_, err = apply(t, w, w.applyFlags(digest, version))
		require.ErrorIs(t, err, errNotApproved)
		assert.Empty(t, w.kms.sends)
	})

	t.Run("要約を出せなければ errOutput", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		digest, version := w.plan(t)
		require.ErrorIs(t, runApply(context.Background(), w.applyFlags(digest, version), w.dir, failWriter{}, w.deps()), errOutput)
	})

	t.Run("同じ履歴を読んだ2つの起動が同じ試行を取り合えば、1つだけが進み、各行を1回だけ送る", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		digest, version := w.plan(t)
		var listed sync.WaitGroup
		listed.Add(2)
		d := w.deps()
		d.services = func(string, session) services {
			return services{kms: w.kms, sns: w.sns, ledger: barrierLedger{fakeLedger: w.ledger, listed: &listed}}
		}
		errs := make([]error, 2)
		var done sync.WaitGroup
		for i := range errs {
			done.Add(1)
			go func() {
				defer done.Done()
				errs[i] = runApply(context.Background(), w.applyFlags(digest, version), w.dir, &bytes.Buffer{}, d)
			}()
		}
		done.Wait()
		ok, taken := 0, 0
		for _, err := range errs {
			switch {
			case err == nil:
				ok++
			case xerrors.Is(err, errAttemptTaken):
				taken++
			}
		}
		assert.Equal(t, [2]int{1, 1}, [2]int{ok, taken}, "%v", errs)
		assert.Len(t, w.kms.sends, 1)
		assert.Len(t, w.sns.sends, 1)
	})

	t.Run("行の action だけを変えた manifest（制御ファイルは同じ）は、行の照合で errDenied", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		_, version := w.plan(t)
		m := w.manifest(t)
		m.Lines[1].Action = actionAllow
		body, err := encodeManifest(m)
		require.NoError(t, err)
		w.ledger.objects[0].body = body
		err = runApply(context.Background(), w.applyFlags(digestOf(body), version), w.dir, &bytes.Buffer{}, w.deps())
		require.ErrorIs(t, err, errDenied)
		assert.Empty(t, w.kms.sends)
		assert.Empty(t, w.sns.sends)
	})

	t.Run("試行の番号をほかの起動が先に取れば、何も送らずに errAttemptTaken", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		digest, version := w.plan(t)
		w.ledger.failPut = func(key string) error {
			if key == "stg/e-1/attempt-1/start.json" {
				return apiErr{code: "PreconditionFailed", status: 412}
			}

			return nil
		}
		_, err := apply(t, w, w.applyFlags(digest, version))
		require.ErrorIs(t, err, errAttemptTaken)
		assert.Empty(t, w.kms.sends)
		assert.NotContains(t, w.ledger.keys(), "stg/e-1/attempt-1/end.json")
	})

	t.Run("前の試行が終了も失効もしていなければ、次の試行は何も送らずに終える", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		digest, version := w.plan(t)
		w.ledger.failPut = func(key string) error {
			if strings.HasSuffix(key, "end.json") {
				return apiErr{code: "InternalError", status: 500}
			}

			return nil
		}
		_, err := apply(t, w, w.applyFlags(digest, version))
		require.ErrorIs(t, err, errRecord)
		w.ledger.failPut = nil
		sent := len(w.kms.sends)
		_, err = apply(t, w, w.applyFlags(digest, version))
		require.ErrorIs(t, err, errAttemptActive)
		assert.Len(t, w.kms.sends, sent)
	})

	t.Run("AWS が受理した後に結果を失った行は結果不明で止まり、再開は事後の状態で達成を確かめて送り直さない", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		digest, version := w.plan(t)
		w.ledger.failPut = func(key string) error {
			if strings.HasSuffix(key, "line-1/result.json") {
				return errNoResponse
			}

			return nil
		}
		_, err := apply(t, w, w.applyFlags(digest, version))
		require.ErrorIs(t, err, errResultUnknown)
		assert.Equal(t, []string{"ScheduleKeyDeletion k1 7"}, w.kms.sends)
		assert.Empty(t, w.sns.sends, "後続を止める")

		w.ledger.failPut = nil
		_, err = apply(t, w, w.applyFlags(digest, version))
		require.NoError(t, err)
		assert.Equal(t, []string{"ScheduleKeyDeletion k1 7"}, w.kms.sends, "副作用を重ねない")
		assert.Equal(t, []string{"DeleteTopic " + testTopic}, w.sns.sends)
		var res resolutionRecord
		require.NoError(t, json.Unmarshal(w.ledger.body(t, "stg/e-1/attempt-2/line-1/resolution.json"), &res))
		assert.Equal(t, resolutionRecord{Attempt: 2, Line: 1, IntentAttempt: 1, Observed: "key-id=k1;key-state=PendingDeletion;deletion-date=2026-12-22T00:00:00Z", Written: "2026-12-15T00:00:00Z"}, res)

		w.advance(2 * time.Hour)
		_, err = apply(t, w, w.applyFlags(digest, version))
		require.NoError(t, err, "解決を記録した履歴を、次の起動も読める")
		assert.Len(t, w.kms.sends, 1)
		assert.Len(t, w.sns.sends, 1)
	})

	for name, claims := range map[string]map[string]any{
		"run_id が -run-id と違う":        {"run_id": "999", "run_attempt": "1", "repository": testRepo, "environment": "stg-ops-apply"},
		"repository が違う":              {"run_id": applyRun, "run_attempt": "1", "repository": "o/x", "environment": "stg-ops-apply"},
		"environment が ops-apply でない": {"run_id": applyRun, "run_attempt": "1", "repository": testRepo, "environment": "stg-ops-plan"},
		"run_id が無い":                  {"run_attempt": "1", "repository": testRepo},
		"run_attempt が 2（run の再実行）":   {"run_id": applyRun, "run_attempt": "2", "repository": testRepo, "environment": "stg-ops-apply"},
	} {
		t.Run("STS が受け付けた token の "+name+"なら、記録を読まずに errNotApproved", func(t *testing.T) {
			t.Parallel()

			w := newWorld(t)
			digest, version := w.plan(t)
			w.claims = claims
			_, err := apply(t, w, w.applyFlags(digest, version))
			require.ErrorIs(t, err, errNotApproved)
			assert.Equal(t, []string{testManifestKey}, w.ledger.keys())
			assert.Zero(t, w.ledger.gets, "manifest も読まない")
		})
	}

	t.Run("environment の claim が無い token でも、run と repository が合えば進む", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		digest, version := w.plan(t)
		w.claims = map[string]any{"run_id": applyRun, "run_attempt": "1", "repository": testRepo}
		_, err := apply(t, w, w.applyFlags(digest, version))
		require.NoError(t, err)
	})

	t.Run("不完全な履歴（時刻の無い終了の記録）では、試行の番号を取らずに errRecord", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		digest, version := w.plan(t)
		w.sns.sendErr = errNoResponse
		_, err := apply(t, w, w.applyFlags(digest, version))
		require.ErrorIs(t, err, errResultUnknown)
		w.ledger.objects = slices.DeleteFunc(w.ledger.objects, func(o fakeObject) bool { return o.key == "stg/e-1/attempt-1/end.json" })
		_, err = ledger{api: w.ledger, bucket: testBucket}.put(context.Background(), "stg/e-1/attempt-1/end.json", []byte(`{"attempt":1}`))
		require.NoError(t, err)
		w.sns.sendErr = nil
		_, err = apply(t, w, w.applyFlags(digest, version))
		require.ErrorIs(t, err, errRecord)
		assert.NotContains(t, w.ledger.keys(), "stg/e-1/attempt-2/start.json")
		assert.Len(t, w.sns.sends, 1)
	})

	t.Run("5xx の応答は結果不明で、結果を記録しない", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		digest, version := w.plan(t)
		w.kms.sendErr = apiErr{code: "KMSInternalException", status: 500}
		_, err := apply(t, w, w.applyFlags(digest, version))
		require.ErrorIs(t, err, errResultUnknown)
		assert.NotContains(t, w.ledger.keys(), "stg/e-1/attempt-1/line-1/result.json")
	})

	t.Run("AWS がエラーを返した行は結果を記録して止まり、その manifest の再開は何も送らない", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		digest, version := w.plan(t)
		w.kms.sendErr = apiErr{code: "KMSInvalidStateException", status: 400, reqID: "req-bad"}
		_, err := apply(t, w, w.applyFlags(digest, version))
		require.ErrorIs(t, err, errAWS)
		assert.NotContains(t, err.Error(), "secret message", "AWS のエラーの文を出さない")
		assert.Contains(t, err.Error(), "code=KMSInvalidStateException")
		var res resultRecord
		require.NoError(t, json.Unmarshal(w.ledger.body(t, "stg/e-1/attempt-1/line-1/result.json"), &res))
		assert.Equal(t, "KMSInvalidStateException", res.ErrorCode)
		assert.Equal(t, []string{"req-bad"}, res.RequestIDs)

		w.kms.sendErr = nil
		_, err = apply(t, w, w.applyFlags(digest, version))
		require.ErrorIs(t, err, errManifestEnded)
		assert.Len(t, w.kms.sends, 1)
		assert.Empty(t, w.sns.sends)
	})

	t.Run("同じ承認で再開するとき、置かれた承認の記録を照らして使う", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		digest, version := w.plan(t)
		w.sns.sendErr = errNoResponse
		_, err := apply(t, w, w.applyFlags(digest, version))
		require.ErrorIs(t, err, errResultUnknown)
		w.sns.sendErr = nil
		_, err = apply(t, w, w.applyFlags(digest, version))
		require.ErrorIs(t, err, errReplan, "topic は消えておらず、事後の状態から達成を確かめられない")
		assert.Len(t, w.sns.sends, 1)
	})

	for name, mutate := range map[string]func(*applyFlags){
		"-digest が64桁の16進でない":    func(f *applyFlags) { f.Digest = "x" },
		"-version-id の形が違う":      func(f *applyFlags) { f.VersionID = "a b" },
		"-repository の形が違う":      func(f *applyFlags) { f.Repository = "o" },
		"-run-id が数字でない":         func(f *applyFlags) { f.RunID = "r" },
		"-approve-run-id が数字でない": func(f *applyFlags) { f.ApproveRunID = "r" },
	} {
		t.Run(name+"なら errUsage", func(t *testing.T) {
			t.Parallel()

			w := newWorld(t)
			f := w.applyFlags(strings.Repeat("0", 64), "v1")
			mutate(&f)
			_, err := apply(t, w, f)
			require.ErrorIs(t, err, errUsage)
			assert.Empty(t, w.sts.calls)
		})
	}
}

func Test_githubAPI(t *testing.T) {
	t.Parallel()

	t.Run("根は環境によらず api.github.com", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		w.env["GITHUB_API_URL"] = "https://evil.example"
		api, err := githubAPI(w.deps(), testRepo)
		require.NoError(t, err)
		assert.Equal(t, "https://api.github.com/repos/o/r", api.Base)
	})

	t.Run("GITHUB_TOKEN が無ければ errUsage", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		delete(w.env, "GITHUB_TOKEN")
		_, err := githubAPI(w.deps(), testRepo)
		require.ErrorIs(t, err, errUsage)
	})

	t.Run("ほかの origin への redirect を辿らず、token をそこへ送らない", func(t *testing.T) {
		t.Parallel()

		var hosts []string
		d := newWorld(t).deps()
		d.http = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			hosts = append(hosts, r.URL.Host+" "+r.Header.Get("Authorization"))
			resp := jsonResponse(http.StatusFound, ``)
			resp.Header.Set("Location", "https://evil.example/x")

			return resp, nil
		})}
		api, err := githubAPI(d, testRepo)
		require.NoError(t, err)
		_, err = runApprover(api, "7", "stg-ops-apply")
		require.ErrorIs(t, err, errGitHub)
		assert.Equal(t, []string{"api.github.com Bearer gh-x"}, hosts)
	})

	t.Run("同じ origin の redirect は辿る", func(t *testing.T) {
		t.Parallel()

		n := 0
		d := newWorld(t).deps()
		d.http = &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
			n++
			if n == 1 {
				resp := jsonResponse(http.StatusMovedPermanently, ``)
				resp.Header.Set("Location", "https://api.github.com/repos/o/r/actions/runs/8/approvals")

				return resp, nil
			}

			return jsonResponse(http.StatusOK, `[{"state":"approved","environments":[{"name":"stg-ops-apply"}],"user":{"login":"owner"}}]`), nil
		})}
		api, err := githubAPI(d, testRepo)
		require.NoError(t, err)
		got, err := runApprover(api, "7", "stg-ops-apply")
		require.NoError(t, err)
		assert.Equal(t, "owner", got)
	})
}

func Test_checkManifest(t *testing.T) {
	t.Parallel()

	s := session{Account: testAccount, Partition: "aws", RoleARN: applyRole}
	w := newWorld(t)
	w.plan(t)
	m := w.manifest(t)
	f := w.applyFlags("", "")
	cd := digestOf([]byte(testControl))

	t.Run("すべて一致し、失効の1ナノ秒前なら通る", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, checkManifest(m, f, s, "md", cd, testNow.Add(manifestTTL-time.Nanosecond)))
	})

	t.Run("失効の瞬間は errManifestExpired", func(t *testing.T) {
		t.Parallel()

		require.ErrorIs(t, checkManifest(m, f, s, "md", cd, testNow.Add(manifestTTL)), errManifestExpired)
	})

	for name, mutate := range map[string]func(*manifest, *applyFlags, *session){
		"実行 ID":        func(_ *manifest, f *applyFlags, _ *session) { f.ExecutionID = "e-2" },
		"リポジトリ":        func(_ *manifest, f *applyFlags, _ *session) { f.Repository = "o/x" },
		"account":      func(_ *manifest, _ *applyFlags, s *session) { s.Account = "111111111111" },
		"partition":    func(_ *manifest, _ *applyFlags, s *session) { s.Partition = "aws-cn" },
		"制御ファイルの path": func(_ *manifest, f *applyFlags, _ *session) { f.Control = "other.json" },
		"format":       func(m *manifest, _ *applyFlags, _ *session) { m.Format = 2 },
	} {
		t.Run(name+"が違えば errMismatch", func(t *testing.T) {
			t.Parallel()

			m2, f2, s2 := m, f, s
			mutate(&m2, &f2, &s2)
			require.ErrorIs(t, checkManifest(m2, f2, s2, "md", cd, testNow), errMismatch)
		})
	}

	t.Run("失効の時刻を読めなければ errManifest", func(t *testing.T) {
		t.Parallel()

		m2 := m
		m2.Expires = "x"
		require.ErrorIs(t, checkManifest(m2, f, s, "md", cd, testNow), errManifest)
	})
}

func Test_checkLines(t *testing.T) {
	t.Parallel()

	w := newWorld(t)
	w.plan(t)
	ctl, err := loadControl(w.dir, "control.json", testNow)
	require.NoError(t, err)
	base := w.manifest(t)
	clone := func() manifest {
		b, _ := encodeManifest(base)
		m, _ := decodeManifest(b)

		return m
	}

	t.Run("planner と制御ファイルのとおりの行は通る", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, checkLines(clone(), ctl.rules, "stg", testNow))
	})

	for name, c := range map[string]struct {
		mutate func(*manifest)
		want   error
	}{
		"argv が操作から生成し直したものと違う": {func(m *manifest) { m.Lines[0].Op.Args["key-id"] = "k2" }, errMismatch},
		"argv が書き込みの操作でない":      {func(m *manifest) { m.Lines[0].Argv = []string{"kms", "describe-key", "--key-id", "k1"} }, errMismatch},
		"行の番号が飛ぶ":               {func(m *manifest) { m.Lines[1].N = 3 }, errMismatch},
		"前提が planner の組むものと違う": {func(m *manifest) {
			m.Lines[0].Preconditions[0].Argv = []string{"kms", "describe-key", "--key-id", "k2"}
		}, errMismatch},
		"前提が無い":                     {func(m *manifest) { m.Lines[0].Preconditions = nil }, errMismatch},
		"前提の操作が argv と違う":           {func(m *manifest) { m.Lines[0].Preconditions[0].Op.Args["key-id"] = "k2" }, errMismatch},
		"再開の型が違う":                   {func(m *manifest) { m.Lines[0].Resume = resumeToken }, errMismatch},
		"公開の要約が違う":                  {func(m *manifest) { m.Lines[0].PublicSummary = "診断: service=kms" }, errMismatch},
		"整数の引数が int32 に収まらない":       {func(m *manifest) { setWindow(m, 1<<40) }, errMismatch},
		"照合の action が manifest と違う": {func(m *manifest) { m.Lines[1].Action = actionAllow }, errDenied},
		"照合の rule が manifest と違う":   {func(m *manifest) { m.Lines[0].Rule = "other" }, errDenied},
		"行が0件":                      {func(m *manifest) { m.Lines = nil }, errManifest},
	} {
		t.Run(name+"なら書き込みを送らない", func(t *testing.T) {
			t.Parallel()

			m := clone()
			c.mutate(&m)
			require.ErrorIs(t, checkLines(m, ctl.rules, "stg", testNow), c.want)
		})
	}

	t.Run("前提の読み直しが phase: apply で許されなければ errDenied", func(t *testing.T) {
		t.Parallel()

		w2 := newWorld(t)
		w2.write(t, "control.json", strings.Replace(testControl, `{"id":"reread-key","match":["kms","describe-key","--key-id","*"],"action":"allow","phase":"apply","reason":"鍵を読み直す"},`, "", 1))
		ctl2, err := loadControl(w2.dir, "control.json", testNow)
		require.NoError(t, err)
		require.ErrorIs(t, checkLines(clone(), ctl2.rules, "stg", testNow), errDenied)
	})
}

func setWindow(m *manifest, days float64) {
	m.Lines[0].Op.Args["pending-window-in-days"] = days
	argv, _ := generateArgv(m.Lines[0].Op)
	m.Lines[0].Argv = argv
}

func Test_storeApproval(t *testing.T) {
	t.Parallel()

	const key = "stg/e-1/attempt-1/approval.json"

	t.Run("新しい記録を置く", func(t *testing.T) {
		t.Parallel()

		lg := &fakeLedger{}
		require.NoError(t, storeApproval(context.Background(), ledger{api: lg, bucket: testBucket}, key, []byte(`{"a":1}`)))
		assert.Equal(t, []string{key}, lg.keys())
	})

	t.Run("同じ字面の記録が既に在れば通る", func(t *testing.T) {
		t.Parallel()

		l := ledger{api: &fakeLedger{}, bucket: testBucket}
		require.NoError(t, storeApproval(context.Background(), l, key, []byte(`{"a":1}`)))
		require.NoError(t, storeApproval(context.Background(), l, key, []byte(`{"a":1}`)))
	})

	t.Run("違う字面の記録が既に在れば errNotApproved", func(t *testing.T) {
		t.Parallel()

		l := ledger{api: &fakeLedger{}, bucket: testBucket}
		require.NoError(t, storeApproval(context.Background(), l, key, []byte(`{"a":1}`)))
		require.ErrorIs(t, storeApproval(context.Background(), l, key, []byte(`{"a":2}`)), errNotApproved)
	})

	t.Run("置けなければ errRecord", func(t *testing.T) {
		t.Parallel()

		lg := &fakeLedger{failPut: func(string) error { return apiErr{code: "AccessDenied", status: 403} }}
		require.ErrorIs(t, storeApproval(context.Background(), ledger{api: lg, bucket: testBucket}, key, []byte(`{}`)), errRecord)
	})
}

func Test_checkClaims(t *testing.T) {
	t.Parallel()

	f := applyFlags{commonFlags: commonFlags{Env: "stg"}, RunID: applyRun, Repository: testRepo}
	t.Run("run・repository・environment が合い、run の初回の試行なら通る", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, checkClaims(oidcClaims{RunID: applyRun, RunAttempt: "1", Repository: testRepo, Environment: "stg-ops-apply"}, f))
		require.NoError(t, checkClaims(oidcClaims{RunID: applyRun, RunAttempt: "1", Repository: testRepo}, f))
	})

	dev := applyFlags{commonFlags: commonFlags{Env: "dev"}, RunID: applyRun, Repository: testRepo}
	t.Run("デプロイブランチの merge を承認とする env では、environment の claim が <env>-ops-apply なら通る", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, checkClaims(oidcClaims{RunID: applyRun, RunAttempt: "1", Repository: testRepo, Environment: "dev-ops-apply"}, dev))
	})

	for name, env := range map[string]string{"無い": "", "別の env の apply": "stg-ops-apply", "plan": "dev-ops-plan"} {
		t.Run("デプロイブランチの merge を承認とする env で、environment の claim が"+name+"なら errNotApproved", func(t *testing.T) {
			t.Parallel()

			require.ErrorIs(t, checkClaims(oidcClaims{RunID: applyRun, RunAttempt: "1", Repository: testRepo, Environment: env}, dev), errNotApproved)
		})
	}

	t.Run("run の再実行（試行 2 以降）は、新しい dispatch を促して errNotApproved", func(t *testing.T) {
		t.Parallel()

		err := checkClaims(oidcClaims{RunID: applyRun, RunAttempt: "2", Repository: testRepo, Environment: "stg-ops-apply"}, f)
		require.ErrorIs(t, err, errNotApproved)
		assert.Contains(t, err.Error(), "新しい dispatch")
	})

	for name, c := range map[string]oidcClaims{
		"run が違う":            {RunID: "1", RunAttempt: "1", Repository: testRepo},
		"repository が違う":     {RunID: applyRun, RunAttempt: "1", Repository: "o/x"},
		"environment が違う":    {RunID: applyRun, RunAttempt: "1", Repository: testRepo, Environment: "stg-ops-approve"},
		"run の試行の claim が無い": {RunID: applyRun, Repository: testRepo},
		"run の試行が 01":        {RunID: applyRun, RunAttempt: "01", Repository: testRepo},
	} {
		t.Run(name+"なら errNotApproved", func(t *testing.T) {
			t.Parallel()

			require.ErrorIs(t, checkClaims(c, f), errNotApproved)
		})
	}
}

func Test_nextAttempt(t *testing.T) {
	t.Parallel()

	expiry := testNow.Add(time.Hour)
	started := func(k int) attemptLog {
		return attemptLog{Start: attemptStartRecord{Attempt: k, CredentialExpiry: expiry.Format(time.RFC3339Nano)}}
	}
	ended := started(1)
	ended.End = &attemptEndRecord{Attempt: 1}

	for name, c := range map[string]struct {
		hist []attemptLog
		now  time.Time
		want int
		err  error
	}{
		"記録が無ければ初回の 1":            {nil, testNow, 1, nil},
		"終了した試行の次":                {[]attemptLog{ended}, testNow, 2, nil},
		"終了していない試行は、失効の1ナノ秒後なら次へ": {[]attemptLog{started(1)}, expiry.Add(time.Nanosecond), 2, nil},
		"終了していない試行は、失効の瞬間はまだ送りうる": {[]attemptLog{started(1)}, expiry, 0, errAttemptActive},
		"失効の時刻を読めない試行は errRecord": {[]attemptLog{{Start: attemptStartRecord{Attempt: 1, CredentialExpiry: "x"}}}, testNow, 0, errRecord},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := nextAttempt(c.hist, c.now)
			if c.err != nil {
				require.ErrorIs(t, err, c.err)

				return
			}
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}
}

func Test_lineHistory(t *testing.T) {
	t.Parallel()

	a := func(k int, intents []int, results map[int]resultRecord, resolutions []int) attemptLog {
		l := attemptLog{
			Start:   attemptStartRecord{Attempt: k, CredentialExpiry: "2026-12-15T01:00:00Z"},
			Intents: map[int]intentRecord{}, Results: map[int]resultRecord{}, Resolutions: map[int]resolutionRecord{},
		}
		for _, n := range intents {
			l.Intents[n] = intentRecord{Line: n, Written: "2026-12-15T00:10:00Z"}
		}
		for n, r := range results {
			l.Results[n] = r
		}
		for _, n := range resolutions {
			l.Resolutions[n] = resolutionRecord{Line: n}
		}

		return l
	}
	ended := a(1, []int{1}, nil, nil)
	ended.End = &attemptEndRecord{Ended: "2026-12-15T00:20:00Z"}
	at := func(s string) time.Time { v, _ := time.Parse(time.RFC3339, s); return v }

	for name, c := range map[string]struct {
		hist []attemptLog
		want priorLine
	}{
		"記録の無い行": {nil, priorLine{}},
		"意図だけの行は、意図の時刻から失効までの窓": {[]attemptLog{a(1, []int{1}, nil, nil)}, priorLine{pending: &intentRef{attempt: 1, from: at("2026-12-15T00:10:00Z"), to: at("2026-12-15T01:00:00Z")}}},
		"終了した試行の意図の窓は終了まで":      {[]attemptLog{ended}, priorLine{pending: &intentRef{attempt: 1, from: at("2026-12-15T00:10:00Z"), to: at("2026-12-15T00:20:00Z")}}},
		"後の試行の意図が最後の意図":         {[]attemptLog{a(1, []int{1}, nil, nil), a(2, []int{1}, nil, nil)}, priorLine{pending: &intentRef{attempt: 2, from: at("2026-12-15T00:10:00Z"), to: at("2026-12-15T01:00:00Z")}}},
		"結果の在る行は done":          {[]attemptLog{a(1, []int{1}, map[int]resultRecord{1: {}}, nil)}, priorLine{done: true}},
		"解決の在る行は done":          {[]attemptLog{a(1, []int{1}, nil, nil), a(2, nil, nil, []int{1})}, priorLine{done: true}},
		"AWS のエラーの結果は failed":   {[]attemptLog{a(1, []int{1}, map[int]resultRecord{1: {ErrorCode: "X"}}, nil)}, priorLine{done: true, failed: true}},
		"送らなかった結果は failed":      {[]attemptLog{a(1, []int{1}, map[int]resultRecord{1: {NotSent: "expired"}}, nil)}, priorLine{done: true, failed: true}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := lineHistory(c.hist, 1)
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}

	t.Run("意図の時刻を読めなければ errRecord", func(t *testing.T) {
		t.Parallel()

		h := a(1, nil, nil, nil)
		h.Intents[1] = intentRecord{Written: "x"}
		_, err := lineHistory([]attemptLog{h}, 1)
		require.ErrorIs(t, err, errRecord)
	})

	t.Run("試行の終わりの時刻を読めなければ errRecord", func(t *testing.T) {
		t.Parallel()

		h := a(1, []int{1}, nil, nil)
		h.End = &attemptEndRecord{Ended: "x"}
		_, err := lineHistory([]attemptLog{h}, 1)
		require.ErrorIs(t, err, errRecord)
	})
}

func applySetup(t *testing.T) (*world, manifest, ledger, []compiledRule) {
	t.Helper()

	w := newWorld(t)
	w.plan(t)
	ctl, err := loadControl(w.dir, "control.json", testNow)
	require.NoError(t, err)

	return w, w.manifest(t), ledger{api: w.ledger, bucket: testBucket}, ctl.rules
}

func pendingAt(n int) []attemptLog {
	return []attemptLog{{
		Start:   attemptStartRecord{Attempt: 1, CredentialExpiry: "2026-12-15T01:00:00Z"},
		Intents: map[int]intentRecord{n: {Line: n, Written: "2026-12-15T00:00:00Z"}}, Results: map[int]resultRecord{}, Resolutions: map[int]resolutionRecord{},
	}}
}

func Test_applyLines(t *testing.T) {
	t.Parallel()

	svc := func(w *world) services { return services{kms: w.kms, sns: w.sns} }

	t.Run("前提が plan の時点から変われば、その行を送らずに errPrecondition", func(t *testing.T) {
		t.Parallel()

		w, m, lg, rules := applySetup(t)
		w.kms.states["k1"] = "Disabled"
		err := applyLines(context.Background(), w.deps(), svc(w), lg, rules, m, nil, 1)
		require.ErrorIs(t, err, errPrecondition)
		assert.Empty(t, w.kms.sends)
	})

	t.Run("alias の付け先の鍵が plan の時点から変われば、alias を消さない", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		w.write(t, "ops/migration.json", `{"version":1,"basis":{"removed_by":1},"lines":[["kms","delete-alias","--alias-name","alias/a"]]}`)
		w.plan(t)
		ctl, err := loadControl(w.dir, "control.json", testNow)
		require.NoError(t, err)
		w.kms.targets["alias/a"] = "k9"
		err = applyLines(context.Background(), w.deps(), svc(w), ledger{api: w.ledger, bucket: testBucket}, ctl.rules, w.manifest(t), nil, 1)
		require.ErrorIs(t, err, errPrecondition)
		assert.Empty(t, w.kms.sends)
	})

	t.Run("行の前に失効していれば、読みも送りもしない", func(t *testing.T) {
		t.Parallel()

		w, m, lg, rules := applySetup(t)
		w.advance(manifestTTL)
		err := applyLines(context.Background(), w.deps(), svc(w), lg, rules, m, nil, 1)
		require.ErrorIs(t, err, errManifestExpired)
		assert.Zero(t, w.kms.reads-1, "plan の1回の読み取りのほかに読まない")
		assert.Empty(t, w.kms.sends)
	})

	t.Run("前提を読み意図を記録する間に失効すれば、送らずに送らなかったことを記録する", func(t *testing.T) {
		t.Parallel()

		w, m, lg, rules := applySetup(t)
		w.ledger.failPut = func(key string) error {
			if strings.HasSuffix(key, "line-1/intent.json") {
				w.advance(manifestTTL)
			}

			return nil
		}
		err := applyLines(context.Background(), w.deps(), svc(w), lg, rules, m, nil, 1)
		require.ErrorIs(t, err, errManifestExpired)
		assert.Empty(t, w.kms.sends)
		var res resultRecord
		require.NoError(t, json.Unmarshal(w.ledger.body(t, "stg/e-1/attempt-1/line-1/result.json"), &res))
		assert.Equal(t, "expired", res.NotSent)
		assert.Zero(t, res.Requests)
	})

	t.Run("行の途中で制御ファイルのルールが期限を過ぎれば、後続の行を読まずに errDenied", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		w.write(t, "control.json", strings.Replace(testControl, `"phase":"apply","reason":"topic を消す"}`, `"phase":"apply","reason":"topic を消す","expires":"2026-12-15T00:30:00Z"}`, 1))
		w.plan(t)
		ctl, err := loadControl(w.dir, "control.json", testNow)
		require.NoError(t, err)
		w.ledger.failPut = func(key string) error {
			if strings.HasSuffix(key, "line-1/result.json") {
				w.advance(30 * time.Minute)
			}

			return nil
		}
		err = applyLines(context.Background(), w.deps(), svc(w), ledger{api: w.ledger, bucket: testBucket}, ctl.rules, w.manifest(t), nil, 1)
		require.ErrorIs(t, err, errDenied)
		assert.Len(t, w.kms.sends, 1)
		assert.Empty(t, w.sns.sends)
	})

	t.Run("意図を記録した後に、その行のルールだけが期限を過ぎれば、送らずに denied を記録する", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		w.write(t, "control.json", strings.Replace(testControl, `"phase":"apply","reason":"topic を消す"}`, `"phase":"apply","reason":"topic を消す","expires":"2026-12-15T00:30:00Z"}`, 1))
		w.plan(t)
		ctl, err := loadControl(w.dir, "control.json", testNow)
		require.NoError(t, err)
		w.ledger.failPut = func(key string) error {
			if strings.HasSuffix(key, "line-2/intent.json") {
				w.advance(30 * time.Minute)
			}

			return nil
		}
		err = applyLines(context.Background(), w.deps(), svc(w), ledger{api: w.ledger, bucket: testBucket}, ctl.rules, w.manifest(t), nil, 1)
		require.ErrorIs(t, err, errDenied)
		assert.Empty(t, w.sns.sends)
		var res resultRecord
		require.NoError(t, json.Unmarshal(w.ledger.body(t, "stg/e-1/attempt-1/line-2/result.json"), &res))
		assert.Equal(t, "denied", res.NotSent)
	})

	t.Run("replan の型の意図だけの行は、送らずに errReplan", func(t *testing.T) {
		t.Parallel()

		w, m, lg, rules := applySetup(t)
		m.Lines[0].Resume = resumeReplan
		require.ErrorIs(t, applyLines(context.Background(), w.deps(), svc(w), lg, rules, m, pendingAt(1), 2), errReplan)
		assert.Empty(t, w.kms.sends)
	})

	t.Run("token の型の意図だけの行は、前提を読み直さずに同じ要求を送り直す（内部の分岐のテスト。token の型の操作はまだ無い）", func(t *testing.T) {
		t.Parallel()

		w, m, lg, rules := applySetup(t)
		m.Lines[0].Resume = resumeToken
		w.kms.states["k1"] = "Disabled"
		require.NoError(t, applyLines(context.Background(), w.deps(), svc(w), lg, rules, m, pendingAt(1), 2))
		assert.Equal(t, []string{"ScheduleKeyDeletion k1 7"}, w.kms.sends)
	})

	t.Run("前の試行の AWS のエラーの行が在れば、何も送らずに errManifestEnded", func(t *testing.T) {
		t.Parallel()

		w, m, lg, rules := applySetup(t)
		h := pendingAt(1)
		h[0].Results[1] = resultRecord{ErrorCode: "X"}
		require.ErrorIs(t, applyLines(context.Background(), w.deps(), svc(w), lg, rules, m, h, 2), errManifestEnded)
		assert.Empty(t, w.kms.sends)
	})

	t.Run("失効の時刻を読めない manifest は errManifest", func(t *testing.T) {
		t.Parallel()

		w, m, lg, rules := applySetup(t)
		m.Expires = "x"
		require.ErrorIs(t, applyLines(context.Background(), w.deps(), svc(w), lg, rules, m, nil, 1), errManifest)
	})

	t.Run("履歴の意図の時刻を読めなければ errRecord", func(t *testing.T) {
		t.Parallel()

		w, m, lg, rules := applySetup(t)
		h := pendingAt(1)
		h[0].Intents[1] = intentRecord{Written: "x"}
		require.ErrorIs(t, applyLines(context.Background(), w.deps(), svc(w), lg, rules, m, h, 2), errRecord)
	})
}

func Test_resolveLine(t *testing.T) {
	t.Parallel()

	fresh := func([]string, string, string) error { return nil }
	sent := &intentRef{attempt: 1, from: testNow, to: testNow.Add(time.Hour)}

	t.Run("承認した待ちの日数の削除の予約なら、送り直さずに解決を記録する", func(t *testing.T) {
		t.Parallel()

		w, m, lg, _ := applySetup(t)
		w.kms.states["k1"] = "PendingDeletion"
		w.kms.deletions = map[string]time.Time{"k1": testNow.Add(7*24*time.Hour + 30*time.Minute)}
		require.NoError(t, resolveLine(context.Background(), w.deps(), services{kms: w.kms}, lg, m, m.Lines[0], 2, sent, fresh))
		assert.Empty(t, w.kms.sends)
		assert.Contains(t, w.ledger.keys(), "stg/e-1/attempt-2/line-1/resolution.json")
	})

	for name, at := range map[string]time.Time{
		"窓の始まりから許容の幅を引いた瞬間": testNow.Add(7*24*time.Hour - deletionTolerance),
		"窓の終わりに許容の幅を足した瞬間":  testNow.Add(time.Hour + 7*24*time.Hour + deletionTolerance),
	} {
		t.Run("削除の日時が"+name+"なら達成とする", func(t *testing.T) {
			t.Parallel()

			w, m, lg, _ := applySetup(t)
			w.kms.states["k1"] = "PendingDeletion"
			w.kms.deletions = map[string]time.Time{"k1": at}
			require.NoError(t, resolveLine(context.Background(), w.deps(), services{kms: w.kms}, lg, m, m.Lines[0], 2, sent, fresh))
		})
	}

	for name, c := range map[string]struct {
		state string
		at    time.Time
	}{
		"違う待ちの日数（30日）の削除の予約":       {"PendingDeletion", testNow.Add(30 * 24 * time.Hour)},
		"窓の始まりの許容の幅の1ナノ秒前":         {"PendingDeletion", testNow.Add(7*24*time.Hour - deletionTolerance - time.Nanosecond)},
		"窓の終わりの許容の幅の1ナノ秒後":         {"PendingDeletion", testNow.Add(time.Hour + 7*24*time.Hour + deletionTolerance + time.Nanosecond)},
		"削除の予約の無い鍵":                {"Enabled", time.Time{}},
		"削除の日時の無い PendingDeletion": {"PendingDeletion", time.Time{}},
	} {
		t.Run(name+"は、送らずに errReplan", func(t *testing.T) {
			t.Parallel()

			w, m, lg, _ := applySetup(t)
			w.kms.states["k1"] = c.state
			if !c.at.IsZero() {
				w.kms.deletions = map[string]time.Time{"k1": c.at}
			}
			err := resolveLine(context.Background(), w.deps(), services{kms: w.kms}, lg, m, m.Lines[0], 2, sent, fresh)
			require.ErrorIs(t, err, errReplan)
			assert.Empty(t, w.kms.sends)
			assert.NotContains(t, w.ledger.keys(), "stg/e-1/attempt-2/line-1/resolution.json")
		})
	}

	t.Run("事後の読み取りの鍵が承認した前提の鍵と違えば、送らずに errReplan", func(t *testing.T) {
		t.Parallel()

		w, m, lg, _ := applySetup(t)
		w.kms.states["k1"] = "PendingDeletion"
		w.kms.targets["k1"] = "k9"
		w.kms.deletions = map[string]time.Time{"k9": testNow.Add(7*24*time.Hour + 30*time.Minute)}
		err := resolveLine(context.Background(), w.deps(), services{kms: w.kms}, lg, m, m.Lines[0], 2, sent, fresh)
		require.ErrorIs(t, err, errReplan)
		assert.NotContains(t, w.ledger.keys(), "stg/e-1/attempt-2/line-1/resolution.json")
	})

	t.Run("事後の読み取りが照らし直しで許されなければ、読まない", func(t *testing.T) {
		t.Parallel()

		w, m, lg, _ := applySetup(t)
		reads := w.kms.reads
		err := resolveLine(context.Background(), w.deps(), services{kms: w.kms}, lg, m, m.Lines[0], 2, sent, func([]string, string, string) error { return errDenied })
		require.ErrorIs(t, err, errDenied)
		assert.Equal(t, reads, w.kms.reads)
	})

	t.Run("事後の読み取りが失敗すれば errAWS", func(t *testing.T) {
		t.Parallel()

		w, m, lg, _ := applySetup(t)
		err := resolveLine(context.Background(), w.deps(), services{kms: errKMS{apiErr{code: "AccessDeniedException", status: 400}}}, lg, m, m.Lines[0], 2, sent, fresh)
		require.ErrorIs(t, err, errAWS)
	})
}

func Test_sendLine(t *testing.T) {
	t.Parallel()

	ok := func() error { return nil }

	for name, sendErr := range map[string]error{
		"応答の無い失敗":        errNoResponse,
		"5xx":            apiErr{code: "KMSInternalException", status: 500},
		"code の無い 4xx":   apiErr{status: 400},
		"code を読めない 4xx": apiErr{code: unknownCode, status: 400},
	} {
		t.Run(name+"は、結果を記録せずに errResultUnknown", func(t *testing.T) {
			t.Parallel()

			w, m, lg, _ := applySetup(t)
			w.kms.sendErr = sendErr
			err := sendLine(context.Background(), w.deps(), services{kms: w.kms}, lg, m, m.Lines[0], 1, ok)
			require.ErrorIs(t, err, errResultUnknown)
			assert.Contains(t, w.ledger.keys(), "stg/e-1/attempt-1/line-1/intent.json")
			assert.NotContains(t, w.ledger.keys(), "stg/e-1/attempt-1/line-1/result.json")
		})
	}

	t.Run("意図の key が既に在れば送らない", func(t *testing.T) {
		t.Parallel()

		w, m, lg, _ := applySetup(t)
		_, err := lg.put(context.Background(), "stg/e-1/attempt-1/line-1/intent.json", []byte(`{}`))
		require.NoError(t, err)
		require.ErrorIs(t, sendLine(context.Background(), w.deps(), services{kms: w.kms}, lg, m, m.Lines[0], 1, ok), errRecordExists)
		assert.Empty(t, w.kms.sends)
	})

	t.Run("照らし直しが落ちれば、送らずに理由を記録してその誤りを返す", func(t *testing.T) {
		t.Parallel()

		w, m, lg, _ := applySetup(t)
		err := sendLine(context.Background(), w.deps(), services{kms: w.kms}, lg, m, m.Lines[0], 1, func() error { return xerrors.Wrap(errDenied, "x") })
		require.ErrorIs(t, err, errDenied)
		assert.Empty(t, w.kms.sends)
		var res resultRecord
		require.NoError(t, json.Unmarshal(w.ledger.body(t, "stg/e-1/attempt-1/line-1/result.json"), &res))
		assert.Equal(t, resultRecord{Attempt: 1, Line: 1, RequestIDs: []string{}, NotSent: "denied", Written: "2026-12-15T00:00:00Z"}, res)
	})

	t.Run("送らなかったことを記録できなければ errRecord", func(t *testing.T) {
		t.Parallel()

		w, m, lg, _ := applySetup(t)
		w.ledger.failPut = func(key string) error {
			if strings.HasSuffix(key, "result.json") {
				return apiErr{code: "AccessDenied", status: 403}
			}

			return nil
		}
		require.ErrorIs(t, sendLine(context.Background(), w.deps(), services{kms: w.kms}, lg, m, m.Lines[0], 1, func() error { return errManifestExpired }), errRecord)
	})
}

func Test_notSentReason(t *testing.T) {
	t.Parallel()

	t.Run("失効は expired、ほかは denied", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, "expired", notSentReason(xerrors.Wrap(errManifestExpired, "x")))
		assert.Equal(t, "denied", notSentReason(xerrors.Wrap(errDenied, "x")))
	})
}

func Test_observeRecorded(t *testing.T) {
	t.Parallel()

	t.Run("読み取りを記録してから読む", func(t *testing.T) {
		t.Parallel()

		w, m, lg, _ := applySetup(t)
		reads := w.kms.reads
		got, err := observeRecorded(context.Background(), w.deps(), services{kms: w.kms}, lg, m, 1, 1, m.Lines[0].Preconditions[0], noFresh)
		require.NoError(t, err)
		assert.Equal(t, "key-id=k1;key-state=Enabled", got.String())
		assert.Equal(t, reads+1, w.kms.reads)
		var r readRecord
		require.NoError(t, json.Unmarshal(w.ledger.body(t, "stg/e-1/attempt-1/line-1/read-1.json"), &r))
		assert.Equal(t, readRecord{Attempt: 1, Line: 1, Index: 1, Argv: m.Lines[0].Preconditions[0].Argv, Written: "2026-12-15T00:00:00Z"}, r)
	})

	t.Run("記録の後の照らし直しが落ちれば、読まずに送らなかったことを記録する", func(t *testing.T) {
		t.Parallel()

		w, m, lg, _ := applySetup(t)
		reads := w.kms.reads
		_, err := observeRecorded(context.Background(), w.deps(), services{kms: w.kms}, lg, m, 1, 1, m.Lines[0].Preconditions[0],
			func([]string, string, string) error { return xerrors.Wrap(errManifestExpired, "x") })
		require.ErrorIs(t, err, errManifestExpired)
		assert.Equal(t, reads, w.kms.reads)
		var r readResultRecord
		require.NoError(t, json.Unmarshal(w.ledger.body(t, "stg/e-1/attempt-1/line-1/read-1.result.json"), &r))
		assert.Equal(t, readResultRecord{Attempt: 1, Line: 1, Index: 1, NotSent: "expired", Written: "2026-12-15T00:00:00Z"}, r)
	})

	t.Run("応答の要求 ID を結果に記録する", func(t *testing.T) {
		t.Parallel()

		w, m, lg, _ := applySetup(t)
		_, err := observeRecorded(context.Background(), w.deps(), services{kms: w.kms}, lg, m, 1, 1, m.Lines[0].Preconditions[0], noFresh)
		require.NoError(t, err)
		var r readResultRecord
		require.NoError(t, json.Unmarshal(w.ledger.body(t, "stg/e-1/attempt-1/line-1/read-1.result.json"), &r))
		assert.Equal(t, "req-describe", r.RequestID)
	})

	t.Run("エラー応答でも、応答の要求 ID と code を結果に記録して errAWS", func(t *testing.T) {
		t.Parallel()

		w, m, lg, _ := applySetup(t)
		_, err := observeRecorded(context.Background(), w.deps(), services{kms: errKMS{apiErr{code: "AccessDeniedException", status: 400, reqID: "rD"}}}, lg, m, 1, 1, m.Lines[0].Preconditions[0], noFresh)
		require.ErrorIs(t, err, errAWS)
		var r readResultRecord
		require.NoError(t, json.Unmarshal(w.ledger.body(t, "stg/e-1/attempt-1/line-1/read-1.result.json"), &r))
		assert.Equal(t, readResultRecord{Attempt: 1, Line: 1, Index: 1, RequestID: "rD", ErrorCode: "AccessDeniedException", Written: "2026-12-15T00:00:00Z"}, r)
	})

	t.Run("対象の無いことの 4xx の応答は、正常な観測として要求 ID だけを記録し、error_code を置かない", func(t *testing.T) {
		t.Parallel()

		w, m, lg, _ := applySetup(t)
		got, err := observeRecorded(context.Background(), w.deps(), services{kms: errKMS{apiErr{code: "NotFoundException", status: 400, reqID: "rN"}}}, lg, m, 1, 1, m.Lines[0].Preconditions[0], noFresh)
		require.NoError(t, err)
		assert.False(t, got.Present)
		var r readResultRecord
		require.NoError(t, json.Unmarshal(w.ledger.body(t, "stg/e-1/attempt-1/line-1/read-1.result.json"), &r))
		assert.Equal(t, readResultRecord{Attempt: 1, Line: 1, Index: 1, RequestID: "rN", Written: "2026-12-15T00:00:00Z"}, r)
	})

	t.Run("要求 ID の在る 5xx の応答は、code が無くても失敗として記録する", func(t *testing.T) {
		t.Parallel()

		w, m, lg, _ := applySetup(t)
		_, err := observeRecorded(context.Background(), w.deps(), services{kms: errKMS{apiErr{status: 503, reqID: "r5"}}}, lg, m, 1, 1, m.Lines[0].Preconditions[0], noFresh)
		require.ErrorIs(t, err, errAWS)
		var r readResultRecord
		require.NoError(t, json.Unmarshal(w.ledger.body(t, "stg/e-1/attempt-1/line-1/read-1.result.json"), &r))
		assert.Equal(t, "r5", r.RequestID)
		assert.Equal(t, unknownCode, r.ErrorCode)
	})

	t.Run("応答の無い失敗は、結果を記録せずに errAWS", func(t *testing.T) {
		t.Parallel()

		w, m, lg, _ := applySetup(t)
		_, err := observeRecorded(context.Background(), w.deps(), services{kms: errKMS{errNoResponse}}, lg, m, 1, 1, m.Lines[0].Preconditions[0], noFresh)
		require.ErrorIs(t, err, errAWS)
		assert.NotContains(t, w.ledger.keys(), "stg/e-1/attempt-1/line-1/read-1.result.json")
	})

	t.Run("エラー応答の結果を記録できなければ errRecord", func(t *testing.T) {
		t.Parallel()

		w, m, lg, _ := applySetup(t)
		w.ledger.failPut = func(key string) error {
			if strings.HasSuffix(key, "read-1.result.json") {
				return apiErr{code: "AccessDenied", status: 403}
			}

			return nil
		}
		_, err := observeRecorded(context.Background(), w.deps(), services{kms: errKMS{apiErr{code: "AccessDeniedException", status: 400, reqID: "rD"}}}, lg, m, 1, 1, m.Lines[0].Preconditions[0], noFresh)
		require.ErrorIs(t, err, errRecord)
	})

	t.Run("応答に要求 ID が無ければ、結果を記録せずに errAWS", func(t *testing.T) {
		t.Parallel()

		w, m, lg, _ := applySetup(t)
		_, err := observeRecorded(context.Background(), w.deps(), services{kms: noIDReqKMS{w.kms}}, lg, m, 1, 1, m.Lines[0].Preconditions[0], noFresh)
		require.ErrorIs(t, err, errAWS)
		assert.NotContains(t, w.ledger.keys(), "stg/e-1/attempt-1/line-1/read-1.result.json")
	})

	t.Run("記録できなければ読まない", func(t *testing.T) {
		t.Parallel()

		w, m, lg, _ := applySetup(t)
		w.ledger.failPut = func(string) error { return apiErr{code: "AccessDenied", status: 403} }
		reads := w.kms.reads
		_, err := observeRecorded(context.Background(), w.deps(), services{kms: w.kms}, lg, m, 1, 1, m.Lines[0].Preconditions[0], noFresh)
		require.ErrorIs(t, err, errRecord)
		assert.Equal(t, reads, w.kms.reads)
	})
}

func Test_recordReadFailure(t *testing.T) {
	t.Parallel()

	const key = "stg/e-1/attempt-1/line-1/read-1.result.json"
	base := readResultRecord{Attempt: 1, Line: 1, Index: 1}
	cause := xerrors.Wrap(errAWS, "x")

	t.Run("要求 ID の在る失敗は、要求 ID と code を記録して元の誤りを返す", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		lg := ledger{api: w.ledger, bucket: testBucket}
		err := recordReadFailure(context.Background(), w.deps(), lg, key, base, callResult{Status: 400, Code: "AccessDeniedException", RequestID: "rD"}, cause)
		require.ErrorIs(t, err, errAWS)
		var r readResultRecord
		require.NoError(t, json.Unmarshal(w.ledger.body(t, key), &r))
		assert.Equal(t, readResultRecord{Attempt: 1, Line: 1, Index: 1, RequestID: "rD", ErrorCode: "AccessDeniedException", Written: "2026-12-15T00:00:00Z"}, r)
	})

	t.Run("code の無い失敗は unknownCode を記録する", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		lg := ledger{api: w.ledger, bucket: testBucket}
		require.ErrorIs(t, recordReadFailure(context.Background(), w.deps(), lg, key, base, callResult{Status: 503, RequestID: "r5"}, cause), errAWS)
		var r readResultRecord
		require.NoError(t, json.Unmarshal(w.ledger.body(t, key), &r))
		assert.Equal(t, unknownCode, r.ErrorCode)
	})

	t.Run("要求 ID の無い失敗は記録せずに元の誤りを返す", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		lg := ledger{api: w.ledger, bucket: testBucket}
		require.ErrorIs(t, recordReadFailure(context.Background(), w.deps(), lg, key, base, callResult{}, cause), errAWS)
		assert.Empty(t, w.ledger.keys())
	})

	t.Run("記録できなければ errRecord", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		w.ledger.failPut = func(string) error { return apiErr{code: "AccessDenied", status: 403} }
		lg := ledger{api: w.ledger, bucket: testBucket}
		require.ErrorIs(t, recordReadFailure(context.Background(), w.deps(), lg, key, base, callResult{RequestID: "rD", Code: "X"}, cause), errRecord)
	})
}

func noFresh([]string, string, string) error { return nil }

type noIDReqKMS struct{ *fakeKMS }

func (f noIDReqKMS) DescribeKey(ctx context.Context, in *kms.DescribeKeyInput, opts ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
	out, err := f.fakeKMS.DescribeKey(ctx, in, opts...)
	if out != nil {
		out.ResultMetadata = middleware.Metadata{}
	}

	return out, err
}

// barrierLedger は、試行の記録の一覧を、2つの起動がともに読み終えるまで返さない証跡の Bucket の偽物です。
type barrierLedger struct {
	*fakeLedger
	listed *sync.WaitGroup
}

func (b barrierLedger) ListObjectVersions(ctx context.Context, in *s3.ListObjectVersionsInput, opts ...func(*s3.Options)) (*s3.ListObjectVersionsOutput, error) {
	out, err := b.fakeLedger.ListObjectVersions(ctx, in, opts...)
	if strings.HasSuffix(aws.ToString(in.Prefix), "/attempt-") {
		b.listed.Done()
		b.listed.Wait()
	}

	return out, err
}

func Test_applyFlags_validate(t *testing.T) {
	t.Parallel()

	ok := newWorld(t).applyFlags(strings.Repeat("0", 64), "v1")
	t.Run("形の合う値は通る", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, ok.validate())
	})

	for name, mutate := range map[string]func(*applyFlags){
		"digest が16進でない":                   func(f *applyFlags) { f.Digest = "x" },
		"版 ID が null":                      func(f *applyFlags) { f.VersionID = "null" },
		"repository の形が違う":                 func(f *applyFlags) { f.Repository = "o" },
		"run の ID が数字でない":                  func(f *applyFlags) { f.RunID = "r" },
		"再確認の run の ID が数字でない":             func(f *applyFlags) { f.ApproveRunID = "r" },
		"manifest の key が無い":               func(f *applyFlags) { f.ManifestKey = "" },
		"manifest の key が別の実行 ID":          func(f *applyFlags) { f.ManifestKey = "stg/AROAX:e-2/manifest.json" },
		"manifest の key が別の env":           func(f *applyFlags) { f.ManifestKey = "prd/AROAX:" + testExecution + "/manifest.json" },
		"manifest の key の role の ID の形が違う": func(f *applyFlags) { f.ManifestKey = "stg/AIDAX:" + testExecution + "/manifest.json" },
	} {
		t.Run(name+"なら errUsage", func(t *testing.T) {
			t.Parallel()

			f := ok
			mutate(&f)
			require.ErrorIs(t, f.validate(), errUsage)
		})
	}

	dev := newWorldIn(t, "dev").applyFlags(strings.Repeat("0", 64), "v1")
	t.Run("デプロイブランチの merge を承認とする env は、再確認の run の ID が無ければ通り、在れば errUsage", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, dev.validate())
		f := dev
		f.ApproveRunID = approveRun
		require.ErrorIs(t, f.validate(), errUsage)
	})
}

func Test_deployRef(t *testing.T) {
	t.Parallel()

	write := func(t *testing.T, body string) string {
		t.Helper()
		dir := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(dir, filepath.Dir(branchdecl.File)), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, branchdecl.File), []byte(body), 0o600))

		return dir
	}

	for env, want := range map[string]string{"dev": "refs/heads/develop", "stg": "refs/heads/staging", "prd": "refs/heads/production"} {
		t.Run("宣言から "+env+" のデプロイブランチの完全な ref を返す", func(t *testing.T) {
			t.Parallel()

			got, err := deployRef(write(t, testBranches), env)
			require.NoError(t, err)
			assert.Equal(t, want, got)
		})
	}

	t.Run("宣言の dev のブランチの名前を変えれば、新しい ref だけを承認と照らす", func(t *testing.T) {
		t.Parallel()

		ref, err := deployRef(write(t, strings.ReplaceAll(testBranches, `"develop"`, `"dev-main"`)), "dev")
		require.NoError(t, err)
		assert.Equal(t, "refs/heads/dev-main", ref)
		m := manifest{Lines: []manifestLine{{N: 1, Action: actionAllow}}}
		renamed := devClaims()
		renamed.Ref = ref
		rec, err := deployBranchRecord(m, "d", "v1", "dev-ops-apply", applyRun, "", renamed, ref)
		require.NoError(t, err)
		require.NoError(t, checkDeployBranchValues(rec, m, ref))
		_, err = deployBranchRecord(m, "d", "v1", "dev-ops-apply", applyRun, "", devClaims(), ref)
		require.ErrorIs(t, err, errNotApproved, "旧い名前の ref の claim")
		old := rec
		old.Ref = testDeployRef
		require.ErrorIs(t, checkDeployBranchValues(old, m, ref), errNotApproved, "旧い名前の ref の履歴")
	})

	t.Run("宣言にデプロイブランチの無い env は errNotApproved", func(t *testing.T) {
		t.Parallel()

		_, err := deployRef(write(t, testBranches), "sandbox")
		require.ErrorIs(t, err, errNotApproved)
	})

	t.Run("宣言が無いか読めなければ errRead", func(t *testing.T) {
		t.Parallel()

		_, err := deployRef(t.TempDir(), "dev")
		require.ErrorIs(t, err, errRead)
		_, err = deployRef(write(t, `{"deploy":`), "dev")
		require.ErrorIs(t, err, errRead)
	})
}

func Test_openApply(t *testing.T) {
	t.Parallel()

	t.Run("role を引き受け、照らし終えた manifest を返す", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		digest, version := w.plan(t)
		a, err := openApply(context.Background(), w.applyFlags(digest, version), w.dir, w.deps())
		require.NoError(t, err)
		assert.Len(t, a.m.Lines, 2)
		assert.Equal(t, "arn:aws:sts::"+testAccount+":assumed-role/proj-stg-ci-ops-apply/e-1", a.s.ARN)
	})

	t.Run("token の claim が合わなければ、manifest を読まずに errNotApproved", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		digest, version := w.plan(t)
		w.claims = map[string]any{"run_id": "9", "repository": testRepo}
		_, err := openApply(context.Background(), w.applyFlags(digest, version), w.dir, w.deps())
		require.ErrorIs(t, err, errNotApproved)
		assert.Zero(t, w.ledger.gets)
	})

	t.Run("manifest の plan の session の role の ID が key と違えば、digest が合っても errMismatch", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		_, version := w.plan(t)
		m := w.manifest(t)
		m.PlanSession.AssumedRoleID = "AROAOTHER:" + testExecution
		body, err := encodeManifest(m)
		require.NoError(t, err)
		w.ledger.objects[0].body = body
		_, err = openApply(context.Background(), w.applyFlags(digestOf(body), version), w.dir, w.deps())
		require.ErrorIs(t, err, errMismatch)
	})

	t.Run("manifest のリージョンの集合が空なら、digest が合っても errManifest", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		_, version := w.plan(t)
		m := w.manifest(t)
		m.Regions = nil
		body, err := encodeManifest(m)
		require.NoError(t, err)
		w.ledger.objects[0].body = body
		_, err = openApply(context.Background(), w.applyFlags(digestOf(body), version), w.dir, w.deps())
		require.ErrorIs(t, err, errManifest)
	})

	t.Run("デプロイブランチの merge を承認とする env では、宣言のデプロイブランチの ref を持ち、ほかの env では持たない", func(t *testing.T) {
		t.Parallel()

		for env, want := range map[string]string{"dev": testDeployRef, "stg": ""} {
			w := newWorldIn(t, env)
			digest, version := w.plan(t)
			a, err := openApply(context.Background(), w.applyFlags(digest, version), w.dir, w.deps())
			require.NoError(t, err)
			assert.Equal(t, want, a.deployRef, env)
		}
	})

	t.Run("ほかの env では、分岐のパターンの宣言を読まない", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		digest, version := w.plan(t)
		require.NoError(t, os.Remove(filepath.Join(w.dir, branchdecl.File)))
		_, err := openApply(context.Background(), w.applyFlags(digest, version), w.dir, w.deps())
		require.NoError(t, err)
	})
}

func Test_claimAttempt(t *testing.T) {
	t.Parallel()

	setup := func(t *testing.T) (*world, applyFlags, applyContext) {
		t.Helper()
		w := newWorld(t)
		digest, version := w.plan(t)
		f := w.applyFlags(digest, version)
		a, err := openApply(context.Background(), f, w.dir, w.deps())
		require.NoError(t, err)

		return w, f, a
	}

	t.Run("試行 1 を取り、試行の承認の記録を置く", func(t *testing.T) {
		t.Parallel()

		w, f, a := setup(t)
		k, hist, err := claimAttempt(context.Background(), f, w.deps(), a)
		require.NoError(t, err)
		assert.Equal(t, 1, k)
		assert.Empty(t, hist)
		assert.Contains(t, w.ledger.keys(), "stg/e-1/attempt-1/approval.json")
	})

	t.Run("開始の記録の key が既に在れば errAttemptTaken", func(t *testing.T) {
		t.Parallel()

		w, f, a := setup(t)
		w.ledger.failPut = func(key string) error {
			if strings.HasSuffix(key, "attempt-1/start.json") {
				return apiErr{code: "PreconditionFailed", status: 412}
			}

			return nil
		}
		_, _, err := claimAttempt(context.Background(), f, w.deps(), a)
		require.ErrorIs(t, err, errAttemptTaken)
	})

	t.Run("承認が無ければ、試行を取らずに errNotApproved", func(t *testing.T) {
		t.Parallel()

		w, f, a := setup(t)
		w.github["/repos/o/r/actions/runs/"+applyRun+"/approvals"] = `[]`
		_, _, err := claimAttempt(context.Background(), f, w.deps(), a)
		require.ErrorIs(t, err, errNotApproved)
		assert.Equal(t, []string{testManifestKey}, w.ledger.keys())
	})

	t.Run("デプロイブランチの merge を承認とする env では、session の claim と宣言の ref で承認を組み、試行 1 を取る", func(t *testing.T) {
		t.Parallel()

		w := newWorldIn(t, "dev")
		digest, version := w.plan(t)
		f := w.applyFlags(digest, version)
		a, err := openApply(context.Background(), f, w.dir, w.deps())
		require.NoError(t, err)
		k, _, err := claimAttempt(context.Background(), f, w.deps(), a)
		require.NoError(t, err)
		assert.Equal(t, 1, k)
		var rec approvalRecord
		require.NoError(t, strictJSON(w.ledger.body(t, "dev/e-1/attempt-1/approval.json"), &rec))
		assert.Equal(t, basisDeployBranch, rec.Basis)
		assert.Equal(t, [3]string{testDeployRef, testRunSHA, testActor}, [3]string{rec.Ref, rec.SHA, rec.Actor})
	})

	t.Run("デプロイブランチの merge を承認とする env で、session の claim の ref が宣言と違えば、試行を取らずに errNotApproved", func(t *testing.T) {
		t.Parallel()

		w := newWorldIn(t, "dev")
		digest, version := w.plan(t)
		f := w.applyFlags(digest, version)
		a, err := openApply(context.Background(), f, w.dir, w.deps())
		require.NoError(t, err)
		a.deployRef = "refs/heads/staging"
		_, _, err = claimAttempt(context.Background(), f, w.deps(), a)
		require.ErrorIs(t, err, errNotApproved)
		assert.Equal(t, []string{w.manifestKey()}, w.ledger.keys())
	})
}

func Test_checkLine(t *testing.T) {
	t.Parallel()

	_, m, _, rules := applySetup(t)
	t.Run("planner と制御ファイルのとおりの行は通る", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, checkLine(m.Lines[1], rules, "stg", testNow))
	})

	t.Run("action だけが違えば errDenied", func(t *testing.T) {
		t.Parallel()

		l := m.Lines[1]
		l.Action = actionAllow
		require.ErrorIs(t, checkLine(l, rules, "stg", testNow), errDenied)
	})

	t.Run("argv が操作と違えば errMismatch", func(t *testing.T) {
		t.Parallel()

		l := m.Lines[1]
		l.Argv = []string{"sns", "delete-topic", "--topic-arn", "x"}
		require.ErrorIs(t, checkLine(l, rules, "stg", testNow), errMismatch)
	})

	t.Run("デプロイブランチの merge を承認とする env では、制御ファイルの照合に合う approve の行も errMergeApprove", func(t *testing.T) {
		t.Parallel()

		require.Equal(t, actionApprove, decide(rules, m.Lines[1].Argv, phaseApply, "dev", testNow).Action)
		require.ErrorIs(t, checkLine(m.Lines[1], rules, "dev", testNow), errMergeApprove)
	})
}

func Test_freshness(t *testing.T) {
	t.Parallel()

	w, m, _, rules := applySetup(t)
	fresh, err := freshness(w.deps(), rules, m)
	require.NoError(t, err)

	t.Run("失効の前で、ルールの action と rule が合えば通る", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, fresh(m.Lines[1].Argv, actionApprove, "del-topic"))
		require.NoError(t, fresh(m.Lines[1].Argv, actionApprove, ""), "rule が空なら action だけを見る")
	})

	t.Run("allow のルールに当たる形でも、URI の scheme で始まる値は組み込みの拒否で errDenied", func(t *testing.T) {
		t.Parallel()

		require.ErrorIs(t, fresh([]string{"kms", "describe-key", "--key-id", "s3://bucket/k"}, actionAllow, ""), errDenied)
	})

	t.Run("ルールの action か rule が違えば errDenied", func(t *testing.T) {
		t.Parallel()

		require.ErrorIs(t, fresh(m.Lines[1].Argv, actionAllow, ""), errDenied)
		require.ErrorIs(t, fresh(m.Lines[1].Argv, actionApprove, "other"), errDenied)
	})

	t.Run("失効の瞬間は errManifestExpired", func(t *testing.T) {
		t.Parallel()

		d := w.deps()
		d.now = func() time.Time { return testNow.Add(manifestTTL) }
		f, err := freshness(d, rules, m)
		require.NoError(t, err)
		require.ErrorIs(t, f(m.Lines[1].Argv, actionApprove, ""), errManifestExpired)
	})

	t.Run("失効の時刻を読めなければ errManifest", func(t *testing.T) {
		t.Parallel()

		bad := m
		bad.Expires = "x"
		_, err := freshness(w.deps(), rules, bad)
		require.ErrorIs(t, err, errManifest)
	})
}

func Test_applyLine(t *testing.T) {
	t.Parallel()

	setup := func(t *testing.T) (*world, manifest, ledger, func([]string, string, string) error) {
		t.Helper()
		w, m, lg, rules := applySetup(t)
		fresh, err := freshness(w.deps(), rules, m)
		require.NoError(t, err)

		return w, m, lg, fresh
	}

	t.Run("前の試行で済んだ行は、読みも送りもしない", func(t *testing.T) {
		t.Parallel()

		w, m, lg, fresh := setup(t)
		h := pendingAt(1)
		h[0].Results[1] = resultRecord{Requests: 1}
		reads := w.kms.reads
		require.NoError(t, applyLine(context.Background(), w.deps(), services{kms: w.kms}, lg, m, m.Lines[0], h, 2, fresh))
		assert.Equal(t, reads, w.kms.reads)
		assert.Empty(t, w.kms.sends)
	})

	t.Run("前の試行で AWS がエラーを返した行は errManifestEnded", func(t *testing.T) {
		t.Parallel()

		w, m, lg, fresh := setup(t)
		h := pendingAt(1)
		h[0].Results[1] = resultRecord{ErrorCode: "X"}
		require.ErrorIs(t, applyLine(context.Background(), w.deps(), services{kms: w.kms}, lg, m, m.Lines[0], h, 2, fresh), errManifestEnded)
	})

	t.Run("記録の無い行は、前提を読み直してから送る", func(t *testing.T) {
		t.Parallel()

		w, m, lg, fresh := setup(t)
		require.NoError(t, applyLine(context.Background(), w.deps(), services{kms: w.kms}, lg, m, m.Lines[0], nil, 1, fresh))
		assert.Equal(t, []string{"ScheduleKeyDeletion k1 7"}, w.kms.sends)
		assert.Contains(t, w.ledger.keys(), "stg/e-1/attempt-1/line-1/read-1.json")
	})
}

func Test_recheckPreconditions(t *testing.T) {
	t.Parallel()

	t.Run("plan の時点と同じ観測なら通る", func(t *testing.T) {
		t.Parallel()

		w, m, lg, _ := applySetup(t)
		require.NoError(t, recheckPreconditions(context.Background(), w.deps(), services{kms: w.kms}, lg, m, m.Lines[0], 1, noFresh))
	})

	t.Run("観測が変われば errPrecondition", func(t *testing.T) {
		t.Parallel()

		w, m, lg, _ := applySetup(t)
		w.kms.states["k1"] = "Disabled"
		require.ErrorIs(t, recheckPreconditions(context.Background(), w.deps(), services{kms: w.kms}, lg, m, m.Lines[0], 1, noFresh), errPrecondition)
	})

	t.Run("照らし直しが落ちれば、読まずにその誤り", func(t *testing.T) {
		t.Parallel()

		w, m, lg, _ := applySetup(t)
		reads := w.kms.reads
		err := recheckPreconditions(context.Background(), w.deps(), services{kms: w.kms}, lg, m, m.Lines[0], 1, func([]string, string, string) error { return errDenied })
		require.ErrorIs(t, err, errDenied)
		assert.Equal(t, reads, w.kms.reads)
	})
}
