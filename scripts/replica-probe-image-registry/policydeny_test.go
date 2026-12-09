package main

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

func putCall(repo string) string {
	return "ecr put-image --repository-name " + repo + " --image-manifest {} --image-tag " + probeTag + tail
}

func deleteCall(repo string) string {
	return "ecr batch-delete-image --repository-name " + repo + " --image-ids imageDigest=" + probeDigest + tail
}

func policyDenyHarness(t *testing.T, edit map[string]replicatest.Result) *harness {
	t.Helper()

	responses := map[string]replicatest.Result{}

	for _, repo := range []string{apiRepo, workerRepo} {
		responses[putCall(repo)] = resourceDeny("AccessDeniedException", "PutImage", "ecr:PutImage")
		responses[deleteCall(repo)] = resourceDeny("AccessDeniedException", "BatchDeleteImage", "ecr:BatchDeleteImage")
	}

	for k, v := range edit {
		responses[k] = v
	}

	return newHarness(t, responses).withRecord(t, testRecord())
}

func Test_policyDeny(t *testing.T) {
	t.Parallel()

	t.Run("どの repository でも、2つの要求が resource-based policy の明示の Deny で拒まれれば OK", func(t *testing.T) {
		t.Parallel()

		h := policyDenyHarness(t, nil)

		out, err, res := runStage(t, h, stageArgs("policy-deny"), policyDeny)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 4, strings.Count(out, "✅"))
		put := func(repo string) []string {
			return []string{"ecr", "put-image", "--repository-name", repo, "--image-manifest", "{}", "--image-tag", "replica-probe", "--region", region, "--output", "json"}
		}
		del := func(repo string) []string {
			return []string{"ecr", "batch-delete-image", "--repository-name", repo, "--image-ids",
				"imageDigest=sha256:" + strings.Repeat("0", 64), "--region", region, "--output", "json"}
		}

		assert.Equal(t, [][]string{put(apiRepo), del(apiRepo), put(workerRepo), del(workerRepo)}, h.aws.CallArgs)
	})

	t.Run("記録が無ければ、要求を打たずに前提の欠けにする", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)

		_, err, _ := runStage(t, h, stageArgs("policy-deny"), policyDeny)
		require.ErrorIs(t, err, replica.ErrPrecondition)
		assert.Empty(t, h.aws.Calls)
	})

	for name, c := range map[string]struct {
		edit  string
		r     replicatest.Result
		calls int
	}{
		"push の要求": {putCall(apiRepo), implicitDeny("AccessDeniedException", "PutImage", "ecr:PutImage"), 1},
		"削除の要求":    {deleteCall(apiRepo), implicitDeny("AccessDeniedException", "BatchDeleteImage", "ecr:BatchDeleteImage"), 2},
	} {
		t.Run(name+"が許す文の無いことで拒まれれば、Deny の効き目を判定できないので、後の要求を打たずに 2", func(t *testing.T) {
			t.Parallel()

			h := policyDenyHarness(t, map[string]replicatest.Result{c.edit: c.r})

			out, err, _ := runStage(t, h, stageArgs("policy-deny"), policyDeny)
			require.ErrorIs(t, err, replica.ErrResponse)
			assert.NotContains(t, out, "❌")
			assert.Len(t, h.aws.Calls, c.calls)
		})
	}

	t.Run("理由を読めない失敗が在れば、後の要求を打たずに判定できない", func(t *testing.T) {
		t.Parallel()

		h := policyDenyHarness(t, map[string]replicatest.Result{deleteCall(apiRepo): cliError("ThrottlingException", "BatchDeleteImage")})

		_, err, _ := runStage(t, h, stageArgs("policy-deny"), policyDeny)
		require.ErrorIs(t, err, replica.ErrResponse)
		assert.Equal(t, []string{putCall(apiRepo), deleteCall(apiRepo)}, h.aws.Calls)
	})
}

func Test_expectDenied(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, operation string, r replicatest.Result, reason string, implicitNG bool) (string, error, error) {
		t.Helper()

		h := newHarness(t, map[string]replicatest.Result{"ecr " + operation + " x": r})
		s, buf := newStage(t, h, stageArgs("policy-deny"))
		err := expectDenied(s, "要求", reason, implicitNG, "ecr", operation, "x")
		assertPublic(t, buf.String())

		return buf.String(), err, s.Report.Result()
	}

	t.Run("期待した種類の policy の明示の Deny なら OK", func(t *testing.T) {
		t.Parallel()

		out, err, res := run(t, "put-image", resourceDeny("AccessDeniedException", "PutImage", "ecr:PutImage"), replica.ResourceDeny, false)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Contains(t, out, "✅ 要求が、明示の Deny で拒まれた")
		assert.Contains(t, out, "reason=explicit:resource-based")

		out, err, res = run(t, "get-lifecycle-policy", identityDeny("AccessDeniedException", "GetLifecyclePolicy", "ecr:GetLifecyclePolicy"), replica.IdentityDeny, true)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Contains(t, out, "reason=explicit:identity-based")
	})

	for name, c := range map[string]struct {
		operation  string
		r          replicatest.Result
		implicitNG bool
		want       string
	}{
		"削除の要求が failures を載せて成功する": {"batch-delete-image", replicatest.Result{Out: `{"failures":[{"failureCode":"ImageNotFound"}]}`}, false, "❌ 要求が、拒まれなかった"},
		"別の種類の policy の明示の Deny":   {"put-image", identityDeny("AccessDeniedException", "PutImage", "ecr:PutImage"), false, "❌ 要求が、期待と違う種類の policy の明示の Deny で拒まれた"},
		"許す文が無い拒否で、それを NG とする段":    {"get-lifecycle-policy", implicitDeny("AccessDeniedException", "GetLifecyclePolicy", "ecr:GetLifecyclePolicy"), true, "❌ 要求が、明示の Deny でなく、許す文が無いことで拒まれた"},
	} {
		t.Run(name+"なら NG", func(t *testing.T) {
			t.Parallel()

			out, err, res := run(t, c.operation, c.r, replica.ResourceDeny, c.implicitNG)
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
			assert.Contains(t, out, c.want)
		})
	}

	for code, operation := range map[string]string{
		"InvalidParameterException":        "PutImage",
		"ImageNotFoundException":           "BatchDeleteImage",
		"ImageDigestDoesNotMatchException": "PutImage",
		"LayersNotFoundException":          "PutImage",
		"RepositoryNotFoundException":      "GetLifecyclePolicy",
		"LifecyclePolicyNotFoundException": "GetLifecyclePolicy",
		"NoSuchEntity":                     "GetRole",
	} {
		t.Run("認可を通った後の "+code+" なら NG", func(t *testing.T) {
			t.Parallel()

			out, err, res := run(t, "x", cliError(code, operation), replica.ResourceDeny, false)
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
			assert.Contains(t, out, "❌ 要求が、認可を通った（拒まれなかった）")
			assert.Contains(t, out, "code="+code)
		})
	}

	for name, c := range map[string]struct {
		r          replicatest.Result
		implicitNG bool
	}{
		"許す文が無い拒否で、それを NG としない段":        {implicitDeny("AccessDeniedException", "PutImage", "ecr:PutImage"), false},
		"Action は読めるが理由の無い拒否":           {replicatest.CLIFailure("\nAn error occurred (AccessDeniedException) when calling the PutImage operation: User: x is not authorized to perform: ecr:PutImage on resource: x\n"), true},
		"理由も Action も無い AccessDenied":   {cliError("AccessDeniedException", "PutImage"), true},
		"許す文の無い文を伴う、AccessDenied でない失敗": {replicatest.CLIFailure("\nAn error occurred (ThrottlingException) when calling the PutImage operation: User: x is not authorized to perform: ecr:PutImage on resource: x because no identity-based policy allows the ecr:PutImage action\n"), true},
		"AccessDenied でない失敗":            {cliError("ThrottlingException", "PutImage"), true},
		"CLI の形でない失敗":                   {replicatest.CLIFailure("x"), true},
	} {
		t.Run(name+"なら、確かめを出さずに判定できない", func(t *testing.T) {
			t.Parallel()

			out, err, _ := run(t, "put-image", c.r, replica.ResourceDeny, c.implicitNG)
			require.ErrorIs(t, err, replica.ErrResponse)
			assert.NotContains(t, out, "✅")
			assert.NotContains(t, out, "❌")
		})
	}

	t.Run("aws を起動できなければ、その error を返す", func(t *testing.T) {
		t.Parallel()

		_, err, _ := run(t, "put-image", replicatest.Result{Err: replica.ErrPrecondition}, replica.ResourceDeny, false)
		require.ErrorIs(t, err, replica.ErrPrecondition)
	})
}

func Test_accessDenied(t *testing.T) {
	t.Parallel()

	for code, want := range map[string]bool{"AccessDenied": true, "AccessDeniedException": true, "ThrottlingException": false, "": false} {
		t.Run("code が「"+code+"」なら "+map[bool]string{true: "拒否", false: "拒否でない"}[want], func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, want, accessDenied([]publicdiag.Field{{Name: "code", Value: code}}))
		})
	}
}
