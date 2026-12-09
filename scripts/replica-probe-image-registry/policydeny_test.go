package main

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

func putCall(repo string) string {
	return "ecr put-image --repository-name " + repo + " --image-manifest {} --image-tag " + probeTag + tail
}

func deleteCall(repo string) string {
	return "ecr batch-delete-image --repository-name " + repo + " --image-ids imageDigest=" + probeDigest + tail
}

// policyDenyHarness は、repository policy の2つの Deny が効く sandbox の応答を持つ harness。edit で応答を差し替える。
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
		assert.Equal(t, []string{putCall(apiRepo), deleteCall(apiRepo), putCall(workerRepo), deleteCall(workerRepo)}, h.aws.Calls)
	})

	t.Run("記録が無ければ、要求を打たずに前提の欠けにする", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)

		_, err, _ := runStage(t, h, stageArgs("policy-deny"), policyDeny)
		require.ErrorIs(t, err, replica.ErrPrecondition)
		assert.Empty(t, h.aws.Calls)
	})

	t.Run("理由を読めない失敗が在れば、後の要求を打たずに判定できない", func(t *testing.T) {
		t.Parallel()

		h := policyDenyHarness(t, map[string]replicatest.Result{deleteCall(apiRepo): cliError("ThrottlingException", "BatchDeleteImage")})

		_, err, _ := runStage(t, h, stageArgs("policy-deny"), policyDeny)
		require.ErrorIs(t, err, replica.ErrResponse)
		assert.Equal(t, []string{putCall(apiRepo), deleteCall(apiRepo)}, h.aws.Calls)
	})
}

func Test_expectResourceDeny(t *testing.T) {
	t.Parallel()

	const call = "ecr put-image --repository-name x"

	run := func(t *testing.T, r replicatest.Result) (string, error, error) {
		t.Helper()

		h := newHarness(t, map[string]replicatest.Result{call: r})
		s, buf := newStage(t, h, stageArgs("policy-deny"))
		err := expectResourceDeny(s, "要求", "ecr", "put-image", "--repository-name", "x")
		assertPublic(t, buf.String())

		return buf.String(), err, s.Report.Result()
	}

	t.Run("resource-based policy の明示の Deny なら OK", func(t *testing.T) {
		t.Parallel()

		out, err, res := run(t, resourceDeny("AccessDeniedException", "PutImage", "ecr:PutImage"))
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Contains(t, out, "reason=explicit:resource-based")
	})

	for name, c := range map[string]struct {
		r    replicatest.Result
		want string
	}{
		"成功": {replicatest.Result{Out: `{"failures":[{"failureCode":"ImageNotFound"}]}`}, "拒まれなかった"},
		"identity-based policy の明示の Deny":    {identityDeny("AccessDeniedException", "PutImage", "ecr:PutImage"), "期待と違う種類の policy"},
		"認可を通った後の InvalidParameterException": {cliError("InvalidParameterException", "PutImage"), "認可を通った"},
		"認可を通った後の ImageNotFoundException":    {cliError("ImageNotFoundException", "BatchDeleteImage"), "認可を通った"},
	} {
		t.Run(name+"なら NG", func(t *testing.T) {
			t.Parallel()

			out, err, res := run(t, c.r)
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
			assert.Contains(t, out, c.want)
		})
	}

	for name, r := range map[string]replicatest.Result{
		"許す文が無い拒否":           implicitDeny("AccessDeniedException", "PutImage", "ecr:PutImage"),
		"理由の無い AccessDenied": cliError("AccessDeniedException", "PutImage"),
		"AccessDenied でない失敗": cliError("ThrottlingException", "PutImage"),
		"CLI の形でない失敗":        replicatest.CLIFailure("x"),
	} {
		t.Run(name+"なら、確かめを出さずに判定できない", func(t *testing.T) {
			t.Parallel()

			out, err, _ := run(t, r)
			require.ErrorIs(t, err, replica.ErrResponse)
			assert.NotContains(t, out, "✅")
			assert.NotContains(t, out, "❌")
		})
	}

	t.Run("aws を起動できなければ、その error を返す", func(t *testing.T) {
		t.Parallel()

		_, err, _ := run(t, replicatest.Result{Err: replica.ErrPrecondition})
		require.ErrorIs(t, err, replica.ErrPrecondition)
	})
}
