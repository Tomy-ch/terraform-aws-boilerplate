package main

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

const (
	residentRepo = residentName + "-sandbox/replica-probe"
	residentRole = residentName + "-sandbox-replica-probe"
	listCall     = "ecr describe-repositories --repository-names " + residentRepo + tail
)

func denyHarness(t *testing.T, edit map[string]replicatest.Result) *harness {
	t.Helper()

	responses := map[string]replicatest.Result{
		lifecycleCall(residentRepo):    identityDeny("AccessDeniedException", "GetLifecyclePolicy", "ecr:GetLifecyclePolicy"),
		lifecycleCall(apiRepo):         {Out: "{}"},
		"iam get-role " + residentRole: identityDeny("AccessDenied", "GetRole", "iam:GetRole"),
		"iam get-role " + apiRole:      {Out: "{}"},
		listCall:                       cliError("RepositoryNotFoundException", "DescribeRepositories"),
	}

	for k, v := range edit {
		responses[k] = v
	}

	return newHarness(t, responses).withRecord(t, testRecord())
}

func denyArgs() replica.Args {
	a := stageArgs("deny")
	a.Resident = residentName

	return a
}

func Test_deny(t *testing.T) {
	t.Parallel()

	t.Run("常駐の名前の形への要求が明示の Deny で拒まれ、対照が通り、一覧が拒まれなければ OK", func(t *testing.T) {
		t.Parallel()

		h := denyHarness(t, nil)

		out, err, res := runStage(t, h, denyArgs(), deny)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 5, strings.Count(out, "✅"))
		assert.Equal(t, []string{
			lifecycleCall(residentRepo), lifecycleCall(apiRepo),
			"iam get-role --role-name " + residentRole + " --output json", "iam get-role --role-name " + apiRole + " --output json",
			listCall,
		}, h.aws.Calls)
	})

	for name, c := range map[string]struct {
		edit map[string]replicatest.Result
		want string
	}{
		"常駐の名前の形の lifecycle の読み取りが通る": {map[string]replicatest.Result{lifecycleCall(residentRepo): {Out: "{}"}}, "拒まれなかった"},
		"常駐の名前の形の role の読み取りが許す文の無い拒否": {
			map[string]replicatest.Result{"iam get-role " + residentRole: implicitDeny("AccessDenied", "GetRole", "iam:GetRole")}, "許す文が無いことで拒まれた",
		},
		"対照の lifecycle の読み取りが通らない": {
			map[string]replicatest.Result{lifecycleCall(apiRepo): implicitDeny("AccessDeniedException", "GetLifecyclePolicy", "ecr:GetLifecyclePolicy")}, "通らなかった（対照）",
		},
		"対照の push の role の読み取りが通らない": {
			map[string]replicatest.Result{"iam get-role " + apiRole: identityDeny("AccessDenied", "GetRole", "iam:GetRole")}, "通らなかった（対照）",
		},
		"常駐の名前の形の lifecycle の読み取りが、Deny が無く repository が無いことで失敗する": {
			map[string]replicatest.Result{lifecycleCall(residentRepo): cliError("RepositoryNotFoundException", "GetLifecyclePolicy")}, "認可を通った",
		},
		"常駐の名前の形の role の読み取りが、Deny が無く role が無いことで失敗する": {
			map[string]replicatest.Result{"iam get-role " + residentRole: cliError("NoSuchEntity", "GetRole")}, "認可を通った",
		},
		"常駐の名前の形の一覧が拒まれる": {
			map[string]replicatest.Result{listCall: identityDeny("AccessDeniedException", "DescribeRepositories", "ecr:DescribeRepositories")}, "一覧の要求が、拒まれた",
		},
	} {
		t.Run(name+"なら NG", func(t *testing.T) {
			t.Parallel()

			out, err, res := runStage(t, denyHarness(t, c.edit), denyArgs(), deny)
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
			assert.Contains(t, out, c.want)
		})
	}

	t.Run("常駐の名前の形の要求の拒否の理由を取れなければ、後の要求を打たずに判定できない", func(t *testing.T) {
		t.Parallel()

		h := denyHarness(t, map[string]replicatest.Result{lifecycleCall(residentRepo): cliError("AccessDeniedException", "GetLifecyclePolicy")})

		_, err, _ := runStage(t, h, denyArgs(), deny)
		require.ErrorIs(t, err, replica.ErrResponse)
		assert.Equal(t, []string{lifecycleCall(residentRepo)}, h.aws.Calls)
	})

	t.Run("記録が無ければ、要求を打たずに前提の欠けにする", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)

		_, err, _ := runStage(t, h, denyArgs(), deny)
		require.ErrorIs(t, err, replica.ErrPrecondition)
		assert.Empty(t, h.aws.Calls)
	})
}

func Test_expectListed(t *testing.T) {
	t.Parallel()

	r, err := readReplica(testRecord())
	require.NoError(t, err)

	run := func(t *testing.T, res replicatest.Result) (string, error, error) {
		t.Helper()

		h := newHarness(t, map[string]replicatest.Result{listCall: res})
		s, buf := newStage(t, h, denyArgs())
		err := expectListed(s, r, residentRepo)
		assertPublic(t, buf.String())

		return buf.String(), err, s.Report.Result()
	}

	for name, res := range map[string]replicatest.Result{
		"成功":                          {Out: `{"repositories":[]}`},
		"RepositoryNotFoundException": cliError("RepositoryNotFoundException", "DescribeRepositories"),
	} {
		t.Run(name+"なら、拒まれなかったので OK", func(t *testing.T) {
			t.Parallel()

			out, err, res := run(t, res)
			require.NoError(t, err)
			require.NoError(t, res)
			assert.Equal(t, 1, strings.Count(out, "✅ 常駐の名前の形の repository の一覧の要求が、拒まれなかった"))
		})
	}

	for name, res := range map[string]replicatest.Result{
		"明示の Deny":            identityDeny("AccessDeniedException", "DescribeRepositories", "ecr:DescribeRepositories"),
		"許す文が無い拒否":            implicitDeny("AccessDeniedException", "DescribeRepositories", "ecr:DescribeRepositories"),
		"code が AccessDenied": cliError("AccessDenied", "DescribeRepositories"),
	} {
		t.Run(name+"なら NG", func(t *testing.T) {
			t.Parallel()

			_, err, res := run(t, res)
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
		})
	}

	for name, res := range map[string]replicatest.Result{
		"ほかの code":    cliError("ThrottlingException", "DescribeRepositories"),
		"CLI の形でない失敗": replicatest.CLIFailure("x"),
	} {
		t.Run(name+"なら、判定できない", func(t *testing.T) {
			t.Parallel()

			out, err, _ := run(t, res)
			require.ErrorIs(t, err, replica.ErrResponse)
			assert.NotContains(t, out, "✅")
		})
	}

	t.Run("aws を起動できなければ、その error を返す", func(t *testing.T) {
		t.Parallel()

		_, err, _ := run(t, replicatest.Result{Err: replica.ErrPrecondition})
		require.ErrorIs(t, err, replica.ErrPrecondition)
	})
}
