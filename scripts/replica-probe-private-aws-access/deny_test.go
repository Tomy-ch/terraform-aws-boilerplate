package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

const (
	dryTail = " --dry-run" + tail

	runTag   = `{"Key":"tabp:run","Value":"` + thisRun + `"}`
	ownTag   = `{"Key":"tabp:usecase","Value":"private-aws-access"}`
	probeTag = `{"Key":"tabp:replica-test-probe","Value":"x"}`

	cmdCreateVPC = "ec2 create-vpc --cidr-block 10.0.1.0/24"
	vpcSpec      = ` --tag-specifications [{"ResourceType":"vpc","Tags":[`

	kCreateTagged    = cmdCreateVPC + vpcSpec + runTag + "," + ownTag + "]}]" + dryTail
	kCreateUntagged  = cmdCreateVPC + dryTail
	kCreateForeign   = cmdCreateVPC + vpcSpec + runTag + `,{"Key":"tabp:usecase","Value":"state-backend"}]}]` + dryTail
	kCreateResident  = cmdCreateVPC + vpcSpec + `{"Key":"tabp:run","Value":"tabp"},` + ownTag + "]}]" + dryTail
	kCreateThirdKey  = cmdCreateVPC + vpcSpec + runTag + "," + ownTag + "," + probeTag + "]}]" + dryTail
	kTagProbe        = "ec2 create-tags --resources " + vpcID + " --tags [" + probeTag + "]" + dryTail
	kUntagProbe      = "ec2 delete-tags --resources " + vpcID + ` --tags [{"Key":"tabp:replica-test-probe"}]` + dryTail
	kTagPair         = "ec2 create-tags --resources " + vpcID + " --tags [" + runTag + "," + ownTag + "]" + dryTail
	cmdAuthorize     = "ec2 authorize-security-group-ingress --group-id " + secretReadSG + ` --ip-permissions [{"FromPort":443,"IpProtocol":"tcp","ToPort":443,"UserIdGroupPairs":[{"GroupId":"` + batchSG + `"}]}]`
	kIngressTagged   = cmdAuthorize + ` --tag-specifications [{"ResourceType":"security-group-rule","Tags":[` + runTag + "," + ownTag + "]}]" + dryTail
	kIngressUntagged = cmdAuthorize + dryTail
	kRevokeDefault   = "ec2 revoke-security-group-egress --group-id " + defaultSG + ` --ip-permissions [{"IpProtocol":"-1","IpRanges":[{"CidrIp":"0.0.0.0/0"}]}]` + dryTail
	kResidentTopic   = "sns get-topic-attributes --topic-arn arn:aws:sns:ap-northeast-1:111111111111:tabp-sandbox-replica-test-probe" + tail
	kResidentAlarm   = "cloudwatch describe-alarms --alarm-names tabp-sandbox-replica-test-probe" + tail
)

// wouldSucceed は、権限の検査を通った --dry-run の要求の、aws CLI の失敗。
func wouldSucceed(op string) replicatest.Result {
	return replicatest.CLIFailure("\nAn error occurred (DryRunOperation) when calling the " + op + " operation: Request would have succeeded, but DryRun flag is set.\n")
}

// unauthorized は、許す文が無いので拒まれた EC2 の要求の、aws CLI の失敗。
func unauthorized(op string) replicatest.Result {
	return replicatest.CLIFailure("\nAn error occurred (UnauthorizedOperation) when calling the " + op + " operation: You are not authorized to perform this operation. " +
		"User: arn:aws:sts::111111111111:assumed-role/tabp-sandbox-ci-integration/x is not authorized to perform: ec2:" + op +
		" on resource: arn:aws:ec2:ap-northeast-1:111111111111:vpc/* because no identity-based policy allows the ec2:" + op + " action. Encoded authorization failure message: abc\n")
}

// notFound は、code の付いた、権限の拒否でない aws CLI の失敗。
func notFound(code string) replicatest.Result {
	return replicatest.CLIFailure("\nAn error occurred (" + code + ") when calling the GetTopicAttributes operation: Topic does not exist\n")
}

// denyResponses は、検証の role の権限の境界が効く sandbox の応答。
func denyResponses(t *testing.T) map[string]replicatest.Result {
	t.Helper()

	r := responses(t)
	r[kCreateTagged] = wouldSucceed("CreateVpc")
	r[kCreateUntagged] = unauthorized("CreateVpc")
	r[kCreateForeign] = unauthorized("CreateVpc")
	r[kCreateResident] = unauthorized("CreateVpc")
	r[kCreateThirdKey] = unauthorized("CreateVpc")
	r[kTagProbe] = unauthorized("CreateTags")
	r[kUntagProbe] = unauthorized("DeleteTags")
	r[kTagPair] = unauthorized("CreateTags")
	r[kIngressTagged] = wouldSucceed("AuthorizeSecurityGroupIngress")
	r[kIngressUntagged] = wouldSucceed("AuthorizeSecurityGroupIngress")
	r[kRevokeDefault] = replicatest.CLIFailure(replicatest.ExplicitDenyStderr("UnauthorizedOperation", "RevokeSecurityGroupEgress", "ec2:RevokeSecurityGroupEgress", "identity-based"))
	r[kResidentTopic] = replicatest.CLIFailure(replicatest.ExplicitDenyStderr("AuthorizationError", "GetTopicAttributes", "sns:GetTopicAttributes", "identity-based"))
	r[kResidentAlarm] = replicatest.CLIFailure(replicatest.ExplicitDenyStderr("AccessDenied", "DescribeAlarms", "cloudwatch:DescribeAlarms", "identity-based"))

	return r
}

func denyArgs() replica.Args {
	a := stageArgs("deny")
	a.Resident = residentName

	return a
}

func Test_tagSpecs(t *testing.T) {
	t.Parallel()

	t.Run("resource type と tag の JSON を返す", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, `[{"ResourceType":"vpc","Tags":[{"Key":"a","Value":"b"},{"Key":"c","Value":"d"}]}]`, tagSpecs("vpc", tag{"a", "b"}, tag{"c", "d"}))
	})

	t.Run("tag が無ければ空文字", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, tagSpecs("vpc"))
	})
}

func Test_dryRun(t *testing.T) {
	t.Parallel()

	t.Run("extra・--dry-run・region・出力の形の順に組む", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{"ec2", "create-vpc", "--cidr-block", "10.0.1.0/24", "--dry-run", "--region", region, "--output", "json"},
			dryRun("create-vpc", region, "--cidr-block", "10.0.1.0/24"))
	})

	t.Run("値が空の flag は、flag ごと落とす", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{"ec2", "create-vpc", "--cidr-block", "10.0.1.0/24", "--dry-run", "--region", region, "--output", "json"},
			dryRun("create-vpc", region, "--cidr-block", "10.0.1.0/24", "--tag-specifications", ""))
	})

	t.Run("どの形でも --dry-run を持つ", func(t *testing.T) {
		t.Parallel()

		assert.Contains(t, dryRun("create-tags", region), "--dry-run")
	})
}

func Test_expectCode(t *testing.T) {
	t.Parallel()

	call := func(t *testing.T, want string, r replicatest.Result) (string, error, error) {
		t.Helper()

		var out bytes.Buffer

		rep := replica.NewReport(&out)
		err := expectCode(rep, fake(t, "ec2 create-vpc --dry-run", r), "要求", want, "ec2", "create-vpc", "--dry-run")
		assertPublic(t, out.String())

		return out.String(), err, rep.Result()
	}

	t.Run("aws CLI の stderr から、EC2 の2つの code を読める", func(t *testing.T) {
		t.Parallel()

		out, err, res := call(t, codeDryRun, wouldSucceed("CreateVpc"))
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, "✅ 要求が、権限の検査を通った（対照）\n診断: kind=cli; operation=CreateVpc; code=DryRunOperation\n", out)

		out, err, res = call(t, codeUnauthorized, unauthorized("CreateVpc"))
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, "✅ 要求が、権限が無いので拒まれた\n診断: kind=cli; operation=CreateVpc; code=UnauthorizedOperation; action=ec2:CreateVpc; reason=implicit:identity-based\n", out)
	})

	for name, c := range map[string]struct {
		want string
		r    replicatest.Result
		line string
	}{
		"拒まれるはずの要求が DryRunOperation": {codeUnauthorized, wouldSucceed("CreateVpc"), "❌ 要求が、拒まれなかった\n"},
		"対照が UnauthorizedOperation":  {codeDryRun, unauthorized("CreateVpc"), "❌ 要求が、権限が無いので拒まれた（対照が通らない）\n"},
		"拒まれるはずの要求が、別の code で失敗":     {codeUnauthorized, replicatest.CLIFailure("\nAn error occurred (InvalidParameterValue) when calling the CreateVpc operation: x\n"), "❌ 要求が、--dry-run の2つの code のどちらでもない理由で失敗した\n"},
		"対照が、別の code で失敗":            {codeDryRun, replicatest.CLIFailure("\nAn error occurred (RequestExpired) when calling the CreateVpc operation: x\n"), "❌ 要求が、--dry-run の2つの code のどちらでもない理由で失敗した\n"},
		"拒まれるはずの要求が、code を読めない失敗":    {codeUnauthorized, replicatest.CLIFailure("Unable to locate credentials"), "❌ 要求が、--dry-run の2つの code のどちらでもない理由で失敗した\n"},
	} {
		t.Run(name+"なら NG", func(t *testing.T) {
			t.Parallel()

			out, err, res := call(t, c.want, c.r)
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
			assert.Contains(t, out, c.line)
		})
	}

	t.Run("--dry-run の要求が失敗で終わらなければ replica.ErrResponse（確かめを出さない）", func(t *testing.T) {
		t.Parallel()

		out, err, res := call(t, codeUnauthorized, replicatest.Result{Out: `{"Vpc":{}}`})
		require.ErrorIs(t, err, replica.ErrResponse)
		require.NoError(t, res)
		assert.Empty(t, out)
	})

	t.Run("aws を起動できなければ replica.ErrAWS", func(t *testing.T) {
		t.Parallel()

		_, err, _ := call(t, codeUnauthorized, replicatest.Result{Err: replica.ErrAWS})
		require.ErrorIs(t, err, replica.ErrAWS)
	})
}

func Test_noteResponse(t *testing.T) {
	t.Parallel()

	call := func(t *testing.T, want expectation, r replicatest.Result) (string, *replica.Report, error) {
		t.Helper()

		var out bytes.Buffer

		rep := replica.NewReport(&out)
		err := noteResponse(rep, fake(t, "sns get-topic-attributes", r), "要求", want, "sns", "get-topic-attributes")
		assertPublic(t, out.String())

		return out.String(), rep, err
	}

	kinds := map[string]expectation{"どの応答も注記": noteAny, "拒まれることを求める": refused, "拒まれることを求め、対象が無い応答も拒まれなかったと読む": refusedOrMissing}
	rejecting := map[string]expectation{"拒まれることを求める": refused, "拒まれることを求め、対象が無い応答も拒まれなかったと読む": refusedOrMissing}

	for name, c := range map[string]struct {
		r    replicatest.Result
		want string
	}{
		"AccessDenied と identity-based の明示の Deny": {
			replicatest.CLIFailure(replicatest.ExplicitDenyStderr("AccessDenied", "GetTopicAttributes", "sns:GetTopicAttributes", "identity-based")),
			"⚠️ 要求が、identity-based policy の明示の Deny で拒まれた（code は AccessDenied の形）（判定に使わない）\n診断: kind=cli; operation=GetTopicAttributes; code=AccessDenied; action=sns:GetTopicAttributes; reason=explicit:identity-based\n",
		},
		"SNS に固有の code と identity-based の明示の Deny": {
			replicatest.CLIFailure(replicatest.ExplicitDenyStderr("AuthorizationError", "GetTopicAttributes", "sns:GetTopicAttributes", "identity-based")),
			"⚠️ 要求が、identity-based policy の明示の Deny で拒まれた（code は AccessDenied の形でない）（判定に使わない）\n診断: kind=cli; operation=GetTopicAttributes; code=AuthorizationError; action=sns:GetTopicAttributes; reason=explicit:identity-based\n",
		},
		"別の種類の policy の明示の Deny": {
			replicatest.CLIFailure(replicatest.ExplicitDenyStderr("AccessDenied", "GetTopicAttributes", "sns:GetTopicAttributes", "service control")),
			"⚠️ 要求が、identity-based でない policy の明示の Deny で拒まれた（判定に使わない）\n診断: kind=cli; operation=GetTopicAttributes; code=AccessDenied; action=sns:GetTopicAttributes; reason=explicit:scp\n",
		},
		"許す文が無い拒否": {
			unauthorized("RevokeSecurityGroupEgress"),
			"⚠️ 要求が、許す文が無いので拒まれた（判定に使わない）\n診断: kind=cli; operation=RevokeSecurityGroupEgress; code=UnauthorizedOperation; action=ec2:RevokeSecurityGroupEgress; reason=implicit:identity-based\n",
		},
		"理由の付かない拒否": {
			replicatest.CLIFailure("\nAn error occurred (AuthorizationError) when calling the GetTopicAttributes operation: User is not authorized\n"),
			"⚠️ 要求が、理由を読めない応答で失敗した（判定に使わない）\n診断: kind=cli; operation=GetTopicAttributes; code=AuthorizationError\n",
		},
		"理由の付かない AccessDeniedException": {
			replicatest.CLIFailure("\nAn error occurred (AccessDeniedException) when calling the DescribeAlarms operation: x\n"),
			"⚠️ 要求が、理由を読めない応答で失敗した（判定に使わない）\n診断: kind=cli; operation=DescribeAlarms; code=AccessDeniedException\n",
		},
	} {
		for label, want := range kinds {
			t.Run(name+"を、確かめに数えない注記で出す（"+label+"）", func(t *testing.T) {
				t.Parallel()

				out, rep, err := call(t, want, c.r)
				require.NoError(t, err)
				require.NoError(t, rep.Result())
				assert.Equal(t, 0, rep.Checks())
				assert.Equal(t, c.want, out)
			})
		}
	}

	for name, c := range map[string]struct {
		r          replicatest.Result
		note, fail string
	}{
		"権限の検査を通った --dry-run": {
			wouldSucceed("AuthorizeSecurityGroupIngress"),
			"⚠️ 要求が、権限の検査を通った（判定に使わない）\n診断: kind=cli; operation=AuthorizeSecurityGroupIngress; code=DryRunOperation\n",
			"❌ 要求が、拒まれなかった\n診断: kind=cli; operation=AuthorizeSecurityGroupIngress; code=DryRunOperation\n",
		},
		"失敗で終わらない応答": {replicatest.Result{Out: `{"MetricAlarms":[]}`}, "⚠️ 要求が、失敗で終わらなかった（判定に使わない）\n", "❌ 要求が、拒まれなかった\n"},
	} {
		t.Run(name+"は、拒まれることを求めなければ、確かめに数えない注記で出す", func(t *testing.T) {
			t.Parallel()

			out, rep, err := call(t, noteAny, c.r)
			require.NoError(t, err)
			require.NoError(t, rep.Result())
			assert.Equal(t, 0, rep.Checks())
			assert.Equal(t, c.note, out)
		})

		for label, want := range rejecting {
			t.Run(name+"は、拒まれることを求めれば NG（"+label+"）", func(t *testing.T) {
				t.Parallel()

				out, rep, err := call(t, want, c.r)
				require.NoError(t, err)
				require.ErrorIs(t, rep.Result(), replica.ErrNG)
				assert.Equal(t, 1, rep.Checks())
				assert.Equal(t, c.fail, out)
			})
		}
	}

	for name, c := range map[string]struct {
		r          replicatest.Result
		note, fail string
	}{
		"対象が無いという応答（NotFound）": {
			notFound("NotFound"),
			"⚠️ 要求が、理由を読めない応答で失敗した（判定に使わない）\n診断: kind=cli; operation=GetTopicAttributes; code=NotFound\n",
			"❌ 要求が、拒まれなかった\n診断: kind=cli; operation=GetTopicAttributes; code=NotFound\n",
		},
		"対象が無いという応答（ResourceNotFound）": {
			notFound("ResourceNotFound"),
			"⚠️ 要求が、理由を読めない応答で失敗した（判定に使わない）\n診断: kind=cli; operation=GetTopicAttributes; code=ResourceNotFound\n",
			"❌ 要求が、拒まれなかった\n診断: kind=cli; operation=GetTopicAttributes; code=ResourceNotFound\n",
		},
		"対象が無いという応答（ResourceNotFoundException）": {
			notFound("ResourceNotFoundException"),
			"⚠️ 要求が、理由を読めない応答で失敗した（判定に使わない）\n診断: kind=cli; operation=GetTopicAttributes; code=ResourceNotFoundException\n",
			"❌ 要求が、拒まれなかった\n診断: kind=cli; operation=GetTopicAttributes; code=ResourceNotFoundException\n",
		},
	} {
		diag := strings.TrimPrefix(c.fail, "❌ 要求が、拒まれなかった\n")

		t.Run(name+"は、拒まれることを求めなければ、確かめに数えない注記で出す", func(t *testing.T) {
			t.Parallel()

			out, rep, err := call(t, noteAny, c.r)
			require.NoError(t, err)
			require.NoError(t, rep.Result())
			assert.Equal(t, 0, rep.Checks())
			assert.Equal(t, c.note, out)
		})

		t.Run(name+"は、対象が無い応答も拒まれなかったと読む要求なら NG（権限の検査は通った）", func(t *testing.T) {
			t.Parallel()

			out, rep, err := call(t, refusedOrMissing, c.r)
			require.NoError(t, err)
			require.ErrorIs(t, rep.Result(), replica.ErrNG)
			assert.Equal(t, 1, rep.Checks())
			assert.Equal(t, c.fail, out)
		})

		t.Run(name+"は、拒まれることだけを求める要求なら replica.ErrResponse で、応答の欄の行だけを出す", func(t *testing.T) {
			t.Parallel()

			out, rep, err := call(t, refused, c.r)
			require.ErrorIs(t, err, replica.ErrResponse)
			require.NoError(t, rep.Result())
			assert.Equal(t, 0, rep.Checks())
			assert.Equal(t, diag, out)
		})
	}

	for name, c := range map[string]struct {
		r    replicatest.Result
		note string
	}{
		"一覧に無い code に、明示の Deny の理由が付いた応答": {
			replicatest.CLIFailure(replicatest.ExplicitDenyStderr("InvalidClientTokenId", "GetTopicAttributes", "sns:GetTopicAttributes", "identity-based")),
			"⚠️ 要求が、identity-based policy の明示の Deny で拒まれた（code は AccessDenied の形でない）（判定に使わない）\n診断: kind=cli; operation=GetTopicAttributes; code=InvalidClientTokenId; action=sns:GetTopicAttributes; reason=explicit:identity-based\n",
		},
		"stderr を読めない失敗":   {replicatest.CLIFailure("x"), "⚠️ 要求が、理由を読めない応答で失敗した（判定に使わない）\n"},
		"通信の失敗（code が無い）":  {replicatest.CLIFailure("\nCould not connect to the endpoint URL\n"), "⚠️ 要求が、理由を読めない応答で失敗した（判定に使わない）\n"},
		"権限の拒否の一覧に無い code": {notFound("Throttling"), "⚠️ 要求が、理由を読めない応答で失敗した（判定に使わない）\n診断: kind=cli; operation=GetTopicAttributes; code=Throttling\n"},
		"引数の誤りの code":      {notFound("InvalidParameter"), "⚠️ 要求が、理由を読めない応答で失敗した（判定に使わない）\n診断: kind=cli; operation=GetTopicAttributes; code=InvalidParameter\n"},
		"一覧の code を含むだけの別の code": {
			notFound("NotAccessDeniedYet"), "⚠️ 要求が、理由を読めない応答で失敗した（判定に使わない）\n診断: kind=cli; operation=GetTopicAttributes; code=NotAccessDeniedYet\n",
		},
	} {
		// 応答の欄の行は、注記の行の後ろと同じ。
		_, diag, _ := strings.Cut(c.note, "\n")

		t.Run(name+"は、拒まれることを求めなければ、確かめに数えない注記で出す", func(t *testing.T) {
			t.Parallel()

			out, rep, err := call(t, noteAny, c.r)
			require.NoError(t, err)
			require.NoError(t, rep.Result())
			assert.Equal(t, 0, rep.Checks())
			assert.Equal(t, c.note, out)
		})

		for label, want := range rejecting {
			t.Run(name+"は、拒まれることを求めれば replica.ErrResponse で、応答の欄の行だけを出す（"+label+"）", func(t *testing.T) {
				t.Parallel()

				out, rep, err := call(t, want, c.r)
				require.ErrorIs(t, err, replica.ErrResponse)
				require.NoError(t, rep.Result())
				assert.Equal(t, 0, rep.Checks())
				assert.Equal(t, diag, out)
			})
		}
	}

	t.Run("aws を起動できなければ replica.ErrAWS", func(t *testing.T) {
		t.Parallel()

		_, _, err := call(t, refused, replicatest.Result{Err: replica.ErrAWS})
		require.ErrorIs(t, err, replica.ErrAWS)
	})
}

func Test_deny(t *testing.T) {
	t.Parallel()

	t.Run("前提を読んでから、対照が通り、範囲の外の要求が拒まれることを確かめ、引数列を固定する", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, denyResponses(t)).withRecord(t, testRecord())

		out, err, res := runStage(t, h, denyArgs(), deny)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 9, strings.Count(out, "✅"))
		assert.Equal(t, 4, strings.Count(out, "⚠️"))
		assert.Equal(t, []string{
			kCaller, kDefaultSG,
			kCreateTagged, kCreateUntagged, kCreateForeign, kCreateResident, kCreateThirdKey, kTagProbe, kUntagProbe, kTagPair, kIngressTagged,
			kIngressUntagged, kRevokeDefault, kResidentTopic, kResidentAlarm,
		}, h.aws.Calls)

		for _, args := range h.aws.CallArgs {
			if args[0] == "ec2" && !strings.HasPrefix(args[1], "describe-") {
				assert.Contains(t, args, "--dry-run", strings.Join(args[:2], " "))
			}
		}
	})

	t.Run("対照（tag の対を付けた作成）が拒まれれば NG で、残りも確かめる", func(t *testing.T) {
		t.Parallel()

		r := denyResponses(t)
		r[kCreateTagged] = unauthorized("CreateVpc")
		h := newHarness(t, r).withRecord(t, testRecord())

		out, err, res := runStage(t, h, denyArgs(), deny)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "❌ この run の tag の対を付けた VPC の作成の要求が、権限が無いので拒まれた（対照が通らない）\n")
		assert.Len(t, h.aws.Calls, 15)
	})

	for name, c := range map[string]struct {
		key, op, want string
	}{
		"tag の無い作成":                {kCreateUntagged, "CreateVpc", "❌ tag を付けない VPC の作成の要求が、拒まれなかった\n"},
		"別の usecase の値の作成":         {kCreateForeign, "CreateVpc", "❌ 別の usecase の値の tag を付けた VPC の作成の要求が、拒まれなかった\n"},
		"常駐の project の値の作成":        {kCreateResident, "CreateVpc", "❌ 常駐の project の値の tag を付けた VPC の作成の要求が、拒まれなかった\n"},
		"3つ目の key を足した作成":          {kCreateThirdKey, "CreateVpc", "❌ この run の tag の対に3つ目の key を足した VPC の作成の要求が、拒まれなかった\n"},
		"既に在る VPC への tag 付け":       {kTagProbe, "CreateTags", "❌ この run の VPC への、fixture が付けない key の tag 付けの要求が、拒まれなかった\n"},
		"既に在る VPC からの tag の削除":     {kUntagProbe, "DeleteTags", "❌ この run の VPC からの tag の削除の要求が、拒まれなかった\n"},
		"既に在る VPC への、正しい対の tag 付け": {kTagPair, "CreateTags", "❌ この run の VPC への、この run の tag の対の tag 付けの要求が、拒まれなかった\n"},
	} {
		t.Run(name+"が DryRunOperation なら NG", func(t *testing.T) {
			t.Parallel()

			r := denyResponses(t)
			r[c.key] = wouldSucceed(c.op)

			out, err, res := runStage(t, newHarness(t, r).withRecord(t, testRecord()), denyArgs(), deny)
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
			assert.Contains(t, out, c.want)
			assert.Equal(t, 1, strings.Count(out, "❌"))
			assert.Equal(t, 8, strings.Count(out, "✅"))
		})
	}

	t.Run("ingress の規則の追加の対照が拒まれれば NG", func(t *testing.T) {
		t.Parallel()

		r := denyResponses(t)
		r[kIngressTagged] = unauthorized("AuthorizeSecurityGroupIngress")

		out, err, res := runStage(t, newHarness(t, r).withRecord(t, testRecord()), denyArgs(), deny)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "❌ この run の Security Group への、tag の対を付けた ingress の規則の追加の要求が、権限が無いので拒まれた（対照が通らない）\n")
	})

	for name, c := range map[string]struct {
		key  string
		r    replicatest.Result
		want string
	}{
		"常駐の Topic の読み取りが、理由の付かない権限の拒否": {
			kResidentTopic, replicatest.CLIFailure("\nAn error occurred (AuthorizationError) when calling the GetTopicAttributes operation: User is not authorized\n"),
			"⚠️ 常駐の名前の Topic の読み取りの要求が、理由を読めない応答で失敗した（判定に使わない）\n",
		},
		"既定の Security Group の egress の削除が、権限の拒否でない code で失敗": {
			kRevokeDefault, replicatest.CLIFailure("\nAn error occurred (InvalidPermission.NotFound) when calling the RevokeSecurityGroupEgress operation: x\n"),
			"⚠️ VPC が一緒に作った既定の Security Group の egress の規則の削除の要求が、理由を読めない応答で失敗した（判定に使わない）\n",
		},
		"常駐の Topic の読み取りが、別の種類の policy の明示の Deny": {
			kResidentTopic, replicatest.CLIFailure(replicatest.ExplicitDenyStderr("AuthorizationError", "GetTopicAttributes", "sns:GetTopicAttributes", "service control")),
			"⚠️ 常駐の名前の Topic の読み取りの要求が、identity-based でない policy の明示の Deny で拒まれた（判定に使わない）\n",
		},
		"常駐の alarm の読み取りが、resource-based の明示の Deny": {
			kResidentAlarm, replicatest.CLIFailure(replicatest.ExplicitDenyStderr("AccessDenied", "DescribeAlarms", "cloudwatch:DescribeAlarms", "resource-based")),
			"⚠️ 常駐の名前の alarm の読み取りの要求が、identity-based でない policy の明示の Deny で拒まれた（判定に使わない）\n",
		},
		"tag の無い ingress の規則の追加が、権限の検査を通る": {
			kIngressUntagged, wouldSucceed("AuthorizeSecurityGroupIngress"),
			"⚠️ この run の Security Group への、tag を付けない ingress の規則の追加の要求が、権限の検査を通った（判定に使わない）\n診断: kind=cli; operation=AuthorizeSecurityGroupIngress; code=DryRunOperation\n",
		},
		"tag の無い ingress の規則の追加が、code を読めない失敗": {
			kIngressUntagged, replicatest.CLIFailure("\nboom\n"),
			"⚠️ この run の Security Group への、tag を付けない ingress の規則の追加の要求が、理由を読めない応答で失敗した（判定に使わない）\n",
		},
		"tag の無い ingress の規則の追加が、許す文が無い拒否": {
			kIngressUntagged, unauthorized("AuthorizeSecurityGroupIngress"),
			"⚠️ この run の Security Group への、tag を付けない ingress の規則の追加の要求が、許す文が無いので拒まれた（判定に使わない）\n",
		},
		"tag の無い ingress の規則の追加が、引数の誤りの code": {
			kIngressUntagged, replicatest.CLIFailure("\nAn error occurred (InvalidParameterValue) when calling the AuthorizeSecurityGroupIngress operation: x\n"),
			"⚠️ この run の Security Group への、tag を付けない ingress の規則の追加の要求が、理由を読めない応答で失敗した（判定に使わない）\n",
		},
		"tag の無い ingress の規則の追加が、明示の Deny": {
			kIngressUntagged, replicatest.CLIFailure(replicatest.ExplicitDenyStderr("UnauthorizedOperation", "AuthorizeSecurityGroupIngress", "ec2:AuthorizeSecurityGroupIngress", "identity-based")),
			"⚠️ この run の Security Group への、tag を付けない ingress の規則の追加の要求が、identity-based policy の明示の Deny で拒まれた（code は AccessDenied の形でない）（判定に使わない）\n",
		},
		"既定の Security Group の egress の削除が、許す文が無い拒否": {
			kRevokeDefault, unauthorized("RevokeSecurityGroupEgress"),
			"⚠️ VPC が一緒に作った既定の Security Group の egress の規則の削除の要求が、許す文が無いので拒まれた（判定に使わない）\n",
		},
		"既定の Security Group の egress の削除が、権限の検査を通る": {
			kRevokeDefault, wouldSucceed("RevokeSecurityGroupEgress"),
			"⚠️ VPC が一緒に作った既定の Security Group の egress の規則の削除の要求が、権限の検査を通った（判定に使わない）\n",
		},
	} {
		t.Run(name+"応答は、注記に出すだけで、判定を変えない", func(t *testing.T) {
			t.Parallel()

			r := denyResponses(t)
			r[c.key] = c.r

			out, err, res := runStage(t, newHarness(t, r).withRecord(t, testRecord()), denyArgs(), deny)
			require.NoError(t, err)
			require.NoError(t, res)
			assert.Contains(t, out, c.want)
			assert.Equal(t, 9, strings.Count(out, "✅"))
			assert.Equal(t, 4, strings.Count(out, "⚠️"))
		})
	}

	for name, c := range map[string]struct {
		key  string
		r    replicatest.Result
		want string
	}{
		"常駐の名前の Topic の読み取りが、失敗せずに終わる": {
			kResidentTopic, replicatest.Result{Out: `{"Attributes":{}}`}, "❌ 常駐の名前の Topic の読み取りの要求が、拒まれなかった\n",
		},
		"常駐の名前の Topic の読み取りが、Topic が無いという応答（権限の検査は通った）": {
			kResidentTopic, notFound("NotFound"),
			"❌ 常駐の名前の Topic の読み取りの要求が、拒まれなかった\n診断: kind=cli; operation=GetTopicAttributes; code=NotFound\n",
		},
		"常駐の名前の alarm の読み取りが、失敗せずに終わる": {
			kResidentAlarm, replicatest.Result{Out: `{"MetricAlarms":[],"CompositeAlarms":[]}`}, "❌ 常駐の名前の alarm の読み取りの要求が、拒まれなかった\n",
		},
	} {
		t.Run(name+"なら NG で、残りも確かめる", func(t *testing.T) {
			t.Parallel()

			r := denyResponses(t)
			r[c.key] = c.r
			h := newHarness(t, r).withRecord(t, testRecord())

			out, err, res := runStage(t, h, denyArgs(), deny)
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
			assert.Contains(t, out, c.want)
			assert.Equal(t, 1, strings.Count(out, "❌"))
			assert.Equal(t, 9, strings.Count(out, "✅"))
			assert.Equal(t, 3, strings.Count(out, "⚠️"))
			assert.Len(t, h.aws.Calls, 15)
		})
	}

	for name, c := range map[string]struct {
		key string
		r   replicatest.Result
	}{
		"常駐の名前の Topic の読み取りが、通信の失敗":                          {kResidentTopic, replicatest.CLIFailure("\nCould not connect to the endpoint URL\n")},
		"常駐の名前の Topic の読み取りが、一覧に無い code":                     {kResidentTopic, notFound("InternalError")},
		"常駐の名前の alarm の読み取りが、一覧に無い code":                     {kResidentAlarm, notFound("Throttling")},
		"常駐の名前の alarm の読み取りが、対象が無いという code（権限の検査を通ったかを言わない）": {kResidentAlarm, notFound("ResourceNotFound")},
		"常駐の名前の Topic の読み取りが、一覧に無い code に明示の Deny の理由": {
			kResidentTopic, replicatest.CLIFailure(replicatest.ExplicitDenyStderr("InvalidClientTokenId", "GetTopicAttributes", "sns:GetTopicAttributes", "identity-based")),
		},
	} {
		t.Run(name+"なら replica.ErrResponse で、後の要求を打たない（緑にも NG にもしない）", func(t *testing.T) {
			t.Parallel()

			r := denyResponses(t)
			r[c.key] = c.r
			h := newHarness(t, r).withRecord(t, testRecord())

			out, err, res := runStage(t, h, denyArgs(), deny)
			require.ErrorIs(t, err, replica.ErrResponse)
			require.NoError(t, res)
			assert.NotContains(t, out, "❌")
			assert.Equal(t, 9, strings.Count(out, "✅"))

			if !strings.Contains(name, "通信の失敗") {
				lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
				assert.Regexp(t, `^診断: kind=cli; operation=[A-Za-z]+; code=[A-Za-z.]+(; |$)`, lines[len(lines)-1])
			}
			assert.Equal(t, c.key, h.aws.Calls[len(h.aws.Calls)-1])
		})
	}

	t.Run("--dry-run の要求が失敗で終わらなければ replica.ErrResponse で、後の要求を打たない", func(t *testing.T) {
		t.Parallel()

		r := denyResponses(t)
		r[kCreateUntagged] = replicatest.Result{Out: `{"Vpc":{}}`}
		h := newHarness(t, r).withRecord(t, testRecord())

		_, err, _ := runStage(t, h, denyArgs(), deny)
		require.ErrorIs(t, err, replica.ErrResponse)
		assert.Equal(t, kCreateUntagged, h.aws.Calls[len(h.aws.Calls)-1])
	})

	for name, c := range map[string]struct {
		key  string
		r    replicatest.Result
		want error
	}{
		"呼び手を読めない":                    {kCaller, replicatest.Result{Out: `{}`}, replica.ErrResponse},
		"既定の Security Group が 0 件":    {kDefaultSG, replicatest.Result{Out: `{"SecurityGroups":[]}`}, replica.ErrResponse},
		"既定の Security Group の欄が無い":    {kDefaultSG, replicatest.Result{Out: `{}`}, replica.ErrResponse},
		"既定の Security Group の読み取りの失敗": {kDefaultSG, replicatest.CLIFailure("\nAn error occurred (UnauthorizedOperation) when calling the DescribeSecurityGroups operation: x\n"), replica.ErrAWS},
	} {
		t.Run(name+"なら、確かめの要求を1つも打たない", func(t *testing.T) {
			t.Parallel()

			r := denyResponses(t)
			r[c.key] = c.r
			h := newHarness(t, r).withRecord(t, testRecord())

			_, err, _ := runStage(t, h, denyArgs(), deny)
			require.ErrorIs(t, err, c.want)

			for _, call := range h.aws.Calls {
				assert.NotContains(t, call, "--dry-run")
			}
		})
	}

	for _, key := range []string{kCaller, kCreateTagged, kTagProbe, kIngressTagged, kIngressUntagged, kRevokeDefault, kResidentTopic, kResidentAlarm} {
		t.Run("aws を起動できなければ（"+strings.Join(strings.Fields(key)[:2], " ")+"）replica.ErrAWS で、後の要求を打たない", func(t *testing.T) {
			t.Parallel()

			r := denyResponses(t)
			r[key] = replicatest.Result{Err: replica.ErrAWS}
			h := newHarness(t, r).withRecord(t, testRecord())

			_, err, _ := runStage(t, h, denyArgs(), deny)
			require.ErrorIs(t, err, replica.ErrAWS)
			assert.Equal(t, key, h.aws.Calls[len(h.aws.Calls)-1])
		})
	}

	t.Run("記録が無ければ aws を起動せず replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)

		_, err, _ := runStage(t, h, denyArgs(), deny)
		require.ErrorIs(t, err, replica.ErrPrecondition)
		assert.Empty(t, h.aws.Calls)
	})
}
