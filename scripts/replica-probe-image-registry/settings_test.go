package main

import (
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

const describeCall = "ecr describe-repositories --repository-names " + apiRepo + " " + workerRepo + tail

func lifecycleCall(repo string) string {
	return "ecr get-lifecycle-policy --repository-name " + repo + tail
}

func policyCall(repo string) string {
	return "ecr get-repository-policy --repository-name " + repo + tail
}

func repoJSON(name string) string {
	return `{"repositoryName":"` + name + `","imageTagMutability":"IMMUTABLE",` +
		`"encryptionConfiguration":{"encryptionType":"KMS","kmsKey":"` + keyARN + `"},"imageScanningConfiguration":{"scanOnPush":true}}`
}

func lifecycleText(count int) string {
	return `{"rules":[{"rulePriority":1,"description":"keep the newest tagged images","selection":{"tagStatus":"tagged","tagPatternList":["*"],` +
		`"countType":"imageCountMoreThan","countNumber":` + strconv.Itoa(count) + `},"action":{"type":"expire"}}]}`
}

// 単一の Action は、AWS が返す形に合わせて文字列にする。
func policyText(role string) string {
	return `{"Version":"2012-10-17","Statement":[` +
		`{"Sid":"DenyImageDeletion","Effect":"Deny","Principal":{"AWS":"arn:aws:iam::` + account + `:root"},"Action":"ecr:BatchDeleteImage","Resource":"*"},` +
		`{"Sid":"DenyWriteExceptPublisher","Effect":"Deny","Principal":{"AWS":"arn:aws:iam::` + account + `:root"},` +
		`"Action":["ecr:UploadLayerPart","ecr:PutImage","ecr:InitiateLayerUpload","ecr:CompleteLayerUpload"],"Resource":"*",` +
		`"Condition":{"ArnNotEquals":{"aws:PrincipalArn":"arn:aws:iam::` + account + `:role/` + role + `"}}}]}`
}

func quoted(text string) string {
	return strconv.Quote(text)
}

func settingsHarness(t *testing.T, edit map[string]replicatest.Result) *harness {
	t.Helper()

	responses := map[string]replicatest.Result{
		describeCall:              {Out: `{"repositories":[` + repoJSON(workerRepo) + `,` + repoJSON(apiRepo) + `]}`},
		lifecycleCall(apiRepo):    {Out: `{"lifecyclePolicyText":` + quoted(lifecycleText(2)) + `}`},
		lifecycleCall(workerRepo): {Out: `{"lifecyclePolicyText":` + quoted(lifecycleText(2)) + `}`},
		policyCall(apiRepo):       {Out: `{"policyText":` + quoted(policyText(apiRole)) + `}`},
		policyCall(workerRepo):    {Out: `{"policyText":` + quoted(policyText(workerRole)) + `}`},
	}

	for k, v := range edit {
		responses[k] = v
	}

	return newHarness(t, responses).withRecord(t, testRecord())
}

func Test_settings(t *testing.T) {
	t.Parallel()

	t.Run("usecase の決めた設定なら、repository の集合と、repository ごとの lifecycle と policy を OK にする", func(t *testing.T) {
		t.Parallel()

		h := settingsHarness(t, nil)

		out, err, res := runStage(t, h, stageArgs("settings"), settings)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 5, strings.Count(out, "✅"))
		assert.Equal(t, []string{
			describeCall, lifecycleCall(apiRepo), policyCall(apiRepo), lifecycleCall(workerRepo), policyCall(workerRepo),
		}, h.aws.Calls)
	})

	for name, c := range map[string]struct{ call, want string }{
		"lifecycle policy":  {lifecycleCall(workerRepo), "❌ この run の repository の lifecycle policyが無い"},
		"repository policy": {policyCall(workerRepo), "❌ この run の repository の repository policyが無い"},
	} {
		t.Run(name+"の読み取りが repository の無いことで失敗すれば、その読み取りの NG にする", func(t *testing.T) {
			t.Parallel()

			h := settingsHarness(t, map[string]replicatest.Result{c.call: cliError("RepositoryNotFoundException", "Get")})

			out, err, res := runStage(t, h, stageArgs("settings"), settings)
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
			assert.Contains(t, out, c.want)
			assert.Equal(t, 1, strings.Count(out, "❌"))
		})
	}

	t.Run("記録が無ければ、aws を起動せずに前提の欠けにする", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)

		_, err, _ := runStage(t, h, stageArgs("settings"), settings)
		require.ErrorIs(t, err, replica.ErrPrecondition)
		assert.Empty(t, h.aws.Calls)
	})

	t.Run("repository の応答を読めなければ、後の要求を打たずに判定できない", func(t *testing.T) {
		t.Parallel()

		h := settingsHarness(t, map[string]replicatest.Result{describeCall: {Out: "{}"}})

		_, err, _ := runStage(t, h, stageArgs("settings"), settings)
		require.ErrorIs(t, err, replica.ErrResponse)
		assert.Equal(t, []string{describeCall}, h.aws.Calls)
	})

	t.Run("lifecycle の文書を読めなければ、判定できない", func(t *testing.T) {
		t.Parallel()

		h := settingsHarness(t, map[string]replicatest.Result{lifecycleCall(apiRepo): {Out: `{"lifecyclePolicyText":"x"}`}})

		_, err, _ := runStage(t, h, stageArgs("settings"), settings)
		require.ErrorIs(t, err, replica.ErrResponse)
	})

	t.Run("policy の文書を読めなければ、判定できない", func(t *testing.T) {
		t.Parallel()

		h := settingsHarness(t, map[string]replicatest.Result{policyCall(workerRepo): {Out: `{}`}})

		_, err, _ := runStage(t, h, stageArgs("settings"), settings)
		require.ErrorIs(t, err, replica.ErrResponse)
	})
}

func Test_checkRepositories(t *testing.T) {
	t.Parallel()

	r, err := readReplica(testRecord())
	require.NoError(t, err)

	run := func(t *testing.T, out string) (string, error, error) {
		t.Helper()

		h := newHarness(t, map[string]replicatest.Result{describeCall: {Out: out}})
		s, buf := newStage(t, h, stageArgs("settings"))
		err := checkRepositories(s, r)
		assertPublic(t, buf.String())

		return buf.String(), err, s.Report.Result()
	}

	t.Run("2つの repository が決めた設定なら OK", func(t *testing.T) {
		t.Parallel()

		out, err, res := run(t, `{"repositories":[`+repoJSON(apiRepo)+`,`+repoJSON(workerRepo)+`]}`)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Contains(t, out, "✅ この run の repository は、どれも tag が不変で、記録の鍵で暗号化し、push の時にスキャンする")
	})

	weak := func(from, to string) string {
		return `{"repositories":[` + repoJSON(apiRepo) + `,` + strings.Replace(repoJSON(workerRepo), from, to, 1) + `]}`
	}

	for name, c := range map[string]struct{ body, want string }{
		"tag が可変":               {weak(`"IMMUTABLE"`, `"MUTABLE"`), "どれかを欠くものが在る"},
		"AES256 の暗号化":           {weak(`"encryptionType":"KMS"`, `"encryptionType":"AES256"`), "どれかを欠くものが在る"},
		"記録と違う鍵":                {weak(keyID, "22222222-2222-4222-8222-222222222222"), "どれかを欠くものが在る"},
		"鍵の欄が無い":                {weak(`,"kmsKey":"`+keyARN+`"`, ""), "どれかを欠くものが在る"},
		"push の時にスキャンしない":       {weak(`"scanOnPush":true`, `"scanOnPush":false`), "どれかを欠くものが在る"},
		"1つしか返らない":              {`{"repositories":[` + repoJSON(apiRepo) + `]}`, "ちょうど同じでない"},
		"同じ repository が2回返る":   {`{"repositories":[` + repoJSON(apiRepo) + `,` + repoJSON(apiRepo) + `]}`, "ちょうど同じでない"},
		"記録に無い repository が混ざる": {`{"repositories":[` + repoJSON(apiRepo) + `,` + repoJSON(workerRepo) + `,` + repoJSON(thisRun+"-sandbox/x") + `]}`, "ちょうど同じでない"},
	} {
		t.Run(name+"なら NG", func(t *testing.T) {
			t.Parallel()

			out, err, res := run(t, c.body)
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
			assert.Contains(t, out, c.want)
		})
	}

	for name, body := range map[string]string{
		"JSON でない":            "x",
		"repositories の欄が無い":  `{}`,
		"名前の欄が無い":             `{"repositories":[` + strings.Replace(repoJSON(apiRepo), `"repositoryName":"`+apiRepo+`",`, "", 1) + `,` + repoJSON(workerRepo) + `]}`,
		"暗号化の種類の欄が無い":         `{"repositories":[` + strings.Replace(repoJSON(apiRepo), `"encryptionType":"KMS",`, "", 1) + `,` + repoJSON(workerRepo) + `]}`,
		"スキャンの真偽の欄が無い":        `{"repositories":[` + strings.Replace(repoJSON(apiRepo), `"scanOnPush":true`, "", 1) + `,` + repoJSON(workerRepo) + `]}`,
		"repositories が null": `{"repositories":null}`,
		"暗号化の欄が無い":            `{"repositories":[` + strings.Replace(repoJSON(apiRepo), `"encryptionConfiguration":{"encryptionType":"KMS","kmsKey":"`+keyARN+`"},`, "", 1) + `]}`,
		"スキャンの欄が無い":           `{"repositories":[` + strings.Replace(repoJSON(apiRepo), `,"imageScanningConfiguration":{"scanOnPush":true}`, "", 1) + `]}`,
		"tag の不変の欄が無い":        `{"repositories":[` + strings.Replace(repoJSON(apiRepo), `"imageTagMutability":"IMMUTABLE",`, "", 1) + `]}`,
	} {
		t.Run(name+"なら、判定できない", func(t *testing.T) {
			t.Parallel()

			_, err, _ := run(t, body)
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	t.Run("要求が拒まれれば、拒否の欄を出して判定できない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{describeCall: implicitDeny("AccessDeniedException", "DescribeRepositories", "ecr:DescribeRepositories")})
		s, buf := newStage(t, h, stageArgs("settings"))

		require.ErrorIs(t, checkRepositories(s, r), replica.ErrResponse)
		assert.Contains(t, buf.String(), "action=ecr:DescribeRepositories")
	})
}

func Test_checkLifecycle(t *testing.T) {
	t.Parallel()

	r, err := readReplica(testRecord())
	require.NoError(t, err)

	run := func(t *testing.T, res replicatest.Result) (string, error, error) {
		t.Helper()

		h := newHarness(t, map[string]replicatest.Result{lifecycleCall(apiRepo): res})
		s, buf := newStage(t, h, stageArgs("settings"))
		err := checkLifecycle(s, r, r.repositories[0])

		return buf.String(), err, s.Report.Result()
	}

	t.Run("タグ付きのイメージを2件より多ければ消す1規則なら OK（説明の文は見ない）", func(t *testing.T) {
		t.Parallel()

		_, err, res := run(t, replicatest.Result{Out: `{"lifecyclePolicyText":` + quoted(strings.Replace(lifecycleText(2), "keep the newest tagged images", "x", 1)) + `}`})
		require.NoError(t, err)
		require.NoError(t, res)
	})

	for name, text := range map[string]string{
		"残す件数が違う":      lifecycleText(3),
		"untagged の規則": strings.Replace(lifecycleText(2), `"tagStatus":"tagged","tagPatternList":["*"]`, `"tagStatus":"untagged"`, 1),
		"一部の tag だけ":   strings.Replace(lifecycleText(2), `["*"]`, `["release-*"]`, 1),
		"規則が2つ":        strings.Replace(lifecycleText(2), `}]}`, `},{"rulePriority":2,"selection":{"tagStatus":"any","countType":"imageCountMoreThan","countNumber":1},"action":{"type":"expire"}}]}`, 1),
		"規則が無い":        `{"rules":[]}`,
		"日数で消す":        strings.Replace(lifecycleText(2), "imageCountMoreThan", "sinceImagePushed", 1),
	} {
		t.Run(name+"なら NG", func(t *testing.T) {
			t.Parallel()

			_, err, res := run(t, replicatest.Result{Out: `{"lifecyclePolicyText":` + quoted(text) + `}`})
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
		})
	}

	for name, out := range map[string]string{
		"JSON でない":     "x",
		"文書の欄が無い":      `{}`,
		"文書が JSON でない": `{"lifecyclePolicyText":"x"}`,
		"文書が規則の欄を持たない": `{"lifecyclePolicyText":"{}"}`,
		"規則が null":     `{"lifecyclePolicyText":` + quoted(`{"rules":null}`) + `}`,
	} {
		t.Run(name+"なら、判定できない", func(t *testing.T) {
			t.Parallel()

			_, err, _ := run(t, replicatest.Result{Out: out})
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	t.Run("lifecycle policy が無ければ NG にし、code を出す", func(t *testing.T) {
		t.Parallel()

		out, err, res := run(t, cliError("LifecyclePolicyNotFoundException", "GetLifecyclePolicy"))
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "code=LifecyclePolicyNotFoundException")
	})
}

func Test_checkRepositoryPolicy(t *testing.T) {
	t.Parallel()

	r, err := readReplica(testRecord())
	require.NoError(t, err)

	run := func(t *testing.T, res replicatest.Result) (error, error) {
		t.Helper()

		h := newHarness(t, map[string]replicatest.Result{policyCall(apiRepo): res})
		s, _ := newStage(t, h, stageArgs("settings"))
		err := checkRepositoryPolicy(s, r, r.repositories[0])

		return err, s.Report.Result()
	}

	t.Run("2つの Deny だけなら、文の順と Action の順と1要素の表記に依らず OK", func(t *testing.T) {
		t.Parallel()

		text := strings.Replace(policyText(apiRole), `"Action":"ecr:BatchDeleteImage"`, `"Action":["ecr:BatchDeleteImage"]`, 1)

		err, res := run(t, replicatest.Result{Out: `{"policyText":` + quoted(text) + `}`})
		require.NoError(t, err)
		require.NoError(t, res)
	})

	base := policyText(apiRole)

	for name, text := range map[string]string{
		"例外が別の run の push の role":             strings.Replace(base, apiRole, workerRole, 1),
		"削除の Deny が無い":                        strings.Replace(base, `{"Sid":"DenyImageDeletion","Effect":"Deny","Principal":{"AWS":"arn:aws:iam::`+account+`:root"},"Action":"ecr:BatchDeleteImage","Resource":"*"},`, "", 1),
		"Allow の文が足される":                       strings.Replace(base, `"Statement":[`, `"Statement":[{"Sid":"Pull","Effect":"Allow","Principal":{"AWS":"*"},"Action":"ecr:BatchGetImage","Resource":"`+apiRepoARN+`"},`, 1),
		"書き込みの Deny が PutImage を欠く":           strings.Replace(base, `"ecr:PutImage",`, "", 1),
		"Principal が別のアカウント":                  strings.Replace(base, `"arn:aws:iam::`+account+`:root"},"Action":"ecr:BatchDeleteImage"`, `"arn:aws:iam::222222222222:root"},"Action":"ecr:BatchDeleteImage"`, 1),
		"削除の文の Resource が repository の ARN":   strings.Replace(base, `"ecr:BatchDeleteImage","Resource":"*"`, `"ecr:BatchDeleteImage","Resource":"`+apiRepoARN+`"`, 1),
		"書き込みの文の Resource が repository の ARN": strings.Replace(base, `"ecr:CompleteLayerUpload"],"Resource":"*"`, `"ecr:CompleteLayerUpload"],"Resource":"`+apiRepoARN+`"`, 1),
		"条件の演算子が違う":                           strings.Replace(base, "ArnNotEquals", "ArnNotLike", 1),
		"削除の Deny が Allow":                    strings.Replace(base, `"Sid":"DenyImageDeletion","Effect":"Deny"`, `"Sid":"DenyImageDeletion","Effect":"Allow"`, 1),
	} {
		t.Run(name+"なら NG", func(t *testing.T) {
			t.Parallel()

			err, res := run(t, replicatest.Result{Out: `{"policyText":` + quoted(text) + `}`})
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
		})
	}

	for name, out := range map[string]string{
		"JSON でない":     "x",
		"文書の欄が無い":      `{}`,
		"文書が JSON でない": `{"policyText":"x"}`,
		"文書が文の欄を持たない":  `{"policyText":"{}"}`,
		"文が null":      `{"policyText":` + quoted(`{"Statement":null}`) + `}`,
	} {
		t.Run(name+"なら、判定できない", func(t *testing.T) {
			t.Parallel()

			err, _ := run(t, replicatest.Result{Out: out})
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	t.Run("repository policy が無ければ NG", func(t *testing.T) {
		t.Parallel()

		err, res := run(t, cliError("RepositoryPolicyNotFoundException", "GetRepositoryPolicy"))
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
	})

	t.Run("読み取りが拒まれれば、判定できない", func(t *testing.T) {
		t.Parallel()

		err, _ := run(t, implicitDeny("AccessDeniedException", "GetRepositoryPolicy", "ecr:GetRepositoryPolicy"))
		require.ErrorIs(t, err, replica.ErrResponse)
	})
}

func Test_expectedRepositoryPolicy(t *testing.T) {
	t.Parallel()

	r, err := readReplica(testRecord())
	require.NoError(t, err)

	t.Run("usecase の repository_policy の2文を、記録の partition・アカウント・repository・push の role で組む", func(t *testing.T) {
		t.Parallel()

		principal := map[string]any{"AWS": "arn:aws:iam::" + account + ":root"}

		assert.Equal(t, []map[string]any{
			{
				"Sid": "DenyWriteExceptPublisher", "Effect": "Deny", "Principal": principal,
				"Action":    []any{"ecr:CompleteLayerUpload", "ecr:InitiateLayerUpload", "ecr:PutImage", "ecr:UploadLayerPart"},
				"Resource":  "*",
				"Condition": map[string]any{"ArnNotEquals": map[string]any{"aws:PrincipalArn": "arn:aws:iam::" + account + ":role/" + workerRole}},
			},
			{"Sid": "DenyImageDeletion", "Effect": "Deny", "Principal": principal, "Action": "ecr:BatchDeleteImage", "Resource": "*"},
		}, expectedRepositoryPolicy(r, r.repositories[1]))
	})
}

func Test_normalizeStatements(t *testing.T) {
	t.Parallel()

	t.Run("Sid の順に並べ、Action・Resource・Principal と条件の値を、整列した配列にそろえる", func(t *testing.T) {
		t.Parallel()

		got := normalizeStatements([]map[string]any{
			{"Sid": "B", "Action": []any{"b:Y", "b:X"}, "Resource": "r", "Principal": map[string]any{"AWS": "p"}},
			{"Sid": "A", "NotAction": "a:X", "NotResource": []any{"z", "y"}, "Condition": map[string]any{"Op": map[string]any{"k": []any{"2", "1"}}}},
		})

		assert.Equal(t, []map[string]any{
			{"Sid": "A", "NotAction": []string{"a:X"}, "NotResource": []string{"y", "z"}, "Condition": map[string]any{"Op": map[string]any{"k": []string{"1", "2"}}}},
			{"Sid": "B", "Action": []string{"b:X", "b:Y"}, "Resource": []string{"r"}, "Principal": map[string]any{"AWS": []string{"p"}}},
		}, got)
	})

	t.Run("条件が map でなければ、そのまま残す", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []map[string]any{{"Condition": "x"}}, normalizeStatements([]map[string]any{{"Condition": "x"}}))
	})
}

func Test_normalizeMap(t *testing.T) {
	t.Parallel()

	t.Run("map の値を整列した配列にそろえ、map でなければそのまま返す", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, map[string]any{"AWS": []string{"a", "b"}}, normalizeMap(map[string]any{"AWS": []any{"b", "a"}}))
		assert.Equal(t, "*", normalizeMap("*"))
	})
}

func Test_stringSet(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct{ in, want any }{
		"1要素の文字列":     {"a", []string{"a"}},
		"文字列の配列は整列する": {[]any{"b", "a"}, []string{"a", "b"}},
		"文字列でない要素の配列": {[]any{"a", 1.0}, []any{"a", 1.0}},
		"文字列でも配列でもない": {1.0, 1.0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, stringSet(c.in))
		})
	}
}

func Test_readFailure(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, r replicatest.Result) (string, error, error) {
		t.Helper()

		h := newHarness(t, map[string]replicatest.Result{"ecr x": r})
		s, buf := newStage(t, h, stageArgs("settings"))

		_, ae, err := replica.Try(h.env.AWS, "ecr", "x")
		require.NoError(t, err)
		require.NotNil(t, ae)

		err = readFailure(s, "対象", ae, "LifecyclePolicyNotFoundException", "RepositoryNotFoundException")

		return buf.String(), err, s.Report.Result()
	}

	for _, code := range []string{"LifecyclePolicyNotFoundException", "RepositoryNotFoundException"} {
		t.Run("対象が無いと分かる "+code+" なら NG にし、code を出す", func(t *testing.T) {
			t.Parallel()

			out, err, res := run(t, cliError(code, "GetLifecyclePolicy"))
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
			assert.Contains(t, out, "❌ 対象が無い")
			assert.Contains(t, out, "code="+code)
		})
	}

	for name, r := range map[string]replicatest.Result{
		"拒否":          implicitDeny("AccessDeniedException", "GetLifecyclePolicy", "ecr:GetLifecyclePolicy"),
		"ほかの code":    cliError("ThrottlingException", "GetLifecyclePolicy"),
		"CLI の形でない失敗": replicatest.CLIFailure("x"),
	} {
		t.Run(name+"なら、確かめを出さずに判定できない", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, map[string]replicatest.Result{"ecr x": r})
			s, buf := newStage(t, h, stageArgs("settings"))

			_, ae, err := replica.Try(h.env.AWS, "ecr", "x")
			require.NoError(t, err)

			require.ErrorIs(t, readFailure(s, "対象", ae, "LifecyclePolicyNotFoundException"), replica.ErrResponse)
			assert.Zero(t, s.Report.Checks())
			assert.Contains(t, buf.String(), "対象を読めない")
		})
	}
}
