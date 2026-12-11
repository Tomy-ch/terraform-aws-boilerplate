package main

import (
	"encoding/json"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// 段ごとの desc を、表と独立に書いたもの（ADR-0702 決定15）。順序も出力の契約である。
var (
	stage1Descs = []string{
		"Public Access Block の4項目が true",
		"所有権が BucketOwnerEnforced",
		"版管理が Enabled",
		"既定の暗号化が AES256 で SSE-C を拒否（違えば段2 へ進まず PR に記録して止まる）",
	}
	beforeApplyDescs = []string{
		"OIDC provider（token.actions.githubusercontent.com）がまだ無い",
		"role tabp-admin-ci-plan がまだ無い",
		"role tabp-admin-ci-apply がまだ無い",
		"role tabp-admin-ci-apply-identity がまだ無い",
		"role tabp-admin-ci-unlock-identity がまだ無い",
		"role tabp-admin-ci-unlock がまだ無い",
		"state Bucket に Bucket Policy がまだ無い",
		"state Bucket に lifecycle がまだ無い",
		"state の鍵の alias（alias/tabp-admin-tfstate）がまだ無い",
		"組織がまだ無い",
		"IAM user break-glass-1 がまだ無い",
		"IAM user break-glass-2 がまだ無い",
		"IAM group break-glass がまだ無い",
		"role tabp-break-glass がまだ無い",
		"StackSet tabp-break-glass がまだ無い",
		"StackSet tabp-bootstrap-read がまだ無い",
		"policy tabp-admin-ci-apply-identity-governance がまだ無い",
		"policy tabp-admin-ci-apply-identity-governance-2 がまだ無い",
		"policy tabp-admin-ci-apply-identity-members がまだ無い",
		"policy tabp-admin-ci-apply-identity-manage がまだ無い",
		"policy tabp-admin-ci-apply-workload がまだ無い",
		"policy tabp-admin-ci-apply-workload-read がまだ無い",
		"policy tabp-admin-ci-apply-workload-read-2 がまだ無い",
		"policy tabp-admin-ci-apply-workload-3 がまだ無い",
		"policy tabp-admin-ci-boundary-ops-notification がまだ無い",
		"policy tabp-admin-ci-governance-read がまだ無い",
		"policy tabp-admin-ci-governance-read-2 がまだ無い",
		"policy tabp-admin-ci-governance-read-3 がまだ無い",
		"policy tabp-admin-ci-apply-identity-governance-3 がまだ無い",
		"policy tabp-admin-ci-apply-identity-governance-4 がまだ無い",
		"account password policy がまだ無い",
		"Chatbot の service-linked role がまだ無い",
		"GuardDuty の service-linked role が無い",
	}
	encryptionDescs = []string{
		testBucket + " の既定の暗号化が state の鍵の SSE-KMS（Bucket Key なし、SSE-C を拒否）",
		testPlanBucket + " の既定の暗号化が出力の鍵の SSE-KMS（Bucket Key なし、SSE-C を拒否）",
		testApplyBucket + " の既定の暗号化が出力の鍵の SSE-KMS（Bucket Key なし、SSE-C を拒否）",
	}
	noExecutorDesc      = "Bucket Policy に IAM user が無い（段3 で段4 の実行者を例外に入れていない）"
	executorDesc        = "Bucket Policy の書き込みの例外（DenyObjectWriteByOthers）に、段4 の実行者 bob が在る"
	lifecycleDesc       = "lifecycle が規則1つ（版の保持 90 日、delete marker の掃除、未完了の multipart の中止 1 日）"
	outputKeyPolicyDesc = "出力の鍵の Key Policy が、アカウントへの委任・plan と apply-identity と apply の書く object に限った S3 経由の暗号操作・" +
		"permission set tabp-terraform-plan の role の、アカウントの内から S3 経由で2つの出力の Bucket の object に限った復号の5文だけ"
	keyPolicyDesc = "state の鍵の Key Policy が、アカウントへの委任・apply-identity と apply の state と lock file に限った S3 経由の暗号操作・plan の state の復号・unlock-identity と unlock のそれぞれの lock file の復号・break-glass の role の2つの root の state と lock file に限った暗号操作の7文だけ"
	stage5Descs   = append(append([]string{}, encryptionDescs...),
		"identity root の state が state の鍵の SSE-KMS で書かれている",
		"Bucket Policy の例外に IAM user（段4 の実行者）が無い",
	)
)

// executor は Bucket Policy の例外の確認の desc。
func stage4Descs(executor string) []string {
	return append(append([]string{}, encryptionDescs...),
		"OIDC provider の ClientIDList が sts.amazonaws.com だけ",
		"role tabp-admin-ci-plan の inline policy が plan だけ",
		"role tabp-admin-ci-plan に付く managed policy が、workload の2つの読み取りの policy と統制の読み取りの policy と委任管理者の指定の読み取りの policy だけ（IAM Identity Center を有効にした後は、加えて Identity Center の読み取りの policy）",
		"role tabp-admin-ci-apply の inline policy が apply だけ",
		"role tabp-admin-ci-apply に付く managed policy が、workload の5つの policy だけ",
		"role tabp-admin-ci-apply-identity の inline policy が apply_identity だけ",
		"role tabp-admin-ci-apply-identity に付く managed policy が、統制の policy と委任管理者の policy と account status report の policy と manage の policy とメンバーの role の policy と統制の読み取りの policy と委任管理者の指定の読み取りの policy だけ（IAM Identity Center を有効にした後は、加えて Identity Center の書き込みと読み取りを持つ policy）",
		"role tabp-admin-ci-unlock-identity の inline policy が unlock_identity だけ",
		"role tabp-admin-ci-unlock-identity に managed policy が付いていない",
		"role tabp-admin-ci-unlock の inline policy が unlock だけ",
		"role tabp-admin-ci-unlock に managed policy が付いていない",
		"state Bucket の Bucket Policy の文がすべて Deny で、TLS でない要求を拒む文が在る",
		executor,
		lifecycleDesc,
		"state の鍵が有効な対称鍵（単一リージョン、AWS_KMS）",
		"出力の鍵が有効な対称鍵（単一リージョン、AWS_KMS）",
		"組織の FeatureSet が ALL",
		"IAM user break-glass-1 がアクセスキーを持たない",
		"IAM user break-glass-2 がアクセスキーを持たない",
		"role tabp-break-glass の信頼条件が MFA を求める",
		"state の鍵の自動 rotation が 365 日",
		keyPolicyDesc,
		"出力の鍵の自動 rotation が 365 日",
		outputKeyPolicyDesc,
		"Chatbot の service-linked role の path が /aws-service-role/management.chatbot.amazonaws.com/",
		"GuardDuty の service-linked role の path が /aws-service-role/guardduty.amazonaws.com/",
	)
}

const (
	stage1Count      = 4
	beforeApplyCount = 33
	stage4Count      = 29
	stage5Count      = 5

	describeKeyBody       = `{"KeyMetadata":{"Arn":"` + testKeyARN + `","KeyState":"Enabled","KeySpec":"SYMMETRIC_DEFAULT","KeyUsage":"ENCRYPT_DECRYPT","MultiRegion":false,"Origin":"AWS_KMS"}}`
	describeOutputKeyBody = `{"KeyMetadata":{"Arn":"` + testOutputKeyARN + `","KeyState":"Enabled","KeySpec":"SYMMETRIC_DEFAULT","KeyUsage":"ENCRYPT_DECRYPT","MultiRegion":false,"Origin":"AWS_KMS"}}`
	stateBucketPolicy     = `{"Version":"2012-10-17","Statement":[` +
		`{"Sid":"DenyInsecureTransport","Effect":"Deny","Principal":"*","Action":"s3:*","Resource":"*","Condition":{"Bool":{"aws:SecureTransport":"false"}}},` +
		`{"Sid":"DenyObjectWriteByOthers","Effect":"Deny","Principal":"*","Action":"s3:PutObject","Resource":"*",` +
		`"Condition":{"ArnNotEquals":{"aws:PrincipalArn":["arn:aws:iam::123456789012:role/tabp-admin-ci-apply"]}}}]}`
	lifecycleBody = `{"Rules":[{"ID":"x","Status":"Enabled","Filter":{},"Expiration":{"ExpiredObjectDeleteMarker":true},` +
		`"NoncurrentVersionExpiration":{"NoncurrentDays":90},"AbortIncompleteMultipartUpload":{"DaysAfterInitiation":1}}]}`
	retentionFile = "locals {\n  state_noncurrent_version_retention_days = 90 # 日\n}\n"
)

func stage1Responses() map[string]awsResult {
	return map[string]awsResult{
		s3Key("get-public-access-block", testBucket):       okResult(`{"PublicAccessBlockConfiguration":{"BlockPublicAcls":true,"IgnorePublicAcls":true,"BlockPublicPolicy":true,"RestrictPublicBuckets":true}}`),
		s3Key("get-bucket-ownership-controls", testBucket): okResult(`{"OwnershipControls":{"Rules":[{"ObjectOwnership":"BucketOwnerEnforced"}]}}`),
		s3Key("get-bucket-versioning", testBucket):         okResult(`{"Status":"Enabled"}`),
		s3Key("get-bucket-encryption", testBucket): okResult(`{"ServerSideEncryptionConfiguration":{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"},` +
			`"BucketKeyEnabled":false,"BlockedEncryptionTypes":{"EncryptionType":["SSE-C"]}}]}}`),
	}
}

func beforeApplyResponses() map[string]awsResult {
	r := map[string]awsResult{
		jsonKey("iam", "list-open-id-connect-providers"):                                           okResult(`{"OpenIDConnectProviderList":[{"Arn":"arn:aws:iam::123456789012:oidc-provider/example.com"}]}`),
		s3Key("get-bucket-policy", testBucket):                                                     awsError("NoSuchBucketPolicy"),
		s3Key("get-bucket-lifecycle-configuration", testBucket):                                    awsError("NoSuchLifecycleConfiguration"),
		jsonKey("kms", "list-aliases"):                                                             okResult(`{"Aliases":[{"AliasName":"alias/aws/s3"},{"AliasName":"alias/tabp-admin-tfstate-old"}]}`),
		jsonKey("organizations", "describe-organization"):                                          awsError("AWSOrganizationsNotInUseException"),
		jsonKey("iam", "get-group", "--group-name", "break-glass"):                                 awsError("NoSuchEntity"),
		jsonKey("iam", "get-role", "--role-name", "tabp-break-glass"):                              awsError("NoSuchEntity"),
		jsonKey("iam", "get-account-password-policy"):                                              awsError("NoSuchEntity"),
		jsonKey("iam", "get-role", "--role-name", "AWSServiceRoleForAWSChatbot"):                   awsError("NoSuchEntity"),
		jsonKey("iam", "get-role", "--role-name", "AWSServiceRoleForAmazonGuardDuty"):              awsError("NoSuchEntity"),
		jsonKey("cloudformation", "describe-stack-set", "--stack-set-name", "tabp-break-glass"):    awsError("StackSetNotFoundException"),
		jsonKey("cloudformation", "describe-stack-set", "--stack-set-name", "tabp-bootstrap-read"): awsError("StackSetNotFoundException"),
	}

	for _, role := range []string{"plan", "apply", "apply-identity", "unlock-identity", "unlock"} {
		r[jsonKey("iam", "get-role", "--role-name", "tabp-admin-ci-"+role)] = awsError("NoSuchEntity")
	}

	for _, u := range []string{"break-glass-1", "break-glass-2"} {
		r[jsonKey("iam", "get-user", "--user-name", u)] = awsError("NoSuchEntity")
	}

	for _, p := range []string{"apply-identity-governance", "apply-identity-governance-2", "apply-identity-members", "apply-identity-manage", "apply-workload", "apply-workload-read", "apply-workload-read-2", "apply-workload-3", "boundary-ops-notification", "governance-read", "governance-read-2", "governance-read-3", "apply-identity-governance-3", "apply-identity-governance-4"} {
		r[jsonKey("iam", "get-policy", "--policy-arn", "arn:aws:iam::123456789012:policy/tabp-admin-ci-"+p)] = awsError("NoSuchEntity")
	}

	return r
}

// kmsEncryptionBody は、鍵 key の SSE-KMS で Bucket Key なし、SSE-C を拒む既定の暗号化の応答。
func kmsEncryptionBody(key string) string {
	return `{"ServerSideEncryptionConfiguration":{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"aws:kms","KMSMasterKeyID":"` +
		key + `"},"BucketKeyEnabled":false,"BlockedEncryptionTypes":{"EncryptionType":["SSE-C"]}}]}}`
}

func encryptionResponses() map[string]awsResult {
	return map[string]awsResult{
		jsonKey("kms", "describe-key", "--key-id", testAlias):       okResult(describeKeyBody),
		jsonKey("kms", "describe-key", "--key-id", testOutputAlias): okResult(describeOutputKeyBody),
		s3Key("get-bucket-encryption", testBucket):                  okResult(kmsEncryptionBody(testKeyARN)),
		s3Key("get-bucket-encryption", testPlanBucket):              okResult(kmsEncryptionBody(testOutputKeyARN)),
		s3Key("get-bucket-encryption", testApplyBucket):             okResult(kmsEncryptionBody(testOutputKeyARN)),
	}
}

// keyPolicyDoc は、state の鍵の Key Policy の7文。7文目は break-glass の role の文。 v1.0.0 で削除: #141
func keyPolicyDoc() string {
	role := func(r string) string { return `"arn:aws:iam::123456789012:role/tabp-admin-ci-` + r + `"` }
	sb := "arn:aws:s3:::" + testBucket
	stmt := func(principal, actions, op, objects string) string {
		context := `"kms:EncryptionContext:aws:s3:arn":` + objects
		via := `"kms:ViaService":"s3.ap-northeast-1.amazonaws.com"`
		condition := `"` + op + `":{` + context + `},"StringEquals":{` + via + `}`

		if op == "StringEquals" {
			condition = `"StringEquals":{` + context + `,` + via + `}`
		}

		return `{"Effect":"Allow","Principal":{"AWS":` + principal + `},"Action":` + actions + `,"Resource":"*","Condition":{` + condition + `}}`
	}
	rw := `["kms:GenerateDataKey","kms:Decrypt"]`

	return `{"Version":"2012-10-17","Statement":[` +
		`{"Sid":"root","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:root"},"Action":` + administrationActions + `,"Resource":"*"},` +
		stmt("["+role("plan")+"]", `"kms:Decrypt"`, "StringEquals", `["`+sb+`/identity/terraform.tfstate","`+sb+`/workload/terraform.tfstate"]`) + `,` +
		stmt(role("apply-identity"), rw, "StringLike", `["`+sb+`/identity/terraform.tfstate","`+sb+`/identity/terraform.tfstate.tflock"]`) + `,` +
		stmt(role("apply"), rw, "StringLike", `["`+sb+`/workload/terraform.tfstate","`+sb+`/workload/terraform.tfstate.tflock"]`) + `,` +
		stmt(role("unlock-identity"), `["kms:Decrypt"]`, "StringEquals", `"`+sb+`/identity/terraform.tfstate.tflock"`) + `,` +
		stmt(role("unlock"), `"kms:Decrypt"`, "StringEquals", `["`+sb+`/workload/terraform.tfstate.tflock"]`) + `,` +
		stmt(`"arn:aws:iam::123456789012:role/break-glass/tabp-break-glass"`, rw, "StringLike", `["`+sb+`/identity/terraform.tfstate","`+sb+`/identity/terraform.tfstate.tflock","`+sb+`/workload/terraform.tfstate","`+sb+`/workload/terraform.tfstate.tflock"]`) +
		`]}`
}

// administrationActions は、modules/kms の Key Policy がアカウントへ委任する管理の21 Action（暗号操作と kms:CreateGrant を除く）。
const administrationActions = `["kms:CancelKeyDeletion","kms:CreateAlias","kms:DeleteAlias","kms:DescribeKey","kms:DisableKey","kms:DisableKeyRotation","kms:EnableKey","kms:EnableKeyRotation","kms:GetKeyPolicy","kms:GetKeyRotationStatus","kms:ListGrants","kms:ListKeyPolicies","kms:ListResourceTags","kms:PutKeyPolicy","kms:RevokeGrant","kms:RotateKeyOnDemand","kms:ScheduleKeyDeletion","kms:TagResource","kms:UntagResource","kms:UpdateAlias","kms:UpdateKeyDescription"]`

// outputKeyPolicyDoc は、出力の鍵の Key Policy の5文。
func outputKeyPolicyDoc() string {
	role := func(r string) string { return `["arn:aws:iam::123456789012:role/tabp-admin-ci-` + r + `"]` }
	pb, ab := "arn:aws:s3:::"+testPlanBucket, "arn:aws:s3:::"+testApplyBucket
	via := `"kms:ViaService":"s3.ap-northeast-1.amazonaws.com"`
	write := func(sid, principal, objects string) string {
		return `{"Sid":"` + sid + `","Effect":"Allow","Principal":{"AWS":` + principal + `},"Action":["kms:Decrypt","kms:GenerateDataKey"],"Resource":"*",` +
			`"Condition":{"StringEquals":{` + via + `},"StringLike":{"kms:EncryptionContext:aws:s3:arn":` + objects + `}}}`
	}

	return `{"Version":"2012-10-17","Statement":[` +
		`{"Sid":"AccountKeyAdministration","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:root"},"Action":` + administrationActions + `,"Resource":"*"},` +
		write("RolesViaS3ReadWrite0", role("apply"), `["`+ab+`/*"]`) + `,` +
		write("RolesViaS3ReadWrite1", role("apply-identity"), `["`+pb+`/apply/*"]`) + `,` +
		write("RolesViaS3ReadWrite2", role("plan"), `["`+pb+`/branch/*","`+pb+`/pr/*"]`) + `,` +
		`{"Sid":"PermissionSetsViaS3Read0","Effect":"Allow","Principal":{"AWS":"*"},"Action":"kms:Decrypt","Resource":"*","Condition":{` +
		`"StringEquals":{"kms:CallerAccount":"123456789012",` + via + `},` +
		`"ArnLike":{"aws:PrincipalArn":"arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/ap-northeast-1/AWSReservedSSO_tabp-terraform-plan_*"},` +
		`"StringLike":{"kms:EncryptionContext:aws:s3:arn":["` + ab + `/*","` + pb + `/*"]}}}` +
		`]}`
}

func stage4Responses(t *testing.T, bucketPolicy string) map[string]awsResult {
	t.Helper()

	r := encryptionResponses()

	r[jsonKey("iam", "get-open-id-connect-provider", "--open-id-connect-provider-arn", "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com")] =
		okResult(`{"Url":"token.actions.githubusercontent.com","ClientIDList":["sts.amazonaws.com"]}`)

	attached := map[string]string{
		"apply-identity": `{"AttachedPolicies":[{"PolicyName":"tabp-admin-ci-apply-identity-manage"},{"PolicyName":"tabp-admin-ci-apply-identity-members"},{"PolicyName":"tabp-admin-ci-apply-identity-governance"},{"PolicyName":"tabp-admin-ci-apply-identity-governance-2"},{"PolicyName":"tabp-admin-ci-apply-identity-governance-4"},{"PolicyName":"tabp-admin-ci-governance-read"},{"PolicyName":"tabp-admin-ci-governance-read-3"}]}`,
		"apply":          `{"AttachedPolicies":[{"PolicyName":"tabp-admin-ci-apply-workload-read"},{"PolicyName":"tabp-admin-ci-apply-workload-read-2"},{"PolicyName":"tabp-admin-ci-apply-workload-2"},{"PolicyName":"tabp-admin-ci-apply-workload-3"},{"PolicyName":"tabp-admin-ci-apply-workload"}]}`,
		"plan":           `{"AttachedPolicies":[{"PolicyName":"tabp-admin-ci-governance-read"},{"PolicyName":"tabp-admin-ci-governance-read-3"},{"PolicyName":"tabp-admin-ci-apply-workload-read-2"},{"PolicyName":"tabp-admin-ci-apply-workload-read"}]}`,
	}

	for _, role := range []string{"plan", "apply", "apply-identity", "unlock-identity", "unlock"} {
		r[jsonKey("iam", "list-role-policies", "--role-name", "tabp-admin-ci-"+role)] = okResult(`{"PolicyNames":["` + strings.ReplaceAll(role, "-", "_") + `"]}`)

		body, ok := attached[role]
		if !ok {
			body = `{"AttachedPolicies":[]}`
		}

		r[jsonKey("iam", "list-attached-role-policies", "--role-name", "tabp-admin-ci-"+role)] = okResult(body)
	}

	r[s3Key("get-bucket-policy", testBucket)] = policyResult(t, bucketPolicy)
	r[s3Key("get-bucket-lifecycle-configuration", testBucket)] = okResult(lifecycleBody)
	r[jsonKey("organizations", "describe-organization")] = okResult(`{"Organization":{"FeatureSet":"ALL"}}`)

	for _, u := range []string{"break-glass-1", "break-glass-2"} {
		r[jsonKey("iam", "list-access-keys", "--user-name", u)] = okResult(`{"AccessKeyMetadata":[]}`)
	}

	r[jsonKey("iam", "get-role", "--role-name", "tabp-break-glass")] = okResult(`{"Role":{"AssumeRolePolicyDocument":{"Statement":[` +
		`{"Effect":"Allow","Condition":{"Bool":{"aws:MultiFactorAuthPresent":"true"}}},{"Effect":"Allow","Condition":{"Bool":{"aws:MultiFactorAuthPresent":"true"}}}]}}}`)
	r[jsonKey("kms", "get-key-rotation-status", "--key-id", testKeyARN)] = okResult(`{"KeyRotationEnabled":true,"RotationPeriodInDays":365}`)
	r[jsonKey("kms", "get-key-policy", "--key-id", testKeyARN, "--policy-name", "default")] = policyResult(t, keyPolicyDoc())
	r[jsonKey("kms", "get-key-rotation-status", "--key-id", testOutputKeyARN)] = okResult(`{"KeyRotationEnabled":true,"RotationPeriodInDays":365}`)
	r[jsonKey("kms", "get-key-policy", "--key-id", testOutputKeyARN, "--policy-name", "default")] = policyResult(t, outputKeyPolicyDoc())
	r[jsonKey("iam", "get-role", "--role-name", "AWSServiceRoleForAWSChatbot")] = okResult(`{"Role":{"Path":"/aws-service-role/management.chatbot.amazonaws.com/"}}`)
	r[jsonKey("iam", "get-role", "--role-name", "AWSServiceRoleForAmazonGuardDuty")] = okResult(`{"Role":{"Path":"/aws-service-role/guardduty.amazonaws.com/"}}`)

	return r
}

func stage5Responses(t *testing.T) map[string]awsResult {
	t.Helper()

	r := encryptionResponses()
	r[s3Key("head-object", testBucket, "--key", "identity/terraform.tfstate")] = okResult(`{"ServerSideEncryption":"aws:kms","SSEKMSKeyId":"` + testKeyARN + `"}`)
	r[s3Key("get-bucket-policy", testBucket)] = policyResult(t, stateBucketPolicy)

	return r
}

func retentionReader(content string) func(string) ([]byte, error) {
	return func(p string) ([]byte, error) {
		if p != identityMain {
			return nil, os.ErrNotExist
		}

		return []byte(content), nil
	}
}

// allNG は、すべての呼び出しに同じ応答を返すとき、段の全行が NG で、結果の行が件数どおりであること。
// first は、先頭の行の NG に添える理由。
func allNG(t *testing.T, steps []step, descs []string, r awsResult, first string) {
	t.Helper()

	f := &fakeAWS{t: t, handler: func([]string) (awsResult, bool) { return r, true }}

	lines, err := runStepLines(t, f, steps)

	require.ErrorIs(t, err, errMismatch)
	require.Len(t, lines, len(descs)+1)

	for i, d := range descs {
		assert.True(t, strings.HasPrefix(lines[i], "NG  "+d), lines[i])
	}

	assert.Equal(t, "NG  "+descs[0]+"（"+first+"）", lines[0])
	assert.Equal(t, "# 結果: "+strconv.Itoa(len(descs))+" 件のうち NG "+strconv.Itoa(len(descs))+" 件", lines[len(descs)])
}

func Test_keyARN(t *testing.T) {
	t.Parallel()

	key := jsonKey("kms", "describe-key", "--key-id", testAlias)

	for name, tc := range map[string]struct {
		r          awsResult
		want       string
		wantReason string
	}{
		"ARN を読む":      {okResult(describeKeyBody), testKeyARN, ""},
		"呼び出しの失敗":      {failed("NotFoundException"), "", "呼び出しが失敗: NotFoundException"},
		"ARN が無い":      {okResult(`{"KeyMetadata":{}}`), "", "応答を読めない"},
		"ARN が文字列でない":  {okResult(`{"KeyMetadata":{"Arn":1}}`), "", "応答を読めない"},
		"応答が JSON でない": {okResult(``), "", "応答を読めない"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := verifyFake(t, map[string]awsResult{key: tc.r}, nil)

			arn, reason, err := keyARN(newQuery(f.fn, testRegion), testAlias)

			require.NoError(t, err)
			assert.Equal(t, tc.want, arn)
			assert.Equal(t, tc.wantReason, reason)
		})
	}

	t.Run("渡した alias の鍵を読む", func(t *testing.T) {
		t.Parallel()

		f := verifyFake(t, encryptionResponses(), nil)

		arn, reason, err := keyARN(newQuery(f.fn, testRegion), testOutputAlias)

		require.NoError(t, err)
		assert.Equal(t, testOutputKeyARN, arn)
		assert.Empty(t, reason)
	})

	t.Run("aws を起動できなければ errAWSStart", func(t *testing.T) {
		t.Parallel()

		_, _, err := keyARN(newQuery(func(...string) awsResult { return awsResult{err: os.ErrNotExist} }, testRegion), testAlias)

		require.ErrorIs(t, err, errAWSStart)
	})
}

func Test_expectWithKey(t *testing.T) {
	t.Parallel()

	args := []string{"s3api", "get-x"}
	pred := func(v map[string]any, key string) bool { return v["k"] == key }
	describe := jsonKey("kms", "describe-key", "--key-id", testAlias)

	for name, tc := range map[string]struct {
		responses map[string]awsResult
		want      verdict
	}{
		"鍵と応答が述語を満たせば ok": {map[string]awsResult{describe: okResult(describeKeyBody), jsonKey(args...): okResult(`{"k":"` + testKeyARN + `"}`)}, verdict{ok: true}},
		"満たさなければ NG":      {map[string]awsResult{describe: okResult(describeKeyBody), jsonKey(args...): okResult(`{"k":"other"}`)}, verdict{}},
		"鍵の ARN を読めなければ、応答を読まずに鍵の呼び名と理由を添えた NG": {map[string]awsResult{describe: failed("denied")},
			verdict{reason: "テストの鍵の ARN を読めない: 呼び出しが失敗: denied"}},
		"応答の呼び出しの失敗": {map[string]awsResult{describe: okResult(describeKeyBody), jsonKey(args...): failed("denied")}, verdict{reason: "呼び出しが失敗: denied"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := verifyFake(t, tc.responses, nil)

			v, err := expectWithKey("d", "テストの鍵", testAlias, pred, args...).eval(newQuery(f.fn, testRegion))

			require.NoError(t, err)
			assert.Equal(t, tc.want, v)
		})
	}

	t.Run("渡した alias の鍵の ARN と比べる", func(t *testing.T) {
		t.Parallel()

		for want, k := range map[bool]string{true: testOutputKeyARN, false: testKeyARN} {
			f := verifyFake(t, encryptionResponses(), map[string]awsResult{jsonKey(args...): okResult(`{"k":"` + k + `"}`)})

			v, err := expectWithKey("d", "出力の鍵", testOutputAlias, pred, args...).eval(newQuery(f.fn, testRegion))

			require.NoError(t, err)
			assert.Equal(t, verdict{ok: want}, v, k)
		}
	})

	for name, failing := range map[string]string{"鍵の読み取り": "describe-key", "応答の読み取り": "get-x"} {
		t.Run(name+"で aws を起動できなければ errAWSStart", func(t *testing.T) {
			t.Parallel()

			f := verifyFake(t, map[string]awsResult{describe: okResult(describeKeyBody)}, nil)
			q := newQuery(func(a ...string) awsResult {
				if a[1] == failing {
					return awsResult{err: os.ErrNotExist}
				}

				return f.fn(a...)
			}, testRegion)

			_, err := expectWithKey("d", "テストの鍵", testAlias, pred, args...).eval(q)

			require.ErrorIs(t, err, errAWSStart)
		})
	}
}

func Test_withKeyARN(t *testing.T) {
	t.Parallel()

	describe := jsonKey("kms", "describe-key", "--key-id", testAlias)
	rotation := func(key string) check {
		return expectJSON("d", yearlyRotation, "kms", "get-key-rotation-status", "--key-id", key)
	}
	rotationKey := jsonKey("kms", "get-key-rotation-status", "--key-id", testKeyARN)
	yearly := okResult(`{"KeyRotationEnabled":true,"RotationPeriodInDays":365}`)

	for name, tc := range map[string]struct {
		responses map[string]awsResult
		want      verdict
		calls     []string
	}{
		"alias の鍵の ARN で組んだ確認が満たされれば ok": {map[string]awsResult{describe: okResult(describeKeyBody), rotationKey: yearly}, verdict{ok: true},
			[]string{describe, rotationKey}},
		"ARN で組んだ確認が満たされなければ NG": {map[string]awsResult{describe: okResult(describeKeyBody),
			rotationKey: okResult(`{"KeyRotationEnabled":false,"RotationPeriodInDays":365}`)}, verdict{}, []string{describe, rotationKey}},
		"ARN の後の確認の応答が空なら、理由を添えた NG": {map[string]awsResult{describe: okResult(describeKeyBody), rotationKey: okResult("")},
			verdict{reason: "応答を読めない"}, []string{describe, rotationKey}},
		"鍵の ARN を読めなければ、確認を起動せずに鍵の呼び名と理由を添えた NG": {map[string]awsResult{describe: failed("denied")},
			verdict{reason: "テストの鍵の ARN を読めない: 呼び出しが失敗: denied"}, []string{describe}},
		"describe-key の応答に ARN が無ければ、確認を起動せずに NG": {map[string]awsResult{describe: okResult(`{"KeyMetadata":{}}`)},
			verdict{reason: "テストの鍵の ARN を読めない: 応答を読めない"}, []string{describe}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := verifyFake(t, tc.responses, nil)

			v, err := withKeyARN("テストの鍵", testAlias, rotation).eval(newQuery(f.fn, testRegion))

			require.NoError(t, err)
			assert.Equal(t, tc.want, v)
			assert.Equal(t, tc.calls, f.calls)
		})
	}

	t.Run("確認の行は組んだ確認の文", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, "d", withKeyARN("テストの鍵", testAlias, rotation).desc)
	})

	aliasARN := "arn:aws:kms:" + testRegion + ":" + testAccount + ":" + testAlias

	for _, op := range []string{"get-key-policy", "get-key-rotation-status", "list-key-policies", "list-grants", "list-resource-tags"} {
		for form, id := range map[string]string{"alias の名前": testAlias, "alias の ARN": aliasARN} {
			t.Run(op+" に"+form+"を渡すと、応答の表に置いても KMS と同じ InvalidArnException で通らない", func(t *testing.T) {
				t.Parallel()

				args := []string{"kms", op, "--key-id", id}
				f := verifyFake(t, map[string]awsResult{jsonKey(args...): okResult(`{}`)}, nil)

				v, err := expectJSON("d", func(map[string]any) bool { return true }, args...).eval(newQuery(f.fn, testRegion))

				require.NoError(t, err)
				assert.Equal(t, verdict{reason: "呼び出しが失敗: An error occurred (InvalidArnException) when calling the " + op +
					" operation: Key Aliases are not supported for this operation."}, v)
			})
		}
	}

	t.Run("鍵の読み取りで aws を起動できなければ、確認を起動せずに errAWSStart", func(t *testing.T) {
		t.Parallel()

		var calls []string
		q := newQuery(func(a ...string) awsResult {
			calls = append(calls, a[1])

			return awsResult{err: os.ErrNotExist}
		}, testRegion)

		_, err := withKeyARN("テストの鍵", testAlias, rotation).eval(q)

		require.ErrorIs(t, err, errAWSStart)
		assert.Equal(t, []string{"describe-key"}, calls)
	})

	t.Run("ARN の後の確認で aws を起動できなければ errAWSStart", func(t *testing.T) {
		t.Parallel()

		f := verifyFake(t, map[string]awsResult{describe: okResult(describeKeyBody)}, nil)
		q := newQuery(func(a ...string) awsResult {
			if a[1] == "get-key-rotation-status" {
				return awsResult{err: os.ErrNotExist}
			}

			return f.fn(a...)
		}, testRegion)

		_, err := withKeyARN("テストの鍵", testAlias, rotation).eval(q)

		require.ErrorIs(t, err, errAWSStart)
	})
}

func Test_singleRule(t *testing.T) {
	t.Parallel()

	r, ok := singleRule(decode(t, `{"a":{"Rules":[{"x":1}]}}`), "a", "Rules")
	assert.True(t, ok)
	assert.Equal(t, map[string]any{"x": float64(1)}, r)

	for name, in := range map[string]string{
		"規則が2つ":          `{"Rules":[{},{}]}`,
		"規則が0":           `{"Rules":[]}`,
		"Rules が無い":      `{}`,
		"Rules が object": `{"Rules":{"x":1}}`,
	} {
		t.Run(name+"なら偽", func(t *testing.T) {
			t.Parallel()

			_, ok := singleRule(decode(t, in), "Rules")
			assert.False(t, ok)
		})
	}
}

func Test_isSSEC(t *testing.T) {
	t.Parallel()

	assert.True(t, isSSEC("SSE-C"))
	assert.False(t, isSSEC("SSE-C2"))
	assert.False(t, isSSEC(""))
}

func Test_kmsEncryption(t *testing.T) {
	t.Parallel()

	rule := func(body string) map[string]any {
		v, ok := decode(t, `{"ServerSideEncryptionConfiguration":{"Rules":[`+body+`]}}`).(map[string]any)
		require.True(t, ok)

		return v
	}
	kms := `"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"aws:kms","KMSMasterKeyID":"k"}`
	ssec := `"BlockedEncryptionTypes":{"EncryptionType":["SSE-C"]}`

	assert.True(t, kmsEncryption(rule(`{`+kms+`,`+ssec+`}`), "k"), "Bucket Key が無くても ok")
	assert.True(t, kmsEncryption(rule(`{`+kms+`,"BucketKeyEnabled":null,`+ssec+`}`), "k"))
	assert.False(t, kmsEncryption(rule(`{`+kms+`,"BucketKeyEnabled":true,`+ssec+`}`), "k"))
	assert.False(t, kmsEncryption(rule(`{`+kms+`,`+ssec+`}`), "other"), "別の鍵")
	assert.False(t, kmsEncryption(rule(`{`+kms+`}`), "k"), "SSE-C を拒まない")
	assert.False(t, kmsEncryption(rule(`{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256","KMSMasterKeyID":"k"},`+ssec+`}`), "k"))
	assert.False(t, kmsEncryption(rule(`{`+kms+`,`+ssec+`},{`+kms+`,`+ssec+`}`), "k"), "規則が2つ")
	assert.False(t, kmsEncryption(rule(`"s"`), "k"), "規則が object でない")
	assert.False(t, kmsEncryption(map[string]any{}, "k"))
}

func Test_kmsEncryptionSteps(t *testing.T) {
	t.Parallel()

	n := testNames("")

	t.Run("state Bucket を state の鍵で、2つの出力の Bucket を出力の鍵で確かめる", func(t *testing.T) {
		t.Parallel()

		lines, err := runStepLines(t, verifyFake(t, encryptionResponses(), nil), kmsEncryptionSteps(n))

		require.NoError(t, err)
		assert.Equal(t, append(okLines(encryptionDescs), "# 結果: 3 件のうち NG 0 件"), lines)
	})

	t.Run("1つの Bucket が Bucket Key を使えば、その行だけ NG", func(t *testing.T) {
		t.Parallel()

		f := verifyFake(t, encryptionResponses(), map[string]awsResult{
			s3Key("get-bucket-encryption", testPlanBucket): okResult(strings.Replace(kmsEncryptionBody(testOutputKeyARN), `"BucketKeyEnabled":false`, `"BucketKeyEnabled":true`, 1)),
		})

		lines, err := runStepLines(t, f, kmsEncryptionSteps(n))

		require.ErrorIs(t, err, errMismatch)
		assert.Equal(t, "NG  "+encryptionDescs[1], lines[1])
		assert.Equal(t, "# 結果: 3 件のうち NG 1 件", lines[3])
	})

	for name, tc := range map[string]struct {
		bucket string
		key    string
		line   int
	}{
		"state Bucket が出力の鍵":           {testBucket, testOutputKeyARN, 0},
		"plan の出力の Bucket が state の鍵":  {testPlanBucket, testKeyARN, 1},
		"apply の出力の Bucket が state の鍵": {testApplyBucket, testKeyARN, 2},
	} {
		t.Run(name+"なら、その行だけ NG", func(t *testing.T) {
			t.Parallel()

			f := verifyFake(t, encryptionResponses(), map[string]awsResult{s3Key("get-bucket-encryption", tc.bucket): okResult(kmsEncryptionBody(tc.key))})

			lines, err := runStepLines(t, f, kmsEncryptionSteps(n))

			require.ErrorIs(t, err, errMismatch)
			assert.Equal(t, "NG  "+encryptionDescs[tc.line], lines[tc.line])
			assert.Equal(t, "# 結果: 3 件のうち NG 1 件", lines[3])
		})
	}

	for name, tc := range map[string]struct {
		alias string
		want  []string
	}{
		"state の鍵": {testAlias, []string{
			"NG  " + encryptionDescs[0] + "（state の鍵の ARN を読めない: 呼び出しが失敗: An error occurred (NotFoundException) when calling the X operation: detail）",
			"ok  " + encryptionDescs[1], "ok  " + encryptionDescs[2], "# 結果: 3 件のうち NG 1 件",
		}},
		"出力の鍵": {testOutputAlias, []string{
			"ok  " + encryptionDescs[0],
			"NG  " + encryptionDescs[1] + "（出力の鍵の ARN を読めない: 呼び出しが失敗: An error occurred (NotFoundException) when calling the X operation: detail）",
			"NG  " + encryptionDescs[2] + "（出力の鍵の ARN を読めない: 呼び出しが失敗: An error occurred (NotFoundException) when calling the X operation: detail）",
			"# 結果: 3 件のうち NG 2 件",
		}},
	} {
		t.Run(name+"の ARN を読めなければ、その鍵と比べる行だけが鍵を名指した理由を添えた NG", func(t *testing.T) {
			t.Parallel()

			f := verifyFake(t, encryptionResponses(), map[string]awsResult{jsonKey("kms", "describe-key", "--key-id", tc.alias): awsError("NotFoundException")})

			lines, err := runStepLines(t, f, kmsEncryptionSteps(n))

			require.ErrorIs(t, err, errMismatch)
			assert.Equal(t, tc.want, lines)
		})
	}
}

func Test_stage1Steps(t *testing.T) {
	t.Parallel()

	n := testNames("")

	t.Run("すべて ok", func(t *testing.T) {
		t.Parallel()

		steps := stage1Steps(n)
		lines, err := runStepLines(t, verifyFake(t, stage1Responses(), nil), steps)

		require.NoError(t, err)
		assert.Len(t, steps, stage1Count)
		assert.Equal(t, append(okLines(stage1Descs), "# 結果: 4 件のうち NG 0 件"), lines)
	})

	for name, tc := range map[string]struct {
		key  string
		body awsResult
		line int
	}{
		"Public Access Block の1項目が false": {s3Key("get-public-access-block", testBucket),
			okResult(`{"PublicAccessBlockConfiguration":{"BlockPublicAcls":true,"IgnorePublicAcls":false,"BlockPublicPolicy":true,"RestrictPublicBuckets":true}}`), 0},
		"Public Access Block の項目が無い": {s3Key("get-public-access-block", testBucket),
			okResult(`{"PublicAccessBlockConfiguration":{"BlockPublicAcls":true,"IgnorePublicAcls":true,"BlockPublicPolicy":true}}`), 0},
		"Public Access Block が object でない": {s3Key("get-public-access-block", testBucket), okResult(`{"PublicAccessBlockConfiguration":"x"}`), 0},
		"所有権が ObjectWriter": {s3Key("get-bucket-ownership-controls", testBucket),
			okResult(`{"OwnershipControls":{"Rules":[{"ObjectOwnership":"ObjectWriter"}]}}`), 1},
		"所有権の規則が2つ": {s3Key("get-bucket-ownership-controls", testBucket),
			okResult(`{"OwnershipControls":{"Rules":[{"ObjectOwnership":"BucketOwnerEnforced"},{"ObjectOwnership":"BucketOwnerEnforced"}]}}`), 1},
		"版管理が Suspended": {s3Key("get-bucket-versioning", testBucket), okResult(`{"Status":"Suspended"}`), 2},
		"版管理が未設定":        {s3Key("get-bucket-versioning", testBucket), okResult(`{}`), 2},
		"暗号化が aws:kms": {s3Key("get-bucket-encryption", testBucket),
			okResult(`{"ServerSideEncryptionConfiguration":{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"aws:kms"},"BlockedEncryptionTypes":{"EncryptionType":["SSE-C"]}}]}}`), 3},
		"SSE-C を拒まない": {s3Key("get-bucket-encryption", testBucket),
			okResult(`{"ServerSideEncryptionConfiguration":{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}}`), 3},
		"暗号化の規則が2つ": {s3Key("get-bucket-encryption", testBucket),
			okResult(`{"ServerSideEncryptionConfiguration":{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"},"BlockedEncryptionTypes":{"EncryptionType":["SSE-C"]}},{}]}}`), 3},
	} {
		t.Run(name+"なら、その行だけ NG", func(t *testing.T) {
			t.Parallel()

			lines, err := runStepLines(t, verifyFake(t, stage1Responses(), map[string]awsResult{tc.key: tc.body}), stage1Steps(n))

			require.ErrorIs(t, err, errMismatch)
			assert.Equal(t, "NG  "+stage1Descs[tc.line], lines[tc.line])
			assert.Equal(t, "# 結果: 4 件のうち NG 1 件", lines[len(lines)-1])
		})
	}

	t.Run("応答がすべて空なら、すべて理由を添えた NG", func(t *testing.T) {
		t.Parallel()

		f := &fakeAWS{t: t, handler: func([]string) (awsResult, bool) { return okResult(""), true }}

		lines, err := runStepLines(t, f, stage1Steps(n))

		require.ErrorIs(t, err, errMismatch)

		for i, d := range stage1Descs {
			assert.Equal(t, "NG  "+d+"（応答を読めない）", lines[i])
		}
	})
}

func Test_noneMatch(t *testing.T) {
	t.Parallel()

	hasX := func(s string) bool { return s == "x" }
	obj := func(s string) map[string]any {
		v, ok := decode(t, s).(map[string]any)
		require.True(t, ok)

		return v
	}

	assert.True(t, noneMatch(obj(`{"L":[{"A":"y"}]}`), "L", "A", hasX))
	assert.True(t, noneMatch(obj(`{"L":[]}`), "L", "A", hasX))
	assert.False(t, noneMatch(obj(`{"L":[{"A":"y"},{"A":"x"}]}`), "L", "A", hasX))
	assert.False(t, noneMatch(obj(`{}`), "L", "A", hasX), "配列が無ければ偽")
	assert.False(t, noneMatch(obj(`{"L":[{"A":1}]}`), "L", "A", hasX), "文字列でなければ偽")
	assert.False(t, noneMatch(obj(`{"L":[{}]}`), "L", "A", hasX), "field が無ければ偽")
	assert.False(t, noneMatch(obj(`{"L":["s"]}`), "L", "A", hasX), "要素が object でなければ偽")
}

func Test_beforeApplySteps(t *testing.T) {
	t.Parallel()

	n := testNames("")

	t.Run("すべて ok", func(t *testing.T) {
		t.Parallel()

		steps := beforeApplySteps(n)
		lines, err := runStepLines(t, verifyFake(t, beforeApplyResponses(), nil), steps)

		require.NoError(t, err)
		assert.Len(t, steps, beforeApplyCount)
		assert.Equal(t, append(okLines(beforeApplyDescs), "# 結果: 33 件のうち NG 0 件"), lines)
	})

	for name, tc := range map[string]struct {
		key  string
		body awsResult
		line string
	}{
		"OIDC provider が在る": {jsonKey("iam", "list-open-id-connect-providers"),
			okResult(`{"OpenIDConnectProviderList":[{"Arn":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"}]}`),
			"NG  " + beforeApplyDescs[0]},
		"OIDC provider の一覧が読めない":      {jsonKey("iam", "list-open-id-connect-providers"), okResult(`{}`), "NG  " + beforeApplyDescs[0]},
		"OIDC provider の Arn が文字列でない": {jsonKey("iam", "list-open-id-connect-providers"), okResult(`{"OpenIDConnectProviderList":[{"Arn":1}]}`), "NG  " + beforeApplyDescs[0]},
		"role が在る": {jsonKey("iam", "get-role", "--role-name", "tabp-admin-ci-apply"), okResult(`{"Role":{}}`),
			"NG  role tabp-admin-ci-apply がまだ無い（エラーが返らなかった）"},
		"role の読み取りが拒否": {jsonKey("iam", "get-role", "--role-name", "tabp-admin-ci-plan"), awsError("AccessDenied"),
			"NG  role tabp-admin-ci-plan がまだ無い（NoSuchEntity ではないエラー: AccessDenied）"},
		"Bucket Policy が在る": {s3Key("get-bucket-policy", testBucket), okResult(`{"Policy":"{}"}`),
			"NG  state Bucket に Bucket Policy がまだ無い（エラーが返らなかった）"},
		"lifecycle の読み取りが別のエラー": {s3Key("get-bucket-lifecycle-configuration", testBucket), awsError("NoSuchBucket"),
			"NG  state Bucket に lifecycle がまだ無い（NoSuchLifecycleConfiguration ではないエラー: NoSuchBucket）"},
		"alias が在る": {jsonKey("kms", "list-aliases"), okResult(`{"Aliases":[{"AliasName":"alias/tabp-admin-tfstate"}]}`),
			"NG  state の鍵の alias（alias/tabp-admin-tfstate）がまだ無い"},
		"alias の一覧が配列でない": {jsonKey("kms", "list-aliases"), okResult(`{"Aliases":null}`), "NG  state の鍵の alias（alias/tabp-admin-tfstate）がまだ無い"},
		"組織が在る":           {jsonKey("organizations", "describe-organization"), okResult(`{"Organization":{}}`), "NG  組織がまだ無い（エラーが返らなかった）"},
		"StackSet の code を読めない": {jsonKey("cloudformation", "describe-stack-set", "--stack-set-name", "tabp-break-glass"), failed("Could not connect"),
			"NG  StackSet tabp-break-glass がまだ無い（StackSetNotFoundException ではないエラー）"},
		"policy が在る": {jsonKey("iam", "get-policy", "--policy-arn", "arn:aws:iam::123456789012:policy/tabp-admin-ci-apply-workload"), okResult(`{}`),
			"NG  policy tabp-admin-ci-apply-workload がまだ無い（エラーが返らなかった）"},
		"立ち上げの読み取りの StackSet が在る": {jsonKey("cloudformation", "describe-stack-set", "--stack-set-name", "tabp-bootstrap-read"), okResult(`{"StackSet":{}}`),
			"NG  StackSet tabp-bootstrap-read がまだ無い（エラーが返らなかった）"},
		"立ち上げの読み取りの StackSet の code を読めない": {jsonKey("cloudformation", "describe-stack-set", "--stack-set-name", "tabp-bootstrap-read"), failed("Could not connect"),
			"NG  StackSet tabp-bootstrap-read がまだ無い（StackSetNotFoundException ではないエラー）"},
		"メンバーの role の policy が在る": {jsonKey("iam", "get-policy", "--policy-arn", "arn:aws:iam::"+testAccount+":policy/tabp-admin-ci-apply-identity-members"), okResult(`{}`),
			"NG  policy tabp-admin-ci-apply-identity-members がまだ無い（エラーが返らなかった）"},
		"Identity Center の読み取りの policy が在る": {jsonKey("iam", "get-policy", "--policy-arn", "arn:aws:iam::"+testAccount+":policy/tabp-admin-ci-governance-read-2"), okResult(`{}`),
			"NG  policy tabp-admin-ci-governance-read-2 がまだ無い（エラーが返らなかった）"},
		"Identity Center の書き込みの policy が在る": {jsonKey("iam", "get-policy", "--policy-arn", "arn:aws:iam::"+testAccount+":policy/tabp-admin-ci-apply-identity-governance-3"), okResult(`{}`),
			"NG  policy tabp-admin-ci-apply-identity-governance-3 がまだ無い（エラーが返らなかった）"},
		"account status report の policy が在る": {jsonKey("iam", "get-policy", "--policy-arn", "arn:aws:iam::"+testAccount+":policy/tabp-admin-ci-apply-identity-governance-4"), okResult(`{}`),
			"NG  policy tabp-admin-ci-apply-identity-governance-4 がまだ無い（エラーが返らなかった）"},
		"password policy が在る": {jsonKey("iam", "get-account-password-policy"), okResult(`{}`), "NG  account password policy がまだ無い（エラーが返らなかった）"},
		"Chatbot の service-linked role が在る": {jsonKey("iam", "get-role", "--role-name", "AWSServiceRoleForAWSChatbot"), okResult(`{"Role":{}}`),
			"NG  Chatbot の service-linked role がまだ無い（エラーが返らなかった）"},
		"GuardDuty の service-linked role が在る": {jsonKey("iam", "get-role", "--role-name", "AWSServiceRoleForAmazonGuardDuty"), okResult(`{"Role":{}}`),
			"NG  GuardDuty の service-linked role が無い（エラーが返らなかった）"},
	} {
		t.Run(name+"なら NG", func(t *testing.T) {
			t.Parallel()

			lines, err := runStepLines(t, verifyFake(t, beforeApplyResponses(), map[string]awsResult{tc.key: tc.body}), beforeApplySteps(n))

			require.ErrorIs(t, err, errMismatch)
			assert.Contains(t, lines, tc.line)
			assert.Equal(t, "# 結果: 33 件のうち NG 1 件", lines[len(lines)-1])
		})
	}

	for name, tc := range map[string]struct {
		r     awsResult
		first string
	}{
		"応答がすべて空":    {okResult(""), "応答を読めない"},
		"呼び出しがすべて失敗": {failed("An error occurred (AccessDenied)"), "呼び出しが失敗: An error occurred (AccessDenied)"},
	} {
		t.Run(name+"なら、全行が NG", func(t *testing.T) {
			t.Parallel()

			allNG(t, beforeApplySteps(n), beforeApplyDescs, tc.r, tc.first)
		})
	}

	t.Run("ホスト名の接尾辞だけ一致する別の provider は数えない", func(t *testing.T) {
		t.Parallel()

		f := verifyFake(t, beforeApplyResponses(), map[string]awsResult{jsonKey("iam", "list-open-id-connect-providers"): okResult(
			`{"OpenIDConnectProviderList":[{"Arn":"arn:aws:iam::123456789012:oidc-provider/evil-token.actions.githubusercontent.com"}]}`)})

		lines, err := runStepLines(t, f, beforeApplySteps(n))

		require.NoError(t, err)
		assert.Equal(t, "ok  "+beforeApplyDescs[0], lines[0])
	})
}

func Test_policyNames(t *testing.T) {
	t.Parallel()

	obj := func(s string) map[string]any {
		v, ok := decode(t, s).(map[string]any)
		require.True(t, ok)

		return v
	}

	got, ok := policyNames(obj(`{"A":[{"PolicyName":"b"},{"PolicyName":"a"}]}`), "A")
	require.True(t, ok)
	assert.Equal(t, []string{"a", "b"}, got, "並べ替える")

	got, ok = policyNames(obj(`{"A":[]}`), "A")
	require.True(t, ok)
	assert.Empty(t, got)

	for name, in := range map[string]string{
		"配列が無い":          `{}`,
		"名前が文字列でない":      `{"A":[{"PolicyName":1}]}`,
		"名前が無い":          `{"A":[{}]}`,
		"要素が object でない": `{"A":["a"]}`,
	} {
		_, ok := policyNames(obj(in), "A")
		assert.False(t, ok, name)
	}
}

func Test_tlsDenyPolicy(t *testing.T) {
	t.Parallel()

	doc := func(s string) map[string]any {
		v, ok := decode(t, s).(map[string]any)
		require.True(t, ok)

		return v
	}

	assert.True(t, tlsDenyPolicy(doc(stateBucketPolicy)))
	assert.False(t, tlsDenyPolicy(doc(`{"Statement":[{"Effect":"Deny","Condition":{"Bool":{"aws:SecureTransport":"false"}}},{"Effect":"Allow"}]}`)), "Allow が混ざる")
	assert.False(t, tlsDenyPolicy(doc(`{"Statement":[{"Effect":"Deny"}]}`)), "TLS の文が無い")
	assert.False(t, tlsDenyPolicy(doc(`{"Statement":[{"Effect":"Deny","Condition":{"Bool":{"aws:SecureTransport":false}}}]}`)), "値が文字列でない")
	assert.False(t, tlsDenyPolicy(doc(`{"Statement":[]}`)), "文が無い")
	assert.False(t, tlsDenyPolicy(doc(`{}`)))
	assert.False(t, tlsDenyPolicy(doc(`{"Statement":[{"Effect":"Deny","Condition":{"Bool":{"aws:SecureTransport":"false"}}},{"Effect":"Deny","Condition":"x"}]}`)),
		"評価できない文があれば偽")
	assert.False(t, tlsDenyPolicy(doc(`{"Statement":[{"Effect":"Deny","Condition":{"Bool":{"aws:SecureTransport":"true"}}}]}`)),
		"TLS の要求を拒む Deny だけ")
}

func Test_executorException(t *testing.T) {
	t.Parallel()

	doc := func(s string) map[string]any {
		v, ok := decode(t, s).(map[string]any)
		require.True(t, ok)

		return v
	}
	stmt := func(arns string) string {
		return `{"Statement":[{"Sid":"Other","Effect":"Deny"},{"Sid":"DenyObjectWriteByOthers","Condition":{"ArnNotEquals":{"aws:PrincipalArn":` + arns + `}}}]}`
	}

	assert.True(t, executorException(doc(stmt(`["arn:aws:iam::1:role/r","arn:aws:iam::1:user/bob"]`)), ":user/bob"))
	assert.True(t, executorException(doc(stmt(`"arn:aws:iam::1:user/bob"`)), ":user/bob"), "単一の文字列も読む")
	assert.False(t, executorException(doc(stmt(`["arn:aws:iam::1:user/bobby"]`)), ":user/bob"), "末尾で比べる")
	assert.False(t, executorException(doc(stmt(`["arn:aws:iam::1:role/r"]`)), ":user/bob"))
	assert.False(t, executorException(doc(stmt(`[1]`)), ":user/bob"), "文字列でない値")
	assert.False(t, executorException(doc(`{"Statement":[{"Sid":"DenyObjectWriteByOthers"}]}`), ":user/bob"), "条件が無い")
	assert.False(t, executorException(doc(`{"Statement":[{"Sid":"DenyObjectWriteByOthers","Condition":"x"}]}`), ":user/bob"), "条件をたどれない")
	assert.False(t, executorException(doc(`{"Statement":[{"Sid":"X","Condition":{"ArnNotEquals":{"aws:PrincipalArn":"arn:aws:iam::1:user/bob"}}}]}`), ":user/bob"),
		"別の文の例外は数えない")
	assert.False(t, executorException(doc(`{}`), ":user/bob"))
	assert.True(t, executorException(doc(`{"Statement":[`+
		`{"Sid":"DenyObjectWriteByOthers","Condition":{"ArnNotEquals":{"aws:PrincipalArn":"arn:aws:iam::1:user/bob"}}},`+
		`{"Sid":"DenyObjectWriteByOthers","Condition":{"ArnNotEquals":{"aws:PrincipalArn":"arn:aws:iam::1:role/r"}}}]}`), ":user/bob"),
		"同名の文が2つで前者だけ一致しても真")
	assert.False(t, executorException(doc(`{"Statement":["s"]}`), ":user/bob"), "文が object でない")
}

func Test_noUser(t *testing.T) {
	t.Parallel()

	doc := func(s string) map[string]any {
		v, ok := decode(t, s).(map[string]any)
		require.True(t, ok)

		return v
	}

	assert.True(t, noUser(doc(stateBucketPolicy)))
	assert.False(t, noUser(doc(`{"Statement":[{"Condition":{"ArnNotEquals":{"aws:PrincipalArn":["arn:aws:iam::1:user/bob"]}}}]}`)))
	assert.False(t, noUser(doc(`{"Sid":"arn:aws:iam::1:user/x"}`)), "どこに在っても数える")
	assert.True(t, noUser(doc(`{"Statement":[{":user/":"key は見ない"}]}`)))
	assert.True(t, noUser(doc(`{"Statement":{"Effect":"Deny"}}`)), "1文の object")
	assert.False(t, noUser(doc(`{"Statement":[]}`)), "文が無い文書")
	assert.False(t, noUser(doc(`{}`)), "空の文書")
}

func Test_retentionDays(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		content    string
		want       int
		wantReason string
	}{
		"1か所の値を読む":     {retentionFile, 90, ""},
		"空白とタブを許す":     {"\tstate_noncurrent_version_retention_days=30\n", 30, ""},
		"// のコメントを許す":  {"state_noncurrent_version_retention_days = 30 // 日\n", 30, ""},
		"# のコメントを許す":   {"state_noncurrent_version_retention_days = 30 # 日\n", 30, ""},
		"値の後ろの空白を許す":   {"state_noncurrent_version_retention_days = 30 \t\n", 30, ""},
		"引用符つきの値":      {"state_noncurrent_version_retention_days = \"30\"\n", 0, identityMain + " の state_noncurrent_version_retention_days を日数として読めない"},
		"負の値":          {"state_noncurrent_version_retention_days = -30\n", 0, identityMain + " の state_noncurrent_version_retention_days を日数として読めない"},
		"CRLF を許す":     {"state_noncurrent_version_retention_days = 30\r\n", 30, ""},
		"行が無い":         {"locals {}\n", 0, identityMain + " の state_noncurrent_version_retention_days の代入が1か所ではない（0 か所）"},
		"2か所":          {"state_noncurrent_version_retention_days = 1\nstate_noncurrent_version_retention_days = 2\n", 0, identityMain + " の state_noncurrent_version_retention_days の代入が1か所ではない（2 か所）"},
		"値が数でない":       {"state_noncurrent_version_retention_days = var.days\n", 0, identityMain + " の state_noncurrent_version_retention_days を日数として読めない"},
		"式":            {"state_noncurrent_version_retention_days = 90 * 2\n", 0, identityMain + " の state_noncurrent_version_retention_days を日数として読めない"},
		"数の後ろに文字":      {"state_noncurrent_version_retention_days = 90d\n", 0, identityMain + " の state_noncurrent_version_retention_days を日数として読めない"},
		"値が空":          {"state_noncurrent_version_retention_days =\n", 0, identityMain + " の state_noncurrent_version_retention_days を日数として読めない"},
		"行の途中の名前は数えない": {"# x state_noncurrent_version_retention_days = 1\n", 0, identityMain + " の state_noncurrent_version_retention_days の代入が1か所ではない（0 か所）"},
		"桁が多すぎる":       {"state_noncurrent_version_retention_days = 99999999999999999999\n", 0, identityMain + " の state_noncurrent_version_retention_days を日数として読めない"},
		"空のファイル":       {"", 0, identityMain + " の state_noncurrent_version_retention_days の代入が1か所ではない（0 か所）"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			days, reason := retentionDays(retentionReader(tc.content))

			assert.Equal(t, tc.want, days)
			assert.Equal(t, tc.wantReason, reason)
		})
	}

	t.Run("読めなければ理由を返す", func(t *testing.T) {
		t.Parallel()

		_, reason := retentionDays(func(string) ([]byte, error) { return nil, os.ErrPermission })

		assert.Equal(t, identityMain+" を読めない: "+os.ErrPermission.Error(), reason)
	})
}

func Test_lifecycleRule(t *testing.T) {
	t.Parallel()

	obj := func(s string) map[string]any {
		v, ok := decode(t, s).(map[string]any)
		require.True(t, ok)

		return v
	}
	swap := func(old, repl string) map[string]any { return obj(strings.Replace(lifecycleBody, old, repl, 1)) }

	assert.True(t, lifecycleRule(obj(lifecycleBody), 90))
	assert.True(t, lifecycleRule(swap(`"Filter":{},`, `"Filter":{"Prefix":""},`), 90), "空の prefix")
	assert.True(t, lifecycleRule(swap(`"Filter":{},`, ``), 90), "Filter が無い")
	assert.True(t, lifecycleRule(swap(`"Filter":{},`, `"Filter":null,`), 90))
	assert.False(t, lifecycleRule(obj(lifecycleBody), 30), "保持日数の違い")
	assert.False(t, lifecycleRule(swap(`"Filter":{},`, `"Filter":{"Prefix":"x/"},`), 90), "prefix で限る")
	assert.False(t, lifecycleRule(swap(`"Enabled"`, `"Disabled"`), 90))
	assert.False(t, lifecycleRule(swap(`{"ExpiredObjectDeleteMarker":true}`, `{"Days":1}`), 90))
	assert.False(t, lifecycleRule(swap(`{"ExpiredObjectDeleteMarker":true}`, `{"ExpiredObjectDeleteMarker":true,"Days":1}`), 90))
	assert.False(t, lifecycleRule(swap(`"DaysAfterInitiation":1`, `"DaysAfterInitiation":7`), 90))
	assert.False(t, lifecycleRule(obj(`{"Rules":[`+strings.TrimSuffix(strings.TrimPrefix(lifecycleBody, `{"Rules":[`), `]}`)+`,{}]}`), 90), "規則が2つ")
	assert.False(t, lifecycleRule(obj(`{"Rules":["s"]}`), 90), "規則が object でない")
	assert.False(t, lifecycleRule(obj(`{}`), 90))
}

func Test_keyPolicy(t *testing.T) {
	t.Parallel()

	n := testNames("")
	doc := func(s string) map[string]any {
		v, ok := decode(t, s).(map[string]any)
		require.True(t, ok)

		return v
	}
	swap := func(old, repl string) map[string]any {
		require.Contains(t, keyPolicyDoc(), old)

		return doc(strings.Replace(keyPolicyDoc(), old, repl, 1))
	}
	sb := "arn:aws:s3:::" + testBucket

	assert.True(t, keyPolicy(doc(keyPolicyDoc()), n))

	six := doc(keyPolicyDoc())
	stmts, ok := six["Statement"].([]any)
	require.True(t, ok)

	six["Statement"] = stmts[:6]

	dupUnlock := doc(keyPolicyDoc())
	dup, ok := dupUnlock["Statement"].([]any)
	require.True(t, ok)

	dupUnlock["Statement"] = append(append([]any{}, dup[:6]...), dup[5])

	for name, d := range map[string]map[string]any{
		"break-glass の文が無い（文が6つ）":                     six,
		"break-glass の文が5つ目の object を許す":              swap(`"`+sb+`/workload/terraform.tfstate.tflock"]},"StringEquals":{"kms:ViaService":"s3.ap-northeast-1.amazonaws.com"}}}]}`, `"`+sb+`/workload/terraform.tfstate.tflock","`+sb+`/other"]},"StringEquals":{"kms:ViaService":"s3.ap-northeast-1.amazonaws.com"}}}]}`),
		"break-glass の role の名前が違う":                   swap(`role/break-glass/tabp-break-glass"`, `role/break-glass/tabp-break-glass-x"`),
		"break-glass の文を unlock の文の複製に置き換える（文は7つのまま）": dupUnlock,
		"break-glass の文が Deny":                        swap(`{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:role/break-glass/tabp-break-glass"}`, `{"Effect":"Deny","Principal":{"AWS":"arn:aws:iam::123456789012:role/break-glass/tabp-break-glass"}`),
		"break-glass の principal が2つ":                 swap(`{"AWS":"arn:aws:iam::123456789012:role/break-glass/tabp-break-glass"}`, `{"AWS":["arn:aws:iam::123456789012:role/break-glass/tabp-break-glass","arn:aws:iam::123456789012:role/x"]}`),
		"break-glass の object が1つ足りない":                swap(`"`+sb+`/workload/terraform.tfstate","`+sb+`/workload/terraform.tfstate.tflock"]},"StringEquals"`, `"`+sb+`/workload/terraform.tfstate"]},"StringEquals"`),
		"break-glass の ViaService が違う":                swap(`/workload/terraform.tfstate.tflock"]},"StringEquals":{"kms:ViaService":"s3.ap-northeast-1.amazonaws.com"}}}]}`, `/workload/terraform.tfstate.tflock"]},"StringEquals":{"kms:ViaService":"s3.us-east-1.amazonaws.com"}}}]}`),
		"break-glass の action に kms:Encrypt が入る":      swap(`tabp-break-glass"},"Action":["kms:GenerateDataKey","kms:Decrypt"]`, `tabp-break-glass"},"Action":["kms:GenerateDataKey","kms:Decrypt","kms:Encrypt"]`),
		"委任の文が無い":                                     {"Statement": nil},
		"委任の principal が違う":                           swap(`"arn:aws:iam::123456789012:root"`, `"arn:aws:iam::123456789012:user/x"`),
		"委任が kms:* を許す":                               swap(`"Action":`+administrationActions, `"Action":"kms:*"`),
		"委任に kms:Decrypt が入る":                         swap(`"kms:UpdateKeyDescription"]`, `"kms:UpdateKeyDescription","kms:Decrypt"]`),
		"委任に kms:CreateGrant が入る":                     swap(`"kms:UpdateKeyDescription"]`, `"kms:UpdateKeyDescription","kms:CreateGrant"]`),
		"委任の管理の Action が1つ足りない":                       swap(`"kms:UpdateAlias",`, ``),
		"委任が NotAction":                               swap(`"Action":`+administrationActions, `"NotAction":["kms:Decrypt"]`),
		"apply-identity の書き込みに余分な action":             swap(`["kms:GenerateDataKey","kms:Decrypt"]`, `["kms:GenerateDataKey","kms:Decrypt","kms:Encrypt"]`),
		"S3 を経由しない":                                   swap(`"s3.ap-northeast-1.amazonaws.com"`, `"s3.us-east-1.amazonaws.com"`),
		"unlock の lock file が違う":                      swap(`"`+sb+`/identity/terraform.tfstate.tflock",`, `"`+sb+`/identity/terraform.tfstate",`),
		"principal が2つ":                               swap(`{"AWS":"arn:aws:iam::123456789012:role/tabp-admin-ci-apply"}`, `{"AWS":["arn:aws:iam::123456789012:role/tabp-admin-ci-apply","arn:aws:iam::123456789012:role/x"]}`),
		"Allow でない":                                   swap(`{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:role/tabp-admin-ci-unlock"}`, `{"Effect":"Deny","Principal":{"AWS":"arn:aws:iam::123456789012:role/tabp-admin-ci-unlock"}`),
		"復号に書き込みの演算子を使う":                              swap(`"StringEquals":{"kms:EncryptionContext:aws:s3:arn":["`+sb+`/workload/terraform.tfstate.tflock"],`, `"StringLike":{"kms:EncryptionContext:aws:s3:arn":["`+sb+`/workload/terraform.tfstate.tflock"]},"StringEquals":{`),
		"文が8つ": doc(strings.Replace(keyPolicyDoc(), `"Statement":[`, `"Statement":[{"Effect":"Deny","Principal":"*"},`, 1)),
		"principal が文字列 * の文が在る": doc(strings.Replace(keyPolicyDoc(), `{"Sid":"root",`, `{"Effect":"Allow","Principal":"*"},{"Sid":"root",`, 1)),
	} {
		t.Run(name+"なら偽", func(t *testing.T) {
			t.Parallel()

			assert.False(t, keyPolicy(d, n))
		})
	}
}

func Test_outputKeyPolicy(t *testing.T) {
	t.Parallel()

	n := testNames("")
	doc := func(s string) map[string]any {
		v, ok := decode(t, s).(map[string]any)
		require.True(t, ok)

		return v
	}
	swap := func(old, repl string) map[string]any {
		require.Equal(t, 1, strings.Count(outputKeyPolicyDoc(), old), old)

		return doc(strings.Replace(outputKeyPolicyDoc(), old, repl, 1))
	}
	sb, pb, ab := "arn:aws:s3:::"+testBucket, "arn:aws:s3:::"+testPlanBucket, "arn:aws:s3:::"+testApplyBucket
	reader := `/AWSReservedSSO_tabp-terraform-plan_*"`

	assert.True(t, outputKeyPolicy(doc(outputKeyPolicyDoc()), n))

	four := doc(outputKeyPolicyDoc())
	stmts, ok := four["Statement"].([]any)
	require.True(t, ok)

	four["Statement"] = stmts[:4]

	dupWriter := doc(outputKeyPolicyDoc())
	dup, ok := dupWriter["Statement"].([]any)
	require.True(t, ok)

	dupWriter["Statement"] = append(append([]any{}, dup[:4]...), dup[3])

	for name, d := range map[string]map[string]any{
		"読み手の文が無い（文が4つ）":                four,
		"読み手の文を書き手の文の複製に置き換える（文は5つのまま）": dupWriter,
		"文が6つ":                                  doc(strings.Replace(outputKeyPolicyDoc(), `"Statement":[`, `"Statement":[{"Effect":"Deny","Principal":"*"},`, 1)),
		"委任の principal が違う":                     swap(`"arn:aws:iam::123456789012:root"`, `"arn:aws:iam::123456789012:user/x"`),
		"委任が kms:* を許す":                         swap(`"Action":`+administrationActions, `"Action":"kms:*"`),
		"委任に kms:Decrypt が入る":                   swap(`"kms:UpdateKeyDescription"]`, `"kms:UpdateKeyDescription","kms:Decrypt"]`),
		"委任に kms:CreateGrant が入る":               swap(`"kms:UpdateKeyDescription"]`, `"kms:UpdateKeyDescription","kms:CreateGrant"]`),
		"委任の管理の Action が1つ足りない":                 swap(`"kms:UpdateAlias",`, ``),
		"委任が NotAction":                         swap(`"Action":`+administrationActions, `"NotAction":["kms:Decrypt"]`),
		"plan の書く object が Bucket 全体":           swap(`["`+pb+`/branch/*","`+pb+`/pr/*"]`, `["`+pb+`/*"]`),
		"apply-identity の書く object が Bucket 全体": swap(`["`+pb+`/apply/*"]`, `["`+pb+`/*"]`),
		"apply の書く object に plan の出力が入る":        swap(`["`+ab+`/*"]`, `["`+ab+`/*","`+pb+`/*"]`),
		"書き手の kms:ViaService が別の region":        swap(`{"StringEquals":{"kms:ViaService":"s3.ap-northeast-1.amazonaws.com"},"StringLike":{"kms:EncryptionContext:aws:s3:arn":["`+ab+`/*"]}}`, `{"StringEquals":{"kms:ViaService":"s3.us-east-1.amazonaws.com"},"StringLike":{"kms:EncryptionContext:aws:s3:arn":["`+ab+`/*"]}}`),
		"書き手に余分な action":                        swap(`"RolesViaS3ReadWrite0","Effect":"Allow","Principal":{"AWS":["arn:aws:iam::123456789012:role/tabp-admin-ci-apply"]},"Action":["kms:Decrypt","kms:GenerateDataKey"]`, `"RolesViaS3ReadWrite0","Effect":"Allow","Principal":{"AWS":["arn:aws:iam::123456789012:role/tabp-admin-ci-apply"]},"Action":["kms:Decrypt","kms:GenerateDataKey","kms:Encrypt"]`),
		"読み手の principal を1つの role に限る":          swap(`"Principal":{"AWS":"*"}`, `"Principal":{"AWS":"arn:aws:iam::123456789012:role/x"}`),
		"読み手が Deny":                             swap(`{"Sid":"PermissionSetsViaS3Read0","Effect":"Allow"`, `{"Sid":"PermissionSetsViaS3Read0","Effect":"Deny"`),
		"読み手に kms:CallerAccount が無い":            swap(`"kms:CallerAccount":"123456789012",`, ``),
		"読み手の kms:CallerAccount が別のアカウント":       swap(`"kms:CallerAccount":"123456789012"`, `"kms:CallerAccount":"210987654321"`),
		"読み手が S3 を経由しない":                        swap(`"kms:CallerAccount":"123456789012","kms:ViaService":"s3.ap-northeast-1.amazonaws.com"`, `"kms:CallerAccount":"123456789012"`),
		"読み手の kms:ViaService が別の region":        swap(`"kms:CallerAccount":"123456789012","kms:ViaService":"s3.ap-northeast-1.amazonaws.com"`, `"kms:CallerAccount":"123456789012","kms:ViaService":"s3.us-east-1.amazonaws.com"`),
		"読み手に ArnLike が無い":                      swap(`"ArnLike":{"aws:PrincipalArn":"arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/ap-northeast-1/AWSReservedSSO_tabp-terraform-plan_*"},`, ``),
		"読み手の role の path の region が wildcard":  swap(`sso.amazonaws.com/ap-northeast-1/`, `sso.amazonaws.com/*/`),
		"読み手の permission set の名前が違う":            swap(reader, `/AWSReservedSSO_tabp-terraform-apply_*"`),
		"読み手の permission set の名前を問わない":          swap(reader, `/AWSReservedSSO_*"`),
		"読み手の role の path に region が無い":         swap(`sso.amazonaws.com/ap-northeast-1/`, `sso.amazonaws.com/`),
		"読み手に kms:GenerateDataKey が入る":          swap(`"Action":"kms:Decrypt"`, `"Action":["kms:Decrypt","kms:GenerateDataKey"]`),
		"読み手の object に state Bucket が入る":        swap(`["`+ab+`/*","`+pb+`/*"]`, `["`+ab+`/*","`+pb+`/*","`+sb+`/*"]`),
		"読み手の object が1つの Bucket だけ":            swap(`["`+ab+`/*","`+pb+`/*"]`, `["`+ab+`/*"]`),
		"委任の文が無い":                               {"Statement": nil},
	} {
		t.Run(name+"なら偽", func(t *testing.T) {
			t.Parallel()

			assert.False(t, outputKeyPolicy(d, n))
		})
	}

	t.Run("us-east-1 では、読み手の role の path に region が入らない", func(t *testing.T) {
		t.Parallel()

		e := newNames(verifyOptions{project: testProject, region: "us-east-1"}, testAccount)
		east := strings.ReplaceAll(outputKeyPolicyDoc(), "ap-northeast-1", "us-east-1")

		require.Contains(t, east, "sso.amazonaws.com/us-east-1/")
		assert.False(t, outputKeyPolicy(doc(east), e), "region の入った path")
		assert.True(t, outputKeyPolicy(doc(strings.Replace(east, "sso.amazonaws.com/us-east-1/", "sso.amazonaws.com/", 1)), e))
	})
}

func Test_activeSymmetricKey(t *testing.T) {
	t.Parallel()

	obj := func(s string) map[string]any {
		v, ok := decode(t, s).(map[string]any)
		require.True(t, ok)

		return v
	}

	assert.True(t, activeSymmetricKey(obj(describeKeyBody)))

	for name, tc := range map[string][2]string{
		"無効":         {`"Enabled"`, `"PendingDeletion"`},
		"非対称の鍵":      {`"SYMMETRIC_DEFAULT"`, `"RSA_2048"`},
		"署名の鍵":       {`"ENCRYPT_DECRYPT"`, `"SIGN_VERIFY"`},
		"複数リージョン":    {`"MultiRegion":false`, `"MultiRegion":true`},
		"外部の素材":      {`"AWS_KMS"`, `"EXTERNAL"`},
		"Origin が無い": {`,"Origin":"AWS_KMS"`, ``},
	} {
		t.Run(name+"なら偽", func(t *testing.T) {
			t.Parallel()

			require.Contains(t, describeKeyBody, tc[0])
			assert.False(t, activeSymmetricKey(obj(strings.Replace(describeKeyBody, tc[0], tc[1], 1))))
		})
	}

	assert.False(t, activeSymmetricKey(obj(`{}`)), "KeyMetadata が無い")
}

func Test_yearlyRotation(t *testing.T) {
	t.Parallel()

	obj := func(s string) map[string]any {
		v, ok := decode(t, s).(map[string]any)
		require.True(t, ok)

		return v
	}

	assert.True(t, yearlyRotation(obj(`{"KeyRotationEnabled":true,"RotationPeriodInDays":365}`)))
	assert.False(t, yearlyRotation(obj(`{"KeyRotationEnabled":true,"RotationPeriodInDays":364}`)))
	assert.False(t, yearlyRotation(obj(`{"KeyRotationEnabled":true,"RotationPeriodInDays":366}`)))
	assert.False(t, yearlyRotation(obj(`{"KeyRotationEnabled":false,"RotationPeriodInDays":365}`)))
	assert.False(t, yearlyRotation(obj(`{"KeyRotationEnabled":"true","RotationPeriodInDays":365}`)), "真偽値でない")
	assert.False(t, yearlyRotation(obj(`{}`)))
}

func Test_stage4Steps(t *testing.T) {
	t.Parallel()

	n := testNames("")

	t.Run("実行者なしで、すべて ok", func(t *testing.T) {
		t.Parallel()

		steps := stage4Steps(n, retentionReader(retentionFile))
		lines, err := runStepLines(t, verifyFake(t, stage4Responses(t, stateBucketPolicy), nil), steps)

		require.NoError(t, err)
		assert.Len(t, steps, stage4Count)
		assert.Equal(t, append(okLines(stage4Descs(noExecutorDesc)), "# 結果: 29 件のうち NG 0 件"), lines)
	})

	t.Run("IAM Identity Center の policy が apply-identity と plan に付いていても、すべて ok", func(t *testing.T) {
		t.Parallel()

		ic := map[string]awsResult{
			jsonKey("iam", "list-attached-role-policies", "--role-name", "tabp-admin-ci-apply-identity"): okResult(`{"AttachedPolicies":[{"PolicyName":"tabp-admin-ci-apply-identity-manage"},{"PolicyName":"tabp-admin-ci-apply-identity-members"},{"PolicyName":"tabp-admin-ci-apply-identity-governance"},{"PolicyName":"tabp-admin-ci-apply-identity-governance-2"},{"PolicyName":"tabp-admin-ci-apply-identity-governance-4"},{"PolicyName":"tabp-admin-ci-apply-identity-governance-3"},{"PolicyName":"tabp-admin-ci-governance-read"},{"PolicyName":"tabp-admin-ci-governance-read-3"}]}`),
			jsonKey("iam", "list-attached-role-policies", "--role-name", "tabp-admin-ci-plan"):           okResult(`{"AttachedPolicies":[{"PolicyName":"tabp-admin-ci-governance-read-2"},{"PolicyName":"tabp-admin-ci-governance-read"},{"PolicyName":"tabp-admin-ci-governance-read-3"},{"PolicyName":"tabp-admin-ci-apply-workload-read-2"},{"PolicyName":"tabp-admin-ci-apply-workload-read"}]}`),
		}
		lines, err := runStepLines(t, verifyFake(t, stage4Responses(t, stateBucketPolicy), ic), stage4Steps(n, retentionReader(retentionFile)))

		require.NoError(t, err)
		assert.Equal(t, append(okLines(stage4Descs(noExecutorDesc)), "# 結果: 29 件のうち NG 0 件"), lines)
	})

	t.Run("実行者ありで、すべて ok", func(t *testing.T) {
		t.Parallel()

		policy := strings.Replace(stateBucketPolicy, `"arn:aws:iam::123456789012:role/tabp-admin-ci-apply"]`, `"arn:aws:iam::123456789012:role/tabp-admin-ci-apply","arn:aws:iam::123456789012:user/bob"]`, 1)
		steps := stage4Steps(testNames("bob"), retentionReader(retentionFile))
		lines, err := runStepLines(t, verifyFake(t, stage4Responses(t, policy), nil), steps)

		require.NoError(t, err)
		assert.Len(t, steps, stage4Count)
		assert.Equal(t, append(okLines(stage4Descs(executorDesc)), "# 結果: 29 件のうち NG 0 件"), lines)
	})

	t.Run("実行者なしで、Bucket Policy に IAM user が在れば NG", func(t *testing.T) {
		t.Parallel()

		policy := strings.Replace(stateBucketPolicy, `role/tabp-admin-ci-apply"]`, `role/tabp-admin-ci-apply","arn:aws:iam::123456789012:user/bob"]`, 1)
		lines, err := runStepLines(t, verifyFake(t, stage4Responses(t, policy), nil), stage4Steps(n, retentionReader(retentionFile)))

		require.ErrorIs(t, err, errMismatch)
		assert.Contains(t, lines, "NG  "+noExecutorDesc)
	})

	t.Run("実行者ありで、例外に実行者が無ければ NG", func(t *testing.T) {
		t.Parallel()

		lines, err := runStepLines(t, verifyFake(t, stage4Responses(t, stateBucketPolicy), nil), stage4Steps(testNames("bob"), retentionReader(retentionFile)))

		require.ErrorIs(t, err, errMismatch)
		assert.Contains(t, lines, "NG  "+executorDesc)
	})

	t.Run("保持日数を決められなければ、lifecycle を読まずに理由を添えた NG で、日数を ? にする", func(t *testing.T) {
		t.Parallel()

		r := stage4Responses(t, stateBucketPolicy)
		delete(r, s3Key("get-bucket-lifecycle-configuration", testBucket))

		lines, err := runStepLines(t, verifyFake(t, r, nil), stage4Steps(n, retentionReader("")))

		require.ErrorIs(t, err, errMismatch)
		assert.Contains(t, lines, "NG  lifecycle が規則1つ（版の保持 ? 日、delete marker の掃除、未完了の multipart の中止 1 日）（"+
			identityMain+" の state_noncurrent_version_retention_days の代入が1か所ではない（0 か所））")
	})

	t.Run("Bucket Policy を読めなければ、それを読む2行が理由を添えた NG", func(t *testing.T) {
		t.Parallel()

		f := verifyFake(t, stage4Responses(t, stateBucketPolicy), map[string]awsResult{s3Key("get-bucket-policy", testBucket): awsError("NoSuchBucketPolicy")})

		lines, err := runStepLines(t, f, stage4Steps(n, retentionReader(retentionFile)))

		require.ErrorIs(t, err, errMismatch)
		assert.Contains(t, lines, "NG  state Bucket の Bucket Policy の文がすべて Deny で、TLS でない要求を拒む文が在る（呼び出しが失敗: An error occurred (NoSuchBucketPolicy) when calling the X operation: detail）")
		assert.Contains(t, lines, "NG  "+noExecutorDesc+"（呼び出しが失敗: An error occurred (NoSuchBucketPolicy) when calling the X operation: detail）")
		assert.Equal(t, "# 結果: 29 件のうち NG 2 件", lines[len(lines)-1])
	})

	for name, tc := range map[string]struct {
		key  string
		body string
		desc string
	}{
		"OIDC の audience が2つ": {jsonKey("iam", "get-open-id-connect-provider", "--open-id-connect-provider-arn", "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"),
			`{"ClientIDList":["sts.amazonaws.com","x"]}`, "OIDC provider の ClientIDList が sts.amazonaws.com だけ"},
		"inline policy が2つ": {jsonKey("iam", "list-role-policies", "--role-name", "tabp-admin-ci-plan"), `{"PolicyNames":["plan","x"]}`,
			"role tabp-admin-ci-plan の inline policy が plan だけ"},
		"inline policy が文字列": {jsonKey("iam", "list-role-policies", "--role-name", "tabp-admin-ci-plan"), `{"PolicyNames":"plan"}`,
			"role tabp-admin-ci-plan の inline policy が plan だけ"},
		"apply-identity に委任管理者の指定の読み取りが無い": {jsonKey("iam", "list-attached-role-policies", "--role-name", "tabp-admin-ci-apply-identity"),
			`{"AttachedPolicies":[{"PolicyName":"tabp-admin-ci-apply-identity-governance"},{"PolicyName":"tabp-admin-ci-apply-identity-governance-2"},{"PolicyName":"tabp-admin-ci-apply-identity-governance-4"},{"PolicyName":"tabp-admin-ci-apply-identity-manage"},{"PolicyName":"tabp-admin-ci-apply-identity-members"},{"PolicyName":"tabp-admin-ci-governance-read"}]}`,
			"role tabp-admin-ci-apply-identity に付く managed policy が、統制の policy と委任管理者の policy と account status report の policy と manage の policy とメンバーの role の policy と統制の読み取りの policy と委任管理者の指定の読み取りの policy だけ（IAM Identity Center を有効にした後は、加えて Identity Center の書き込みと読み取りを持つ policy）"},
		"Identity Center を有効にした後の apply-identity に委任管理者の指定の読み取りが無い": {jsonKey("iam", "list-attached-role-policies", "--role-name", "tabp-admin-ci-apply-identity"),
			`{"AttachedPolicies":[{"PolicyName":"tabp-admin-ci-apply-identity-governance"},{"PolicyName":"tabp-admin-ci-apply-identity-governance-2"},{"PolicyName":"tabp-admin-ci-apply-identity-governance-3"},{"PolicyName":"tabp-admin-ci-apply-identity-governance-4"},{"PolicyName":"tabp-admin-ci-apply-identity-manage"},{"PolicyName":"tabp-admin-ci-apply-identity-members"},{"PolicyName":"tabp-admin-ci-governance-read"}]}`,
			"role tabp-admin-ci-apply-identity に付く managed policy が、統制の policy と委任管理者の policy と account status report の policy と manage の policy とメンバーの role の policy と統制の読み取りの policy と委任管理者の指定の読み取りの policy だけ（IAM Identity Center を有効にした後は、加えて Identity Center の書き込みと読み取りを持つ policy）"},
		"plan に委任管理者の指定の読み取りが無い": {jsonKey("iam", "list-attached-role-policies", "--role-name", "tabp-admin-ci-plan"),
			`{"AttachedPolicies":[{"PolicyName":"tabp-admin-ci-apply-workload-read"},{"PolicyName":"tabp-admin-ci-apply-workload-read-2"},{"PolicyName":"tabp-admin-ci-governance-read"}]}`,
			"role tabp-admin-ci-plan に付く managed policy が、workload の2つの読み取りの policy と統制の読み取りの policy と委任管理者の指定の読み取りの policy だけ（IAM Identity Center を有効にした後は、加えて Identity Center の読み取りの policy）"},
		"Identity Center を有効にした後の plan に委任管理者の指定の読み取りが無い": {jsonKey("iam", "list-attached-role-policies", "--role-name", "tabp-admin-ci-plan"),
			`{"AttachedPolicies":[{"PolicyName":"tabp-admin-ci-apply-workload-read"},{"PolicyName":"tabp-admin-ci-apply-workload-read-2"},{"PolicyName":"tabp-admin-ci-governance-read"},{"PolicyName":"tabp-admin-ci-governance-read-2"}]}`,
			"role tabp-admin-ci-plan に付く managed policy が、workload の2つの読み取りの policy と統制の読み取りの policy と委任管理者の指定の読み取りの policy だけ（IAM Identity Center を有効にした後は、加えて Identity Center の読み取りの policy）"},
		"apply-identity に manage が無い": {jsonKey("iam", "list-attached-role-policies", "--role-name", "tabp-admin-ci-apply-identity"),
			`{"AttachedPolicies":[{"PolicyName":"tabp-admin-ci-apply-identity-governance"},{"PolicyName":"tabp-admin-ci-apply-identity-governance-2"},{"PolicyName":"tabp-admin-ci-apply-identity-governance-4"},{"PolicyName":"tabp-admin-ci-apply-identity-members"},{"PolicyName":"tabp-admin-ci-governance-read"},{"PolicyName":"tabp-admin-ci-governance-read-3"}]}`,
			"role tabp-admin-ci-apply-identity に付く managed policy が、統制の policy と委任管理者の policy と account status report の policy と manage の policy とメンバーの role の policy と統制の読み取りの policy と委任管理者の指定の読み取りの policy だけ（IAM Identity Center を有効にした後は、加えて Identity Center の書き込みと読み取りを持つ policy）"},
		"apply-identity に account status report の policy が無い": {jsonKey("iam", "list-attached-role-policies", "--role-name", "tabp-admin-ci-apply-identity"),
			`{"AttachedPolicies":[{"PolicyName":"tabp-admin-ci-apply-identity-governance"},{"PolicyName":"tabp-admin-ci-apply-identity-governance-2"},{"PolicyName":"tabp-admin-ci-apply-identity-manage"},{"PolicyName":"tabp-admin-ci-apply-identity-members"},{"PolicyName":"tabp-admin-ci-governance-read"},{"PolicyName":"tabp-admin-ci-governance-read-3"}]}`,
			"role tabp-admin-ci-apply-identity に付く managed policy が、統制の policy と委任管理者の policy と account status report の policy と manage の policy とメンバーの role の policy と統制の読み取りの policy と委任管理者の指定の読み取りの policy だけ（IAM Identity Center を有効にした後は、加えて Identity Center の書き込みと読み取りを持つ policy）"},
		"Identity Center を有効にした後の apply-identity に account status report の policy が無い": {jsonKey("iam", "list-attached-role-policies", "--role-name", "tabp-admin-ci-apply-identity"),
			`{"AttachedPolicies":[{"PolicyName":"tabp-admin-ci-apply-identity-governance"},{"PolicyName":"tabp-admin-ci-apply-identity-governance-2"},{"PolicyName":"tabp-admin-ci-apply-identity-governance-3"},{"PolicyName":"tabp-admin-ci-apply-identity-manage"},{"PolicyName":"tabp-admin-ci-apply-identity-members"},{"PolicyName":"tabp-admin-ci-governance-read"},{"PolicyName":"tabp-admin-ci-governance-read-3"}]}`,
			"role tabp-admin-ci-apply-identity に付く managed policy が、統制の policy と委任管理者の policy と account status report の policy と manage の policy とメンバーの role の policy と統制の読み取りの policy と委任管理者の指定の読み取りの policy だけ（IAM Identity Center を有効にした後は、加えて Identity Center の書き込みと読み取りを持つ policy）"},
		"apply-identity に members が無い": {jsonKey("iam", "list-attached-role-policies", "--role-name", "tabp-admin-ci-apply-identity"),
			`{"AttachedPolicies":[{"PolicyName":"tabp-admin-ci-apply-identity-governance"},{"PolicyName":"tabp-admin-ci-apply-identity-governance-2"},{"PolicyName":"tabp-admin-ci-apply-identity-governance-4"},{"PolicyName":"tabp-admin-ci-apply-identity-manage"},{"PolicyName":"tabp-admin-ci-governance-read"},{"PolicyName":"tabp-admin-ci-governance-read-3"}]}`,
			"role tabp-admin-ci-apply-identity に付く managed policy が、統制の policy と委任管理者の policy と account status report の policy と manage の policy とメンバーの role の policy と統制の読み取りの policy と委任管理者の指定の読み取りの policy だけ（IAM Identity Center を有効にした後は、加えて Identity Center の書き込みと読み取りを持つ policy）"},
		"apply-identity に余分な policy": {jsonKey("iam", "list-attached-role-policies", "--role-name", "tabp-admin-ci-apply-identity"),
			`{"AttachedPolicies":[{"PolicyName":"tabp-admin-ci-apply-identity-governance"},{"PolicyName":"tabp-admin-ci-apply-identity-governance-2"},{"PolicyName":"tabp-admin-ci-apply-identity-governance-4"},{"PolicyName":"tabp-admin-ci-apply-identity-manage"},{"PolicyName":"tabp-admin-ci-apply-identity-members"},{"PolicyName":"tabp-admin-ci-governance-read"},{"PolicyName":"tabp-admin-ci-governance-read-3"},{"PolicyName":"x"}]}`,
			"role tabp-admin-ci-apply-identity に付く managed policy が、統制の policy と委任管理者の policy と account status report の policy と manage の policy とメンバーの role の policy と統制の読み取りの policy と委任管理者の指定の読み取りの policy だけ（IAM Identity Center を有効にした後は、加えて Identity Center の書き込みと読み取りを持つ policy）"},
		"apply-identity に Identity Center の読み取りの policy も付く": {jsonKey("iam", "list-attached-role-policies", "--role-name", "tabp-admin-ci-apply-identity"),
			`{"AttachedPolicies":[{"PolicyName":"tabp-admin-ci-apply-identity-governance"},{"PolicyName":"tabp-admin-ci-apply-identity-governance-2"},{"PolicyName":"tabp-admin-ci-apply-identity-governance-4"},{"PolicyName":"tabp-admin-ci-apply-identity-governance-3"},{"PolicyName":"tabp-admin-ci-apply-identity-manage"},{"PolicyName":"tabp-admin-ci-apply-identity-members"},{"PolicyName":"tabp-admin-ci-governance-read"},{"PolicyName":"tabp-admin-ci-governance-read-3"},{"PolicyName":"tabp-admin-ci-governance-read-2"}]}`,
			"role tabp-admin-ci-apply-identity に付く managed policy が、統制の policy と委任管理者の policy と account status report の policy と manage の policy とメンバーの role の policy と統制の読み取りの policy と委任管理者の指定の読み取りの policy だけ（IAM Identity Center を有効にした後は、加えて Identity Center の書き込みと読み取りを持つ policy）"},
		"apply-identity に Identity Center の読み取りの policy だけ": {jsonKey("iam", "list-attached-role-policies", "--role-name", "tabp-admin-ci-apply-identity"),
			`{"AttachedPolicies":[{"PolicyName":"tabp-admin-ci-apply-identity-governance"},{"PolicyName":"tabp-admin-ci-apply-identity-governance-2"},{"PolicyName":"tabp-admin-ci-apply-identity-governance-4"},{"PolicyName":"tabp-admin-ci-apply-identity-manage"},{"PolicyName":"tabp-admin-ci-apply-identity-members"},{"PolicyName":"tabp-admin-ci-governance-read"},{"PolicyName":"tabp-admin-ci-governance-read-3"},{"PolicyName":"tabp-admin-ci-governance-read-2"}]}`,
			"role tabp-admin-ci-apply-identity に付く managed policy が、統制の policy と委任管理者の policy と account status report の policy と manage の policy とメンバーの role の policy と統制の読み取りの policy と委任管理者の指定の読み取りの policy だけ（IAM Identity Center を有効にした後は、加えて Identity Center の書き込みと読み取りを持つ policy）"},
		"plan に Identity Center の書き込みの policy": {jsonKey("iam", "list-attached-role-policies", "--role-name", "tabp-admin-ci-plan"),
			`{"AttachedPolicies":[{"PolicyName":"tabp-admin-ci-apply-workload-read"},{"PolicyName":"tabp-admin-ci-apply-workload-read-2"},{"PolicyName":"tabp-admin-ci-apply-identity-governance-3"},{"PolicyName":"tabp-admin-ci-governance-read"},{"PolicyName":"tabp-admin-ci-governance-read-3"}]}`,
			"role tabp-admin-ci-plan に付く managed policy が、workload の2つの読み取りの policy と統制の読み取りの policy と委任管理者の指定の読み取りの policy だけ（IAM Identity Center を有効にした後は、加えて Identity Center の読み取りの policy）"},
		"apply に余分な policy": {jsonKey("iam", "list-attached-role-policies", "--role-name", "tabp-admin-ci-apply"),
			`{"AttachedPolicies":[{"PolicyName":"tabp-admin-ci-apply-workload"},{"PolicyName":"tabp-admin-ci-apply-workload-2"},{"PolicyName":"tabp-admin-ci-apply-workload-read"},{"PolicyName":"tabp-admin-ci-apply-workload-read-2"},{"PolicyName":"x"}]}`,
			"role tabp-admin-ci-apply に付く managed policy が、workload の5つの policy だけ"},
		"plan に統制の読み取りが無い": {jsonKey("iam", "list-attached-role-policies", "--role-name", "tabp-admin-ci-plan"),
			`{"AttachedPolicies":[{"PolicyName":"tabp-admin-ci-apply-workload-read"},{"PolicyName":"tabp-admin-ci-apply-workload-read-2"},{"PolicyName":"tabp-admin-ci-governance-read-3"}]}`,
			"role tabp-admin-ci-plan に付く managed policy が、workload の2つの読み取りの policy と統制の読み取りの policy と委任管理者の指定の読み取りの policy だけ（IAM Identity Center を有効にした後は、加えて Identity Center の読み取りの policy）"},
		"unlock に policy が付く": {jsonKey("iam", "list-attached-role-policies", "--role-name", "tabp-admin-ci-unlock"),
			`{"AttachedPolicies":[{"PolicyName":"x"}]}`, "role tabp-admin-ci-unlock に managed policy が付いていない"},
		"鍵が無効": {jsonKey("kms", "describe-key", "--key-id", testAlias), strings.Replace(describeKeyBody, `"Enabled"`, `"Disabled"`, 1),
			"state の鍵が有効な対称鍵（単一リージョン、AWS_KMS）"},
		"鍵が複数リージョン": {jsonKey("kms", "describe-key", "--key-id", testAlias), strings.Replace(describeKeyBody, `"MultiRegion":false`, `"MultiRegion":true`, 1),
			"state の鍵が有効な対称鍵（単一リージョン、AWS_KMS）"},
		"鍵が外部の素材": {jsonKey("kms", "describe-key", "--key-id", testAlias), strings.Replace(describeKeyBody, `"AWS_KMS"`, `"EXTERNAL"`, 1),
			"state の鍵が有効な対称鍵（単一リージョン、AWS_KMS）"},
		"出力の鍵が無効": {jsonKey("kms", "describe-key", "--key-id", testOutputAlias), strings.Replace(describeOutputKeyBody, `"Enabled"`, `"Disabled"`, 1),
			"出力の鍵が有効な対称鍵（単一リージョン、AWS_KMS）"},
		"出力の鍵の rotation が 90 日": {jsonKey("kms", "get-key-rotation-status", "--key-id", testOutputKeyARN), `{"KeyRotationEnabled":true,"RotationPeriodInDays":90}`,
			"出力の鍵の自動 rotation が 365 日"},
		"組織が請求だけ":             {jsonKey("organizations", "describe-organization"), `{"Organization":{"FeatureSet":"CONSOLIDATED_BILLING"}}`, "組織の FeatureSet が ALL"},
		"break-glass にアクセスキー": {jsonKey("iam", "list-access-keys", "--user-name", "break-glass-2"), `{"AccessKeyMetadata":[{}]}`, "IAM user break-glass-2 がアクセスキーを持たない"},
		"MFA を求めない文が在る": {jsonKey("iam", "get-role", "--role-name", "tabp-break-glass"),
			`{"Role":{"AssumeRolePolicyDocument":{"Statement":[{"Condition":{"Bool":{"aws:MultiFactorAuthPresent":"true"}}},{"Effect":"Allow"}]}}}`,
			"role tabp-break-glass の信頼条件が MFA を求める"},
		"信頼条件の文が無い":          {jsonKey("iam", "get-role", "--role-name", "tabp-break-glass"), `{"Role":{"AssumeRolePolicyDocument":{"Statement":[]}}}`, "role tabp-break-glass の信頼条件が MFA を求める"},
		"rotation が 90 日":    {jsonKey("kms", "get-key-rotation-status", "--key-id", testKeyARN), `{"KeyRotationEnabled":true,"RotationPeriodInDays":90}`, "state の鍵の自動 rotation が 365 日"},
		"rotation が無効":       {jsonKey("kms", "get-key-rotation-status", "--key-id", testKeyARN), `{"KeyRotationEnabled":false,"RotationPeriodInDays":365}`, "state の鍵の自動 rotation が 365 日"},
		"lifecycle の保持日数が違う": {s3Key("get-bucket-lifecycle-configuration", testBucket), strings.Replace(lifecycleBody, `"NoncurrentDays":90`, `"NoncurrentDays":30`, 1), lifecycleDesc},
		"ClientIDList が無い": {jsonKey("iam", "get-open-id-connect-provider", "--open-id-connect-provider-arn", "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"),
			`{}`, "OIDC provider の ClientIDList が sts.amazonaws.com だけ"},
		"ClientIDList が null": {jsonKey("iam", "get-open-id-connect-provider", "--open-id-connect-provider-arn", "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"),
			`{"ClientIDList":null}`, "OIDC provider の ClientIDList が sts.amazonaws.com だけ"},
		"AccessKeyMetadata が無い":    {jsonKey("iam", "list-access-keys", "--user-name", "break-glass-1"), `{}`, "IAM user break-glass-1 がアクセスキーを持たない"},
		"AccessKeyMetadata が null": {jsonKey("iam", "list-access-keys", "--user-name", "break-glass-1"), `{"AccessKeyMetadata":null}`, "IAM user break-glass-1 がアクセスキーを持たない"},
		"rotation の項目が無い":          {jsonKey("kms", "get-key-rotation-status", "--key-id", testKeyARN), `{}`, "state の鍵の自動 rotation が 365 日"},
		"rotation の日数が null":       {jsonKey("kms", "get-key-rotation-status", "--key-id", testKeyARN), `{"KeyRotationEnabled":true,"RotationPeriodInDays":null}`, "state の鍵の自動 rotation が 365 日"},
		"Chatbot の service-linked role の path が違う": {jsonKey("iam", "get-role", "--role-name", "AWSServiceRoleForAWSChatbot"),
			`{"Role":{"Path":"/"}}`, "Chatbot の service-linked role の path が /aws-service-role/management.chatbot.amazonaws.com/"},
		"Chatbot の service-linked role の path が無い": {jsonKey("iam", "get-role", "--role-name", "AWSServiceRoleForAWSChatbot"),
			`{"Role":{}}`, "Chatbot の service-linked role の path が /aws-service-role/management.chatbot.amazonaws.com/"},
		"GuardDuty の service-linked role の path が違う": {jsonKey("iam", "get-role", "--role-name", "AWSServiceRoleForAmazonGuardDuty"),
			`{"Role":{"Path":"/"}}`, "GuardDuty の service-linked role の path が /aws-service-role/guardduty.amazonaws.com/"},
		"GuardDuty の service-linked role の path が無い": {jsonKey("iam", "get-role", "--role-name", "AWSServiceRoleForAmazonGuardDuty"),
			`{"Role":{}}`, "GuardDuty の service-linked role の path が /aws-service-role/guardduty.amazonaws.com/"},
	} {
		t.Run(name+"なら NG", func(t *testing.T) {
			t.Parallel()

			lines, err := runStepLines(t, verifyFake(t, stage4Responses(t, stateBucketPolicy), map[string]awsResult{tc.key: okResult(tc.body)}),
				stage4Steps(n, retentionReader(retentionFile)))

			require.ErrorIs(t, err, errMismatch)
			assert.Contains(t, lines, "NG  "+tc.desc)
			assert.Equal(t, "# 結果: 29 件のうち NG 1 件", lines[len(lines)-1])
		})
	}

	t.Run("出力の鍵の Key Policy が state の鍵のものなら、その行だけ NG", func(t *testing.T) {
		t.Parallel()

		f := verifyFake(t, stage4Responses(t, stateBucketPolicy), map[string]awsResult{
			jsonKey("kms", "get-key-policy", "--key-id", testOutputKeyARN, "--policy-name", "default"): policyResult(t, keyPolicyDoc()),
		})

		lines, err := runStepLines(t, f, stage4Steps(n, retentionReader(retentionFile)))

		require.ErrorIs(t, err, errMismatch)
		assert.Contains(t, lines, "NG  "+outputKeyPolicyDesc)
		assert.Equal(t, "# 結果: 29 件のうち NG 1 件", lines[len(lines)-1])
	})

	t.Run("Key Policy が7文の形でなければ NG", func(t *testing.T) {
		t.Parallel()

		f := verifyFake(t, stage4Responses(t, stateBucketPolicy), map[string]awsResult{
			jsonKey("kms", "get-key-policy", "--key-id", testKeyARN, "--policy-name", "default"): policyResult(t, `{"Statement":[]}`),
		})

		lines, err := runStepLines(t, f, stage4Steps(n, retentionReader(retentionFile)))

		require.ErrorIs(t, err, errMismatch)
		assert.Contains(t, lines, "NG  "+keyPolicyDesc)
	})

	for name, tc := range map[string]struct {
		alias, label string
		descs        []string
		total        string
	}{
		"state の鍵": {testAlias, "state の鍵", []string{"state の鍵の自動 rotation が 365 日", keyPolicyDesc}, "4"},
		"出力の鍵":     {testOutputAlias, "出力の鍵", []string{"出力の鍵の自動 rotation が 365 日", outputKeyPolicyDesc}, "5"},
	} {
		t.Run(name+"の ARN を読めなければ、rotation と Key Policy の行は理由を添えた NG", func(t *testing.T) {
			t.Parallel()

			f := verifyFake(t, stage4Responses(t, stateBucketPolicy), map[string]awsResult{jsonKey("kms", "describe-key", "--key-id", tc.alias): awsError("NotFoundException")})

			lines, err := runStepLines(t, f, stage4Steps(n, retentionReader(retentionFile)))

			require.ErrorIs(t, err, errMismatch)

			for _, d := range tc.descs {
				assert.Contains(t, lines, "NG  "+d+"（"+tc.label+"の ARN を読めない: 呼び出しが失敗: An error occurred (NotFoundException) when calling the X operation: detail）")
			}

			// 鍵が有効な対称鍵の行と、既定の暗号化がその鍵の行も、同じ describe-key で NG になる。
			assert.Equal(t, "# 結果: 28 件のうち NG "+tc.total+" 件", lines[len(lines)-1])
		})
	}

	for name, tc := range map[string]struct {
		r     awsResult
		first string
	}{
		"応答がすべて空":    {okResult(""), "state の鍵の ARN を読めない: 応答を読めない"},
		"呼び出しがすべて失敗": {failed("An error occurred (AccessDenied)"), "state の鍵の ARN を読めない: 呼び出しが失敗: An error occurred (AccessDenied)"},
	} {
		t.Run(name+"なら、全行が NG", func(t *testing.T) {
			t.Parallel()

			allNG(t, stage4Steps(n, retentionReader(retentionFile)), stage4Descs(noExecutorDesc), tc.r, tc.first)
		})
	}
}

func Test_stage5Steps(t *testing.T) {
	t.Parallel()

	n := testNames("")

	t.Run("すべて ok", func(t *testing.T) {
		t.Parallel()

		steps := stage5Steps(n)
		lines, err := runStepLines(t, verifyFake(t, stage5Responses(t), nil), steps)

		require.NoError(t, err)
		assert.Len(t, steps, stage5Count)
		assert.Equal(t, append(okLines(stage5Descs), "# 結果: 5 件のうち NG 0 件"), lines)
	})

	for name, tc := range map[string]struct {
		key  string
		body awsResult
		line string
	}{
		"state が別の鍵で書かれている": {s3Key("head-object", testBucket, "--key", "identity/terraform.tfstate"),
			okResult(`{"ServerSideEncryption":"aws:kms","SSEKMSKeyId":"arn:aws:kms:ap-northeast-1:123456789012:key/other"}`), "NG  " + stage5Descs[3]},
		"state が SSE-S3 で書かれている": {s3Key("head-object", testBucket, "--key", "identity/terraform.tfstate"),
			okResult(`{"ServerSideEncryption":"AES256"}`), "NG  " + stage5Descs[3]},
		"例外に IAM user が残る": {s3Key("get-bucket-policy", testBucket),
			okResult(`{"Policy":"{\"Statement\":[{\"Condition\":{\"ArnNotEquals\":{\"aws:PrincipalArn\":\"arn:aws:iam::123456789012:user/bob\"}}}]}"}`), "NG  " + stage5Descs[4]},
	} {
		t.Run(name+"なら NG", func(t *testing.T) {
			t.Parallel()

			lines, err := runStepLines(t, verifyFake(t, stage5Responses(t), map[string]awsResult{tc.key: tc.body}), stage5Steps(n))

			require.ErrorIs(t, err, errMismatch)
			assert.Contains(t, lines, tc.line)
			assert.Equal(t, "# 結果: 5 件のうち NG 1 件", lines[len(lines)-1])
		})
	}

	for name, tc := range map[string]struct {
		alias string
		label string
		rows  []int
	}{
		"state の鍵": {testAlias, "state の鍵", []int{0, 3}},
		"出力の鍵":     {testOutputAlias, "出力の鍵", []int{1, 2}},
	} {
		t.Run(name+"の ARN を読めなければ、その鍵と比べる2行だけが理由を添えた NG", func(t *testing.T) {
			t.Parallel()

			f := verifyFake(t, stage5Responses(t), map[string]awsResult{jsonKey("kms", "describe-key", "--key-id", tc.alias): awsError("NotFoundException")})

			lines, err := runStepLines(t, f, stage5Steps(n))

			require.ErrorIs(t, err, errMismatch)

			for _, i := range tc.rows {
				assert.Equal(t, "NG  "+stage5Descs[i]+"（"+tc.label+"の ARN を読めない: 呼び出しが失敗: An error occurred (NotFoundException) when calling the X operation: detail）", lines[i])
			}

			assert.Equal(t, "# 結果: 5 件のうち NG 2 件", lines[len(lines)-1])
		})
	}

	for name, tc := range map[string]struct {
		r     awsResult
		first string
	}{
		"応答がすべて空":    {okResult(""), "state の鍵の ARN を読めない: 応答を読めない"},
		"呼び出しがすべて失敗": {failed("An error occurred (AccessDenied)"), "state の鍵の ARN を読めない: 呼び出しが失敗: An error occurred (AccessDenied)"},
	} {
		t.Run(name+"なら、全行が NG", func(t *testing.T) {
			t.Parallel()

			allNG(t, stage5Steps(n), stage5Descs, tc.r, tc.first)
		})
	}
}

func Test_accountDelegation(t *testing.T) {
	t.Parallel()

	n := testNames("")
	stmts := func(s string) []any {
		v, ok := decode(t, `[`+s+`]`).([]any)
		require.True(t, ok)

		return v
	}
	head := `{"Sid":"AccountKeyAdministration","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:root"},"Action":`

	t.Run("委任の文が、条件なしで管理の21 Action だけを許せば真（並びは問わない）", func(t *testing.T) {
		t.Parallel()

		var reversed []string

		require.NoError(t, json.Unmarshal([]byte(administrationActions), &reversed))
		slices.Reverse(reversed)

		assert.True(t, accountDelegation(stmts(head+administrationActions+`,"Resource":"*"}`), n))
		assert.True(t, accountDelegation(stmts(head+jsonOf(reversed)+`,"Resource":"*"}`), n))
	})

	for name, s := range map[string]string{
		"kms:* を許す":            head + `"kms:*","Resource":"*"}`,
		"暗号操作が入る":              head + strings.Replace(administrationActions, `]`, `,"kms:Decrypt"]`, 1) + `,"Resource":"*"}`,
		"別のアカウントへの委任":          strings.Replace(head, "123456789012", "210987654321", 1) + administrationActions + `,"Resource":"*"}`,
		"Deny":                 strings.Replace(head, "Allow", "Deny", 1) + administrationActions + `,"Resource":"*"}`,
		"委任の文が無い":              `{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:role/x"},"Action":` + administrationActions + `,"Resource":"*"}`,
		"委任を条件で絞る":             head + administrationActions + `,"Resource":"*","Condition":{"ArnEquals":{"aws:PrincipalArn":"arn:aws:iam::123456789012:role/x"}}}`,
		"委任の Resource が鍵の ARN": head + administrationActions + `,"Resource":"arn:aws:kms:ap-northeast-1:123456789012:key/x"}`,
		"委任が NotResource":      head + administrationActions + `,"NotResource":"x"}`,
	} {
		t.Run(name+"なら偽", func(t *testing.T) {
			t.Parallel()

			assert.False(t, accountDelegation(stmts(s), n))
		})
	}
}

func Test_unconditioned(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		s    any
		want bool
	}{
		"Sid・Effect・Principal・Action・Resource \"*\" だけ": {map[string]any{"Sid": "x", "Effect": "Allow", "Principal": "p", "Action": "a", "Resource": "*"}, true},
		"Sid が無い":          {map[string]any{"Effect": "Allow", "Principal": "p", "Action": "a", "Resource": "*"}, true},
		"Condition を持つ":    {map[string]any{"Effect": "Allow", "Principal": "p", "Action": "a", "Resource": "*", "Condition": map[string]any{}}, false},
		"Resource が * でない": {map[string]any{"Effect": "Allow", "Principal": "p", "Action": "a", "Resource": "x"}, false},
		"Resource が無い":     {map[string]any{"Effect": "Allow", "Principal": "p", "Action": "a"}, false},
		"object でない":       {"x", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, ok := unconditioned(tc.s)

			assert.True(t, ok)
			assert.Equal(t, tc.want, got)
		})
	}
}
