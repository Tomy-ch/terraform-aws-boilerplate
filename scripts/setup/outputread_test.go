package main

import (
	"bytes"
	"encoding/base64"
	"maps"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/cientry"
)

const (
	orAccessTF = `locals {
	permission_sets = {
		read_only          = { managed_policy = "ReadOnlyAccess" }
		terraform_plan     = { managed_policy = "ReadOnlyAccess" }
		billing            = { managed_policy = "job-function/Billing" }
		organization_admin = { managed_policy = "AdministratorAccess" }
	}
}

resource "aws_ssoadmin_permission_set" "this" {
	for_each = local.permission_sets

	name = "${var.project}-${replace(each.key, "_", "-")}"
}
`
	orBackendTF = `locals {
	state_name         = "${var.project}-${var.env}-tfstate"
	identity_state_key = "identity/terraform.tfstate"
}

module "output_kms" {
	source = "../../modules/kms"

	name = "${var.project}-${var.env}-tfoutput"
}
`
	orBackendDecl = `terraform {
	backend "s3" {
		key    = "identity/terraform.tfstate"
		region = "ap-northeast-1"
	}
}
`
	orAccount   = "111111111111"
	orKeyARN    = "arn:aws:kms:ap-northeast-1:111111111111:key/marker-key-id"
	orPlan      = "tabp-dev-tfplan-111111111111-ap-northeast-1-an"
	orApply     = "tabp-dev-tfapply-111111111111-ap-northeast-1-an"
	orState     = "tabp-dev-tfstate-111111111111-ap-northeast-1-an"
	orPlanKey   = "pr/8/200-1-dev-identity.txt"
	orApplyKey  = "apply/300-1-dev-workload.txt"
	orStateKey  = "identity/terraform.tfstate"
	orReadOnly  = "tabp-ro"
	orOrgAdmin  = "tabp-oa-temp"
	orDescribe  = "kms describe-key --key-id alias/tabp-dev-tfoutput"
	orCallerSTS = "sts get-caller-identity"
)

func orRootTF(env, reader string) string {
	return `module "state_backend" {
	source = "../../../usecases/state-backend"

	project                           = "tabp"
	env                               = "` + env + `"
	output_reader_permission_set_name = "` + reader + `"
}
`
}

// orCIDefines は、ci.mk が種別ごとに1つ持つ define。
const orCIDefines = "define CI_PLAN\nx\nendef\ndefine CI_DRIFT\nx\nendef\ndefine CI_APPLY\nx\nendef\ndefine CI_UNLOCK\nx\nendef\n"

// orCIEntry は、ci.mk の入口1つ分の行。
func orCIEntry(kind, env, root, role string) string {
	target := "ci-" + kind + "-" + env + "-" + root

	return ".PHONY: " + target + " ## x\n" +
		target + ": TF_LOCAL_PROFILE := $(call CI_PROFILE," + env + "," + role + ")\n" +
		target + ":\n\t@$(call CI_" + strings.ToUpper(kind) + "," + env + "," + root + ")\n\n"
}

// orFiles は、dev の identity の plan と workload の apply の入口だけを持つ ci.mk と、宣言のファイル。
func orFiles() map[string]string {
	return map[string]string{
		path.Join(testUsecase, accessFile):       orAccessTF,
		"env/dev/identity/backend.tf":            orBackendDecl,
		"env/admin/identity/backend.tf":          orBackendDecl,
		"env/dev/identity/main.tf":               orRootTF("dev", "tabp-terraform-plan"),
		"env/admin/identity/main.tf":             orRootTF("admin", "tabp-terraform-plan"),
		"usecases/state-backend/main.tf":         orBackendTF,
		cientry.Makefile:                         orCIDefines + orCIEntry("plan", "dev", "identity", "plan") + orCIEntry("apply", "dev", "workload", "apply") + orCIEntry("apply", "admin", "identity", "apply-identity"),
		path.Join(testUsecase, "unrelated.tf"):   "",
		"env/dev/identity/unrelated-marker.auto": "",
	}
}

func orSSO(set string) string {
	return "arn:aws:sts::" + orAccount + ":assumed-role/AWSReservedSSO_" + set + "_0123456789abcdef/marker-session"
}

func orList(bucket, prefix string) string {
	return "s3api list-objects-v2 --bucket " + bucket + " --prefix " + prefix + " --expected-bucket-owner " + orAccount + " --no-paginate"
}

func orGet(bucket, key string) string {
	return "s3api get-object --bucket " + bucket + " --key " + key + " --expected-bucket-owner " + orAccount + " --checksum-mode ENABLED " + os.DevNull
}

func orListing(objs ...string) awsResult {
	items := make([]string, 0, len(objs)/2)
	for i := 0; i+1 < len(objs); i += 2 {
		items = append(items, `{"Key":"`+objs[i]+`","LastModified":"`+objs[i+1]+`"}`)
	}

	contents := ""
	if len(items) > 0 {
		contents = `,"Contents":[` + strings.Join(items, ",") + `]`
	}

	return ok(`{"KeyCount":` + strconv.Itoa(len(items)) + `,"IsTruncated":false` + contents + `}`)
}

func orObject(sse, keyID, checksum string, length string) awsResult {
	return ok(`{"ServerSideEncryption":"` + sse + `","SSEKMSKeyId":"` + keyID + `","ChecksumSHA256":"` + checksum + `","ContentLength":` + length + `}`)
}

func orChecksum() string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
}

func orDenied(t *testing.T) awsResult {
	t.Helper()

	return fail(t, "\nAn error occurred (AccessDenied) when calling the GetObject operation: User: arn:aws:sts::111111111111:assumed-role/marker/s is not authorized to perform: kms:Decrypt on resource: arn:aws:kms:ap-northeast-1:111111111111:key/marker-key-id")
}

// orWorld は、dev のアカウントで、読み手が2つの全文を読め、read-only が読めず、読み手が state を読めない世界に、over を
// 重ねる。
func orWorld(t *testing.T, over map[string]awsResult) *fakeAWS {
	t.Helper()

	m := map[string]awsResult{
		orCallerSTS:                              ok(`{"Account":"` + orAccount + `","Arn":"` + orSSO("tabp-terraform-plan") + `"}`),
		orCallerSTS + " --profile " + orReadOnly: ok(`{"Account":"` + orAccount + `","Arn":"` + orSSO("tabp-read-only") + `"}`),
		orDescribe:                               ok(`{"KeyMetadata":{"Arn":"` + orKeyARN + `","Enabled":true}}`),
		orList(orPlan, "pr/"): orListing(
			"pr/7/100-1-dev-identity.txt", "2026-12-06T00:00:00+00:00",
			orPlanKey, "2026-12-07T00:00:00+00:00",
			"pr/9/900-1-dev-workload.txt", "2026-12-08T00:00:00+00:00",
		),
		orList(orApply, "apply/"):                               orListing(orApplyKey, "2026-12-07T01:00:00+00:00"),
		orGet(orPlan, orPlanKey):                                orObject("aws:kms", orKeyARN, orChecksum(), "10"),
		orGet(orApply, orApplyKey):                              orObject("aws:kms", orKeyARN, orChecksum(), "20"),
		orGet(orPlan, orPlanKey) + " --profile " + orReadOnly:   orDenied(t),
		orGet(orApply, orApplyKey) + " --profile " + orReadOnly: orDenied(t),
		orList(orState, orStateKey):                             orListing(orStateKey, "2026-12-07T02:00:00+00:00"),
		orGet(orState, orStateKey):                              orDenied(t),
	}
	maps.Copy(m, over)

	return newFakeAWS(t, m)
}

func orOptions(f *fakeAWS, deny ...string) options {
	o := testOptions()
	o.usecase = testUsecase
	o.env = "dev"
	o.readFile = readFiles(orFiles())

	for _, p := range deny {
		o.denyAWS = append(o.denyAWS, &client{aws: f.fn(), region: testRegion, profile: p})
	}

	return o
}

// assertNoOutputIdentifiers は、出力と error の文に、12桁の数字・ARN・Bucket の名前・key・鍵の ID・session の名前・
// checksum が現れないことを見る。
func assertNoOutputIdentifiers(t *testing.T, out string, err error) {
	t.Helper()

	text := out
	if err != nil {
		text += "\n" + err.Error()
	}

	assert.NotRegexp(t, regexp.MustCompile(`[0-9]{12}`), text)

	for _, s := range []string{"arn:", "marker", "-an", ".txt", "terraform.tfstate", orChecksum(), "alias/"} {
		assert.NotContains(t, text, s)
	}
}

func Test_checkOutputRead(t *testing.T) {
	t.Parallel()

	t.Run("読み手が全文を読め、read-only が拒まれ、読み手が state を拒まれれば通す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		f := orWorld(t, nil)
		require.NoError(t, checkOutputRead(orOptions(f, orReadOnly), testClient(f), &out))
		assert.Equal(t, []string{
			"# env dev のアカウントの、plan と apply の出力の全文を読める主体と読めない主体の確認",
			"✅ 出力の鍵が Enabled で在る",
			"✅ plan の identity root の全文（pr/）: object が在る（無ければ、その入口の run を待ってやり直す）",
			"✅ plan の identity root の全文（pr/）: 読み手（tabp-terraform-plan）が最新の全文を取り出せる",
			"✅ plan の identity root の全文（pr/）: 取り出した全文が出力の鍵で暗号化され、空でなく、SHA-256 を持つ",
			"✅ plan の identity root の全文（pr/）: tabp-read-only は AccessDenied で読めない",
			"✅ apply の workload root の全文（apply/）: object が在る（無ければ、その入口の run を待ってやり直す）",
			"✅ apply の workload root の全文（apply/）: 読み手（tabp-terraform-plan）が最新の全文を取り出せる",
			"✅ apply の workload root の全文（apply/）: 取り出した全文が出力の鍵で暗号化され、空でなく、SHA-256 を持つ",
			"✅ apply の workload root の全文（apply/）: tabp-read-only は AccessDenied で読めない",
			"✅ identity root の state が在る",
			"✅ identity root の state: 読み手（tabp-terraform-plan）は AccessDenied で読めない",
		}, strings.Split(strings.TrimSpace(out.String()), "\n"))
		assertNoOutputIdentifiers(t, out.String(), nil)

		for _, c := range f.calls {
			bare := stripCommon(c)
			if op(bare) != "s3api get-object" {
				continue
			}

			assert.Contains(t, bare, os.DevNull, strings.Join(bare, " "))
			assert.Equal(t, orAccount, bare[slices.Index(bare, "--expected-bucket-owner")+1])
		}
	})

	ng := map[string]struct {
		over map[string]awsResult
		want string
		not  string
	}{
		"全文が1件も無ければ NG で、その置く先を読まない": {
			map[string]awsResult{orList(orPlan, "pr/"): orListing()},
			"❌ plan の identity root の全文（pr/）: object が在る", orGet(orPlan, orPlanKey),
		},
		"その root の全文が無ければ NG": {
			map[string]awsResult{orList(orPlan, "pr/"): orListing("pr/9/900-1-dev-workload.txt", "2026-12-08T00:00:00+00:00")},
			"❌ plan の identity root の全文（pr/）: object が在る", orGet(orPlan, orPlanKey),
		},
		"読み手が拒まれれば NG で、拒否の側を試さない": {
			map[string]awsResult{orGet(orPlan, orPlanKey): orDenied(t)},
			"❌ plan の identity root の全文（pr/）: 読み手（tabp-terraform-plan）が最新の全文を取り出せる", orGet(orPlan, orPlanKey) + " --profile " + orReadOnly,
		},
		"別の鍵で暗号化されていれば NG": {
			map[string]awsResult{orGet(orPlan, orPlanKey): orObject("aws:kms", orKeyARN+"-other", orChecksum(), "10")},
			"❌ plan の identity root の全文（pr/）: 取り出した全文が出力の鍵で暗号化され", "",
		},
		"SSE-S3 なら NG": {
			map[string]awsResult{orGet(orPlan, orPlanKey): orObject("AES256", orKeyARN, orChecksum(), "10")},
			"❌ plan の identity root の全文（pr/）: 取り出した全文が出力の鍵で暗号化され", "",
		},
		"SHA-256 が無ければ NG": {
			map[string]awsResult{orGet(orPlan, orPlanKey): orObject("aws:kms", orKeyARN, "", "10")},
			"❌ plan の identity root の全文（pr/）: 取り出した全文が出力の鍵で暗号化され", "",
		},
		"SHA-256 が33バイトなら NG": {
			map[string]awsResult{orGet(orPlan, orPlanKey): orObject("aws:kms", orKeyARN, base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 33)), "10")},
			"❌ plan の identity root の全文（pr/）: 取り出した全文が出力の鍵で暗号化され", "",
		},
		"SHA-256 が Base64 でなければ NG": {
			map[string]awsResult{orGet(orPlan, orPlanKey): orObject("aws:kms", orKeyARN, orChecksum()+"!", "10")},
			"❌ plan の identity root の全文（pr/）: 取り出した全文が出力の鍵で暗号化され", "",
		},
		"ContentLength が無ければ NG": {
			map[string]awsResult{orGet(orPlan, orPlanKey): ok(`{"ServerSideEncryption":"aws:kms","SSEKMSKeyId":"` + orKeyARN + `","ChecksumSHA256":"` + orChecksum() + `"}`)},
			"❌ plan の identity root の全文（pr/）: 取り出した全文が出力の鍵で暗号化され", "",
		},
		"ContentLength が null なら NG": {
			map[string]awsResult{orGet(orPlan, orPlanKey): orObject("aws:kms", orKeyARN, orChecksum(), "null")},
			"❌ plan の identity root の全文（pr/）: 取り出した全文が出力の鍵で暗号化され", "",
		},
		"ContentLength が負なら NG": {
			map[string]awsResult{orGet(orPlan, orPlanKey): orObject("aws:kms", orKeyARN, orChecksum(), "-1")},
			"❌ plan の identity root の全文（pr/）: 取り出した全文が出力の鍵で暗号化され", "",
		},
		"SHA-256 が32バイトでなければ NG": {
			map[string]awsResult{orGet(orPlan, orPlanKey): orObject("aws:kms", orKeyARN, base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 31)), "10")},
			"❌ plan の identity root の全文（pr/）: 取り出した全文が出力の鍵で暗号化され", "",
		},
		"全文が空なら NG": {
			map[string]awsResult{orGet(orPlan, orPlanKey): orObject("aws:kms", orKeyARN, orChecksum(), "0")},
			"❌ plan の identity root の全文（pr/）: 取り出した全文が出力の鍵で暗号化され", "",
		},
		"read-only が読めてしまえば NG": {
			map[string]awsResult{orGet(orApply, orApplyKey) + " --profile " + orReadOnly: orObject("aws:kms", orKeyARN, orChecksum(), "20")},
			"❌ apply の workload root の全文（apply/）: tabp-read-only は AccessDenied で読めない", "",
		},
		"state が無ければ NG で、state を読まない": {
			map[string]awsResult{orList(orState, orStateKey): orListing()},
			"❌ identity root の state が在る", orGet(orState, orStateKey),
		},
		"state の key が接頭辞の一致だけなら NG": {
			map[string]awsResult{orList(orState, orStateKey): orListing(orStateKey+".tflock", "2026-12-07T02:00:00+00:00")},
			"❌ identity root の state が在る", orGet(orState, orStateKey),
		},
		"読み手が state を読めてしまえば NG": {
			map[string]awsResult{orGet(orState, orStateKey): ok(`{"ContentLength":1}`)},
			"❌ identity root の state: 読み手（tabp-terraform-plan）は AccessDenied で読めない", "",
		},
		"出力の鍵が Enabled でなければ NG で、Bucket を読まない": {
			map[string]awsResult{orDescribe: ok(`{"KeyMetadata":{"Arn":"` + orKeyARN + `","Enabled":false}}`)},
			"❌ 出力の鍵が Enabled で在る", orList(orPlan, "pr/"),
		},
	}

	for name, tc := range ng {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer

			f := orWorld(t, tc.over)
			err := checkOutputRead(orOptions(f, orReadOnly), testClient(f), &out)
			require.ErrorIs(t, err, errNG)
			assert.Contains(t, out.String(), tc.want)
			assertNoOutputIdentifiers(t, out.String(), err)

			if tc.not != "" {
				assert.NotContains(t, f.joined(), tc.not)
			}
		})
	}

	failure := func(code, operation string) awsResult {
		return fail(t, "An error occurred ("+code+") when calling the "+operation+" operation: arn:aws:s3:::tabp-dev-tfplan-111111111111-ap-northeast-1-an/marker.txt")
	}

	undecided := map[string]struct {
		over map[string]awsResult
		want error
	}{
		"拒否の側が期限切れ":                {map[string]awsResult{orGet(orPlan, orPlanKey) + " --profile " + orReadOnly: failure("ExpiredToken", "GetObject")}, errAWSFailed},
		"拒否の側が NoSuchKey":          {map[string]awsResult{orGet(orPlan, orPlanKey) + " --profile " + orReadOnly: failure("NoSuchKey", "GetObject")}, errAWSFailed},
		"拒否の側の AccessDenied が別の操作": {map[string]awsResult{orGet(orPlan, orPlanKey) + " --profile " + orReadOnly: failure("AccessDenied", "ListObjectsV2")}, errAWSFailed},
		"拒否の側の文に AccessDenied の字だけ": {
			map[string]awsResult{orGet(orPlan, orPlanKey) + " --profile " + orReadOnly: fail(t, "Could not connect: AccessDenied GetObject")}, errAWSFailed,
		},
		"読み手が期限切れ":           {map[string]awsResult{orGet(orPlan, orPlanKey): failure("ExpiredToken", "GetObject")}, errAWSFailed},
		"読み手の応答が object でない": {map[string]awsResult{orGet(orPlan, orPlanKey): ok(`[]`)}, errAWSResponse},
		"読み手の応答が空白だけ":        {map[string]awsResult{orGet(orPlan, orPlanKey): ok("  \n")}, errAWSResponse},
		"読み手の応答が途中で切れている":    {map[string]awsResult{orGet(orPlan, orPlanKey): ok(`{"ServerSideEncryption":"aws:kms"`)}, errAWSResponse},
		"読み手の応答の長さが文字列":      {map[string]awsResult{orGet(orPlan, orPlanKey): orObject("aws:kms", orKeyARN, orChecksum(), `"10"`)}, errAWSResponse},
		"全文の時刻を読めない": {
			map[string]awsResult{orList(orPlan, "pr/"): orListing(orPlanKey, "yesterday")}, errAWSResponse,
		},
		"state の一覧を読めない": {map[string]awsResult{orList(orState, orStateKey): failure("AccessDenied", "ListObjectsV2")}, errAWSFailed},
		"state の読みが別の失敗": {map[string]awsResult{orGet(orState, orStateKey): failure("SlowDown", "GetObject")}, errAWSFailed},
		"一覧を読めない":        {map[string]awsResult{orList(orPlan, "pr/"): failure("NoSuchBucket", "ListObjectsV2")}, errAWSFailed},
		"鍵を読めない":         {map[string]awsResult{orDescribe: failure("AccessDeniedException", "DescribeKey")}, errAWSFailed},
		"鍵の応答に Arn が無い":  {map[string]awsResult{orDescribe: ok(`{"KeyMetadata":{"Enabled":true}}`)}, errAWSResponse},
	}

	for name, tc := range undecided {
		t.Run(name+"なら、通しも NG にもせず失敗する", func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer

			f := orWorld(t, tc.over)
			err := checkOutputRead(orOptions(f, orReadOnly), testClient(f), &out)
			require.ErrorIs(t, err, tc.want)
			require.NotErrorIs(t, err, errNG)
			assertNoOutputIdentifiers(t, out.String(), err)
		})
	}

	t.Run("全文の時刻を読めなければ、その全文を取り出さない", func(t *testing.T) {
		t.Parallel()

		f := orWorld(t, map[string]awsResult{orList(orPlan, "pr/"): orListing(orPlanKey, "yesterday")})
		require.ErrorIs(t, checkOutputRead(orOptions(f, orReadOnly), testClient(f), &bytes.Buffer{}), errAWSResponse)
		assert.NotContains(t, f.ops(), "s3api get-object")
	})

	t.Run("全文の長さが1バイトでも通す", func(t *testing.T) {
		t.Parallel()

		f := orWorld(t, map[string]awsResult{orGet(orPlan, orPlanKey): orObject("aws:kms", orKeyARN, orChecksum(), "1")})
		require.NoError(t, checkOutputRead(orOptions(f, orReadOnly), testClient(f), &bytes.Buffer{}))
	})

	t.Run("1つめの置く先が NG でも、残りの置く先と state を確かめる", func(t *testing.T) {
		t.Parallel()

		for name, over := range map[string]map[string]awsResult{
			"全文が無い":    {orList(orPlan, "pr/"): orListing()},
			"読み手が拒まれる": {orGet(orPlan, orPlanKey): orDenied(t)},
		} {
			var out bytes.Buffer

			over[orGet(orApply, orApplyKey)+" --profile "+orReadOnly] = orObject("aws:kms", orKeyARN, orChecksum(), "20")
			f := orWorld(t, over)
			require.ErrorIs(t, checkOutputRead(orOptions(f, orReadOnly), testClient(f), &out), errNG, name)
			assert.Equal(t, 2, strings.Count(out.String(), "❌"), name)
			assert.Contains(t, out.String(), "❌ apply の workload root の全文（apply/）: tabp-read-only は AccessDenied で読めない", name)
			assert.Contains(t, out.String(), "✅ identity root の state: 読み手（tabp-terraform-plan）は AccessDenied で読めない", name)
		}
	})

	t.Run("管理アカウントでは、渡した順の permission set の名前で、読めた側だけを NG にする", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		bucket := "tabp-admin-tfplan-111111111111-ap-northeast-1-an"
		state := "tabp-admin-tfstate-111111111111-ap-northeast-1-an"
		key := "apply/400-1-admin-identity.txt"

		f := newFakeAWS(t, map[string]awsResult{
			orCallerSTS:                                           ok(`{"Account":"` + orAccount + `","Arn":"` + orSSO("tabp-terraform-plan") + `"}`),
			orCallerSTS + " --profile " + orOrgAdmin:              ok(`{"Account":"` + orAccount + `","Arn":"` + orSSO("tabp-organization-admin") + `"}`),
			orCallerSTS + " --profile " + orReadOnly:              ok(`{"Account":"` + orAccount + `","Arn":"` + orSSO("tabp-read-only") + `"}`),
			"kms describe-key --key-id alias/tabp-admin-tfoutput": ok(`{"KeyMetadata":{"Arn":"` + orKeyARN + `","Enabled":true}}`),
			orList(bucket, "apply/"):                              orListing(key, "2026-12-07T00:00:00+00:00"),
			orGet(bucket, key):                                    orObject("aws:kms", orKeyARN, orChecksum(), "10"),
			orGet(bucket, key) + " --profile " + orOrgAdmin:       orObject("aws:kms", orKeyARN, orChecksum(), "10"),
			orGet(bucket, key) + " --profile " + orReadOnly:       orDenied(t),
			orList(state, orStateKey):                             orListing(orStateKey, "2026-12-07T02:00:00+00:00"),
			orGet(state, orStateKey):                              orDenied(t),
		})
		o := orOptions(f, orReadOnly, orOrgAdmin)
		o.env = "admin"
		require.ErrorIs(t, checkOutputRead(o, testClient(f), &out), errNG)
		lines := strings.Split(strings.TrimSpace(out.String()), "\n")
		require.Len(t, lines, 9)
		assert.Equal(t, []string{
			"✅ apply の identity root の全文（apply/）: tabp-read-only は AccessDenied で読めない",
			"❌ apply の identity root の全文（apply/）: tabp-organization-admin は AccessDenied で読めない",
		}, lines[5:7])
		assert.Equal(t, 1, strings.Count(out.String(), "❌"))
	})

	t.Run("read-only の資格情報を渡さなければ、aws の読みの前に errPrecondition", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		f := orWorld(t, map[string]awsResult{
			orCallerSTS + " --profile other": ok(`{"Account":"` + orAccount + `","Arn":"` + orSSO("tabp-billing") + `"}`),
		})
		err := checkOutputRead(orOptions(f, "other"), testClient(f), &out)
		require.ErrorIs(t, err, errPrecondition)
		assert.Empty(t, out.String())
		assert.NotContains(t, f.ops(), "kms describe-key")
		assert.NotContains(t, f.ops(), "s3api get-object")
	})

	t.Run("宣言を読めなければ、aws を起動しない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)
		o := orOptions(f, orReadOnly)
		files := orFiles()
		delete(files, "usecases/state-backend/main.tf")
		o.readFile = readFiles(files)
		require.ErrorIs(t, checkOutputRead(o, testClient(f), &bytes.Buffer{}), errHCL)
		assert.Empty(t, f.calls)
	})
}

func Test_checkOutputTarget(t *testing.T) {
	t.Parallel()

	target := outputTarget{label: "L", bucketKind: "tfplan", prefix: "pr/", root: cientry.RootIdentity}
	reader := ssoCaller{account: orAccount, partition: "aws", set: "tabp-terraform-plan"}

	t.Run("拒否の側の資格情報ごとに、同じ key を同じ形で読む", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		f := orWorld(t, map[string]awsResult{orGet(orPlan, orPlanKey) + " --profile " + orOrgAdmin: orDenied(t)})
		r := newReport(&out, "t")
		require.NoError(t, checkOutputTarget(r, orOptions(f, orReadOnly, orOrgAdmin), testClient(f), target, reader, orKeyARN, []string{"a", "b"}))
		assert.Equal(t, []string{
			orList(orPlan, "pr/"), orGet(orPlan, orPlanKey),
			orGet(orPlan, orPlanKey) + " --profile " + orReadOnly, orGet(orPlan, orPlanKey) + " --profile " + orOrgAdmin,
		}, f.joined())
		assert.Contains(t, out.String(), "✅ L: a は AccessDenied で読めない")
		assert.Contains(t, out.String(), "✅ L: b は AccessDenied で読めない")
		require.NoError(t, r.result())
	})

	t.Run("2つめの拒否の側だけが読めても NG", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		f := orWorld(t, map[string]awsResult{orGet(orPlan, orPlanKey) + " --profile " + orOrgAdmin: ok(`{}`)})
		r := newReport(&out, "t")
		require.NoError(t, checkOutputTarget(r, orOptions(f, orReadOnly, orOrgAdmin), testClient(f), target, reader, orKeyARN, []string{"a", "b"}))
		assert.Contains(t, out.String(), "✅ L: a は AccessDenied で読めない")
		assert.Contains(t, out.String(), "❌ L: b は AccessDenied で読めない")
		require.ErrorIs(t, r.result(), errNG)
	})
}

func Test_readSSOCaller(t *testing.T) {
	t.Parallel()

	caller := func(arn string) *fakeAWS {
		return newFakeAWS(t, map[string]awsResult{orCallerSTS: ok(`{"Account":"` + orAccount + `","Arn":"` + arn + `"}`)})
	}

	t.Run("role の名前の、頭と最後の接尾辞を外したものが permission set の名前", func(t *testing.T) {
		t.Parallel()

		got, err := readSSOCaller(testClient(caller(orSSO("tabp-terraform-plan"))))
		require.NoError(t, err)
		assert.Equal(t, ssoCaller{account: orAccount, partition: "aws", role: "AWSReservedSSO_tabp-terraform-plan_0123456789abcdef", set: "tabp-terraform-plan"}, got)
	})

	t.Run("名前に _ を含む別の permission set を、読み手の名前と取り違えない", func(t *testing.T) {
		t.Parallel()

		got, err := readSSOCaller(testClient(caller(orSSO("tabp-terraform-plan_extra"))))
		require.NoError(t, err)
		assert.Equal(t, "tabp-terraform-plan_extra", got.set)
	})

	refused := map[string]string{
		"IAM user":                "arn:aws:iam::" + orAccount + ":user/marker",
		"root":                    "arn:aws:iam::" + orAccount + ":root",
		"permission set でない role": "arn:aws:sts::" + orAccount + ":assumed-role/tabp-dev-admin/s",
		"接尾辞の無い名前":                "arn:aws:sts::" + orAccount + ":assumed-role/AWSReservedSSO_tabp/s",
		"接尾辞が空の名前":                "arn:aws:sts::" + orAccount + ":assumed-role/AWSReservedSSO_tabp_/s",
		"permission set の名前が空":    "arn:aws:sts::" + orAccount + ":assumed-role/AWSReservedSSO__abc/s",
		"session の名前が空":           "arn:aws:sts::" + orAccount + ":assumed-role/AWSReservedSSO_tabp_abc/",
		"3段だが assumed-role でない":   "arn:aws:iam::" + orAccount + ":role/AWSReservedSSO_tabp_abc/s",
		"session の段が無い":           "arn:aws:sts::" + orAccount + ":assumed-role/AWSReservedSSO_tabp_abc",
	}

	for name, arn := range refused {
		t.Run(name+"は errPrecondition", func(t *testing.T) {
			t.Parallel()

			_, err := readSSOCaller(testClient(caller(arn)))
			require.ErrorIs(t, err, errPrecondition)
			assertNoOutputIdentifiers(t, "", err)
		})
	}

	for name, body := range map[string]string{
		"ARN の形でない":             `{"Account":"` + orAccount + `","Arn":"marker"}`,
		"Arn が無い":               `{"Account":"` + orAccount + `"}`,
		"Account が無い":           `{"Arn":"` + orSSO("x") + `"}`,
		"Account が ARN と同じ短い数字": `{"Account":"1234","Arn":"arn:aws:sts::1234:assumed-role/AWSReservedSSO_x_y/s"}`,
	} {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, map[string]awsResult{orCallerSTS: ok(body)})
			_, err := readSSOCaller(testClient(f))
			require.ErrorIs(t, err, errAWSResponse)
			assertNoOutputIdentifiers(t, "", err)
		})
	}

	t.Run("ARN のアカウントが Account と違えば errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{orCallerSTS: ok(`{"Account":"222222222222","Arn":"` + orSSO("x") + `"}`)})
		_, err := readSSOCaller(testClient(f))
		require.ErrorIs(t, err, errAWSResponse)
	})

	t.Run("読みの失敗は code と操作の名前だけにする", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{orCallerSTS: fail(t, "An error occurred (ExpiredToken) when calling the GetCallerIdentity operation: arn:aws:sts::111111111111:assumed-role/marker/s")})
		_, err := readSSOCaller(testClient(f))
		require.ErrorIs(t, err, errAWSFailed)
		assertNoOutputIdentifiers(t, "", err)
	})
}

func Test_requireOutputReadCallers(t *testing.T) {
	t.Parallel()

	decl := outputReadDecl{reader: "tabp-terraform-plan", readOnly: "tabp-read-only", orgAdmin: "tabp-organization-admin"}

	world := func(main string, deny map[string]string) *fakeAWS {
		m := map[string]awsResult{orCallerSTS: ok(`{"Account":"` + orAccount + `","Arn":"` + main + `"}`)}
		for profile, arn := range deny {
			account := orAccount
			if strings.Contains(arn, "222222222222") {
				account = "222222222222"
			}

			m[orCallerSTS+" --profile "+profile] = ok(`{"Account":"` + account + `","Arn":"` + arn + `"}`)
		}

		return newFakeAWS(t, m)
	}

	t.Run("メンバーでは read-only が在れば通し、拒否の側の permission set の名前を渡した順に返す", func(t *testing.T) {
		t.Parallel()

		f := world(orSSO("tabp-terraform-plan"), map[string]string{"p1": orSSO("tabp-billing"), "p2": orSSO("tabp-read-only")})
		reader, sets, err := requireOutputReadCallers(orOptions(f, "p1", "p2"), testClient(f), decl)
		require.NoError(t, err)
		assert.Equal(t, orAccount, reader.account)
		assert.Equal(t, []string{"tabp-billing", "tabp-read-only"}, sets)
	})

	t.Run("管理アカウントでは organization_admin も在れば通す", func(t *testing.T) {
		t.Parallel()

		f := world(orSSO("tabp-terraform-plan"), map[string]string{"p1": orSSO("tabp-read-only"), "p2": orSSO("tabp-organization-admin")})
		o := orOptions(f, "p1", "p2")
		o.env = managementEnv
		_, _, err := requireOutputReadCallers(o, testClient(f), decl)
		require.NoError(t, err)
	})

	t.Run("拒否の側の2つめの資格情報が期限切れなら、そこで止めて errAWSFailed", func(t *testing.T) {
		t.Parallel()

		f := world(orSSO("tabp-terraform-plan"), map[string]string{"p1": orSSO("tabp-read-only"), "p3": orSSO("tabp-billing")})
		f.responses[orCallerSTS+" --profile p2"] = fail(t, "An error occurred (ExpiredToken) when calling the GetCallerIdentity operation: marker")
		_, sets, err := requireOutputReadCallers(orOptions(f, "p1", "p2", "p3"), testClient(f), decl)
		require.ErrorIs(t, err, errAWSFailed)
		assert.Empty(t, sets)
		assert.Equal(t, []string{orCallerSTS, orCallerSTS + " --profile p1", orCallerSTS + " --profile p2"}, f.joined())
		assertNoOutputIdentifiers(t, "", err)
	})

	t.Run("拒否の側の1つが permission set の role でなければ、read-only が揃っていても errPrecondition", func(t *testing.T) {
		t.Parallel()

		f := world(orSSO("tabp-terraform-plan"), map[string]string{
			"p1": "arn:aws:iam::" + orAccount + ":user/marker", "p2": orSSO("tabp-read-only"),
		})
		_, _, err := requireOutputReadCallers(orOptions(f, "p1", "p2"), testClient(f), decl)
		require.ErrorIs(t, err, errPrecondition)
		assert.NotContains(t, f.joined(), orCallerSTS+" --profile p2")
	})

	t.Run("PROFILE の資格情報を読めなければ、拒否の側を読まない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{orCallerSTS: ok(`{"Account":"` + orAccount + `","Arn":"marker"}`)})
		_, _, err := requireOutputReadCallers(orOptions(f, "p1"), testClient(f), decl)
		require.ErrorIs(t, err, errAWSResponse)
		assert.Equal(t, []string{orCallerSTS}, f.joined())
	})

	otherAccount := "arn:aws:sts::222222222222:assumed-role/AWSReservedSSO_tabp-read-only_abc/s"

	refused := map[string]struct {
		main  string
		deny  map[string]string
		order []string
		env   string
	}{
		"PROFILE が読み手の permission set でない": {orSSO("tabp-read-only"), map[string]string{"p1": orSSO("tabp-billing")}, []string{"p1"}, "dev"},
		"PROFILE が名前に _ の続く別の permission set": {
			orSSO("tabp-terraform-plan_extra"), map[string]string{"p1": orSSO("tabp-read-only")}, []string{"p1"}, "dev",
		},
		"拒否の側が別のアカウント":                    {orSSO("tabp-terraform-plan"), map[string]string{"p1": otherAccount}, []string{"p1"}, "dev"},
		"拒否の側が読み手の permission set":        {orSSO("tabp-terraform-plan"), map[string]string{"p1": orSSO("tabp-read-only"), "p2": orSSO("tabp-terraform-plan")}, []string{"p1", "p2"}, "dev"},
		"拒否の側の2つが同じ role":                 {orSSO("tabp-terraform-plan"), map[string]string{"p1": orSSO("tabp-read-only"), "p2": orSSO("tabp-read-only")}, []string{"p1", "p2"}, "dev"},
		"read-only が無い":                   {orSSO("tabp-terraform-plan"), map[string]string{"p1": orSSO("tabp-billing")}, []string{"p1"}, "dev"},
		"管理アカウントで organization_admin が無い": {orSSO("tabp-terraform-plan"), map[string]string{"p1": orSSO("tabp-read-only")}, []string{"p1"}, "admin"},
		"管理アカウントで read-only が無い":          {orSSO("tabp-terraform-plan"), map[string]string{"p1": orSSO("tabp-organization-admin")}, []string{"p1"}, "admin"},
	}

	for name, tc := range refused {
		t.Run(name+"なら errPrecondition", func(t *testing.T) {
			t.Parallel()

			f := world(tc.main, tc.deny)
			o := orOptions(f, tc.order...)
			o.env = tc.env
			_, _, err := requireOutputReadCallers(o, testClient(f), decl)
			require.ErrorIs(t, err, errPrecondition)
			assertNoOutputIdentifiers(t, "", err)
		})
	}
}

func Test_permissionSetNames(t *testing.T) {
	t.Parallel()

	read := func(access string) (map[string]string, error) {
		o := testOptions()
		o.usecase = testUsecase
		o.readFile = readFiles(map[string]string{path.Join(testUsecase, accessFile): access})

		return permissionSetNames(o)
	}

	t.Run("一覧の key ごとに、name の式を project と key で評価する", func(t *testing.T) {
		t.Parallel()

		got, err := read(orAccessTF)
		require.NoError(t, err)
		assert.Equal(t, map[string]string{
			"read_only": "tabp-read-only", "terraform_plan": "tabp-terraform-plan", "billing": "tabp-billing",
			"organization_admin": "tabp-organization-admin",
		}, got)
	})

	resource := cutFrom(orAccessTF, "resource ")
	nameExpr := `"${var.project}-${replace(each.key, "_", "-")}"`

	broken := map[string]struct {
		src  string
		want error
	}{
		"一覧が空":            {"locals {\n\tpermission_sets = {}\n}\n" + resource, errDeclShape},
		"一覧が tuple":       {"locals {\n\tpermission_sets = []\n}\n" + resource, errDeclShape},
		"一覧が関数の呼び出し":      {"locals {\n\tpermission_sets = merge({}, {})\n}\n" + resource, errDeclShape},
		"key が重なる":        {strings.Replace(orAccessTF, "terraform_plan ", "read_only ", 1), errDeclShape},
		"key が式":          {strings.Replace(orAccessTF, "terraform_plan ", "(var.k) ", 1), errDeclShape},
		"key が空の文字列":      {strings.Replace(orAccessTF, "terraform_plan ", `"" `, 1), errDeclShape},
		"name が無い":        {strings.Replace(orAccessTF, "name = "+nameExpr, "", 1), errDeclShape},
		"name が別の値に依る":    {strings.Replace(orAccessTF, "var.project", "var.other", 1), errDeclShape},
		"name が数":         {strings.Replace(orAccessTF, nameExpr, "1", 1), errDeclShape},
		"name が空の文字列になる式": {strings.Replace(orAccessTF, nameExpr, `replace(each.key, each.key, "")`, 1), errDeclShape},
		"resource が無い":    {cutBefore(orAccessTF, "resource "), errDeclShape},
		"locals が無い":      {resource, errDeclShape},
		"HCL が壊れている":      {orAccessTF + "}", errHCL},
	}

	for name, tc := range broken {
		t.Run(name+"なら読まない", func(t *testing.T) {
			t.Parallel()

			got, err := read(tc.src)
			require.ErrorIs(t, err, tc.want)
			assert.Empty(t, got)
		})
	}

	t.Run("ファイルが無ければ errHCL", func(t *testing.T) {
		t.Parallel()

		o := testOptions()
		o.usecase = testUsecase
		o.readFile = readFiles(nil)
		_, err := permissionSetNames(o)
		require.ErrorIs(t, err, errHCL)
	})
}

// cutBefore は、s の sep より前。cutFrom は、sep から後ろ。
func cutBefore(s, sep string) string {
	before, _, _ := strings.Cut(s, sep)

	return before
}

func cutFrom(s, sep string) string {
	_, after, _ := strings.Cut(s, sep)

	return sep + after
}

func Test_outputTargets(t *testing.T) {
	t.Parallel()

	targets := func(env, ci string) ([]outputTarget, error) {
		o := testOptions()
		o.env = env
		o.readFile = readFiles(map[string]string{cientry.Makefile: ci})

		return outputTargets(o)
	}

	all := orCIDefines + orCIEntry("plan", "dev", "identity", "plan") + orCIEntry("plan", "dev", "workload", "plan") +
		orCIEntry("drift", "dev", "identity", "plan") + orCIEntry("drift", "dev", "workload", "plan") +
		orCIEntry("apply", "dev", "identity", "apply-identity") + orCIEntry("apply", "dev", "workload", "apply") +
		orCIEntry("unlock", "dev", "identity", "unlock-identity") +
		orCIEntry("apply", "sandbox", "identity", "apply-identity") + orCIEntry("apply", "sandbox", "workload", "apply")

	t.Run("plan・drift・apply の入口を持つ env は6つで、lock を外す入口は数えない", func(t *testing.T) {
		t.Parallel()

		got, err := targets("dev", all)
		require.NoError(t, err)
		assert.Equal(t, []outputTarget{
			{"plan の identity root の全文（pr/）", "tfplan", "pr/", cientry.RootIdentity},
			{"plan の workload root の全文（pr/）", "tfplan", "pr/", cientry.RootWorkload},
			{"drift の identity root の全文（branch/）", "tfplan", "branch/", cientry.RootIdentity},
			{"drift の workload root の全文（branch/）", "tfplan", "branch/", cientry.RootWorkload},
			{"apply の identity root の全文（apply/）", "tfplan", "apply/", cientry.RootIdentity},
			{"apply の workload root の全文（apply/）", "tfapply", "apply/", cientry.RootWorkload},
		}, got)
	})

	t.Run("apply の入口しか持たない env は2つ", func(t *testing.T) {
		t.Parallel()

		got, err := targets("sandbox", all)
		require.NoError(t, err)
		assert.Equal(t, []outputTarget{
			{"apply の identity root の全文（apply/）", "tfplan", "apply/", cientry.RootIdentity},
			{"apply の workload root の全文（apply/）", "tfapply", "apply/", cientry.RootWorkload},
		}, got)
	})

	t.Run("その env の入口が1つも無ければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		_, err := targets("stg", all)
		require.ErrorIs(t, err, errDeclShape)
	})

	t.Run("全文を置かない入口しか無ければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		_, err := targets("dev", orCIDefines+orCIEntry("unlock", "dev", "identity", "unlock-identity"))
		require.ErrorIs(t, err, errDeclShape)
	})

	t.Run("ci.mk を読めなければ errHCL", func(t *testing.T) {
		t.Parallel()

		o := testOptions()
		o.env = "dev"
		o.readFile = readFiles(nil)
		_, err := outputTargets(o)
		require.ErrorIs(t, err, errHCL)
	})

	t.Run("ci.mk を解釈できなければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		_, err := targets("dev", ".PHONY: ci-nope-dev-identity ## x\nci-nope-dev-identity:\n\t@$(call CI_NOPE,dev,identity)\n")
		require.ErrorIs(t, err, errDeclShape)
	})

	t.Run("写しと正本のずれ: リポジトリの ci.mk から、sandbox は2つ、ほかの env は6つを引く", func(t *testing.T) {
		t.Parallel()

		src, err := os.ReadFile(path.Join("..", "..", cientry.Makefile))
		require.NoError(t, err)

		for env, want := range map[string]int{"sandbox": 2, "admin": 6, "security": 6, "log-archive": 6, "dev": 6, "stg": 6, "prd": 6} {
			got, err := targets(env, string(src))
			require.NoError(t, err, env)
			assert.Len(t, got, want, env)
		}
	})
}

// orSameName は、一覧の key の permission set の名前だけを `<project>-<as>` にする、宣言の書き換え。
func orSameName(key, as string) func(map[string]string) {
	return func(m map[string]string) {
		expr := `"${var.project}-${replace(each.key, "_", "-")}"`
		m[path.Join(testUsecase, accessFile)] = strings.Replace(orAccessTF, expr, `each.key == "`+key+`" ? "${var.project}-`+as+`" : `+expr, 1)
	}
}

func Test_readOutputReadDecl(t *testing.T) {
	t.Parallel()

	read := func(env string, edit func(map[string]string)) (outputReadDecl, error) {
		files := orFiles()
		if edit != nil {
			edit(files)
		}

		o := testOptions()
		o.usecase = testUsecase
		o.env = env
		o.readFile = readFiles(files)

		return readOutputReadDecl(o)
	}

	t.Run("読み手・拒否の相手・鍵の alias・state の key・置く先を読む", func(t *testing.T) {
		t.Parallel()

		got, err := read("dev", nil)
		require.NoError(t, err)
		assert.Equal(t, "tabp-terraform-plan", got.reader)
		assert.Equal(t, "tabp-read-only", got.readOnly)
		assert.Equal(t, "tabp-organization-admin", got.orgAdmin)
		assert.Equal(t, "alias/tabp-dev-tfoutput", got.keyAlias)
		assert.Equal(t, "identity/terraform.tfstate", got.stateKey)
		assert.Len(t, got.targets, 2)
	})

	t.Run("source を移すと、移した先の state-backend を読む", func(t *testing.T) {
		t.Parallel()

		got, err := read("dev", func(m map[string]string) {
			m["env/dev/identity/main.tf"] = strings.Replace(m["env/dev/identity/main.tf"], "../../../usecases/state-backend", "../../shared/backend", 1)
			m["env/shared/backend/main.tf"] = strings.Replace(orBackendTF, "tfoutput", "moved", 1)
			delete(m, "usecases/state-backend/main.tf")
		})
		require.NoError(t, err)
		assert.Equal(t, "alias/tabp-dev-moved", got.keyAlias)
	})

	t.Run("permission set の一覧は、-usecase の internal/access/main.tf から読む", func(t *testing.T) {
		t.Parallel()

		_, err := read("dev", func(m map[string]string) {
			m["uc/internal/access/main.tf"] = strings.Replace(orAccessTF, "read_only ", "viewer ", 1)
		})
		require.ErrorIs(t, err, errDeclShape)
	})

	root := "env/dev/identity/main.tf"
	backend := "usecases/state-backend/main.tf"

	broken := map[string]struct {
		env  string
		edit func(map[string]string)
		want error
	}{
		"env の名前が不正":             {"../x", nil, errEnvName},
		"identity root が無い":      {"dev", func(m map[string]string) { delete(m, root) }, errHCL},
		"state_backend が無い":      {"dev", func(m map[string]string) { m[root] = "" }, errDeclShape},
		"state_backend が2つ":      {"dev", func(m map[string]string) { m[root] += m[root] }, errDeclShape},
		"project が -project と違う": {"dev", func(m map[string]string) { m[root] = strings.Replace(m[root], `"tabp"`, `"other"`, 1) }, errDeclShape},
		"env が -env と違う":         {"dev", func(m map[string]string) { m[root] = orRootTF("stg", "tabp-terraform-plan") }, errDeclShape},
		"読み手が字面でない": {"dev", func(m map[string]string) {
			m[root] = strings.Replace(m[root], `"tabp-terraform-plan"`, "var.reader", 1)
		}, errDeclShape},
		"読み手が一覧に無い名前":                            {"dev", func(m map[string]string) { m[root] = orRootTF("dev", "tabp-nope") }, errDeclShape},
		"読み手が一覧に在る別の permission set":             {"dev", func(m map[string]string) { m[root] = orRootTF("dev", "tabp-billing") }, errDeclShape},
		"read_only と organization_admin の名前が重なる": {"dev", orSameName("organization_admin", "read-only"), errDeclShape},
		"読み手と read_only の名前が重なる":                 {"dev", orSameName("read_only", "terraform-plan"), errDeclShape},
		"読み手と organization_admin の名前が重なる":        {"dev", orSameName("organization_admin", "terraform-plan"), errDeclShape},
		"読み手が read-only":                         {"dev", func(m map[string]string) { m[root] = orRootTF("dev", "tabp-read-only") }, errDeclShape},
		"読み手が organization_admin":                {"dev", func(m map[string]string) { m[root] = orRootTF("dev", "tabp-organization-admin") }, errDeclShape},
		"一覧に read_only が無い": {"dev", func(m map[string]string) {
			m[path.Join(testUsecase, accessFile)] = strings.Replace(orAccessTF, "read_only ", "viewer ", 1)
		}, errDeclShape},
		"一覧に terraform_plan が無い": {"dev", func(m map[string]string) {
			m[path.Join(testUsecase, accessFile)] = strings.Replace(orAccessTF, "terraform_plan ", "planner ", 1)
		}, errDeclShape},
		"backend.tf が無い":   {"dev", func(m map[string]string) { delete(m, "env/dev/identity/backend.tf") }, errHCL},
		"backend の s3 が無い": {"dev", func(m map[string]string) { m["env/dev/identity/backend.tf"] = "terraform {}\n" }, errDeclShape},
		"backend の key が state-backend の key と違う": {"dev", func(m map[string]string) {
			m["env/dev/identity/backend.tf"] = strings.Replace(orBackendDecl, "identity/terraform.tfstate", "identity/new.tfstate", 1)
		}, errDeclShape},
		"backend の key が字面でない": {"dev", func(m map[string]string) {
			m["env/dev/identity/backend.tf"] = strings.Replace(orBackendDecl, `"identity/terraform.tfstate"`, "var.key", 1)
		}, errDeclShape},
		"一覧に organization_admin が無い": {"dev", func(m map[string]string) {
			m[path.Join(testUsecase, accessFile)] = strings.Replace(orAccessTF, "organization_admin ", "org_admin ", 1)
		}, errDeclShape},
		"source が無い": {"dev", func(m map[string]string) {
			m[root] = strings.Replace(m[root], `source = "../../../usecases/state-backend"`, "", 1)
		}, errDeclShape},
		"鍵の name が無い": {"dev", func(m map[string]string) {
			m[backend] = strings.Replace(orBackendTF, `name = "${var.project}-${var.env}-tfoutput"`, "", 1)
		}, errDeclShape},
		"鍵の name が数": {"dev", func(m map[string]string) {
			m[backend] = strings.Replace(orBackendTF, `"${var.project}-${var.env}-tfoutput"`, "1", 1)
		}, errDeclShape},
		"鍵の name が空の文字列": {"dev", func(m map[string]string) {
			m[backend] = strings.Replace(orBackendTF, `"${var.project}-${var.env}-tfoutput"`, `""`, 1)
		}, errDeclShape},
		"state-backend が無い": {"dev", func(m map[string]string) { delete(m, backend) }, errHCL},
		"state の key が無い": {"dev", func(m map[string]string) {
			m[backend] = strings.Replace(orBackendTF, "identity_state_key", "other_key", 1)
		}, errDeclShape},
		"鍵の module が無い": {"dev", func(m map[string]string) { m[backend] = cutBefore(orBackendTF, "module ") }, errDeclShape},
		"鍵の name が別の値に依る": {"dev", func(m map[string]string) {
			m[backend] = strings.Replace(orBackendTF, "${var.env}-tfoutput", "${local.x}-tfoutput", 1)
		}, errDeclShape},
		"その env の入口が ci.mk に無い": {"dev", func(m map[string]string) {
			m[cientry.Makefile] = orCIDefines + orCIEntry("apply", "stg", "identity", "apply-identity")
		}, errDeclShape},
	}

	for name, tc := range broken {
		t.Run(name+"なら読まない", func(t *testing.T) {
			t.Parallel()

			_, err := read(tc.env, tc.edit)
			require.ErrorIs(t, err, tc.want)
		})
	}
}

func Test_backendKey(t *testing.T) {
	t.Parallel()

	key := func(src string) (string, error) {
		o := testOptions()
		o.readFile = readFiles(map[string]string{"env/dev/identity/backend.tf": src})

		return backendKey(o, "env/dev/identity")
	}

	t.Run("ほかの block が混じっていても、terraform の backend s3 の key を返す", func(t *testing.T) {
		t.Parallel()

		got, err := key("locals {\n\tkey = \"x\"\n}\n\nbackend \"s3\" {\n\tkey = \"outside\"\n}\n\n" +
			strings.Replace(orBackendDecl, "terraform {", "terraform {\n\trequired_providers {\n\t}\n", 1))
		require.NoError(t, err)
		assert.Equal(t, "identity/terraform.tfstate", got)
	})

	t.Run("backend s3 の key を返す", func(t *testing.T) {
		t.Parallel()

		got, err := key(orBackendDecl)
		require.NoError(t, err)
		assert.Equal(t, "identity/terraform.tfstate", got)
	})

	broken := map[string]string{
		"backend が無い":    "terraform {}\n",
		"別の種類の backend":  strings.Replace(orBackendDecl, `"s3"`, `"local"`, 1),
		"backend s3 が2つ": orBackendDecl + orBackendDecl,
		"key が無い":        strings.Replace(orBackendDecl, "key ", "path", 1),
		"key が字面でない":     strings.Replace(orBackendDecl, `"identity/terraform.tfstate"`, "local.k", 1),
	}

	for name, src := range broken {
		t.Run(name+"なら errDeclShape", func(t *testing.T) {
			t.Parallel()

			_, err := key(src)
			require.ErrorIs(t, err, errDeclShape)
		})
	}

	t.Run("ファイルが無ければ errHCL", func(t *testing.T) {
		t.Parallel()

		o := testOptions()
		o.readFile = readFiles(nil)
		_, err := backendKey(o, "env/dev/identity")
		require.ErrorIs(t, err, errHCL)
	})
}

func Test_singleModule(t *testing.T) {
	t.Parallel()

	parse := func(src string) error {
		body, err := parseFile(readFiles(map[string]string{"f.tf": src}), "f.tf")
		require.NoError(t, err)

		_, err = singleModule(body, "m")

		return err
	}

	t.Run("ほかの module が先に在っても、名前の合う block を返す", func(t *testing.T) {
		t.Parallel()

		body, err := parseFile(readFiles(map[string]string{"f.tf": "module \"n\" {}\nresource \"x\" \"m\" {}\nmodule \"m\" {\n\ta = \"v\"\n}\n"}), "f.tf")
		require.NoError(t, err)

		got, err := singleModule(body, "m")
		require.NoError(t, err)
		assert.Equal(t, []string{"m"}, got.Labels)
		assert.Contains(t, got.Body.Attributes, "a")
	})

	t.Run("0件は errDeclShape", func(t *testing.T) {
		t.Parallel()
		require.ErrorIs(t, parse("module \"n\" {}\n"), errDeclShape)
	})

	t.Run("2件は errDeclShape", func(t *testing.T) {
		t.Parallel()
		require.ErrorIs(t, parse("module \"m\" {}\nmodule \"m\" {}\n"), errDeclShape)
	})
}

func Test_localLiteral(t *testing.T) {
	t.Parallel()

	read := func(src string) (string, error) {
		body, err := parseFile(readFiles(map[string]string{"f.tf": src}), "f.tf")
		require.NoError(t, err)

		return localLiteral(body, "k")
	}

	t.Run("字面の文字列を返す", func(t *testing.T) {
		t.Parallel()

		got, err := read("locals {\n\tk = \"v\"\n}\n")
		require.NoError(t, err)
		assert.Equal(t, "v", got)
	})

	for name, src := range map[string]string{
		"無い":    "locals {\n\tx = \"v\"\n}\n",
		"式":     "locals {\n\tk = \"${var.a}\"\n}\n",
		"空の文字列": "locals {\n\tk = \"\"\n}\n",
	} {
		t.Run(name+"なら errDeclShape", func(t *testing.T) {
			t.Parallel()

			_, err := read(src)
			require.ErrorIs(t, err, errDeclShape)
		})
	}
}

func Test_listOutputObjects(t *testing.T) {
	t.Parallel()

	first := orList("b", "p/")

	t.Run("続きの頁まで読み、token を渡す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)
		f.seq = map[string][]awsResult{
			first:                              {ok(`{"KeyCount":1,"IsTruncated":true,"NextContinuationToken":"t1","Contents":[{"Key":"p/1","LastModified":"x"}]}`)},
			first + " --continuation-token t1": {ok(`{"KeyCount":1,"IsTruncated":false,"Contents":[{"Key":"p/2","LastModified":"y"}]}`)},
		}
		got, err := listOutputObjects(testClient(f), "b", "p/", orAccount)
		require.NoError(t, err)
		assert.Equal(t, []listedObject{{"p/1", "x"}, {"p/2", "y"}}, got)
	})

	t.Run("空の一覧は0件", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{first: ok(`{"KeyCount":0,"IsTruncated":false}`)})
		got, err := listOutputObjects(testClient(f), "b", "p/", orAccount)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	broken := map[string][]awsResult{
		"KeyCount が無い":              {ok(`{"IsTruncated":false}`)},
		"KeyCount と Contents が合わない": {ok(`{"KeyCount":2,"IsTruncated":false,"Contents":[{"Key":"p/1","LastModified":"x"}]}`)},
		"IsTruncated が無い":           {ok(`{"KeyCount":0}`)},
		"続きが在るのに token が無い":         {ok(`{"KeyCount":0,"IsTruncated":true}`)},
		"続きが無いのに token が在る":         {ok(`{"KeyCount":0,"IsTruncated":false,"NextContinuationToken":"t1"}`)},
		"接頭辞の外の key":                {ok(`{"KeyCount":1,"IsTruncated":false,"Contents":[{"Key":"q/1","LastModified":"x"}]}`)},
	}

	for name, pages := range broken {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, nil)
			f.seq = map[string][]awsResult{first: pages}
			got, err := listOutputObjects(testClient(f), "b", "p/", orAccount)
			require.ErrorIs(t, err, errAWSResponse)
			assert.Empty(t, got)
		})
	}

	t.Run("続きの token が前の値へ戻れば、そこで止める", func(t *testing.T) {
		t.Parallel()

		page := func(next string) awsResult {
			return ok(`{"KeyCount":0,"IsTruncated":true,"NextContinuationToken":"` + next + `"}`)
		}

		f := newFakeAWS(t, nil)
		f.seq = map[string][]awsResult{
			first:                              {page("t1")},
			first + " --continuation-token t1": {page("t2")},
			first + " --continuation-token t2": {page("t1")},
		}
		_, err := listOutputObjects(testClient(f), "b", "p/", orAccount)
		require.ErrorIs(t, err, errAWSResponse)
	})

	t.Run("読みの失敗は code と操作の名前だけにする", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{first: fail(t, "An error occurred (AccessDenied) when calling the ListObjectsV2 operation: arn:aws:s3:::marker")})
		_, err := listOutputObjects(testClient(f), "b", "p/", orAccount)
		require.ErrorIs(t, err, errAWSFailed)
		assertNoOutputIdentifiers(t, "", err)
	})
}

func Test_latestObject(t *testing.T) {
	t.Parallel()

	objs := []listedObject{
		{"pr/1/1-1-dev-identity.txt", "2026-12-07T00:00:00+00:00"},
		{"pr/2/2-1-dev-identity.txt", "2026-12-08T00:00:00+00:00"},
		{"pr/3/3-1-dev-identity.txt", "2026-12-06T00:00:00+00:00"},
		{"pr/4/4-1-dev-workload.txt", "2026-12-09T00:00:00+00:00"},
		{"pr/", "2026-12-10T00:00:00+00:00"},
	}

	t.Run("末尾の合う object のうち、いちばん新しいものを選ぶ", func(t *testing.T) {
		t.Parallel()

		got, found, err := latestObject(objs, "dev", cientry.RootIdentity)
		require.NoError(t, err)
		assert.True(t, found)
		assert.Equal(t, "pr/2/2-1-dev-identity.txt", got)
	})

	t.Run("同じ時刻なら key の大きい方を選ぶ", func(t *testing.T) {
		t.Parallel()

		same := []listedObject{
			{"pr/b/1-1-dev-identity.txt", "2026-12-07T00:00:00+00:00"}, {"pr/c/1-1-dev-identity.txt", "2026-12-07T00:00:00+00:00"},
			{"pr/a/1-1-dev-identity.txt", "2026-12-07T00:00:00+00:00"},
		}
		got, _, err := latestObject(same, "dev", cientry.RootIdentity)
		require.NoError(t, err)
		assert.Equal(t, "pr/c/1-1-dev-identity.txt", got)
	})

	t.Run("最後の段が run と attempt の番号で始まらない key は、いちばん新しくても選ばない", func(t *testing.T) {
		t.Parallel()

		for _, key := range []string{
			"apply/manual-dev-identity.txt", "apply/-dev-identity.txt", "apply/1-dev-identity.txt", "apply/1-1-1-dev-identity.txt",
			"apply/a-1-dev-identity.txt", "apply/1-1-dev-identity.txt/x", "apply/1-1x-dev-identity.txt",
		} {
			got, found, err := latestObject([]listedObject{
				{"apply/5-1-dev-identity.txt", "2026-12-01T00:00:00+00:00"}, {key, "2026-12-31T00:00:00+00:00"},
			}, "dev", cientry.RootIdentity)
			require.NoError(t, err, key)
			assert.True(t, found, key)
			assert.Equal(t, "apply/5-1-dev-identity.txt", got, key)
		}
	})

	t.Run("末尾の合う object が無ければ false", func(t *testing.T) {
		t.Parallel()

		got, found, err := latestObject(objs, "stg", cientry.RootIdentity)
		require.NoError(t, err)
		assert.False(t, found)
		assert.Empty(t, got)
	})

	t.Run("末尾の合う object の時刻を読めなければ errAWSResponse", func(t *testing.T) {
		t.Parallel()

		_, _, err := latestObject([]listedObject{{"pr/1-1-dev-identity.txt", "yesterday"}}, "dev", cientry.RootIdentity)
		require.ErrorIs(t, err, errAWSResponse)
	})
}

func Test_getObjectArgs(t *testing.T) {
	t.Parallel()

	t.Run("中身の置き先は os.DevNull で、Bucket の持ち主を名指す", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, []string{
			"s3api", "get-object", "--bucket", "b", "--key", "k", "--expected-bucket-owner", orAccount, "--checksum-mode", "ENABLED", os.DevNull,
		}, getObjectArgs("b", "k", orAccount))
	})
}

func Test_getObject(t *testing.T) {
	t.Parallel()

	get := func(r awsResult) ([]byte, bool, error) {
		f := newFakeAWS(t, map[string]awsResult{orGet("b", "k"): r})

		return getObject(testClient(f), "b", "k", orAccount)
	}

	t.Run("通れば応答を返す", func(t *testing.T) {
		t.Parallel()

		body, denied, err := get(ok(`{"ContentLength":1}`))
		require.NoError(t, err)
		assert.False(t, denied)
		assert.JSONEq(t, `{"ContentLength":1}`, string(body))
	})

	t.Run("AccessDenied の GetObject だけを拒否とする", func(t *testing.T) {
		t.Parallel()

		_, denied, err := get(orDenied(t))
		require.NoError(t, err)
		assert.True(t, denied)
	})

	other := map[string]string{
		"別の code":      "An error occurred (ExpiredToken) when calling the GetObject operation: x",
		"code が前方だけ一致": "An error occurred (AccessDeniedException) when calling the GetObject operation: x",
		"別の操作":         "An error occurred (AccessDenied) when calling the HeadObject operation: x",
		"定型でない文の中の AccessDenied": "Unable to locate credentials (AccessDenied) GetObject",
	}

	for name, stderr := range other {
		t.Run(name+"は拒否に数えず errAWSFailed", func(t *testing.T) {
			t.Parallel()

			_, denied, err := get(fail(t, stderr+" arn:aws:s3:::marker"))
			require.ErrorIs(t, err, errAWSFailed)
			assert.False(t, denied)
			assertNoOutputIdentifiers(t, "", err)
		})
	}

	t.Run("成功で終わったのに stderr に拒否の文が在っても、拒否に数えない", func(t *testing.T) {
		t.Parallel()

		_, denied, err := get(awsResult{stdout: []byte(`{}`), stderr: "An error occurred (AccessDenied) when calling the GetObject operation: x"})
		require.NoError(t, err)
		assert.False(t, denied)
	})

	t.Run("aws を起動できなければ errAWSStart", func(t *testing.T) {
		t.Parallel()

		_, denied, err := get(awsResult{err: os.ErrNotExist})
		require.ErrorIs(t, err, errAWSStart)
		assert.False(t, denied)
	})
}

func Test_outputKeyARN(t *testing.T) {
	t.Parallel()

	key := func(r awsResult) (string, error) {
		return outputKeyARN(testClient(newFakeAWS(t, map[string]awsResult{"kms describe-key --key-id alias/a": r})), "alias/a")
	}

	t.Run("Enabled の鍵の ARN を返す", func(t *testing.T) {
		t.Parallel()

		got, err := key(ok(`{"KeyMetadata":{"Arn":"` + orKeyARN + `","Enabled":true}}`))
		require.NoError(t, err)
		assert.Equal(t, orKeyARN, got)
	})

	t.Run("Enabled でなければ空", func(t *testing.T) {
		t.Parallel()

		got, err := key(ok(`{"KeyMetadata":{"Arn":"` + orKeyARN + `","Enabled":false}}`))
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	for name, body := range map[string]string{
		"KeyMetadata が無い": `{}`, "Arn が無い": `{"KeyMetadata":{"Enabled":true}}`, "Enabled が無い": `{"KeyMetadata":{"Arn":"` + orKeyARN + `"}}`,
	} {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			_, err := key(ok(body))
			require.ErrorIs(t, err, errAWSResponse)
		})
	}

	t.Run("読みの失敗は code と操作の名前だけにする", func(t *testing.T) {
		t.Parallel()

		_, err := key(fail(t, "An error occurred (NotFoundException) when calling the DescribeKey operation: Alias arn:aws:kms:ap-northeast-1:111111111111:alias/marker is not found"))
		require.ErrorIs(t, err, errAWSFailed)
		assertNoOutputIdentifiers(t, "", err)
	})
}

func Test_denyClients(t *testing.T) {
	t.Parallel()

	f := newFakeAWS(t, nil)

	t.Run("profile ごとに、その profile を使う client を渡した順に返す", func(t *testing.T) {
		t.Parallel()

		got, err := denyClients(f.fn(), testRegion, "main", "a,b")
		require.NoError(t, err)
		require.Len(t, got, 2)
		assert.Equal(t, []string{"a", "b"}, []string{got[0].profile, got[1].profile})

		for _, c := range got {
			assert.Equal(t, testRegion, c.region)
			assert.Empty(t, c.writes)
		}
	})

	for name, profiles := range map[string]string{
		"空": "", "空の要素": "a,,b", "末尾のコンマ": "a,", "重なり": "a,b,a", "PROFILE と同じ名前": "a,main",
	} {
		t.Run(name+"なら errUsage", func(t *testing.T) {
			t.Parallel()

			got, err := denyClients(f.fn(), testRegion, "main", profiles)
			require.ErrorIs(t, err, errUsage)
			assert.Empty(t, got)
		})
	}
}

func Test_run_outputReadCheck(t *testing.T) {
	t.Parallel()

	args := func(deny string) []string {
		return []string{"output-read-check", "-project", testProject, "-region", testRegion, "-usecase", testUsecase, "-env", "dev", "-deny-profiles", deny}
	}

	for name, deny := range map[string]string{"PROFILE と同じ名前": profileEnv("AWS_PROFILE"), "重なった名前": "a,a", "空の要素": "a,,b"} {
		t.Run("-deny-profiles が"+name+"なら、aws を起動せずに errUsage", func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, nil)
			d := testDeps(f, "", nil)
			d.readFile = readFiles(orFiles())
			require.ErrorIs(t, run(args(deny), &bytes.Buffer{}, d), errUsage)
			assert.Empty(t, f.calls)
		})
	}

	t.Run("-deny-profiles の profile ごとに、その profile で資格情報を読む", func(t *testing.T) {
		t.Parallel()

		f := orWorld(t, map[string]awsResult{
			orCallerSTS + " --profile other":                ok(`{"Account":"` + orAccount + `","Arn":"` + orSSO("tabp-billing") + `"}`),
			orGet(orPlan, orPlanKey) + " --profile other":   orDenied(t),
			orGet(orApply, orApplyKey) + " --profile other": orDenied(t),
		})
		d := testDeps(f, "", nil)
		d.readFile = readFiles(orFiles())
		require.NoError(t, run(args("other,"+orReadOnly), &bytes.Buffer{}, d))
		assert.Equal(t, []string{orCallerSTS, orCallerSTS + " --profile other", orCallerSTS + " --profile " + orReadOnly}, f.joined()[:3])
		assert.Contains(t, f.joined(), orGet(orApply, orApplyKey)+" --profile other")
		assert.Contains(t, f.joined(), orGet(orApply, orApplyKey)+" --profile "+orReadOnly)
	})
}
