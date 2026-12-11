package main

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	// identityMain は、state の版の保持日数の正本を持つ identity root（リポジトリの直下からのパス）。
	identityMain = "env/admin/identity/main.tf"
	oidcHost     = "token.actions.githubusercontent.com"

	chatbotSLR     = "AWSServiceRoleForAWSChatbot"
	chatbotSLRPath = "/aws-service-role/management.chatbot.amazonaws.com/"

	// guardDutySLR は、organization-baseline が管理アカウントに置く GuardDuty の service-linked role（organization-baseline/ADR-0101 決定14）。
	guardDutySLR     = "AWSServiceRoleForAmazonGuardDuty"
	guardDutySLRPath = "/aws-service-role/guardduty.amazonaws.com/"
)

var (
	retentionDaysLine = regexp.MustCompile(`(?m)^[ \t]*state_noncurrent_version_retention_days[ \t]*=([^\n]*)$`)
	// retentionDaysValue は代入の右辺。数字の後ろは空白とコメントだけ。
	retentionDaysValue = regexp.MustCompile(`^[ \t]*([0-9]+)[ \t]*(?:(?:#|//).*)?\r?$`)
)

// keyARN は、alias の鍵の ARN。読めなければ理由を返す。
func keyARN(q *query, alias string) (string, string, error) {
	v, reason, err := q.object("kms", "describe-key", "--key-id", alias)
	if err != nil || reason != "" {
		return "", reason, err
	}

	arn, _ := at(v, "KeyMetadata", "Arn").(string)
	if arn == "" {
		return "", "応答を読めない", nil
	}

	return arn, "", nil
}

// expectWithKey は、alias の鍵の ARN と aws の応答が pred を満たせば ok とする確認。label は、ARN を読めないときの
// 理由に添える鍵の呼び名。
func expectWithKey(desc, label, alias string, pred func(v map[string]any, key string) bool, args ...string) check {
	return check{desc: desc, eval: func(q *query) (verdict, error) {
		key, reason, err := keyARN(q, alias)
		if err != nil || reason != "" {
			return verdict{reason: label + "の ARN を読めない: " + reason}, err
		}

		v, reason, err := q.object(args...)
		if err != nil || reason != "" {
			return verdict{reason: reason}, err
		}

		return verdict{ok: pred(v, key)}, nil
	}}
}

// withKeyARN は、alias の鍵の ARN を引いてから、その ARN で組んだ確認を評価する。KMS の get-key-rotation-status と
// get-key-policy は alias を受けない。label は、ARN を読めないときの理由に添える鍵の呼び名。
func withKeyARN(label, alias string, build func(key string) check) check {
	return check{desc: build(alias).desc, eval: func(q *query) (verdict, error) {
		key, reason, err := keyARN(q, alias)
		if err != nil || reason != "" {
			return verdict{reason: label + "の ARN を読めない: " + reason}, err
		}

		return build(key).eval(q)
	}}
}

// singleRule は、規則がちょうど1つの配列ならその規則。
func singleRule(v any, keys ...string) (any, bool) {
	rules, ok := items(get(v, keys...))
	if !ok || len(rules) != 1 {
		return nil, false
	}

	return rules[0], true
}

func isSSEC(s string) bool { return s == "SSE-C" }

// kmsEncryption は、既定の暗号化が規則1つで、鍵 key の SSE-KMS、Bucket Key なし、SSE-C を拒むこと。
func kmsEncryption(v map[string]any, key string) bool {
	rule, ok := singleRule(v, "ServerSideEncryptionConfiguration", "Rules")
	if !ok {
		return false
	}

	m, ok := allConds(rule,
		fieldEq("aws:kms", "ApplyServerSideEncryptionByDefault", "SSEAlgorithm"),
		fieldEq(key, "ApplyServerSideEncryptionByDefault", "KMSMasterKeyID"),
		func(s any) (bool, bool) {
			b, ok := get(s, "BucketKeyEnabled")

			return b == nil || b == false, ok
		},
	)

	return ok && m && anyString(rule, isSSEC)
}

// kmsEncryptionSteps は、state Bucket を state の鍵で、plan と apply の出力の Bucket を出力の鍵で確かめる確認。
func kmsEncryptionSteps(n names) []step {
	const tail = "の SSE-KMS（Bucket Key なし、SSE-C を拒否）"

	steps := make([]step, 0, 3)
	steps = append(steps, checkStep(expectWithKey(n.bucket+" の既定の暗号化が state の鍵"+tail, "state の鍵", n.keyAlias,
		kmsEncryption, n.s3("get-bucket-encryption", n.bucket)...)))

	for _, b := range []string{n.planBucket, n.applyBucket} {
		steps = append(steps, checkStep(expectWithKey(b+" の既定の暗号化が出力の鍵"+tail, "出力の鍵", n.outputKeyAlias,
			kmsEncryption, n.s3("get-bucket-encryption", b)...)))
	}

	return steps
}

func stage1Steps(n names) []step {
	return []step{
		checkStep(expectJSON("Public Access Block の4項目が true", func(v map[string]any) bool {
			c, ok := get(v, "PublicAccessBlockConfiguration")

			for _, k := range []string{"BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"} {
				x, ok2 := get(c, k)
				if !ok || !ok2 || !truthy(x) {
					return false
				}
			}

			return true
		}, n.s3("get-public-access-block", n.bucket)...)),
		checkStep(expectJSON("所有権が BucketOwnerEnforced", func(v map[string]any) bool {
			return jsonEqual(at(v, "OwnershipControls", "Rules"), `[{"ObjectOwnership":"BucketOwnerEnforced"}]`)
		}, n.s3("get-bucket-ownership-controls", n.bucket)...)),
		checkStep(expectJSON("版管理が Enabled", func(v map[string]any) bool {
			return v["Status"] == "Enabled"
		}, n.s3("get-bucket-versioning", n.bucket)...)),
		checkStep(expectJSON("既定の暗号化が AES256 で SSE-C を拒否（違えば段2 へ進まず PR に記録して止まる）", func(v map[string]any) bool {
			rule, ok := singleRule(v, "ServerSideEncryptionConfiguration", "Rules")
			if !ok {
				return false
			}

			m, ok := fieldEq("AES256", "ApplyServerSideEncryptionByDefault", "SSEAlgorithm")(rule)

			return ok && m && anyString(rule, isSSEC)
		}, n.s3("get-bucket-encryption", n.bucket)...)),
	}
}

// noneMatch は、配列 key の各要素の field が match を満たさないこと。要素の field が文字列でなければ偽。
func noneMatch(v map[string]any, key, field string, match func(string) bool) bool {
	list, ok := items(get(v, key))
	if !ok {
		return false
	}

	for _, e := range list {
		f, ok := get(e, field)
		if !ok {
			return false
		}

		s, isString := f.(string)
		if !isString || match(s) {
			return false
		}
	}

	return true
}

func beforeApplySteps(n names) []step {
	steps := []step{checkStep(expectJSON("OIDC provider（"+oidcHost+"）がまだ無い", func(v map[string]any) bool {
		return noneMatch(v, "OpenIDConnectProviderList", "Arn", func(s string) bool { return strings.HasSuffix(s, "/"+oidcHost) })
	}, "iam", "list-open-id-connect-providers"))}

	for _, r := range n.ciRoles() {
		steps = append(steps, checkStep(expectError("role "+n.roleName(r)+" がまだ無い", "NoSuchEntity", "iam", "get-role", "--role-name", n.roleName(r))))
	}

	steps = append(steps,
		checkStep(expectError("state Bucket に Bucket Policy がまだ無い", "NoSuchBucketPolicy", n.s3("get-bucket-policy", n.bucket)...)),
		checkStep(expectError("state Bucket に lifecycle がまだ無い", "NoSuchLifecycleConfiguration", n.s3("get-bucket-lifecycle-configuration", n.bucket)...)),
		// 在ると、段4 の apply は鍵を作った後の alias の作成で落ち、alias の無い鍵が残る。
		checkStep(expectJSON("state の鍵の alias（"+n.keyAlias+"）がまだ無い", func(v map[string]any) bool {
			list, ok := items(get(v, "Aliases"))
			if !ok {
				return false
			}

			for _, e := range list {
				a, ok := get(e, "AliasName")
				if !ok || a == n.keyAlias {
					return false
				}
			}

			return true
		}, "kms", "list-aliases")),
		// 既に組織を持つ管理アカウントは organization-baseline の unsupported。
		checkStep(expectError("組織がまだ無い", "AWSOrganizationsNotInUseException", "organizations", "describe-organization")),
	)

	for _, u := range breakGlassUsers {
		steps = append(steps, checkStep(expectError("IAM user "+u+" がまだ無い", "NoSuchEntity", "iam", "get-user", "--user-name", u)))
	}

	breakGlass := n.project + "-break-glass"

	steps = append(steps,
		checkStep(expectError("IAM group break-glass がまだ無い", "NoSuchEntity", "iam", "get-group", "--group-name", "break-glass")),
		checkStep(expectError("role "+breakGlass+" がまだ無い", "NoSuchEntity", "iam", "get-role", "--role-name", breakGlass)),
		checkStep(expectError("StackSet "+breakGlass+" がまだ無い", "StackSetNotFoundException", "cloudformation", "describe-stack-set", "--stack-set-name", breakGlass)),
	)

	bootstrapRead := n.project + "-bootstrap-read"
	steps = append(steps, checkStep(expectError("StackSet "+bootstrapRead+" がまだ無い", "StackSetNotFoundException", "cloudformation", "describe-stack-set", "--stack-set-name", bootstrapRead)))

	for _, p := range []string{n.applyIdentity + "-governance", n.applyIdentity + "-governance-2", n.applyIdentity + "-members", n.applyIdentity + "-manage", n.apply + "-workload", n.apply + "-workload-read", n.apply + "-workload-read-2", n.apply + "-workload-3", "boundary-ops-notification", "governance-read", "governance-read-2", "governance-read-3", n.applyIdentity + "-governance-3", n.applyIdentity + "-governance-4"} {
		steps = append(steps, checkStep(expectError("policy "+n.roleName(p)+" がまだ無い", "NoSuchEntity", "iam", "get-policy", "--policy-arn", n.policyARN(p))))
	}

	// 在ると、段4 の apply は import せずに上書きする。
	return append(steps,
		checkStep(expectError("account password policy がまだ無い", "NoSuchEntity", "iam", "get-account-password-policy")),
		checkStep(expectError("Chatbot の service-linked role がまだ無い", "NoSuchEntity", "iam", "get-role", "--role-name", chatbotSLR)),
		checkStep(expectError("GuardDuty の service-linked role が無い", "NoSuchEntity", "iam", "get-role", "--role-name", guardDutySLR)),
	)
}

// policyNames は、応答の配列 key の各要素の PolicyName を並べ替えたもの。読めなければ false。
func policyNames(v map[string]any, key string) ([]string, bool) {
	list, ok := items(get(v, key))
	if !ok {
		return nil, false
	}

	out := make([]any, 0, len(list))

	for _, e := range list {
		p, ok := get(e, "PolicyName")
		if !ok {
			return nil, false
		}

		out = append(out, p)
	}

	names, ok := strs(out)
	if !ok {
		return nil, false
	}

	slices.Sort(names)

	return names, true
}

func tlsDenyPolicy(v map[string]any) bool {
	stmts, ok := items(get(v, "Statement"))

	return ok && everyStatement(stmts, fieldEq("Deny", "Effect")) &&
		anyStatement(stmts, fieldEq("false", "Condition", "Bool", "aws:SecureTransport"))
}

// executorException は、Bucket Policy の DenyObjectWriteByOthers の aws:PrincipalArn の例外に、suffix で終わる
// ARN が在ること。
func executorException(v map[string]any, suffix string) bool {
	stmts, ok := items(get(v, "Statement"))
	if !ok {
		return false
	}

	found := false

	for _, s := range stmts {
		sid, ok := get(s, "Sid")
		if !ok {
			return false
		}

		if sid != "DenyObjectWriteByOthers" {
			continue
		}

		arns, ok := get(s, "Condition", "ArnNotEquals", "aws:PrincipalArn")
		if !ok {
			return false
		}

		list, ok := strs(arrOf(arns))
		if !ok {
			return false
		}

		found = found || slices.ContainsFunc(list, func(a string) bool { return strings.HasSuffix(a, suffix) })
	}

	return found
}

// noUser は、文書の文字列のどれも IAM user（:user/）を含まないこと。
// 文が無い文書は偽。
func noUser(v map[string]any) bool {
	return hasStatements(v) && !anyString(v, func(s string) bool { return strings.Contains(s, ":user/") })
}

// retentionDays は、identity root の state_noncurrent_version_retention_days の値。ちょうど1か所でなければ理由を返す。
func retentionDays(readFile func(string) ([]byte, error)) (int, string) {
	b, err := readFile(identityMain)
	if err != nil {
		return 0, identityMain + " を読めない: " + err.Error()
	}

	m := retentionDaysLine.FindAllSubmatch(b, -1)
	if len(m) != 1 {
		return 0, fmt.Sprintf("%s の state_noncurrent_version_retention_days の代入が1か所ではない（%d か所）", identityMain, len(m))
	}

	v := retentionDaysValue.FindSubmatch(m[0][1])
	if v == nil {
		return 0, identityMain + " の state_noncurrent_version_retention_days を日数として読めない"
	}

	days, err := strconv.Atoi(string(v[1]))
	if err != nil {
		return 0, identityMain + " の state_noncurrent_version_retention_days を日数として読めない"
	}

	return days, ""
}

func lifecycleRule(v map[string]any, days int) bool {
	rule, ok := singleRule(v, "Rules")
	if !ok {
		return false
	}

	m, ok := allConds(rule,
		fieldEq("Enabled", "Status"),
		func(s any) (bool, bool) {
			f, ok := get(s, "Filter")
			if !truthy(f) {
				f = map[string]any{}
			}

			return jsonEqual(f, `{}`) || jsonEqual(f, `{"Prefix":""}`), ok
		},
		func(s any) (bool, bool) {
			e, ok := get(s, "Expiration")

			return jsonEqual(e, `{"ExpiredObjectDeleteMarker":true}`), ok
		},
		fieldEq(float64(days), "NoncurrentVersionExpiration", "NoncurrentDays"),
		fieldEq(float64(1), "AbortIncompleteMultipartUpload", "DaysAfterInitiation"),
	)

	return ok && m
}

// keyPolicy は、state の鍵の Key Policy が7文で、アカウントへの委任と、role ごとに state と lock file に限った S3 経由の
// 暗号操作だけであること。出力の2つの Bucket の object は許さない（出力の鍵が持つ）。7文目は break-glass の role の、2つの root の state と lock file に限った暗号操作である（v1.0.0 まで、
// 所有者が管理アカウントの2つの root を手元から apply するための例外）。 v1.0.0 で削除: #141
func keyPolicy(v map[string]any, n names) bool {
	stmts, ok := items(get(v, "Statement"))
	if !ok || len(stmts) != 7 {
		return false
	}

	via := "s3." + n.region + ".amazonaws.com"
	sb := "arn:aws:s3:::" + n.bucket
	grant := func(role string, actions []string, op string, objects ...string) bool {
		return anyStatement(stmts,
			fieldEq("Allow", "Effect"),
			arrEq([]string{n.roleARN(role)}, false, "Principal", "AWS"),
			arrEq(actions, len(actions) > 1, "Action"),
			arrEq(objects, true, "Condition", op, "kms:EncryptionContext:aws:s3:arn"),
			fieldEq(via, "Condition", "StringEquals", "kms:ViaService"),
		)
	}
	rw := []string{"kms:Decrypt", "kms:GenerateDataKey"}
	rd := []string{"kms:Decrypt"}

	return accountDelegation(stmts, n) &&
		grant(n.plan, rd, "StringEquals", sb+"/identity/terraform.tfstate", sb+"/workload/terraform.tfstate") &&
		grant(n.applyIdentity, rw, "StringLike", sb+"/identity/terraform.tfstate", sb+"/identity/terraform.tfstate.tflock") &&
		grant(n.apply, rw, "StringLike", sb+"/workload/terraform.tfstate", sb+"/workload/terraform.tfstate.tflock") &&
		grant(n.unlockIdentity, rd, "StringEquals", sb+"/identity/terraform.tfstate.tflock") &&
		grant(n.unlock, rd, "StringEquals", sb+"/workload/terraform.tfstate.tflock") &&
		anyStatement(stmts,
			fieldEq("Allow", "Effect"),
			arrEq([]string{n.breakGlassRoleARN()}, false, "Principal", "AWS"),
			arrEq(rw, true, "Action"),
			arrEq([]string{sb + "/identity/terraform.tfstate", sb + "/identity/terraform.tfstate.tflock", sb + "/workload/terraform.tfstate", sb + "/workload/terraform.tfstate.tflock"}, true, "Condition", "StringLike", "kms:EncryptionContext:aws:s3:arn"),
			fieldEq(via, "Condition", "StringEquals", "kms:ViaService"),
		)
}

// keyAdministrationActions は、modules/kms の Key Policy がアカウントへ委任する管理の Action（administration_actions）。
// 暗号操作と kms:CreateGrant を含まない（ADR-0301 決定12）。
var keyAdministrationActions = []string{
	"kms:CancelKeyDeletion", "kms:CreateAlias", "kms:DeleteAlias", "kms:DescribeKey", "kms:DisableKey", "kms:DisableKeyRotation",
	"kms:EnableKey", "kms:EnableKeyRotation", "kms:GetKeyPolicy", "kms:GetKeyRotationStatus", "kms:ListGrants", "kms:ListKeyPolicies", "kms:ListResourceTags",
	"kms:PutKeyPolicy", "kms:RevokeGrant", "kms:RotateKeyOnDemand", "kms:ScheduleKeyDeletion", "kms:TagResource", "kms:UntagResource", "kms:UpdateAlias", "kms:UpdateKeyDescription",
}

// accountDelegation は、アカウントへの委任の文が、条件なしで、管理の Action だけを許すこと。委任を条件で絞ると、確かめた
// 主体には見えても、CI の role が委任を使えない。
func accountDelegation(stmts []any, n names) bool {
	return anyStatement(stmts, fieldEq("Allow", "Effect"), fieldEq("arn:aws:iam::"+n.account+":root", "Principal", "AWS"), arrEq(keyAdministrationActions, true, "Action"), unconditioned)
}

// unconditioned は、文が Sid・Effect・Principal・Action・Resource だけを持ち、Resource が "*" であること。
func unconditioned(s any) (bool, bool) {
	m, ok := s.(map[string]any)
	if !ok {
		return false, true
	}

	for k := range m {
		if !slices.Contains([]string{"Sid", "Effect", "Principal", "Action", "Resource"}, k) {
			return false, true
		}
	}

	return m["Resource"] == "*", true
}

// outputKeyPolicy は、出力の鍵の Key Policy が5文で、アカウントへの委任と、3つの書き手の、それぞれが書く object に
// 限った S3 経由の暗号操作と、permission set の role の、S3 経由で、アカウントの内から、2つの出力の Bucket の object に
// 限った復号だけであること。
func outputKeyPolicy(v map[string]any, n names) bool {
	stmts, ok := items(get(v, "Statement"))
	if !ok || len(stmts) != 5 {
		return false
	}

	via := "s3." + n.region + ".amazonaws.com"
	pb, ab := "arn:aws:s3:::"+n.planBucket, "arn:aws:s3:::"+n.applyBucket
	write := func(role string, objects ...string) bool {
		return anyStatement(stmts,
			fieldEq("Allow", "Effect"),
			arrEq([]string{n.roleARN(role)}, false, "Principal", "AWS"),
			arrEq([]string{"kms:Decrypt", "kms:GenerateDataKey"}, true, "Action"),
			arrEq(objects, true, "Condition", "StringLike", "kms:EncryptionContext:aws:s3:arn"),
			fieldEq(via, "Condition", "StringEquals", "kms:ViaService"),
		)
	}

	// identity source が us-east-1 のとき、permission set の role の path に region が入らない。
	region := n.region + "/"
	if n.region == "us-east-1" {
		region = ""
	}

	return accountDelegation(stmts, n) &&
		write(n.plan, pb+"/branch/*", pb+"/pr/*") &&
		write(n.applyIdentity, pb+"/apply/*") &&
		write(n.apply, ab+"/*") &&
		anyStatement(stmts,
			fieldEq("Allow", "Effect"),
			fieldEq("*", "Principal", "AWS"),
			arrEq([]string{"kms:Decrypt"}, false, "Action"),
			fieldEq(n.account, "Condition", "StringEquals", "kms:CallerAccount"),
			fieldEq(via, "Condition", "StringEquals", "kms:ViaService"),
			arrEq([]string{"arn:aws:iam::" + n.account + ":role/aws-reserved/sso.amazonaws.com/" + region + "AWSReservedSSO_" + n.project + "-terraform-plan_*"},
				false, "Condition", "ArnLike", "aws:PrincipalArn"),
			arrEq([]string{ab + "/*", pb + "/*"}, true, "Condition", "StringLike", "kms:EncryptionContext:aws:s3:arn"),
		)
}

// activeSymmetricKey は、describe-key の応答の鍵が、有効な単一リージョンの対称の暗号化鍵で、素材が AWS_KMS であること。
func activeSymmetricKey(v map[string]any) bool {
	m, ok := allConds(v["KeyMetadata"],
		fieldEq("Enabled", "KeyState"), fieldEq("SYMMETRIC_DEFAULT", "KeySpec"), fieldEq("ENCRYPT_DECRYPT", "KeyUsage"),
		fieldEq(false, "MultiRegion"), fieldEq("AWS_KMS", "Origin"))

	return ok && m
}

// yearlyRotation は、get-key-rotation-status の応答で、自動 rotation が有効で周期が 365 日であること。
func yearlyRotation(v map[string]any) bool {
	return v["KeyRotationEnabled"] == true && v["RotationPeriodInDays"] == float64(365)
}

func stage4Steps(n names, readFile func(string) ([]byte, error)) []step {
	steps := kmsEncryptionSteps(n)

	steps = append(steps, checkStep(expectJSON("OIDC provider の ClientIDList が sts.amazonaws.com だけ", func(v map[string]any) bool {
		return jsonEqual(v["ClientIDList"], `["sts.amazonaws.com"]`)
	}, "iam", "get-open-id-connect-provider", "--open-id-connect-provider-arn", "arn:aws:iam::"+n.account+":oidc-provider/"+oidcHost)))

	for _, r := range n.ciRoles() {
		inline := strings.ReplaceAll(r, "-", "_")
		steps = append(steps, checkStep(expectJSON("role "+n.roleName(r)+" の inline policy が "+inline+" だけ", func(v map[string]any) bool {
			got, ok := v["PolicyNames"].([]any)

			return ok && len(got) == 1 && got[0] == inline
		}, "iam", "list-role-policies", "--role-name", n.roleName(r))))

		desc, want, wantIC := "role "+n.roleName(r)+" に managed policy が付いていない", []string{}, []string(nil)

		switch r {
		case n.applyIdentity:
			desc = "role " + n.roleName(r) + " に付く managed policy が、統制の policy と委任管理者の policy と account status report の policy と manage の policy とメンバーの role の policy と統制の読み取りの policy と委任管理者の指定の読み取りの policy だけ（IAM Identity Center を有効にした後は、加えて Identity Center の書き込みと読み取りを持つ policy）"
			want = []string{n.roleName(n.applyIdentity + "-governance"), n.roleName(n.applyIdentity + "-governance-2"), n.roleName(n.applyIdentity + "-governance-4"), n.roleName(n.applyIdentity + "-manage"), n.roleName(n.applyIdentity + "-members"), n.roleName("governance-read"), n.roleName("governance-read-3")}
			wantIC = slices.Sorted(slices.Values(append(slices.Clone(want), n.roleName(n.applyIdentity+"-governance-3"))))
		case n.apply:
			desc = "role " + n.roleName(r) + " に付く managed policy が、workload の5つの policy だけ"
			want = []string{n.roleName(n.apply + "-workload"), n.roleName(n.apply + "-workload-2"), n.roleName(n.apply + "-workload-3"), n.roleName(n.apply + "-workload-read"), n.roleName(n.apply + "-workload-read-2")}
		case n.plan:
			desc = "role " + n.roleName(r) + " に付く managed policy が、workload の2つの読み取りの policy と統制の読み取りの policy と委任管理者の指定の読み取りの policy だけ（IAM Identity Center を有効にした後は、加えて Identity Center の読み取りの policy）"
			want = []string{n.roleName(n.apply + "-workload-read"), n.roleName(n.apply + "-workload-read-2"), n.roleName("governance-read"), n.roleName("governance-read-3")}
			wantIC = slices.Sorted(slices.Values(append(slices.Clone(want), n.roleName("governance-read-2"))))
		}

		steps = append(steps, checkStep(expectJSON(desc, func(v map[string]any) bool {
			got, ok := policyNames(v, "AttachedPolicies")

			return ok && (slices.Equal(got, want) || (wantIC != nil && slices.Equal(got, wantIC)))
		}, "iam", "list-attached-role-policies", "--role-name", n.roleName(r))))
	}

	policy := n.s3("get-bucket-policy", n.bucket)

	steps = append(steps, checkStep(expectDocument("state Bucket の Bucket Policy の文がすべて Deny で、TLS でない要求を拒む文が在る", tlsDenyPolicy, policy...)))

	if n.executor != "" {
		steps = append(steps, checkStep(expectDocument("Bucket Policy の書き込みの例外（DenyObjectWriteByOthers）に、段4 の実行者 "+n.executor+" が在る", func(v map[string]any) bool {
			return executorException(v, ":user/"+n.executor)
		}, policy...)))
	} else {
		steps = append(steps, checkStep(expectDocument("Bucket Policy に IAM user が無い（段3 で段4 の実行者を例外に入れていない）", noUser, policy...)))
	}

	days, reason := retentionDays(readFile)
	shown := strconv.Itoa(days)

	if reason != "" {
		shown = "?"
	}

	lifecycle := "lifecycle が規則1つ（版の保持 " + shown + " 日、delete marker の掃除、未完了の multipart の中止 1 日）"
	if reason != "" {
		steps = append(steps, checkStep(fixedCheck(lifecycle, verdict{reason: reason})))
	} else {
		steps = append(steps, checkStep(expectJSON(lifecycle, func(v map[string]any) bool {
			return lifecycleRule(v, days)
		}, n.s3("get-bucket-lifecycle-configuration", n.bucket)...)))
	}

	steps = append(steps,
		checkStep(expectJSON("state の鍵が有効な対称鍵（単一リージョン、AWS_KMS）", activeSymmetricKey, "kms", "describe-key", "--key-id", n.keyAlias)),
		checkStep(expectJSON("出力の鍵が有効な対称鍵（単一リージョン、AWS_KMS）", activeSymmetricKey, "kms", "describe-key", "--key-id", n.outputKeyAlias)),
		checkStep(expectJSON("組織の FeatureSet が ALL", func(v map[string]any) bool {
			return at(v, "Organization", "FeatureSet") == "ALL"
		}, "organizations", "describe-organization")),
	)

	// 資格情報は organization-baseline.md の 3.4 で人が設定する。
	for _, u := range breakGlassUsers {
		steps = append(steps, checkStep(expectJSON("IAM user "+u+" がアクセスキーを持たない", func(v map[string]any) bool {
			return arrayLen(v["AccessKeyMetadata"]) == 0
		}, "iam", "list-access-keys", "--user-name", u)))
	}

	breakGlass := n.project + "-break-glass"

	return append(steps,
		checkStep(expectJSON("role "+breakGlass+" の信頼条件が MFA を求める", func(v map[string]any) bool {
			stmts, ok := items(get(v, "Role", "AssumeRolePolicyDocument", "Statement"))

			return ok && len(stmts) > 0 && everyStatement(stmts, fieldEq("true", "Condition", "Bool", "aws:MultiFactorAuthPresent"))
		}, "iam", "get-role", "--role-name", breakGlass)),
		checkStep(withKeyARN("state の鍵", n.keyAlias, func(key string) check {
			return expectJSON("state の鍵の自動 rotation が 365 日", yearlyRotation, "kms", "get-key-rotation-status", "--key-id", key)
		})),
		checkStep(withKeyARN("state の鍵", n.keyAlias, func(key string) check {
			return expectDocument("state の鍵の Key Policy が、アカウントへの委任・"+n.applyIdentity+" と "+n.apply+
				" の state と lock file に限った S3 経由の暗号操作・"+n.plan+" の state の復号・"+n.unlockIdentity+" と "+n.unlock+
				" のそれぞれの lock file の復号・break-glass の role の2つの root の state と lock file に限った暗号操作の7文だけ", func(v map[string]any) bool {
				return keyPolicy(v, n)
			}, "kms", "get-key-policy", "--key-id", key, "--policy-name", "default")
		})),
		checkStep(withKeyARN("出力の鍵", n.outputKeyAlias, func(key string) check {
			return expectJSON("出力の鍵の自動 rotation が 365 日", yearlyRotation, "kms", "get-key-rotation-status", "--key-id", key)
		})),
		checkStep(withKeyARN("出力の鍵", n.outputKeyAlias, func(key string) check {
			return expectDocument("出力の鍵の Key Policy が、アカウントへの委任・"+n.plan+" と "+n.applyIdentity+" と "+n.apply+
				" の書く object に限った S3 経由の暗号操作・permission set "+n.project+"-terraform-plan の role の、アカウントの内から S3 経由で"+
				"2つの出力の Bucket の object に限った復号の5文だけ", func(v map[string]any) bool {
				return outputKeyPolicy(v, n)
			}, "kms", "get-key-policy", "--key-id", key, "--policy-name", "default")
		})),
		checkStep(expectJSON("Chatbot の service-linked role の path が "+chatbotSLRPath, func(v map[string]any) bool {
			return at(v, "Role", "Path") == chatbotSLRPath
		}, "iam", "get-role", "--role-name", chatbotSLR)),
		checkStep(expectJSON("GuardDuty の service-linked role の path が "+guardDutySLRPath, func(v map[string]any) bool {
			return at(v, "Role", "Path") == guardDutySLRPath
		}, "iam", "get-role", "--role-name", guardDutySLR)),
	)
}

func stage5Steps(n names) []step {
	return append(kmsEncryptionSteps(n),
		checkStep(expectWithKey("identity root の state が state の鍵の SSE-KMS で書かれている", "state の鍵", n.keyAlias, func(v map[string]any, key string) bool {
			return v["ServerSideEncryption"] == "aws:kms" && v["SSEKMSKeyId"] == key
		}, n.s3("head-object", n.bucket, "--key", "identity/terraform.tfstate")...)),
		checkStep(expectDocument("Bucket Policy の例外に IAM user（段4 の実行者）が無い", noUser, n.s3("get-bucket-policy", n.bucket)...)),
	)
}
