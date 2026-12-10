# security-tooling の、証跡の保管庫を読む調査用の role の不変条件（security-tooling/ADR-0501 決定1-3）。
# CI の実 plan の規則の数は名前空間の rego ファイルで数えるので、package を分ける。
package plan.security_tooling_audit_reader

import data.plan.lib

decl := object.get(object.get(data.policy_plan, "security_tooling", {}), "audit_reader", null)

declared_keys := {"role", "role_policy", "policies_exclusive", "attachments_exclusive"}

well_formed if {
	is_object(decl)
	object.keys(decl) == declared_keys
	every _, a in decl {
		is_string(a)
		a != ""
	}
	count({a | some _, a in decl}) == count(declared_keys)
}

deny contains msg if {
	not well_formed
	msg := sprintf("[PLAN-SECTOOL-16] 宣言 security_tooling.audit_reader が、互いに異なる空でない文字列の %v だけを持つ object ではありません", [sort(declared_keys)])
}

address(key) := decl[key] if well_formed

change(key) := c.rc.change if {
	some c in lib.changes
	c.rc.address == address(key)
	is_object(c.rc.change.after)
}

after(key) := change(key).after

deny contains msg if {
	some key in declared_keys
	address(key)
	not after(key)
	msg := sprintf("[PLAN-SECTOOL-16] 宣言した %s が入力にありません", [address(key)])
}

known_string(key, attr) := v if {
	v := object.get(after(key), attr, null)
	is_string(v)
	v != ""
}

empty(x) if x == null

empty("")

empty(x) if {
	is_array(x)
	count(x) == 0
}

empty(x) if {
	is_object(x)
	count(x) == 0
}

# 文の Action を、小文字の集合で読む。文字列でない要素を捨てて数えない。
actions(s) := {lower(a) | some a in lib.as_array(object.get(s, "Action", [])); is_string(a)}

# --- role ---

role_name := known_string("role", "name")

deny contains msg if {
	after("role")
	not role_name
	msg := sprintf("[PLAN-SECTOOL-16] %s の name が plan で決まりません", [address("role")])
}

# 期待の partition とアカウントは、role の外の値（boundary の ARN）から取る。
boundary_parts := parts[0] if {
	parts := regex.find_all_string_submatch_n(`^arn:(aws(?:-[a-z]+)*):iam::([0-9]{12}):policy/(?:[A-Za-z0-9+=,.@_-]+/)*[A-Za-z0-9+=,.@_-]+$`, known_string("role", "permissions_boundary"), 1)
	count(parts) == 1
}

boundary_partition := boundary_parts[1]

boundary_account := boundary_parts[2]

deny contains msg if {
	after("role")
	not boundary_account
	msg := sprintf("[PLAN-SECTOOL-16] %s の permissions_boundary が、plan で決まった customer managed policy の ARN ではありません", [address("role")])
}

deny contains msg if {
	after("role")
	object.get(after("role"), "max_session_duration", null) != 3600
	msg := sprintf("[PLAN-SECTOOL-16] %s の max_session_duration が 3600 ではありません", [address("role")])
}

trust := json.unmarshal(after("role").assume_role_policy) if {
	is_string(object.get(after("role"), "assume_role_policy", null))
	json.is_valid(after("role").assume_role_policy)
}

deny contains msg if {
	after("role")
	not trust
	msg := sprintf("[PLAN-SECTOOL-16] %s の assume_role_policy が plan で決まらないか、JSON として読めません", [address("role")])
}

# 信頼は、このアカウントを Principal にし、aws:PrincipalArn を、このアカウントの permission set の role の名前の pattern 1つ
# （接尾辞だけを * にする）に限る文1つ。読み戻した文書は、値が1つの欄を、文字列でも1つの要素の配列でも持ちうる。
trust_ok if {
	ss := lib.statements(trust)
	count(ss) == 1
	s := ss[0]
	object.keys(s) - {"Sid"} == {"Effect", "Principal", "Action", "Condition"}
	s.Effect == "Allow"
	object.keys(s.Principal) == {"AWS"}
	lib.as_array(s.Principal.AWS) == [sprintf("arn:%s:iam::%s:root", [boundary_partition, boundary_account])]
	actions(s) == {"sts:assumerole"}
	count(lib.as_array(s.Action)) == 1
	object.keys(s.Condition) == {"ArnLike"}
	object.keys(s.Condition.ArnLike) == {"aws:PrincipalArn"}
	patterns := lib.as_array(s.Condition.ArnLike["aws:PrincipalArn"])
	count(patterns) == 1
	regex.match(
		sprintf(`^arn:%s:iam::%s:role/aws-reserved/sso\.amazonaws\.com/(?:[a-z]{2}(?:-[a-z]+)+-[0-9]/)?AWSReservedSSO_[A-Za-z0-9+=,.@_-]+_\*$`, [boundary_partition, boundary_account]),
		patterns[0],
	)
}

deny contains msg if {
	trust
	boundary_account
	not trust_ok
	msg := sprintf("[PLAN-SECTOOL-16] %s の信頼が、このアカウント %s の root を Principal にし、aws:PrincipalArn を ArnLike でこのアカウントの permission set の role の pattern 1つに限る、sts:AssumeRole だけの文1つではありません", [address("role"), boundary_account])
}

# --- inline policy ---

role_policy := json.unmarshal(after("role_policy").policy) if {
	is_string(object.get(after("role_policy"), "policy", null))
	json.is_valid(after("role_policy").policy)
}

deny contains msg if {
	after("role_policy")
	not role_policy
	msg := sprintf("[PLAN-SECTOOL-16] %s の policy が plan で決まらないか、JSON として読めません", [address("role_policy")])
}

deny contains msg if {
	after("role_policy")
	role_name
	object.get(after("role_policy"), "role", null) != role_name
	msg := sprintf("[PLAN-SECTOOL-16] %s が role %s に付いていないか、role の名前が plan で決まりません", [address("role_policy"), address("role")])
}

statement(sid) := s if {
	ss := [x | some x in lib.statements(role_policy); object.get(x, "Sid", null) == sid]
	count(ss) == 1
	s := ss[0]
}

# 保管庫の Bucket の ARN は、一覧の文の Resource から取り、ほかの2文がそれと一致することを見る。
bucket_arn := r if {
	s := statement("ReadArchiveBucket")
	rs := lib.as_array(object.get(s, "Resource", []))
	count(rs) == 1
	r := rs[0]
	is_string(r)
	regex.match(`^arn:aws(?:-[a-z]+)*:s3:::[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`, r)
}

plain_allow(s, keys) if {
	object.keys(s) - {"Sid"} == keys
	s.Effect == "Allow"
}

bucket_ok if {
	s := statement("ReadArchiveBucket")
	plain_allow(s, {"Effect", "Action", "Resource"})
	actions(s) == {"s3:listbucket", "s3:listbucketversions"}
	bucket_arn
}

objects_ok if {
	s := statement("ReadArchiveObjects")
	plain_allow(s, {"Effect", "Action", "Resource"})
	actions(s) == {"s3:getobject", "s3:getobjectversion"}
	lib.as_array(s.Resource) == [sprintf("%s/AWSLogs/*", [bucket_arn])]
}

decrypt_ok if {
	s := statement("DecryptArchiveViaS3")
	plain_allow(s, {"Effect", "Action", "Resource", "Condition"})
	actions(s) == {"kms:decrypt"}
	rs := lib.as_array(s.Resource)
	count(rs) == 1
	regex.match(`^arn:aws(?:-[a-z]+)*:kms:[a-z0-9-]+:[0-9]{12}:key/[0-9a-f-]+$`, rs[0])
	# 別のアカウントの鍵に限る。同じアカウントの鍵の暗号操作は、Key Policy の名指しだけで足りる（repository-wide/ADR-0301 決定12）。
	split(rs[0], ":")[1] == boundary_partition
	split(rs[0], ":")[4] != boundary_account
	object.keys(s.Condition) == {"StringEquals", "StringLike"}
	object.keys(s.Condition.StringEquals) == {"kms:ViaService"}
	lib.as_array(s.Condition.StringEquals["kms:ViaService"]) == [sprintf("s3.%s.amazonaws.com", [split(rs[0], ":")[3]])]
	object.keys(s.Condition.StringLike) == {"kms:EncryptionContext:aws:s3:arn"}
	lib.as_array(s.Condition.StringLike["kms:EncryptionContext:aws:s3:arn"]) == [sprintf("%s/AWSLogs/*", [bucket_arn])]
}

deny contains msg if {
	role_policy
	sids := [object.get(s, "Sid", null) | some s in lib.statements(role_policy)]
	sids != ["ReadArchiveBucket", "ReadArchiveObjects", "DecryptArchiveViaS3"]
	msg := sprintf("[PLAN-SECTOOL-16] %s の文の Sid が、ReadArchiveBucket・ReadArchiveObjects・DecryptArchiveViaS3 の3つの並びではありません: %v", [address("role_policy"), sids])
}

deny contains msg if {
	role_policy
	not bucket_ok
	msg := sprintf("[PLAN-SECTOOL-16] %s の ReadArchiveBucket が、保管庫の Bucket 1つへの s3:ListBucket・s3:ListBucketVersions だけの Allow ではありません", [address("role_policy")])
}

deny contains msg if {
	role_policy
	not objects_ok
	msg := sprintf("[PLAN-SECTOOL-16] %s の ReadArchiveObjects が、保管庫の AWSLogs/ の下への s3:GetObject・s3:GetObjectVersion だけの Allow ではありません", [address("role_policy")])
}

deny contains msg if {
	role_policy
	not decrypt_ok
	msg := sprintf("[PLAN-SECTOOL-16] %s の DecryptArchiveViaS3 が、別のアカウントの鍵1つの kms:Decrypt だけを、その鍵のリージョンの S3 を経て、保管庫の AWSLogs/ の下の暗号化コンテキストに限る Allow ではありません", [address("role_policy")])
}

# PLAN-IAM-04 の除外の宣言が、この文を名指すこと（repository-wide/ADR-0301 決定12 の但し書き）。
deny contains msg if {
	well_formed
	not {"address": address("role_policy"), "sid": "DecryptArchiveViaS3"} in object.get(data.policy_plan, "cross_account_key_readers", [])
	msg := sprintf("[PLAN-SECTOOL-16] 宣言 cross_account_key_readers が、%s の DecryptArchiveViaS3 を名指していません", [address("role_policy")])
}

# --- 宣言の外の付与 ---

# IAM の role の名前は大文字と小文字を区別しない。
same_role(x) if {
	is_string(x)
	lower(x) == lower(role_name)
}

attribute(rc, k) := object.get(object.get(rc.change, "after", {}), k, null)

grant_types := {
	"aws_iam_role_policy": "role",
	"aws_iam_role_policies_exclusive": "role_name",
	"aws_iam_role_policy_attachment": "role",
	"aws_iam_role_policy_attachments_exclusive": "role_name",
}

deny contains msg if {
	role_name
	some c in lib.changes
	c.rc.type == "aws_iam_policy_attachment"
	some r in lib.as_array(attribute(c.rc, "roles"))
	same_role(r)
	msg := sprintf("[PLAN-SECTOOL-16] %s: %s が、宣言した role %s に、宣言のほかの inline policy か managed policy を付けています", [c.path, c.rc.address, address("role")])
}

declared_grants := {address(k) | some k in ["role_policy", "policies_exclusive", "attachments_exclusive"]}

deny contains msg if {
	role_name
	some c in lib.changes
	attr := grant_types[c.rc.type]
	not c.rc.address in declared_grants
	same_role(attribute(c.rc, attr))
	msg := sprintf("[PLAN-SECTOOL-16] %s: %s が、宣言した role %s に、宣言のほかの inline policy か managed policy を付けています", [c.path, c.rc.address, address("role")])
}

# --- 排他の一覧 ---

deny contains msg if {
	a := after("policies_exclusive")
	not policies_exclusive_ok(a)
	msg := sprintf("[PLAN-SECTOOL-16] %s が、role %s の inline policy を %s の1つに固定していません", [address("policies_exclusive"), address("role"), address("role_policy")])
}

policies_exclusive_ok(a) if {
	a.role_name == role_name
	lib.as_array(a.policy_names) == [known_string("role_policy", "name")]
}

deny contains msg if {
	a := after("attachments_exclusive")
	not attachments_exclusive_ok(a)
	msg := sprintf("[PLAN-SECTOOL-16] %s が、role %s の managed policy を無しに固定していません", [address("attachments_exclusive"), address("role")])
}

attachments_exclusive_ok(a) if {
	a.role_name == role_name
	empty(object.get(a, "policy_arns", null))
	not lib.unknown_value(object.get(object.get(change("attachments_exclusive"), "after_unknown", {}), "policy_arns", false))
}
