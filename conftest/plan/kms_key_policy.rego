# Key Policy が鍵の利用者を名指し、外へ開かないこと（ADR-0301 決定1・12・18）。Security の道具は aws_kms_key_policy の
# 文書を見ないので、Policy が持つ（ADR-0402 決定4）。00 のほかの規則は文書ごとに見る。
package plan.kms_key_policy

import data.plan.lib

key_policies contains r if {
	some r in lib.readable
	r.document.type == "aws_kms_key_policy"
}

allows(body) := [s | some s in lib.statements(body); s.Effect == "Allow"]

aws_principals(s) := lib.as_array(object.get(s.Principal, "AWS", [])) if is_object(s.Principal)

aws_principals(s) := [] if not is_object(s.Principal)

service_principals(s) := lib.as_array(object.get(s.Principal, "Service", [])) if is_object(s.Principal)

service_principals(s) := [] if not is_object(s.Principal)

account_root(arn) if regex.match(`^arn:aws[a-z-]*:iam::[0-9]{12}:root$`, arn)

# 委任の Allow。宣言した Key Policy の、外のアカウントの DescribeKey だけの文（describer）の root は委任でないので数えない。
roots(body) := [a | some s in allows(body); not describer(s, body); some a in aws_principals(s); account_root(a)]

# 外のアカウントが固定の alias の名前から鍵の ARN を知るための文。宣言した Key Policy の、形がちょうど次の文に限る:
# Effect Allow、Principal は AWS のアカウントの root だけ、Action は kms:DescribeKey だけ、Condition は StringEquals の
# kms:RequestAlias の1つの固定の alias の名前だけ、Not* 無し。宣言の外の Key Policy のこの形の文と、kms:RequestAlias を
# 条件に持つ形の違う文は 13 が、ほかの文が名指す外のアカウントの root は 02 が落とす。
cross_account_describers := object.get(object.get(data.policy_plan, "kms_key_policy", {}), "cross_account_describers", [])

describer_policy(address) if {
	is_array(cross_account_describers)
	address in cross_account_describers
}

describer_bodies := {r.body | some r in key_policies; describer_policy(r.document.address)}

describer(s, body) if {
	body in describer_bodies
	describe_only(s)
}

describe_only(s) if {
	s.Effect == "Allow"
	count({"NotPrincipal", "NotAction", "NotResource"} & {k | some k, _ in s}) == 0
	is_object(s.Principal)
	object.keys(s.Principal) == {"AWS"}
	count(aws_principals(s)) > 0
	every a in aws_principals(s) {
		is_string(a)
		account_root(a)
	}
	lib.as_array(s.Action) == ["kms:DescribeKey"]
	object.keys(object.get(s, "Condition", {})) == {"StringEquals"}
	object.keys(s.Condition.StringEquals) == {"kms:RequestAlias"}
	alias := s.Condition.StringEquals["kms:RequestAlias"]
	lib.fixed_value(alias)
	regex.match(`^alias/[A-Za-z0-9/_-]+$`, alias)
}

# アカウントへ管理を委任せず、管理と読み取りを同じアカウントの role に名指す Key Policy（organization-baseline/ADR-0102 決定3）。
# 宣言した Key Policy でだけ、名指しの管理の文を委任の代わりに読む。管理の文は、Effect Allow、Principal は wildcard の無い
# role（宣言した Sid の文では path の無い IAM user も）だけ、Action は暗号操作と wildcard を含まない名前だけ、Condition と Not* 無しの形に限る。
named_administrators := object.get(object.get(data.policy_plan, "kms_key_policy", {}), "named_administrators", [])

named_policy(address) if {
	is_array(named_administrators)
	address in named_administrators
}

named_bodies := {r.body | some r in key_policies; named_policy(r.document.address)}

named_admin(s, body) if {
	body in named_bodies
	s.Effect == "Allow"
	count({"NotPrincipal", "NotAction", "NotResource", "Condition"} & {k | some k, _ in s}) == 0
	is_object(s.Principal)
	object.keys(s.Principal) == {"AWS"}
	count(aws_principals(s)) > 0
	every a in aws_principals(s) {
		is_string(a)
		named_principal(a, s)
	}
	count(lib.as_array(object.get(s, "Action", []))) > 0
	every a in lib.as_array(s.Action) {
		is_string(a)
	}
	every a in lib.lower_all(s.Action) {
		not a in lib.crypto_actions
		not regex.match(`[*?]`, a)
	}
}

named_user_sids := object.get(object.get(data.policy_plan, "kms_key_policy", {}), "named_user_statement_sids", [])

named_principal(a, _) if regex.match(`^arn:aws[a-z-]*:iam::[0-9]{12}:role/[^*?]+$`, a)

# path の無い IAM user は、宣言した Sid の文でだけ受ける（organization-baseline/ADR-0102 決定3 の段4 の実行者）。
named_principal(a, s) if {
	# in は object の値も照合するので、配列に限る。
	is_array(named_user_sids)
	object.get(s, "Sid", null) in named_user_sids
	regex.match(`^arn:aws[a-z-]*:iam::[0-9]{12}:user/[A-Za-z0-9+=,.@_-]+$`, a)
}

named_principals(body) := {a | some s in allows(body); named_admin(s, body); some a in aws_principals(s)}

named_accounts(body) := {split(a, ":")[4] | some a in named_principals(body)}

named_partitions(body) := {split(a, ":")[1] | some a in named_principals(body)}

# Key Policy が無いことと読めないことは、ほかの規則が何も見ずに黙る形なのでここで落とす。instance ごとに見る
# （lib/instances.rego）。
declared_key_policy := data.policy_plan.state_backend.key_policy if is_string(data.policy_plan.state_backend.key_policy)

declared_key_policies := {lib.rebase(declared_key_policy, i) | some i in lib.state_instances}

deny contains msg if {
	not declared_key_policy
	msg := "[PLAN-KMS-00] 宣言 state_backend.key_policy が無いか、文字列ではありません"
}

deny contains msg if {
	some e in lib.instance_shape_errors
	msg := sprintf("[PLAN-KMS-00] %s", [e])
}

deny contains msg if {
	not lib.rebasable(declared_key_policy)
	msg := sprintf("[PLAN-KMS-00] 宣言 state_backend.key_policy %q が state_backend.module か deployment_identity.module で始まりません", [declared_key_policy])
}

deny contains msg if {
	some e in lib.workload_root_errors
	msg := sprintf("[PLAN-KMS-00] %s", [e])
}

# workload root では、宣言した組（workload_roots の resource_policies）の Key Policy を求める。
deny contains msg if {
	some w in lib.workload_pairs
	w.type == "aws_kms_key_policy"
	count({d | some d in lib.documents; d.type == "aws_kms_key_policy"; d.address == w.policy; lib.root_name(d.path) == w.root; d.change.actions != ["forget"]}) == 0
	msg := sprintf("[PLAN-KMS-00] %s: 宣言した Key Policy %s が入力にありません", [w.root, w.policy])
}

deny contains msg if {
	lib.workload_input
	some root in lib.input_roots
	count({w | some w in lib.workload_pairs; w.root == root; w.type == "aws_kms_key_policy"}) == 0
	msg := sprintf("[PLAN-KMS-00] %s: 宣言 workload_roots[%q] に Key Policy の組が無く、見る Key Policy を決められません", [root, root])
}

deny contains msg if {
	some i in lib.state_instances
	address := lib.rebase(declared_key_policy, i)
	count({d | some d in lib.documents; d.type == "aws_kms_key_policy"; d.address == address; lib.in_root(d.path, i); d.change.actions != ["forget"]}) == 0
	msg := sprintf("[PLAN-KMS-00] %s宣言した state の鍵の Key Policy %s が入力にありません", [lib.instance_tag(i), address])
}

deny contains msg if {
	some d in lib.documents
	d.type == "aws_kms_key_policy"
	d.change.actions != ["forget"]
	not lib.parsed(d)
	msg := sprintf("[PLAN-KMS-09] %s: %s の %s が plan で決まらないか、JSON の文書として読めません", [d.path, d.address, d.attr])
}

# 同じ名前で作り直すと ARN の文字列も同じで、Key Policy は書き直されない。別の address での作り直しも含めて、作成を見る。
created_roles contains c.rc if {
	some c in lib.changes
	c.rc.type == "aws_iam_role"
	"create" in c.rc.change.actions
}

role_suffix(rc) := sprintf(":role%s%s", [role_path(rc), rc.change.after.name]) if is_string(rc.change.after.name)

role_path(rc) := object.get(rc.change.after, "path", "/") if is_string(object.get(rc.change.after, "path", "/"))

role_path(rc) := "/" if not is_string(object.get(rc.change.after, "path", "/"))

# PutKeyPolicy は、Key Policy の作成と置換と、文書の変わる update でだけ呼ばれる。
rewritten(d) if "create" in d.change.actions

rewritten(d) if not d.change.before.policy == d.change.after.policy

# state の鍵と出力の鍵の Key Policy と、アカウントへ委任せず role を名指す Key Policy（named_administrators）が、role を ARN で名指す。
role_naming_key_policies := (declared_key_policies | declared_output_key_policies) | {a | is_array(named_administrators); some a in named_administrators}

deny contains msg if {
	some r in key_policies
	r.document.address in role_naming_key_policies
	not rewritten(r.document)
	some rc in created_roles
	suffix := role_suffix(rc)
	some s in allows(r.body)
	some a in aws_principals(s)
	endswith(a, suffix)
	msg := sprintf("[PLAN-KMS-10] %s: role %s を作るのに、それを名指す %s を書き直しません。KMS は作る前の role を名指し続けます", [r.document.path, rc.address, r.document.address])
}

deny contains msg if {
	some r in key_policies
	r.document.address in role_naming_key_policies
	not rewritten(r.document)
	some rc in created_roles
	not role_suffix(rc)
	msg := sprintf("[PLAN-KMS-10] %s: 作る role %s の名前が plan で決まらないので、%s が名指すかを確かめられません", [r.document.path, rc.address, r.document.address])
}

# 文書のアカウント。委任の Allow がちょうど1つのとき（named_administrators の Key Policy では、委任が無く名指しの管理の文の role が1つのアカウントに揃うとき）だけ決まる。決まらない文書は 02 が落とす。アカウントと比べる規則のうち、03 は見ず、11・12 と、05 の宣言した外のアカウントの文でないものは、限っていないと読んで落とす。
account(body) := split(roots(body)[0], ":")[4] if {
	not body in named_bodies
	count(roots(body)) == 1
}

account(body) := acct if {
	body in named_bodies
	count(roots(body)) == 0
	count(named_accounts(body)) == 1
	count(named_partitions(body)) == 1
	some acct in named_accounts(body)
}

partition(body) := split(roots(body)[0], ":")[1] if not body in named_bodies

partition(body) := part if {
	body in named_bodies
	count(named_partitions(body)) == 1
	some part in named_partitions(body)
}

same_account(arn, acct) if regex.match(sprintf(`^arn:aws[a-z-]*:(iam|sts)::%s:`, [acct]), arn)

limiting_keys(s) := {lower(k) |
	some op, kv in object.get(s, "Condition", {})
	lower(op) in lib.limiting_operators
	some k, _ in kv
}

deny contains msg if {
	some r in key_policies
	some s in allows(r.body)
	wildcard_principal(s)
	not permission_set_reader(s, r)
	not sqs_permission_set_reader(s, r)
	msg := sprintf("[PLAN-KMS-01] %s: %s が Principal \"*\" に許可しています", [r.document.path, r.document.address])
}

# 出力の鍵の読み手の文（state-backend/ADR-0201 決定10、ADR-0301 決定12）。permission set の role の ARN は接尾辞が作り直しで
# 変わるので、Principal を "*" にし、条件で名指す。01 の例外は、宣言した出力の鍵の Key Policy の、形がちょうど次の文に限る:
# Effect Allow、Principal は {"AWS": "*"}、Action は kms:Decrypt だけ、Resource は "*"、Not* 無し、Condition は StringEquals の
# kms:CallerAccount（委任のアカウント）と kms:ViaService（S3）、ArnLike の aws:PrincipalArn（委任のアカウントの、宣言した
# permission set の role の名前の pattern 1つ）、StringLike の kms:EncryptionContext:aws:s3:arn（委任のアカウントの account
# regional namespace の Bucket の全体）だけ。
declared_output_key_policy := data.policy_plan.state_backend.output_key_policy if is_string(data.policy_plan.state_backend.output_key_policy)

declared_output_key_policies := {lib.rebase(declared_output_key_policy, i) | some i in lib.state_instances}

declared_output_reader := data.policy_plan.state_backend.output_reader_permission_set if {
	is_string(data.policy_plan.state_backend.output_reader_permission_set)
	regex.match(`^[A-Za-z0-9+=,.@_-]{1,32}$`, data.policy_plan.state_backend.output_reader_permission_set)
}

permission_set_reader(s, r) if {
	r.document.address in declared_output_key_policies
	acct := account(r.body)
	partition := split(roots(r.body)[0], ":")[1]
	object.keys(s) - {"Sid"} == {"Effect", "Principal", "Action", "Resource", "Condition"}
	s.Effect == "Allow"
	s.Principal == {"AWS": "*"}
	lib.as_array(s.Action) == ["kms:Decrypt"]
	s.Resource == "*"
	object.keys(s.Condition) == {"StringEquals", "ArnLike", "StringLike"}
	object.keys(s.Condition.StringEquals) == {"kms:CallerAccount", "kms:ViaService"}
	s.Condition.StringEquals["kms:CallerAccount"] == acct
	via := s.Condition.StringEquals["kms:ViaService"]
	is_string(via)
	some m in regex.find_all_string_submatch_n(`^s3\.([a-z0-9-]+)\.amazonaws\.com$`, via, 1)
	object.keys(s.Condition.ArnLike) == {"aws:PrincipalArn"}
	reader_principal(s.Condition.ArnLike["aws:PrincipalArn"], partition, acct)
	object.keys(s.Condition.StringLike) == {"kms:EncryptionContext:aws:s3:arn"}
	objects := lib.as_array(s.Condition.StringLike["kms:EncryptionContext:aws:s3:arn"])
	count(objects) > 0
	every o in objects {
		is_string(o)
		regex.match(sprintf(`^arn:%s:s3:::[a-z0-9][a-z0-9.-]*-%s-%s-an/\*$`, [partition, acct, m[1]]), o)
	}
}

# region の段は IAM Identity Center の region で、us-east-1 では無い（IAM Identity Center User Guide「Referencing permission sets
# in resource policies」）。名前の後ろの _* だけを wildcard に受ける。
reader_principal(v, partition, acct) if permission_set_role_pattern(v, partition, acct, declared_output_reader)

permission_set_role_pattern(v, partition, acct, permission_set) if {
	is_string(v)
	name := replace(replace(replace(permission_set, ".", `\.`), "+", `\+`), "=", `\=`)
	regex.match(sprintf(`^arn:%s:iam::%s:role/aws-reserved/sso\.amazonaws\.com/([a-z]{2}(-[a-z]+)+-[0-9]/)?AWSReservedSSO_%s_\*$`, [partition, acct, name]), v)
}

# dead-letter queue の鍵の読み手の文（ADR-0301 決定12）。SQS は暗号化コンテキストを文書にしていないので、queue では限らない。
# 例外は、宣言した root の、宣言した address の Key Policy にだけ当たる。
declared_dlq_key_policy := v if {
	v := object.get(object.get(data.policy_plan, "security_tooling", {}), "dlq_key_policy", null)
	is_string(v)
}

declared_dlq_key_root := v if {
	v := object.get(object.get(data.policy_plan, "security_tooling", {}), "dlq_key_root", null)
	is_string(v)
	v != ""
}

declared_dlq_reader := v if {
	v := object.get(object.get(data.policy_plan, "security_tooling", {}), "dlq_reader_permission_set", null)
	is_string(v)
	regex.match(`^[A-Za-z0-9+=,.@_-]{1,32}$`, v)
}

sqs_permission_set_reader(s, r) if {
	r.document.address == declared_dlq_key_policy
	lib.root_name(r.document.path) == declared_dlq_key_root
	acct := account(r.body)
	partition := split(roots(r.body)[0], ":")[1]
	object.keys(s) - {"Sid"} == {"Effect", "Principal", "Action", "Resource", "Condition"}
	s.Effect == "Allow"
	s.Principal == {"AWS": "*"}
	lib.as_array(s.Action) == ["kms:Decrypt"]
	s.Resource == "*"
	object.keys(s.Condition) == {"StringEquals", "ArnLike"}
	object.keys(s.Condition.StringEquals) == {"kms:CallerAccount", "kms:ViaService"}
	s.Condition.StringEquals["kms:CallerAccount"] == acct
	via := s.Condition.StringEquals["kms:ViaService"]
	is_string(via)
	regex.match(`^sqs\.[a-z]{2}(-[a-z]+)+-[0-9]\.amazonaws\.com$`, via)
	object.keys(s.Condition.ArnLike) == {"aws:PrincipalArn"}
	permission_set_role_pattern(s.Condition.ArnLike["aws:PrincipalArn"], partition, acct, declared_dlq_reader)
}

deny contains msg if {
	not declared_output_key_policy
	msg := "[PLAN-KMS-15] 宣言 state_backend.output_key_policy が無いか、文字列ではありません"
}

deny contains msg if {
	not declared_output_reader
	msg := "[PLAN-KMS-15] 宣言 state_backend.output_reader_permission_set が無いか、permission set の名前（英数字と +=,.@_- の 1-32 文字）ではありません"
}

# 宣言した出力の鍵の Key Policy は、読み手の文をちょうど1つ持つ。無ければ人が全文を読めず、2つ以上なら読み手が宣言より増える。
# Key Policy が入力に在ることは PLAN-RPE-00 が見る。
deny contains msg if {
	some i in lib.state_instances
	address := lib.rebase(declared_output_key_policy, i)
	some r in key_policies
	r.document.address == address
	lib.in_root(r.document.path, i)
	n := count([s | some s in allows(r.body); permission_set_reader(s, r)])
	n != 1
	msg := sprintf("[PLAN-KMS-15] %s: %s が permission set の読み手の文を %d 件持ちます（1件を期待）", [r.document.path, r.document.address, n])
}

wildcard_principal(s) if s.Principal == "*"

wildcard_principal(s) if "*" in aws_principals(s)

deny contains msg if {
	some r in key_policies
	not named_policy(r.document.address)
	count(roots(r.body)) != 1
	msg := sprintf("[PLAN-KMS-02] %s: %s のアカウントへの委任の Allow が %d 件です（1件を期待）", [r.document.path, r.document.address, count(roots(r.body))])
}

deny contains msg if {
	some r in key_policies
	named_policy(r.document.address)
	count(roots(r.body)) != 0
	msg := sprintf("[PLAN-KMS-02] %s: %s は kms_key_policy.named_administrators に宣言した Key Policy ですが、アカウントへの委任の Allow を %d 件持ちます（0件を期待）", [r.document.path, r.document.address, count(roots(r.body))])
}

deny contains msg if {
	some r in key_policies
	named_policy(r.document.address)
	count(roots(r.body)) == 0
	not account(r.body)
	msg := sprintf("[PLAN-KMS-02] %s: %s の名指しの管理の文の role から、1つのアカウントと partition が決まりません（role %v）", [r.document.path, r.document.address, sort([a | some a in named_principals(r.body)])])
}

deny contains msg if {
	some r in key_policies
	acct := account(r.body)
	some s in allows(r.body)
	not describer(s, r.body)
	some a in aws_principals(s)
	a != "*"
	not same_account(a, acct)
	not cross_account_reader(s, r, acct)
	msg := sprintf("[PLAN-KMS-03] %s: %s が、委任のアカウントの ARN でない %s に許可しています", [r.document.path, r.document.address, a])
}

# 別のアカウントの role の S3 を経た読み取りの文（repository-wide/ADR-0301 決定12 の但し書き。modules/kms の
# CrossAccountRolesViaS3Read）。03 の例外は、kms_key_policy.cross_account_readers に宣言した Key Policy の、形がちょうど次の文に限る:
# Effect Allow、Principal は委任と同じ partition の別のアカウントの wildcard の無い role 1つ、Action は kms:Decrypt だけ、Resource は "*"、
# Condition は StringEquals の kms:ViaService（S3 の1つ）と StringLike の kms:EncryptionContext:aws:s3:arn だけ、Not* 無し。object の値は 12 が見る。
cross_account_readers := object.get(object.get(data.policy_plan, "kms_key_policy", {}), "cross_account_readers", [])

cross_account_reader(s, r, acct) if {
	is_array(cross_account_readers)
	r.document.address in cross_account_readers
	object.keys(s) - {"Sid"} == {"Effect", "Principal", "Action", "Resource", "Condition"}
	s.Effect == "Allow"
	is_object(s.Principal)
	object.keys(s.Principal) == {"AWS"}
	ps := lib.as_array(s.Principal.AWS)
	count(ps) == 1
	parts := regex.find_all_string_submatch_n(`^arn:(aws[a-z-]*):iam::([0-9]{12}):role/[A-Za-z0-9+=,.@_/-]+$`, ps[0], 1)
	count(parts) == 1
	parts[0][1] == partition(r.body)
	parts[0][2] != acct
	lib.as_array(s.Action) == ["kms:Decrypt"]
	s.Resource == "*"
	object.keys(s.Condition) == {"StringEquals", "StringLike"}
	object.keys(s.Condition.StringEquals) == {"kms:ViaService"}
	vs := lib.as_array(s.Condition.StringEquals["kms:ViaService"])
	count(vs) == 1
	regex.match(`^s3\.[a-z0-9-]+\.amazonaws\.com$`, vs[0])
	object.keys(s.Condition.StringLike) == {"kms:EncryptionContext:aws:s3:arn"}
}

deny contains msg if {
	not is_array(cross_account_readers)
	msg := "[PLAN-KMS-03] 宣言 kms_key_policy.cross_account_readers が配列ではありません"
}

deny contains msg if {
	some r in key_policies
	some s in allows(r.body)
	some a in aws_principals(s)
	not account_root(a)
	not named_admin(s, r.body)
	not via_service_limited(s)
	msg := sprintf("[PLAN-KMS-04] %s: %s が %s に、経由するサービス（kms:ViaService）を限らずに許可しています", [r.document.path, r.document.address, a])
}

via_service_limited(s) if {
	vs := lib.limiting_values(s, "kms:viaservice")
	count(vs) > 0
	every v in vs {
		is_string(v)
		regex.match(`^[a-z0-9-]+\.[a-z0-9-]+\.amazonaws\.com$`, v)
	}
}

deny contains msg if {
	some r in key_policies
	some s in allows(r.body)
	some svc in service_principals(s)
	not source_limited(s, r)
	msg := sprintf("[PLAN-KMS-05] %s: %s が %s に、要求元（委任のアカウントの aws:SourceArn・aws:SourceAccount・kms:EncryptionContext の ARN）を限らずに許可しています", [r.document.path, r.document.address, svc])
}

deny contains msg if {
	some r in key_policies
	some s in allows(r.body)
	some svc in service_principals(s)
	some v in source_values(s)
	not allowed_source(v, s, r)
	msg := sprintf("[PLAN-KMS-05] %s: %s が %s の要求元に、委任のアカウントの外の値か、wildcard か policy 変数を含む値 %v を置いています", [r.document.path, r.document.address, svc, v])
}

source_keys(s) := {k |
	some k in limiting_keys(s)
	source_key(k)
}

source_key("aws:sourceaccount")

source_key("aws:sourcearn")

source_key(k) if startswith(k, "kms:encryptioncontext:")

source_values(s) := [v | some k in source_keys(s); some v in lib.limiting_values(s, k)]

source_limited(s, r) if {
	some v in source_values(s)
	allowed_source(v, s, r)
}

allowed_source(v, s, r) if own_source(v, s, r.body)

allowed_source(v, s, r) if {
	cross_account_statement(s, r.document.address)
	foreign_source(v, r.body)
}

# 鍵の外のアカウントの要求元は、宣言した Key Policy の、宣言したサービスだけの文に限って受ける（ADR-0301 決定18）。
cross_account_sources := object.get(object.get(data.policy_plan, "kms_key_policy", {}), "cross_account_sources", {})

cross_account_statement(s, address) if {
	services := object.get(cross_account_sources, address, [])
	is_array(services)
	count(service_principals(s)) > 0
	every svc in service_principals(s) { svc in services }
}

foreign_source(v, _) if {
	lib.fixed_value(v)
	regex.match(`^[0-9]{12}$`, v)
}

foreign_source(v, body) if {
	own_partition_arn(v, body)
	regex.match(`^[0-9]{12}$`, split(v, ":")[4])
}

own_source(v, _, body) if {
	lib.fixed_value(v)
	v == account(body)
}

own_source(v, _, body) if {
	own_partition_arn(v, body)
	split(v, ":")[4] == account(body)
}

own_source(v, s, body) if {
	own_partition_arn(v, body)
	split(v, ":")[4] == ""
	some a in lib.limiting_values(s, "aws:sourceaccount")
	a == account(body)
}

own_partition_arn(v, body) if {
	lib.fixed_value(v)
	parts := split(v, ":")
	count(parts) >= 6
	parts[0] == "arn"
	parts[1] == partition(body)
}

# kms:ViaService は SNS 経由であることしか限らないので、SNS 経由の role は、SNS が渡す暗号化コンテキストで Topic を名指す。
deny contains msg if {
	some r in key_policies
	some s in allows(r.body)
	some a in aws_principals(s)
	not account_root(a)
	via_sns(s)
	not topic_limited(s, r.body)
	msg := sprintf("[PLAN-KMS-11] %s: %s が SNS 経由の %s に、委任のアカウントの Topic の ARN（kms:EncryptionContext:aws:sns:topicArn）を限らずに許可しています", [r.document.path, r.document.address, a])
}

via_sns(s) if {
	some v in lib.limiting_values(s, "kms:viaservice")
	startswith(v, "sns.")
}

topic_limited(s, body) if {
	vs := lib.limiting_values(s, "kms:encryptioncontext:aws:sns:topicarn")
	count(vs) > 0
	every v in vs { own_topic_arn(v, body) }
}

own_topic_arn(v, body) if {
	own_partition_arn(v, body)
	parts := split(v, ":")
	count(parts) == 6
	parts[2] == "sns"
	parts[4] == account(body)
	parts[5] != ""
}

# kms:ViaService は CloudWatch Logs 経由であることしか限らないので、Logs 経由の role は、CloudWatch Logs が渡す暗号化コンテキスト
# で Log Group を名指す（CloudWatch Logs User Guide「Encrypt log data in CloudWatch Logs using AWS KMS」）。
deny contains msg if {
	some r in key_policies
	some s in allows(r.body)
	some a in aws_principals(s)
	not account_root(a)
	via_logs(s)
	not log_group_limited(s, r.body)
	msg := sprintf("[PLAN-KMS-14] %s: %s が CloudWatch Logs 経由の %s に、委任のアカウントの、kms:ViaService と同じ region の Log Group の ARN（kms:EncryptionContext:aws:logs:arn）を限らずに許可しています", [r.document.path, r.document.address, a])
}

via_logs(s) if {
	some v in lib.limiting_values(s, "kms:viaservice")
	is_string(v)
	startswith(v, "logs.")
}

logs_regions(s) := {m[1] |
	some v in lib.limiting_values(s, "kms:viaservice")
	is_string(v)
	some m in regex.find_all_string_submatch_n(`^logs\.([a-z0-9-]+)\.amazonaws\.com$`, v, 1)
}

log_group_limited(s, body) if {
	vs := lib.limiting_values(s, "kms:encryptioncontext:aws:logs:arn")
	count(vs) > 0
	every v in vs { own_log_group_arn(v, s, body) }
}

own_log_group_arn(v, s, body) if {
	own_partition_arn(v, body)
	parts := split(v, ":")
	count(parts) == 7
	parts[2] == "logs"
	parts[3] in logs_regions(s)
	parts[4] == account(body)
	parts[5] == "log-group"
	parts[6] != ""
}

# kms:ViaService は S3 経由であることしか限らないので、S3 経由で暗号操作を許す文は、S3 が渡す暗号化コンテキストで object を名指す。
# account regional namespace の Bucket（名前が -<account>-<region>-an で終わる）は、そのアカウントにしか作れない（Amazon S3 User Guide
# 「Namespaces for general purpose buckets」）。object の ARN はアカウントの欄が空なので、所有はこの接尾辞で読む。
deny contains msg if {
	some r in key_policies
	some s in allows(r.body)
	some a in aws_principals(s)
	not account_root(a)
	s3_crypto(s)
	count(lib.limiting_values(s, s3_arn_key)) == 0
	msg := sprintf("[PLAN-KMS-12] %s: %s が S3 経由の %s に、暗号操作を object の ARN（kms:EncryptionContext:aws:s3:arn）で限らずに許可しています", [r.document.path, r.document.address, a])
}

deny contains msg if {
	some r in key_policies
	some s in allows(r.body)
	s3_role_statement(s)
	not permission_set_reader(s, r)
	some op, kv in object.get(s, "Condition", {})
	lower(op) in lib.limiting_operators
	some k, vs in kv
	lower(k) == s3_arn_key
	some v in lib.as_array(vs)
	not bucket_arn_value(v)
	not own_object_arn(v, s, r.body)
	not own_object_prefix(v, lower(op), s, r.body)
	not reader_object_prefix(v, lower(op), s, r)
	msg := sprintf("[PLAN-KMS-12] %s: %s が S3 経由の role の文の object に、委任のアカウントの account regional namespace の Bucket の object の ARN でない %v を置いています（Bucket の名前の region は、文の kms:ViaService の S3 の region と比べます）", [r.document.path, r.document.address, v])
}

deny contains msg if {
	some r in key_policies
	some s in allows(r.body)
	s3_role_statement(s)
	some v in lib.limiting_values(s, s3_arn_key)
	bucket_arn_value(v)
	msg := sprintf("[PLAN-KMS-12] %s: %s が S3 経由の role の文の object に Bucket の ARN %v を置いています。Bucket Key を使う Bucket の暗号化コンテキストは受けません", [r.document.path, r.document.address, v])
}

# IAM は同じ条件キーを持つ2つの演算子（と大文字小文字だけが違う2つのキー）を AND で読む。値を和で読むと、どちらも
# 満たさない要求しか通らない文を、限った文と見誤る。
deny contains msg if {
	some r in key_policies
	some s in allows(r.body)
	s3_role_statement(s)
	count(s3_arn_entries(s)) > 1
	msg := sprintf("[PLAN-KMS-12] %s: %s の S3 経由の文が kms:EncryptionContext:aws:s3:arn を2つ以上の演算子（かキー）に置いています。値を1つの演算子にまとめてください", [r.document.path, r.document.address])
}

s3_arn_entries(s) := [[op, k] |
	some op, kv in object.get(s, "Condition", {})
	some k, _ in kv
	lower(k) == s3_arn_key
]

s3_arn_key := "kms:encryptioncontext:aws:s3:arn"

s3_role_statement(s) if {
	some a in aws_principals(s)
	not account_root(a)
	via_s3(s)
}

via_s3(s) if {
	some v in lib.limiting_values(s, "kms:viaservice")
	is_string(v)
	startswith(v, "s3.")
}

s3_regions(s) := {m[1] |
	some v in lib.limiting_values(s, "kms:viaservice")
	is_string(v)
	some m in regex.find_all_string_submatch_n(`^s3\.([a-z0-9-]+)\.amazonaws\.com$`, v, 1)
}

grants(s, name) if {
	some x in lib.lower_all(object.get(s, "Action", []))
	lib.iam_match(x, name)
}

grants(s, name) if {
	s.NotAction
	not excludes(s, name)
}

excludes(s, name) if {
	some x in lib.lower_all(s.NotAction)
	lib.iam_match(x, name)
}

actions_readable(s) if {
	count(lib.as_array(object.get(s, "Action", []))) + count(lib.as_array(object.get(s, "NotAction", []))) > 0
	every x in lib.as_array(object.get(s, "Action", [])) { is_string(x) }
	every x in lib.as_array(object.get(s, "NotAction", [])) { is_string(x) }
}

# Action を読めない文（Action も NotAction も無い文を含む）も暗号操作を許すと読み、object の限定を求める側に倒す。
s3_crypto(s) if {
	via_s3(s)
	grants(s, "kms:decrypt")
}

s3_crypto(s) if {
	via_s3(s)
	grants(s, "kms:generatedatakey")
}

s3_crypto(s) if {
	via_s3(s)
	grants(s, "kms:encrypt")
}

s3_crypto(s) if {
	via_s3(s)
	not actions_readable(s)
}

bucket_arn_value(v) if regex.match(`^arn:[^:]+:s3:::[^/]+$`, v)

own_object_arn(v, s, body) if {
	lib.fixed_value(v)
	some region in s3_regions(s)
	regex.match(sprintf(`^arn:%s:s3:::[a-z0-9][a-z0-9.-]*-%s-%s-an/.+$`, [partition(body), account(body), region]), v)
}

# 書く key が実行ごとに決まる Bucket は、接頭辞の pattern で限る（ADR-0301 決定11）。受けるのは鍵の生成を許す文の
# StringLike・ArnLike の値で、Bucket を固定し、/ で区切った接頭辞の末尾に * を1つだけ持つものに限る。
own_object_prefix(v, op, s, body) if {
	op in {"stringlike", "arnlike"}
	grants(s, "kms:generatedatakey")
	is_string(v)
	some region in s3_regions(s)
	regex.match(sprintf(`^arn:%s:s3:::[a-z0-9][a-z0-9.-]*-%s-%s-an/([^/*?${}]+/)*\*$`, [partition(body), account(body), region]), v)
}

# S3 の複製の role は、複製元の object を復号だけで読み、複製先へ暗号化して書く。複製元の key も実行ごとに決まるので、
# 同じ Key Policy で同じ role に S3 経由の暗号化を許す文があるときに限り、復号だけの文の接頭辞の pattern を受ける。
own_object_prefix(v, op, s, body) if {
	op in {"stringlike", "arnlike"}
	not grants(s, "kms:generatedatakey")
	replication_reader(s, body)
	is_string(v)
	some region in s3_regions(s)
	regex.match(sprintf(`^arn:%s:s3:::[a-z0-9][a-z0-9.-]*-%s-%s-an/([^/*?${}]+/)*\*$`, [partition(body), account(body), region]), v)
}

# 03 の例外に当たる別のアカウントの読み手の文は、復号だけの文でも、空でない接頭辞の pattern を受ける（読む key は配信のたびに決まる）。
reader_object_prefix(v, op, s, r) if {
	op == "stringlike"
	cross_account_reader(s, r, account(r.body))
	is_string(v)
	some region in s3_regions(s)
	regex.match(sprintf(`^arn:%s:s3:::[a-z0-9][a-z0-9.-]*-%s-%s-an/([^/*?${}]+/)+\*$`, [partition(r.body), account(r.body), region]), v)
}

replication_reader(s, body) if {
	some a in aws_principals(s)
	some w in allows(body)
	a in aws_principals(w)
	via_s3(w)
	grants(w, "kms:encrypt")
}

# ForAllValues と kms:EncryptionContext の組は、暗号化コンテキストの無い要求も通す。Deny では拒む側に働くので見ない。
deny contains msg if {
	some r in key_policies
	some s in allows(r.body)
	some op, kv in object.get(s, "Condition", {})
	startswith(lower(op), "forallvalues:")
	some k, _ in kv
	startswith(lower(k), "kms:encryptioncontext")
	msg := sprintf("[PLAN-KMS-06] %s: %s が %s を ForAllValues で条件にしています", [r.document.path, r.document.address, k])
}

deny contains msg if {
	some r in key_policies
	some s in allows(r.body)
	not readable_principal(s)
	msg := sprintf("[PLAN-KMS-07] %s: %s の Allow の Principal を読めません（NotPrincipal、Principal の欠落、AWS・Service 以外の種類）", [r.document.path, r.document.address])
}

readable_principal(s) if {
	not s.NotPrincipal
	s.Principal == "*"
}

readable_principal(s) if {
	not s.NotPrincipal
	is_object(s.Principal)
	count(s.Principal) > 0
	every k, v in s.Principal {
		k in {"AWS", "Service"}
		count(lib.as_array(v)) > 0
		every x in lib.as_array(v) { is_string(x) }
	}
}

deny contains msg if {
	some r in key_policies
	some s in allows(r.body)
	some a in aws_principals(s)
	account_root(a)
	some act in delegated_too_much(s)
	msg := sprintf("[PLAN-KMS-08] %s: %s がアカウントへの委任に %s を置いています（暗号操作・grant・wildcard は名指した相手にだけ許す）", [r.document.path, r.document.address, act])
}

delegated_too_much(s) := ({a |
	some a in lib.lower_all(s.Action)
	a in lib.crypto_actions
} | {a |
	some a in lib.lower_all(s.Action)
	regex.match(`[*?]`, a)
}) | {"NotAction" | s.NotAction}

# DescribeKey の文か、kms:RequestAlias を条件に持ってアカウントの root を名指す文。
describer_attempt(s) if describe_only(s)

describer_attempt(s) if {
	some a in aws_principals(s)
	account_root(a)
	some _, kv in object.get(s, "Condition", {})
	some k, _ in kv
	lower(k) == "kms:requestalias"
}

deny contains msg if {
	some r in key_policies
	not describer_policy(r.document.address)
	some s in allows(r.body)
	describer_attempt(s)
	msg := sprintf("[PLAN-KMS-13] %s: %s が DescribeKey の文の形（アカウントの root に kms:DescribeKey だけを許す文か、kms:RequestAlias を条件に持つ文）の %v を持ちますが、kms_key_policy.cross_account_describers に宣言していません", [r.document.path, r.document.address, object.get(s, "Sid", "(Sid なし)")])
}

deny contains msg if {
	some r in key_policies
	describer_policy(r.document.address)
	some s in allows(r.body)
	describer_attempt(s)
	not describer(s, r.body)
	msg := sprintf("[PLAN-KMS-13] %s: %s の文 %v が、Principal が AWS のアカウントの root だけ、Action が kms:DescribeKey だけ、Condition が StringEquals の kms:RequestAlias の1つの固定の alias の名前だけで、Not* を持たない形ではありません", [r.document.path, r.document.address, object.get(s, "Sid", "(Sid なし)")])
}

deny contains msg if {
	some r in key_policies
	acct := account(r.body)
	some s in allows(r.body)
	describer(s, r.body)
	some a in aws_principals(s)
	not foreign_root(a, r.body, acct)
	msg := sprintf("[PLAN-KMS-13] %s: %s の DescribeKey の文が、委任と同じ partition の外のアカウントの root でない %s を名指しています", [r.document.path, r.document.address, a])
}

foreign_root(a, body, acct) if {
	parts := split(a, ":")
	parts[1] == partition(body)
	parts[4] != acct
}
