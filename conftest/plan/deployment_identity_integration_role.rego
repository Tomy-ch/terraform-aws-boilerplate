# deployment-identity の検証の role の権限（ADR-0602 決定13、deployment-identity/ADR-0201 決定23。conftest/plan/README.md の
# plan.deployment_identity_integration_role）。検証の role は宣言の env（sandbox）にだけ在る。plan.deployment_identity_instances が
# その env の instance を正規の接頭辞へ付け替えて評価し直すので、address は正規の instance の形のまま見る。
package plan.deployment_identity_integration_role

import data.plan.lib

di := object.get(data.policy_plan, "deployment_identity", {})

cfg := object.get(di, "integration_role", null)

# 形は plan.deployment_identity_cleanup_role の 00 が見る。
usecases := object.get(di, "replica_usecases", null)

tags := object.get(di, "replica_tags", null)

# 検証の role の文を customer managed policy に置く usecase と、その頁の数（決定7・21）。ほかの usecase の文は inline policy に置く。
managed_pages := {"audit-evidence": 3, "private-aws-access": 2, "image-registry": 1, "ops-notification": 2, "security-tooling": 1}

# 検証の role に文を置かない usecase。文は専用の role に在る（決定25。plan.deployment_identity_integration_config_role が見る）。
dedicated := {"account-baseline"}

in_module(a) if {
	is_string(a)
	startswith(a, lib.di_module)
}

well_formed if {
	is_object(cfg)
	object.keys(cfg) == {"env", "role", "policy", "boundary"}
	is_string(cfg.env)
	regex.match(`^[a-z][a-z0-9-]*$`, cfg.env)
	in_module(cfg.role)
	in_module(cfg.policy)
	in_module(cfg.boundary)
}

active if {
	well_formed
	lib.instance_env == cfg.env
}

after(a) := c.rc.change.after if {
	well_formed
	some c in lib.changes
	c.rc.address == a
}

role_name := after(cfg.role).name

role_arn := after(cfg.role).arn

# 常駐の名前の接頭辞。role の名前 <project>-<env>-ci-integration の最初の - の前（project は英小文字と数字だけ）。
project := split(role_name, "-")[0] if {
	active
	is_string(role_name)
}

role_name_known if is_string(role_name)

role_arn_known if is_string(role_arn)

role_arn_shaped if regex.match(`^arn:aws[a-z-]*:iam::[0-9]{12}:role/`, role_arn)

arn_parts := split(role_arn, ":") if role_arn_known

partition := arn_parts[1]

account := arn_parts[4]

docs(a, type) := [r |
	active
	some r in lib.readable
	r.document.type == type
	r.document.attr == "policy"
	r.document.address == a
]

statements := [s | some r in docs(cfg.policy, "aws_iam_role_policy"); some s in lib.statements(r.body)]

# Deny は inline policy だけに置く。外せる policy に置くと、policy を外したときに Deny も消える。
denials := [s | some s in statements; s.Effect == "Deny"]

inline_allows := [s | some s in statements; s.Effect == "Allow"]

# 宣言の頁（usecase・頁の番号・address）。頁は plan の customer managed policy の文書。
pages := [{"usecase": u, "index": i, "address": a} |
	is_object(usecases)
	some u, c in usecases
	some i, a in object.get(c, "integration_policies", [])
	in_module(a)
]

page_statements(a) := [s | some r in docs(a, "aws_iam_policy"); some s in lib.statements(r.body)]

page_allows := [s | some pg in pages; some s in page_statements(pg.address); s.Effect == "Allow"]

# 届く範囲（04）と boundary の条件（05）は、inline policy と頁の Allow のすべてに掛ける。
allows := array.concat(inline_allows, page_allows)

actions(s) := lib.as_array(object.get(s, "Action", []))

resources(s) := lib.as_array(object.get(s, "Resource", []))

covers(s, action) if {
	some pattern in actions(s)
	lib.iam_match(lower(pattern), lower(action))
}

covers_all(s, required) if {
	every a in required {
		covers(s, a)
	}
}

has_resources(s, required) if {
	every r in required {
		r in resources(s)
	}
}

unconditioned(s) if not "Condition" in object.keys(s)

# --- 00: 宣言と入力 ---

deny contains msg if {
	not well_formed
	msg := "[PLAN-INTEG-00] data.policy_plan.deployment_identity.integration_role が、置く env（env）と、deployment_identity.module の下の role・policy・boundary の address だけを持つ object ではありません"
}

deny contains msg if {
	active
	some a in [cfg.role, cfg.policy, cfg.boundary]
	not after(a)
	msg := sprintf("[PLAN-INTEG-00] env %s の instance に、検証の role の宣言の %s がありません", [cfg.env, a])
}

# 宣言の env でない instance（正規の instance を含む）に検証の role が在れば、ほかの env で常駐の名前を守る文の無い role になる。
deny contains msg if {
	well_formed
	not active
	some a in [cfg.role, cfg.policy, cfg.boundary]
	after(a)
	msg := sprintf("[PLAN-INTEG-06] %s は env %s にだけ置く検証の role の構成物です。%sには置かないでください", [a, cfg.env, instance_label])
}

instance_label := "正規の instance（管理アカウントの形）" if lib.instance_env == null

else := sprintf("env %s の instance", [lib.instance_env])

# 常駐の名前の接頭辞は role の名前から組むので、名前が文字列でなければ 01-04 が何も見ずに通る。
deny contains msg if {
	active
	after(cfg.role)
	not role_name_known
	msg := sprintf("[PLAN-INTEG-00] %s の name が plan で文字列に決まっていません。常駐の名前の接頭辞を組めません", [cfg.role])
}

deny contains msg if {
	active
	after(cfg.role)
	not role_arn_known
	msg := sprintf("[PLAN-INTEG-00] %s の arn が plan で決まっていません。tests/policy-input.tftest.hcl の override_resource で与えてください", [cfg.role])
}

# partition と account は role の ARN から取るので、ARN の形でなければ 01-03 の常駐の名前を組めず、何も見ずに通る。
deny contains msg if {
	active
	role_arn_known
	not role_arn_shaped
	msg := sprintf("[PLAN-INTEG-00] %s の arn が IAM の role の ARN の形ではありません。常駐の名前の ARN を組めません", [cfg.role])
}

deny contains msg if {
	active
	after(cfg.policy)
	count(statements) == 0
	msg := sprintf("[PLAN-INTEG-00] %s の文書が読めないか、文を持ちません", [cfg.policy])
}

# --- 01: 常駐の名前への、条件の無い Action "*" の Deny と、ほかの usecase の EC2 の資源への変更の Deny ---

s3_resident := [sprintf("arn:%s:s3:::%s-*", [partition, project]), sprintf("arn:%s:s3:::%s-*/*", [partition, project])]

iam_resident := [sprintf("arn:%s:iam::%s:role/%s-*", [partition, account, project]), sprintf("arn:%s:iam::%s:policy/%s-*", [partition, account, project])]

# 検証の role の頁が Allow を持つ service の常駐の構成物。すべての region で拒む。
logs_resident := [sprintf("arn:%s:logs:*:%s:%s:%s-*", [partition, account, t, project]) | some t in ["log-group", "delivery-source", "delivery-destination"]]

alarm_resident := [sprintf("arn:%s:cloudwatch:*:%s:alarm:%s-*", [partition, account, project])]

trail_resident := [sprintf("arn:%s:cloudtrail:*:%s:trail/%s-*", [partition, account, project])]

sns_resident := [sprintf("arn:%s:sns:*:%s:%s-*", [partition, account, project])]

# schedule の ARN は `schedule/<group の名前>/<schedule の名前>`。常駐の名前の group の中と、どの group の中でも常駐の名前の schedule を守る。
schedule_resident := [sprintf("arn:%s:scheduler:*:%s:%s%s-*", [partition, account, t, project]) | some t in ["schedule-group/", "schedule/", "schedule/*/"]]

chat_resident := [sprintf("arn:%s:chatbot:*:%s:chat-configuration/slack-channel/%s-*", [partition, account, project])]

# rule の target の付け外し（events:PutTargets・events:RemoveTargets）も、rule の ARN で評価される。
events_resident := [sprintf("arn:%s:events:*:%s:rule/%s-*", [partition, account, project])]

sqs_resident := [sprintf("arn:%s:sqs:*:%s:%s-*", [partition, account, project])]

# Action の pattern の照合（covers）は "?" も "*" に当てるので、すべての Action は字面の "*" だけで読む。
all_actions(s) if actions(s) == ["*"]

everything_denied_on(required) if {
	some s in denials
	unconditioned(s)
	all_actions(s)
	has_resources(s, required)
}

deny contains msg if {
	is_string(project)
	some kind, required in {
		"S3": s3_resident, "IAM": iam_resident, "Logs": logs_resident, "alarm": alarm_resident, "trail": trail_resident,
		"topic": sns_resident, "schedule": schedule_resident, "Slack の channel の構成": chat_resident,
		"EventBridge の rule": events_resident, "SQS の queue": sqs_resident,
	}
	not everything_denied_on(required)
	msg := sprintf("[PLAN-INTEG-01] %s: 検証の role が、常駐の %s の名前（%v）へのすべての Action を、条件の無い Deny で拒んでいません", [cfg.policy, kind, required])
}

# custom event bus の Deny が必要な理由は deployment-identity/ADR-0201 決定23の Events の項を参照。
custom_bus_rules := sprintf("arn:%s:events:*:%s:rule/*/*", [partition, account])

custom_bus_denied if {
	some s in denials
	unconditioned(s)
	all_actions(s)
	resources(s) == [custom_bus_rules]
}

# inline policy の Deny は、決定23 の Deny の一覧（掃除の role と共有する常駐の Deny と、検証の role にだけ置く2つ）の
# どれかと、文の中身で同じでなければならない。一覧の外の Deny は、Sid や Resource の形に依らず、複製の作成や破棄を拒みうる。
# 掃除の role の 01 も resident_denials_in を読む。
resident_denials_in(p, a, proj) := [
	{"Effect": "Deny", "Action": "*", "Resource": [sprintf("arn:%s:s3:::%s-*", [p, proj]), sprintf("arn:%s:s3:::%s-*/*", [p, proj])]},
	{"Effect": "Deny", "Action": key_actions, "Resource": sprintf("arn:%s:kms:*:%s:key/*", [p, a]), "Condition": {"ForAnyValue:StringLike": {"kms:ResourceAliases": sprintf("alias/%s-*", [proj])}}},
	{"Effect": "Deny", "Action": alias_actions, "Resource": sprintf("arn:%s:kms:*:%s:alias/%s-*", [p, a, proj])},
	{"Effect": "Deny", "Action": "*", "Resource": [sprintf("arn:%s:iam::%s:role/%s-*", [p, a, proj]), sprintf("arn:%s:iam::%s:policy/%s-*", [p, a, proj])]},
	{"Effect": "Deny", "Action": "*", "Resource": [sprintf("arn:%s:logs:*:%s:%s:%s-*", [p, a, t, proj]) | some t in ["log-group", "delivery-source", "delivery-destination"]]},
	{"Effect": "Deny", "Action": "*", "Resource": sprintf("arn:%s:cloudwatch:*:%s:alarm:%s-*", [p, a, proj])},
	{"Effect": "Deny", "Action": "*", "Resource": sprintf("arn:%s:cloudtrail:*:%s:trail/%s-*", [p, a, proj])},
	{"Effect": "Deny", "Action": "*", "Resource": sprintf("arn:%s:sns:*:%s:%s-*", [p, a, proj])},
	{
		"Effect": "Deny",
		"Action": ec2_change_actions,
		"Resource": ec2_everywhere_in(p, a),
		"Condition": {"StringNotEquals": {sprintf("aws:ResourceTag/%s", [tags.usecase]): [u | some u in tag_scoped_usecases]}},
	},
	{"Effect": "Deny", "NotAction": "ecr:DescribeRepositories", "Resource": sprintf("arn:%s:ecr:*:%s:repository/%s-*", [p, a, proj])},
	{"Effect": "Deny", "Action": "*", "Resource": [sprintf("arn:%s:scheduler:*:%s:%s%s-*", [p, a, t, proj]) | some t in ["schedule-group/", "schedule/", "schedule/*/"]]},
	{"Effect": "Deny", "Action": "*", "Resource": sprintf("arn:%s:chatbot:*:%s:chat-configuration/slack-channel/%s-*", [p, a, proj])},
	{"Effect": "Deny", "Action": "*", "Resource": sprintf("arn:%s:events:*:%s:rule/%s-*", [p, a, proj])},
	{"Effect": "Deny", "Action": "*", "Resource": sprintf("arn:%s:sqs:*:%s:%s-*", [p, a, proj])},
]

integration_only_denials := [
	{"Effect": "Deny", "Action": ["kms:CreateKey", "kms:PutKeyPolicy"], "Resource": "*", "Condition": {"Bool": {"kms:BypassPolicyLockoutSafetyCheck": "true"}}},
	{"Effect": "Deny", "Action": "*", "Resource": custom_bus_rules},
]

# 文を、Effect・Action と NotAction の集合（小文字）・Resource と NotResource の集合・Condition（値は集合）に正規化する。Sid と並びは見ない。
denial_shape(s) := {
	"effect": object.get(s, "Effect", null),
	"action": {lower(x) | some x in lib.as_array(object.get(s, "Action", []))},
	"notaction": {lower(x) | some x in lib.as_array(object.get(s, "NotAction", []))},
	"resource": {x | some x in lib.as_array(object.get(s, "Resource", []))},
	"notresource": {x | some x in lib.as_array(object.get(s, "NotResource", []))},
	"condition": {op: {k: {x | some x in lib.as_array(v)} | some k, v in keys} | some op, keys in object.get(s, "Condition", {})},
}

expected_denial_shapes := {denial_shape(x) | some x in array.concat(resident_denials_in(partition, account, project), integration_only_denials)} if {
	is_string(project)
	role_arn_shaped
	is_object(tags)
	is_string(object.get(tags, "usecase", null))
}

# 逆向き: 一覧の Deny が inline policy に無ければ落とす（鍵の lockout の迂回の Deny は、ほかの存在の検査を持たない）。
present_denial_shapes := {denial_shape(s) | some s in statements; object.get(s, "Effect", null) != "Allow"}

deny contains msg if {
	is_set(expected_denial_shapes)
	some e in expected_denial_shapes
	not e in present_denial_shapes
	msg := sprintf("[PLAN-INTEG-01] %s: 検証の role の inline policy に、決定23 の Deny（Action %v、NotAction %v、Resource %v、Condition %v）がありません", [cfg.policy, sort([a | some a in e.action]), sort([a | some a in e.notaction]), sort([r | some r in e.resource]), e.condition])
}

denial_label(i, s) := sprintf("Sid %v", [s.Sid]) if "Sid" in object.keys(s)

else := sprintf("Sid の無い %d 番目の文", [i + 1])

deny contains msg if {
	is_set(expected_denial_shapes)
	some i, s in statements
	object.get(s, "Effect", null) != "Allow"
	not denial_shape(s) in expected_denial_shapes
	msg := sprintf("[PLAN-INTEG-01] %s: 検証の role の inline policy の Deny（%s）が、決定23 の Deny の一覧のどの文とも、Effect・Action・NotAction・Resource・NotResource・Condition で同じではありません。一覧の外の Deny は、複製の作成と破棄を拒みえます", [cfg.policy, denial_label(i, s)])
}

deny contains msg if {
	is_string(project)
	not custom_bus_denied
	msg := sprintf("[PLAN-INTEG-01] %s: 検証の role が、custom event bus の rule（%s）へのすべての Action を、すべての region で条件の無い1つの Deny で拒んでいません", [cfg.policy, custom_bus_rules])
}

# EC2 の資源は ARN が ID で、常駐を名前の Deny で守れない。tag で限る usecase（tag_scoped_usecases）の値を usecase の tag に
# 持たない資源（tag の無いものを含む）への、既に在る資源への書き込みを拒む Deny を求める。Action は表とちょうど同じ集合で、
# 1つの文に在ること。広げた Deny（ec2:*、ほかの作成の Action）は、新しい資源が資源の tag をまだ持たないので、作成まで拒む。
# ec2:AuthorizeSecurityGroupIngress は新しい規則も作るが、Deny の Resource は規則の型を含まない。
ec2_parent_types := ["vpc", "subnet", "route-table", "security-group", "vpc-endpoint"]

ec2_types := array.concat(ec2_parent_types, ["security-group-rule"])

ec2_change_actions := [
	"ec2:AssociateRouteTable", "ec2:AuthorizeSecurityGroupIngress", "ec2:DeleteRouteTable", "ec2:DeleteSecurityGroup", "ec2:DeleteSubnet", "ec2:DeleteVpc",
	"ec2:DeleteVpcEndpoints", "ec2:DisassociateRouteTable", "ec2:ModifyVpcAttribute", "ec2:ModifyVpcEndpoint", "ec2:RevokeSecurityGroupEgress", "ec2:RevokeSecurityGroupIngress",
]

# 掃除の role の 01 も、同じ表と同じ形を、自分の role の partition とアカウントで読む。
ec2_everywhere_in(p, a) := [sprintf("arn:%s:ec2:*:%s:%s/*", [p, a, t]) | some t in ec2_parent_types]

ec2_everywhere := ec2_everywhere_in(partition, account)

exactly_ec2_changes(s) if {lower(a) | some a in actions(s)} == {lower(a) | some a in ec2_change_actions}

# Resource も、すべての region の親の型とちょうど同じ集合。規則の型まで Deny に入ると、新しい規則（資源の tag をまだ持たない）
# に当たり、複製の Security Group への規則の追加を拒む。partition かアカウントが決まらなければ未定義で、01 は何も出さない
# （role の ARN が決まらないことは 00 が落とす）。
exactly_ec2_everywhere(s, p, a) if {r | some r in resources(s)} == {r | some r in ec2_everywhere_in(p, a)}

# 条件は、StringNotEquals の aws:ResourceTag/<usecase の key> だけ。否定の演算子は key が無いときも真になる。
foreign_ec2_condition(c) if {
	object.keys(c) == {"StringNotEquals"}
	object.keys(c.StringNotEquals) == {sprintf("aws:ResourceTag/%s", [tags.usecase])}
	some _, v in c.StringNotEquals
	{x | some x in lib.as_array(v)} == tag_scoped_usecases
}

foreign_ec2_change_denied if {
	some s in denials
	exactly_ec2_changes(s)
	exactly_ec2_everywhere(s, partition, account)
	foreign_ec2_condition(object.get(s, "Condition", {}))
}

# 宣言の tag の key が無くても、文言を組めずに規則ごと黙らないようにする。
usecase_tag_label := tags.usecase if {
	is_object(tags)
	is_string(object.get(tags, "usecase", null))
}

else := "（宣言の replica_tags に usecase がありません）"

deny contains msg if {
	is_string(project)
	not foreign_ec2_change_denied
	msg := sprintf("[PLAN-INTEG-01] %s: 検証の role が、usecase の tag（%s）の値が %v でない EC2 の資源（%v。tag を持たないものを含む）（Resource はこの集合とちょうど同じ）への、ちょうど %v だけを、すべての region で、StringNotEquals の aws:ResourceTag だけを条件にした1つの Deny で拒んでいません", [cfg.policy, usecase_tag_label, sort([u | some u in tag_scoped_usecases]), ec2_everywhere, ec2_change_actions])
}

# 常駐の repository の Deny は、一覧を拒まない（決定23 の image-registry の項。理由は policies.tf の ListRepositories の文）。
ecr_resident := sprintf("arn:%s:ecr:*:%s:repository/%s-*", [partition, account, project])

ecr_listing := "ecr:describerepositories"

# 要素の数を先に見る。小文字にして集合で比べると、文字列でない要素が黙って落ちる。
only_listing(xs) if {
	count(xs) == 1
	lower(xs[0]) == ecr_listing
}

resident_repositories_denial(s) if {
	unconditioned(s)
	count({"Action", "NotResource"} & object.keys(s)) == 0
	only_listing(lib.as_array(object.get(s, "NotAction", [])))
	resources(s) == [ecr_resident]
}

repositories_denied if {
	some s in denials
	resident_repositories_denial(s)
}

deny contains msg if {
	is_string(project)
	not repositories_denied
	msg := sprintf("[PLAN-INTEG-01] %s: 検証の role が、常駐の ECR の名前（%s）への、一覧（%s）を除くすべての Action を、NotAction だけを持つ条件の無い Deny で拒んでいません", [cfg.policy, ecr_resident, ecr_listing])
}

# 常駐の repository の Deny のほかの Deny が一覧を拒むと、残存の照合が repository を読めない。名前を指定しない一覧を AWS が
# どの Resource で評価するかは決まっていないので、ECR に届く Resource は、どれも拒むと読む。
denies_listing(s) if covers(s, ecr_listing)

denies_listing(s) if {
	"NotAction" in object.keys(s)
	not spares_listing(s)
}

# Action と NotAction の両方を持つ文は、どちらで読むかが決まらないので、拒むと読む。
denies_listing(s) if count({"Action", "NotAction"} & object.keys(s)) == 2

spares_listing(s) if {
	some pattern in lib.as_array(s.NotAction)
	lib.iam_match(lower(pattern), ecr_listing)
}

reaches_repositories(s) if "NotResource" in object.keys(s)

reaches_repositories(s) if {
	some r in resources(s)
	not arn_shaped(split(r, ":"))
}

reaches_repositories(s) if {
	some r in resources(s)
	f := split(r, ":")
	arn_shaped(f)
	lib.iam_match(lower(f[2]), "ecr")
}

deny contains msg if {
	is_string(project)
	some s in denials
	not resident_repositories_denial(s)
	denies_listing(s)
	reaches_repositories(s)
	msg := sprintf("[PLAN-INTEG-01] %s: 検証の role の Deny（Sid %v）が、repository の一覧（%s）を拒みます。残存の照合が repository を読めません", [cfg.policy, object.get(s, "Sid", null), ecr_listing])
}

# --- 02: 常駐の alias の作成・削除・付け替えの、条件の無い Deny（D2） ---

alias_actions := ["kms:CreateAlias", "kms:DeleteAlias", "kms:UpdateAlias"]

alias_change_denied if {
	some s in denials
	unconditioned(s)
	covers_all(s, alias_actions)
	has_resources(s, [sprintf("arn:%s:kms:*:%s:alias/%s-*", [partition, account, project])])
}

deny contains msg if {
	is_string(project)
	not alias_change_denied
	msg := sprintf("[PLAN-INTEG-02] %s: 検証の role が、常駐の alias（alias/%s-*）の %v を、すべての region で条件の無い Deny で拒んでいません", [cfg.policy, project, alias_actions])
}

# --- 03: 常駐の alias を持つ鍵の管理の、kms:ResourceAliases の条件の Deny（D1） ---

key_actions := ["kms:CreateAlias", "kms:DeleteAlias", "kms:EnableKeyRotation", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion", "kms:TagResource", "kms:UntagResource"]

resident_key_change_denied if {
	some s in denials
	covers_all(s, key_actions)
	has_resources(s, [sprintf("arn:%s:kms:*:%s:key/*", [partition, account])])
	s.Condition == {"ForAnyValue:StringLike": {"kms:ResourceAliases": sprintf("alias/%s-*", [project])}}
}

deny contains msg if {
	is_string(project)
	not resident_key_change_denied
	msg := sprintf("[PLAN-INTEG-03] %s: 検証の role が、alias/%s-* を持つ鍵の %v を、すべての region の鍵について ForAnyValue:StringLike の kms:ResourceAliases だけを条件にした Deny で拒んでいません", [cfg.policy, project, key_actions])
}

# --- 04: Allow が常駐の名前に届かないこと、名前で読めない service の資源は tag の対で限ること ---

# 名前を持つ資源の service と、その常駐の名前の形。ARN の Resource の service は、この表か tag_scoped_services に、字面で
# ちょうど在るものだけを受ける。
resident_kinds := {
	"s3": ["%s-"],
	"iam": ["role/%s-", "policy/%s-"],
	"kms": ["alias/%s-"],
	"logs": ["log-group:%s-", "delivery-source:%s-", "delivery-destination:%s-"],
	"cloudwatch": ["alarm:%s-"],
	"cloudtrail": ["trail/%s-"],
	"ecr": ["repository/%s-"],
	"sns": ["%s-"],
	"scheduler": ["schedule-group/%s-", "schedule/%s-"],
	"chatbot": ["chat-configuration/slack-channel/%s-"],
	"events": ["rule/%s-"],
	"sqs": ["%s-"],
}

# 資源の ARN が ID で、常駐を名前で読めない service。Resource は型の全体だけを受け、文は tag の対で限る。
tag_scoped_services := {"ec2"}

# tag_scoped_services の資源に Allow を持ってよい usecase。接頭辞は宣言の同じ usecase のもの。
tag_scoped_usecases := {"private-aws-access"}

# Resource の pattern の resource の部分が、常駐の名前で始まる文字列のどれかに当たりうるか。* と ? は IAM と同じく任意の文字と読む。
may_start_with(pattern, prefix) if {
	head := regex.replace(pattern, `\*.*$`, "")
	contains(pattern, "*")
	k := min([count(head), count(prefix)])
	regex.match(sprintf("^%s", [lib.iam_regex(substring(head, 0, k))]), substring(prefix, 0, k))
}

may_start_with(pattern, prefix) if {
	not contains(pattern, "*")
	count(pattern) >= count(prefix)
	regex.match(sprintf("^%s", [lib.iam_regex(substring(pattern, 0, count(prefix)))]), prefix)
}

reaches_resident(r) if {
	f := split(r, ":")
	arn_shaped(f)
	some service, forms in resident_kinds
	lib.iam_match(f[2], service)
	some form in forms
	may_start_with(concat(":", array.slice(f, 5, count(f))), sprintf(form, [project]))
}

# schedule の ARN は schedule/<group の名前>/<schedule の名前>。group が複製の名前でも、schedule の名前が常駐の名前に当たりうれば
# 届く（常駐の Deny の schedule/*/<project>-* に当たる）。
reaches_resident(r) if {
	f := split(r, ":")
	arn_shaped(f)
	lib.iam_match(f[2], "scheduler")
	parts := split(concat(":", array.slice(f, 5, count(f))), "/")
	count(parts) >= 3
	may_start_with(parts[0], "schedule")
	may_start_with(concat("/", array.slice(parts, 2, count(parts))), sprintf("%s-", [project]))
}

# ARN の形でない Resource（"*" を除く）は、どこへ届くかを読めないので届くと読む。"*" は resource 型を持たない Action に
# 限られる（plan.iam_action_wildcard）。
reaches_resident(r) if {
	r != "*"
	f := split(r, ":")
	not arn_shaped(f)
}

arn_shaped(f) if {
	count(f) >= 6
	f[0] == "arn"
}

# alarm の接頭辞の列挙（決定23 の audit-evidence の項）は、名前の ARN の Resource では通らない。Action がこの1つだけで、
# Resource が provider のリージョンの alarm:* だけの文に限って、届くと読まない。
alarm_listing_arn := sprintf("arn:%s:cloudwatch:%s:%s:alarm:*", [partition, region, account])

alarm_listing(s) if {
	actions(s) == ["cloudwatch:DescribeAlarms"]
	resources(s) == [alarm_listing_arn]
}

# policies.tf の ListRepositories の文に限って、届くと読まない。
repository_listing_arn := sprintf("arn:%s:ecr:%s:%s:repository/*", [partition, region, account])

repository_listing(s) if {
	only_listing(actions(s))
	resources(s) == [repository_listing_arn]
	unconditioned(s)
}

deny contains msg if {
	is_string(project)
	some s in allows
	not alarm_listing(s)
	not repository_listing(s)
	some r in resources(s)
	reaches_resident(r)
	msg := sprintf("[PLAN-INTEG-04] %s: 検証の role の Allow の Resource %s が、常駐の名前（%s-）に届きます", [cfg.policy, r, project])
}

deny contains msg if {
	some s in allows
	some k in ["NotAction", "NotResource"]
	k in object.keys(s)
	msg := sprintf("[PLAN-INTEG-04] %s: 検証の role の Allow が %s を使っています。届く範囲を Resource の pattern で読めません", [cfg.policy, k])
}

service_of(r) := f[2] if {
	f := split(r, ":")
	arn_shaped(f)
}

known_service(r) if service_of(r) in object.keys(resident_kinds)

known_service(r) if service_of(r) in tag_scoped_services

# 表に無い service の ARN は、届く範囲を読む形が無い。service に wildcard を持つ ARN も、表のどれとも字面で一致しない。
deny contains msg if {
	some s in allows
	some r in resources(s)
	arn_shaped(split(r, ":"))
	not known_service(r)
	msg := sprintf("[PLAN-INTEG-04] %s: 検証の role の Allow の Resource %s が、常駐の名前の形の表（%v）にも、tag で限る service（%v）にも無い service の ARN です。届く範囲を読めません", [cfg.policy, r, sort([k | some k, _ in resident_kinds]), sort([k | some k in tag_scoped_services])])
}

ec2_arn(t) := sprintf("arn:%s:ec2:%s:%s:%s/*", [partition, region, account, t])

# region が決まらなければ空になり、EC2 の Resource をどれも受けない。
ec2_arns(types) := {ec2_arn(t) | some t in types}

ec2_resource_literal(r) if r in ec2_arns(ec2_types)

deny contains msg if {
	some s in allows
	some r in resources(s)
	service_of(r) in tag_scoped_services
	not ec2_resource_literal(r)
	msg := sprintf("[PLAN-INTEG-04] %s: 検証の role の Allow の Resource %s が、EC2 の資源の ARN の形（arn:<partition>:ec2:<instance の region>:<アカウント>:<%v のどれか>/*）ではありません。ID の直書き、ほかの region とアカウント、wildcard の region と型は受けません", [cfg.policy, r, ec2_types])
}

# 作成の Action と、それが作る型。親の型（既に在る資源）は、変更の文が資源の tag で限る。
ec2_create_types := {
	"ec2:CreateVpc": "vpc",
	"ec2:CreateSubnet": "subnet",
	"ec2:CreateRouteTable": "route-table",
	"ec2:CreateSecurityGroup": "security-group",
	"ec2:CreateVpcEndpoint": "vpc-endpoint",
	"ec2:AuthorizeSecurityGroupIngress": "security-group-rule",
}

ec2_create_names := {trim_prefix(a, "ec2:") | some a, _ in ec2_create_types}

# 資源の tag の対の下で許す Action（作成の Action の親への認可と、変更と破棄）。ec2:CreateVpc は親を持たない。
ec2_resource_tag_actions := [
	"ec2:AssociateRouteTable", "ec2:AuthorizeSecurityGroupIngress", "ec2:CreateRouteTable", "ec2:CreateSecurityGroup", "ec2:CreateSubnet", "ec2:CreateVpcEndpoint",
	"ec2:DeleteRouteTable", "ec2:DeleteSecurityGroup", "ec2:DeleteSubnet", "ec2:DeleteVpc", "ec2:DeleteVpcEndpoints", "ec2:DescribeVpcAttribute",
	"ec2:DisassociateRouteTable", "ec2:ModifyVpcAttribute", "ec2:ModifyVpcEndpoint", "ec2:RevokeSecurityGroupEgress", "ec2:RevokeSecurityGroupIngress",
]

# 要求の tag の対と、付けてよい tag の key の閉じ（REQ）。
request_tag_condition(u, prefix) := {
	"StringLike": {sprintf("aws:RequestTag/%s", [tags.run]): sprintf("%s*", [prefix])},
	"StringEquals": {sprintf("aws:RequestTag/%s", [tags.usecase]): u},
	"ForAllValues:StringEquals": {"aws:TagKeys": [tags.run, tags.usecase]},
} if {
	is_string(tags.run)
	is_string(tags.usecase)
	is_string(prefix)
}

# 資源の tag の対（RES）。
resource_tag_condition(u, prefix) := {
	"StringLike": {sprintf("aws:ResourceTag/%s", [tags.run]): sprintf("%s*", [prefix])},
	"StringEquals": {sprintf("aws:ResourceTag/%s", [tags.usecase]): u},
} if {
	is_string(tags.run)
	is_string(tags.usecase)
	is_string(prefix)
}

# 読み取りの資源の tag の対。欠けた key は要求しない（無い対象への読み取りを、拒否でなく各 API の不在の応答にする）。
read_tag_condition(u, prefix) := {
	"StringLikeIfExists": {sprintf("aws:ResourceTag/%s", [tags.run]): sprintf("%s*", [prefix])},
	"StringEqualsIfExists": {sprintf("aws:ResourceTag/%s", [tags.usecase]): u},
} if {
	is_string(tags.run)
	is_string(tags.usecase)
	is_string(prefix)
}

# endpoint の接続先に許す service（usecase が置く interface 型の4つと、S3 の gateway 型）。region は instance の region。
ec2_endpoint_services := [sprintf("com.amazonaws.%s.%s", [region, n]) | some n in ["ecr.api", "ecr.dkr", "logs", "s3", "secretsmanager"]]

# 作成の Condition。ec2:CreateVpcEndpoint は、REQ の StringEquals に ec2:VpceServiceName（値の集合が表とちょうど同じ）を
# 足したもの。ほかの作成の Action は REQ とちょうど同じ（この key を持てば落ちる）。
create_condition_matches(a, c, req) if {
	a != "ec2:CreateVpcEndpoint"
	c == req
}

create_condition_matches("ec2:CreateVpcEndpoint", c, req) if {
	object.keys(c) == object.keys(req)
	object.remove(c, ["StringEquals"]) == object.remove(req, ["StringEquals"])
	object.remove(c.StringEquals, ["ec2:VpceServiceName"]) == req.StringEquals
	{x | some x in lib.as_array(c.StringEquals["ec2:VpceServiceName"])} == {x | some x in ec2_endpoint_services}
}

# 作成: Action 1つと、その Action が作る型1つだけ。親の型を同じ文に置くと、tag を付けた資源をどの親にも作れる。
ec2_shape(n, u, prefix) if {
	some a, t in ec2_create_types
	n.actions == {lower(a)}
	n.resources == {ec2_arn(t)}
	create_condition_matches(a, n.condition, request_tag_condition(u, prefix))
}

# 変更: 閉じた Action の集合の内、親の型の内（規則の型を含まない）。空の集合は、どの集合の内にも在るので、形に入れない。
ec2_shape(n, u, prefix) if {
	count(n.actions) > 0
	count(n.actions - {lower(a) | some a in ec2_resource_tag_actions}) == 0
	count(n.resources) > 0
	count(n.resources - ec2_arns(ec2_parent_types)) == 0
	n.condition == resource_tag_condition(u, prefix)
}

# tag: ec2:CreateTags だけ。REQ に、StringEquals の ec2:CreateAction（値の集合が作成の Action の名前とちょうど同じ）を足した条件。
ec2_shape(n, u, prefix) if {
	n.actions == {"ec2:createtags"}
	count(n.resources) > 0
	count(n.resources - ec2_arns(ec2_types)) == 0
	req := request_tag_condition(u, prefix)
	object.keys(n.condition) == object.keys(req)
	object.remove(n.condition, ["StringEquals"]) == object.remove(req, ["StringEquals"])
	object.remove(n.condition.StringEquals, ["ec2:CreateAction"]) == req.StringEquals
	{x | some x in lib.as_array(n.condition.StringEquals["ec2:CreateAction"])} == ec2_create_names
}

# 宣言に usecase か接頭辞が無いとき、region か tag の key が決まらないときは、どの形も組めず、未定義になる。呼ぶ側の not が
# 違反の側に倒す。
ec2_statement_shaped(s) if {
	some u in tag_scoped_usecases
	ec2_shape(normalized(s), u, usecases[u].prefix)
}

names_ec2(s) if {
	some r in resources(s)
	service_of(r) in tag_scoped_services
}

deny contains msg if {
	some s in allows
	names_ec2(s)
	not ec2_statement_shaped(s)
	msg := sprintf("[PLAN-INTEG-04] %s: 検証の role の Allow の文（Sid %v）が、EC2 の資源を Resource に持ち、tag で限る usecase（%v）の作成・変更・tag の3つの形のどれにもちょうど当たりません。作成は、作成の Action 1つと、それが作る型1つと、要求の tag の対と aws:TagKeys の条件（ec2:CreateVpcEndpoint だけは、StringEquals の ec2:VpceServiceName を表の service に限る条件を足す）。変更は、表の Action と親の型と、資源の tag の対の条件。tag は、ec2:CreateTags と、作成の条件に StringEquals の ec2:CreateAction（%v）を足した条件です", [cfg.policy, object.get(s, "Sid", ""), sort([u | some u in tag_scoped_usecases]), sort([a | some a in ec2_create_names])])
}

# --- 05: 複製の role の boundary が全拒否で、検証の role の role の作成がその boundary に限られること ---

boundary_statements := [s | some r in docs(cfg.boundary, "aws_iam_policy"); some s in lib.statements(r.body)]

blanket_denial(s) if {
	s.Effect == "Deny"
	covers(s, "*")
	"*" in resources(s)
	unconditioned(s)
}

deny contains msg if {
	active
	after(cfg.boundary)
	not every_boundary_statement_denies_all
	msg := sprintf("[PLAN-INTEG-05] %s: 複製の role の boundary が、条件の無い Action \"*\"・Resource \"*\" の Deny だけを持つ文書ではありません", [cfg.boundary])
}

every_boundary_statement_denies_all if {
	count(boundary_statements) > 0
	every s in boundary_statements {
		blanket_denial(s)
	}
}

boundary_arn := after(cfg.boundary).arn

deny contains msg if {
	some s in allows
	covers(s, "iam:CreateRole")
	not bounded(s)
	msg := sprintf("[PLAN-INTEG-05] %s: 検証の role の iam:CreateRole の Allow が、条件 StringEquals の iam:PermissionsBoundary を boundary（%s）だけに限っていません", [cfg.policy, cfg.boundary])
}

# boundary の ARN を引数で渡すと、ARN が plan で決まらないときに呼び出しごと未定義になり、not が評価されずに通る。
bounded(s) if {
	is_string(boundary_arn)
	s.Condition == {"StringEquals": {"iam:PermissionsBoundary": boundary_arn}}
}

# --- 07・08: Allow の文が、決定23 の文の一覧とちょうど同じであること ---

# instance の region。plan に region を持つ resource が無いので、同じ instance の plan の role の policy が名指す state の鍵の ARN
# と state の Bucket の名前から取る（plan.deployment_identity_cleanup_role の 03 と同じ出どころ）。1つに決まらなければ 00。
plan_policy := object.get(di, ["plan_role", "policy"], null)

plan_statements := [s | in_module(plan_policy); some r in docs(plan_policy, "aws_iam_role_policy"); some s in lib.statements(r.body)]

region_pattern := `([a-z]{2}(?:-[a-z]+)+-[0-9]+)`

state_regions := {m[1] |
	is_string(project)
	some s in plan_statements
	some r in resources(s)
	is_string(r)
	some pattern in [
		sprintf(`^arn:%s:kms:%s:%s:key/[^*?/]+$`, [partition, region_pattern, account]),
		sprintf(`^arn:%s:s3:::%s-%s-tfstate-%s-%s-an$`, [partition, project, cfg.env, account, region_pattern]),
	]
	some m in regex.find_all_string_submatch_n(pattern, r, 1)
}

region := r if {
	count(state_regions) == 1
	some r in state_regions
}

listed_usecases := {"state-backend", "audit-evidence", "account-baseline", "private-aws-access", "image-registry", "ops-notification", "security-tooling"}

expected_known if {
	is_string(project)
	is_string(region)
	is_string(boundary_arn)
	is_object(tags)
	is_string(object.get(tags, "run", null))
	is_string(object.get(tags, "usecase", null))
	is_object(usecases)
	object.keys(usecases) == listed_usecases
	every _, c in usecases {
		is_string(object.get(c, "prefix", null))
	}
}

deny contains msg if {
	active
	count(statements) > 0
	not expected_known
	msg := sprintf("[PLAN-INTEG-00] %s: 検証の role の文の一覧を組めません。instance の region（同じ instance の plan の role の policy の state の鍵と Bucket の ARN から1つに決める）、boundary の ARN、宣言の replica_tags、宣言の replica_usecases（usecase は %v）のどれかが決まっていません", [cfg.policy, sort([u | some u in listed_usecases])])
}

key_arn := sprintf("arn:%s:kms:%s:%s:key/*", [partition, region, account])

# 文を、Action の集合（小文字）・Resource の集合・Condition に正規化する。Sid と並びは見ない。
normalized(s) := {
	"actions": {lower(a) | some a in actions(s)},
	"resources": {r | some r in resources(s)},
	"condition": object.get(s, "Condition", {}),
}

statement(action_names, resource_names, c) := {"actions": {lower(a) | some a in action_names}, "resources": {r | some r in resource_names}, "condition": c}

# usecase に依らない文（決定23 の KMS の項と、resource type を持たない一覧の Action）。
common_expected := {
	statement(["s3:ListAllMyBuckets"], ["*"], {}),
	statement(["kms:CreateKey"], ["*"], {
		"StringEquals": {"kms:KeySpec": "SYMMETRIC_DEFAULT", "kms:KeyUsage": "ENCRYPT_DECRYPT"},
		"StringEqualsIfExists": {"kms:KeyOrigin": "AWS_KMS"},
		"BoolIfExists": {"kms:MultiRegion": "false"},
	}),
	statement(["kms:EnableKeyRotation", "kms:GetKeyPolicy", "kms:GetKeyRotationStatus", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion", "kms:TagResource", "kms:UntagResource"], [key_arn], {}),
	statement(["kms:DescribeKey", "kms:ListResourceTags"], [key_arn], {}),
	statement(["kms:ListKeys"], ["*"], {}),
	statement(["kms:ListAliases"], ["*"], {}),
	statement(["iam:ListRoles"], ["*"], {}),
} if expected_known

state_backend_bucket_actions := [
	"s3:DeleteBucket",
	"s3:DeleteBucketPolicy",
	"s3:GetAccelerateConfiguration",
	"s3:GetBucketAcl",
	"s3:GetBucketCORS",
	"s3:GetBucketLogging",
	"s3:GetBucketObjectLockConfiguration",
	"s3:GetBucketOwnershipControls",
	"s3:GetBucketPolicy",
	"s3:GetBucketPublicAccessBlock",
	"s3:GetBucketRequestPayment",
	"s3:GetBucketTagging",
	"s3:GetBucketVersioning",
	"s3:GetBucketWebsite",
	"s3:GetEncryptionConfiguration",
	"s3:GetLifecycleConfiguration",
	"s3:GetReplicationConfiguration",
	"s3:ListBucket",
	"s3:ListBucketMultipartUploads",
	"s3:ListBucketVersions",
	"s3:ListTagsForResource",
	"s3:PutBucketOwnershipControls",
	"s3:PutBucketPolicy",
	"s3:PutBucketPublicAccessBlock",
	"s3:PutBucketTagging",
	"s3:PutBucketVersioning",
	"s3:PutEncryptionConfiguration",
	"s3:PutLifecycleConfiguration",
	"s3:TagResource",
]

# state-backend の複製の文（決定23 の S3・KMS の alias・IAM の項）。
usecase_expected("state-backend", prefix) := {
	statement(["s3:CreateBucket"], buckets, {"StringEquals": {"s3:x-amz-bucket-namespace": "account-regional"}}),
	statement(state_backend_bucket_actions, buckets, {}),
	statement(["s3:AbortMultipartUpload", "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:GetObject", "s3:GetObjectVersion", "s3:ListMultipartUploadParts", "s3:PutObject"], [sprintf("%s/*", [b]) | some b in buckets], {}),
	statement(["kms:CreateAlias", "kms:DeleteAlias"], array.concat([sprintf("arn:%s:kms:%s:%s:alias/%s*-%s-%s", [partition, region, account, prefix, cfg.env, n]) | some n in ["tfstate", "tfoutput"]], [key_arn]), {}),
	statement(["iam:CreateRole"], [role_resource], {"StringEquals": {"iam:PermissionsBoundary": boundary_arn}}),
	statement(["iam:DeleteRole", "iam:GetRole", "iam:GetRolePolicy", "iam:ListAttachedRolePolicies", "iam:ListInstanceProfilesForRole", "iam:ListRolePolicies", "iam:ListRoleTags", "iam:TagRole"], [role_resource], {}),
} if {
	buckets := [sprintf("arn:%s:s3:::%s*-%s-%s-%s-%s-an", [partition, prefix, cfg.env, n, account, region]) | some n in ["tfstate", "tfplan", "tfapply"]]
	role_resource := sprintf("arn:%s:iam::%s:role/%s*-%s-ci-*", [partition, account, prefix, cfg.env])
}

# audit-evidence の複製の頁（決定23 の audit-evidence の項。頁の割り方は policies.tf の audit_evidence_integration_pages）。
page_expected("audit-evidence", 0, prefix) := {
	statement(["s3:CreateBucket"], buckets, {"StringEquals": {"s3:ResourceAccount": account, "s3:x-amz-bucket-namespace": "account-regional"}}),
	statement(state_backend_bucket_actions, buckets, owned),
	statement(["s3:AllowVendedLogDeliveryForResource"], buckets, {}),
	statement(["s3:GetMetricsConfiguration", "s3:PutBucketObjectLockConfiguration", "s3:PutMetricsConfiguration"], [vault], owned),
	statement(["s3:PutReplicationConfiguration"], [landing], owned),
	statement(["s3:AbortMultipartUpload", "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:GetObject", "s3:GetObjectRetention", "s3:GetObjectVersion", "s3:ListMultipartUploadParts", "s3:PutObject"], [sprintf("%s/*", [b]) | some b in buckets], owned),
	statement(["s3:BypassGovernanceRetention", "s3:PutObjectLegalHold", "s3:PutObjectRetention"], [sprintf("%s/*", [vault])], owned),
	statement(["kms:CreateAlias", "kms:DeleteAlias"], array.concat([sprintf("arn:%s:kms:%s:%s:alias/%s%s", [partition, region, account, name, n]) | some n in ["", "-access-log"]], [key_arn]), {}),
	statement(["iam:CreateRole", "iam:DeleteRole", "iam:DeleteRolePolicy", "iam:PutRolePolicy"], roles, {"StringEquals": {"iam:PermissionsBoundary": boundary_arn}}),
	statement(["iam:GetRole", "iam:GetRolePolicy", "iam:ListAttachedRolePolicies", "iam:ListInstanceProfilesForRole", "iam:ListRolePolicies", "iam:ListRoleTags", "iam:TagRole"], roles, {}),
	statement(["iam:PassRole"], [roles[0]], {"StringEquals": {"iam:PassedToService": "s3.amazonaws.com"}}),
	statement(["cloudtrail:AddTags", "cloudtrail:CreateTrail", "cloudtrail:DeleteTrail", "cloudtrail:GetTrailStatus", "cloudtrail:ListTags", "cloudtrail:StartLogging"], [sprintf("arn:%s:cloudtrail:%s:%s:trail/%s-it", [partition, region, account, name])], {}),
	statement(["cloudtrail:DescribeTrails"], ["*"], {}),
} if {
	name := sprintf("%s*-%s-audit", [prefix, cfg.env])
	vault := sprintf("arn:%s:s3:::%s-%s-%s-an", [partition, name, account, region])
	landing := sprintf("arn:%s:s3:::%s-cfg-%s-%s-an", [partition, name, account, region])
	buckets := [vault, landing]
	owned := {"StringEquals": {"s3:ResourceAccount": account}}
	roles := [sprintf("arn:%s:iam::%s:role/%s-cfg-%s", [partition, account, name, n]) | some n in ["replication", "batch-replication"]]
}

page_expected("audit-evidence", 1, prefix) := ({
	statement(["logs:AssociateKmsKey", "logs:CreateLogGroup", "logs:DeleteLogGroup", "logs:DeleteRetentionPolicy", "logs:DisassociateKmsKey", "logs:ListTagsForResource", "logs:PutLogGroupDeletionProtection", "logs:PutRetentionPolicy", "logs:TagResource"], [log_group, sprintf("%s:*", [log_group])], {}),
	statement(["logs:PutDeliverySource"], sources, {
		"ForAllValues:ArnLike": {"logs:LogGeneratingResourceArns": buckets},
		"Null": {"logs:LogGeneratingResourceArns": "false"},
	}),
	statement(["logs:PutDeliveryDestination"], [destination], {"ArnLike": {"logs:DeliveryDestinationResourceArn": log_group}}),
	statement(["logs:DeleteDeliveryDestination", "logs:DeleteDeliverySource", "logs:GetDeliveryDestination", "logs:GetDeliverySource", "logs:ListTagsForResource", "logs:TagResource"], ends, {}),
	statement(["logs:CreateDelivery"], deliveries, {
		"StringLike": {sprintf("aws:RequestTag/%s", [tags.run]): sprintf("%s*", [prefix])},
		"StringEquals": {sprintf("aws:RequestTag/%s", [tags.usecase]): "audit-evidence"},
	}),
	statement(["logs:TagResource"], [sprintf("%s:delivery:*", [logs])], request_tag_condition("audit-evidence", prefix)),
	statement(["logs:DeleteDelivery", "logs:GetDelivery", "logs:ListTagsForResource", "logs:UpdateDeliveryConfiguration"], deliveries, {
		"StringLike": {sprintf("aws:ResourceTag/%s", [tags.run]): sprintf("%s*", [prefix])},
		"StringEquals": {sprintf("aws:ResourceTag/%s", [tags.usecase]): "audit-evidence"},
	}),
} | {statement([a], ["*"], {}) | some a in ["logs:DescribeLogGroups", "logs:DescribeResourcePolicies"]}) | {statement([a], ["*"], {"StringEquals": {"aws:RequestedRegion": region}}) | some a in ["logs:PutResourcePolicy", "logs:DeleteResourcePolicy", "logs:DescribeDeliverySources", "logs:DescribeDeliveryDestinations"]} if {
	name := sprintf("%s*-%s-audit", [prefix, cfg.env])
	buckets := [sprintf("arn:%s:s3:::%s%s-%s-%s-an", [partition, name, n, account, region]) | some n in ["", "-cfg"]]
	logs := sprintf("arn:%s:logs:%s:%s", [partition, region, account])
	log_group := sprintf("%s:log-group:%s-access-log", [logs, name])
	destination := sprintf("%s:delivery-destination:%s-access-log", [logs, name])
	sources := [sprintf("%s:delivery-source:%s-%s", [logs, name, n]) | some n in ["access-log", "cfg-access-log"]]
	ends := array.concat(sources, [destination])
	deliveries := array.concat(ends, [sprintf("%s:delivery:*", [logs])])
}

page_expected("audit-evidence", 2, prefix) := {
	statement(["cloudwatch:PutMetricAlarm", "cloudwatch:TagResource"], alarms, object.union(request_tag_condition("audit-evidence", prefix), {"ForAllValues:StringLike": {"cloudwatch:AlarmActions": sprintf("arn:%s:sns:%s:%s:%s-notify", [partition, region, account, name])}})),
	statement(["cloudwatch:DeleteAlarms"], alarms, resource_tag_condition("audit-evidence", prefix)),
	statement(["cloudwatch:ListTagsForResource"], alarms, read_tag_condition("audit-evidence", prefix)),
	statement(["cloudwatch:DescribeAlarms"], [alarm_listing_arn], {}),
} if {
	name := sprintf("%s*-%s-audit", [prefix, cfg.env])
	alarms := [sprintf("arn:%s:cloudwatch:%s:%s:alarm:%s", [partition, region, account, n]) | some n in [
		sprintf("%s-%s-%s-an-delivery-stalled", [name, account, region]),
		sprintf("%s-cfg-replication-failed", [name]),
		sprintf("%s-cfg-replication-delayed", [name]),
	]]
}

# private-aws-access の複製の頁（決定23 の private-aws-access の項。頁の割り方は policies.tf の private_access_integration_pages）。
page_expected("private-aws-access", 0, prefix) := {statement([a], [ec2_arn(t)], create_condition(a, req)) | some a, t in ec2_create_types} | {
	statement(ec2_resource_tag_actions, ec2_arns(ec2_parent_types), resource_tag_condition("private-aws-access", prefix)),
	statement(["ec2:CreateTags"], ec2_arns(ec2_types), object.union(req, {"StringEquals": object.union(req.StringEquals, {"ec2:CreateAction": sort([a | some a in ec2_create_names])})})),
} if {
	req := request_tag_condition("private-aws-access", prefix)
}

create_condition(a, req) := req if a != "ec2:CreateVpcEndpoint"

create_condition("ec2:CreateVpcEndpoint", req) := object.union(req, {"StringEquals": object.union(req.StringEquals, {"ec2:VpceServiceName": ec2_endpoint_services})})

page_expected("private-aws-access", 1, prefix) := {
	statement(["sns:CreateTopic", "sns:TagResource"], [topic], req),
	statement(["sns:DeleteTopic", "sns:SetTopicAttributes"], [topic], resource_tag_condition("private-aws-access", prefix)),
	statement(["sns:GetTopicAttributes", "sns:ListTagsForResource"], [topic], read_tag_condition("private-aws-access", prefix)),
	statement(["cloudwatch:PutMetricAlarm", "cloudwatch:TagResource"], alarms, object.union(req, {"ForAllValues:StringLike": {"cloudwatch:AlarmActions": topic}})),
	statement(["cloudwatch:DeleteAlarms"], alarms, resource_tag_condition("private-aws-access", prefix)),
	statement(["cloudwatch:DescribeAlarms", "cloudwatch:ListTagsForResource"], alarms, read_tag_condition("private-aws-access", prefix)),
} | {statement([a], ["*"], {"StringEquals": {"aws:RequestedRegion": region}}) | some a in [
	"ec2:DescribeNetworkAcls", "ec2:DescribeNetworkInterfaces", "ec2:DescribePrefixLists", "ec2:DescribeRouteTables", "ec2:DescribeSecurityGroupRules",
	"ec2:DescribeSecurityGroups", "ec2:DescribeSubnets", "ec2:DescribeVpcEndpointServices", "ec2:DescribeVpcEndpoints", "ec2:DescribeVpcs", "sns:ListTopics",
]} if {
	req := request_tag_condition("private-aws-access", prefix)
	name := sprintf("%s*-%s-vpce", [prefix, cfg.env])
	topic := sprintf("arn:%s:sns:%s:%s:%s-notify", [partition, region, account, name])
	alarms := [sprintf("arn:%s:cloudwatch:%s:%s:alarm:%s-%s-packets-dropped", [partition, region, account, name, n]) | some n in ["ecr-api", "ecr-dkr", "logs", "secretsmanager"]]
}

page_expected("image-registry", 0, prefix) := {
	statement(
		[
			"ecr:CreateRepository", "ecr:DeleteLifecyclePolicy", "ecr:DeleteRepository", "ecr:DeleteRepositoryPolicy", "ecr:GetLifecyclePolicy", "ecr:GetRepositoryPolicy",
			"ecr:ListTagsForResource", "ecr:PutImageScanningConfiguration", "ecr:PutImageTagMutability", "ecr:PutLifecyclePolicy", "ecr:SetRepositoryPolicy", "ecr:TagResource",
		],
		[repositories], {},
	),
	statement(["ecr:DescribeRepositories"], [repository_listing_arn], {}),
	statement(["ecr:BatchDeleteImage", "ecr:PutImage"], [repositories], {}),
	statement(["iam:CreateRole", "iam:DeleteRole", "iam:DeleteRolePolicy", "iam:PutRolePolicy"], [roles], {"StringEquals": {"iam:PermissionsBoundary": boundary_arn}}),
	statement(["iam:GetRole", "iam:GetRolePolicy", "iam:ListAttachedRolePolicies", "iam:ListInstanceProfilesForRole", "iam:ListRolePolicies", "iam:ListRoleTags", "iam:TagRole"], [roles], {}),
	statement(["kms:CreateAlias", "kms:DeleteAlias"], [sprintf("arn:%s:kms:%s:%s:alias/%s*-%s-ecr", [partition, region, account, prefix, cfg.env]), key_arn], {}),
	statement(["kms:ListGrants"], [key_arn], {}),
	statement(["kms:RetireGrant"], [key_arn], {"StringEquals": {"kms:ViaService": sprintf("ecr.%s.amazonaws.com", [region])}}),
} if {
	repositories := sprintf("arn:%s:ecr:%s:%s:repository/%s*-%s/*", [partition, region, account, prefix, cfg.env])
	roles := sprintf("arn:%s:iam::%s:role/%s*-%s-ecr-publish-*", [partition, account, prefix, cfg.env])
}

# ops-notification の複製の頁（決定23 の ops-notification の項。頁の割り方は policies.tf の ops_notification_integration_pages）。
# usecase は、provider のリージョンと us-east-1 に資源を置く。
ops_east := "us-east-1"

# us-east-1 は aws の partition の region。ほかの partition の instance は、us-east-1 の文と Resource を持たない（repository-wide/ADR-0208 決定5）。
ops_east_regions := [ops_east] if partition == "aws"

ops_east_regions := [] if partition != "aws"

ops_regions := array.concat([region], [r | some r in ops_east_regions; r != region])

ops_list_regions := {"StringEquals": {"aws:RequestedRegion": ops_regions}}

# provider のリージョンの ARN と、us-east-1 を持つ partition では us-east-1 の ARN。
ops_arns(regional, east) := array.concat([regional], [east | some _ in ops_east_regions])

page_expected("ops-notification", 0, prefix) := ({
	statement(["sns:CreateTopic", "sns:TagResource"], topics, request_tag_condition("ops-notification", prefix)),
	statement(["sns:DeleteTopic", "sns:SetTopicAttributes"], topics, resource_tag_condition("ops-notification", prefix)),
	statement(["sns:GetTopicAttributes", "sns:ListSubscriptionsByTopic", "sns:ListTagsForResource"], topics, read_tag_condition("ops-notification", prefix)),
	statement(
		["kms:CreateAlias", "kms:DeleteAlias"],
		array.concat(
			ops_arns(sprintf("arn:%s:kms:%s:%s:alias/%s-notification", [partition, region, account, name]), sprintf("arn:%s:kms:%s:%s:alias/%s-notification-us-east-1", [partition, ops_east, account, name])),
			ops_arns(key_arn, east_key),
		),
		{},
	),
	statement(
		["scheduler:CreateScheduleGroup", "scheduler:DeleteScheduleGroup", "scheduler:GetScheduleGroup", "scheduler:ListTagsForResource", "scheduler:TagResource"],
		ops_arns(sprintf("arn:%s:scheduler:%s:%s:schedule-group/%s-heartbeat", [partition, region, account, name]), sprintf("arn:%s:scheduler:%s:%s:schedule-group/%s-us-east-1", [partition, ops_east, account, name])),
		{},
	),
	statement(
		["scheduler:CreateSchedule", "scheduler:DeleteSchedule", "scheduler:GetSchedule", "scheduler:UpdateSchedule"],
		ops_arns(
			sprintf("arn:%s:scheduler:%s:%s:schedule/%s-heartbeat/%s-heartbeat", [partition, region, account, name, name]),
			sprintf("arn:%s:scheduler:%s:%s:schedule/%s-us-east-1/%s-us-east-1", [partition, ops_east, account, name, name]),
		),
		{},
	),
} | {statement([a], ["*"], ops_list_regions) | some a in ["sns:ListTopics", "sns:ListSubscriptions", "scheduler:ListScheduleGroups", "scheduler:ListSchedules"]}) | {s |
	some _ in ops_east_regions
	some s in [
		statement(["kms:EnableKeyRotation", "kms:GetKeyPolicy", "kms:GetKeyRotationStatus", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion", "kms:TagResource"], [east_key], {}),
		statement(["kms:DescribeKey", "kms:ListResourceTags"], [east_key], {}),
	]
} if {
	name := sprintf("%s*-%s-ops", [prefix, cfg.env])
	east_key := sprintf("arn:%s:kms:%s:%s:key/*", [partition, ops_east, account])
	topics := ops_arns(sprintf("arn:%s:sns:%s:%s:%s-notification", [partition, region, account, name]), sprintf("arn:%s:sns:%s:%s:%s-notification-us-east-1", [partition, ops_east, account, name]))
}

# 検証の role が managed policy の付与を持つのは、3つ目の文の1組だけ: 付ける先は複製の channel role、付ける policy は複製の読み取りの
# policy、role は全拒否の boundary を持つ。
page_expected("ops-notification", 1, prefix) := {
	statement(["iam:CreateRole", "iam:DeleteRole"], roles, bounded),
	statement(["iam:DeleteRolePolicy", "iam:PutRolePolicy"], [roles[0]], bounded),
	statement(["iam:GetRole", "iam:GetRolePolicy", "iam:ListAttachedRolePolicies", "iam:ListInstanceProfilesForRole", "iam:ListRolePolicies", "iam:ListRoleTags", "iam:TagRole"], roles, {}),
	statement(["iam:AttachRolePolicy", "iam:DetachRolePolicy"], [roles[1]], {"ArnLike": {"iam:PolicyARN": read_policy}, "StringEquals": {"iam:PermissionsBoundary": boundary_arn}}),
	statement(["iam:CreatePolicy", "iam:DeletePolicy", "iam:GetPolicy", "iam:GetPolicyVersion", "iam:ListPolicyVersions", "iam:TagPolicy"], [read_policy], {}),
	statement(["iam:ListPolicies"], ["*"], {}),
	statement(["iam:PassRole"], [roles[0]], {"StringEquals": {"iam:PassedToService": "scheduler.amazonaws.com"}}),
	statement(["iam:PassRole"], [roles[1]], {"StringEquals": {"iam:PassedToService": "chatbot.amazonaws.com"}}),
	statement(["iam:GetRole"], [sprintf("arn:%s:iam::%s:role/aws-service-role/management.chatbot.amazonaws.com/AWSServiceRoleForAWSChatbot", [partition, account])], {}),
	statement(["chatbot:CreateSlackChannelConfiguration"], ["*"], {
		"StringLike": {sprintf("aws:RequestTag/%s", [tags.run]): sprintf("%s*", [prefix])},
		"StringEquals": {sprintf("aws:RequestTag/%s", [tags.usecase]): "ops-notification"},
	}),
	statement(
		["chatbot:DeleteSlackChannelConfiguration", "chatbot:TagResource", "chatbot:UpdateSlackChannelConfiguration"],
		[sprintf("arn:%s:chatbot::%s:chat-configuration/slack-channel/%s-chat", [partition, account, name])],
		{},
	),
	statement(["chatbot:DescribeSlackChannelConfigurations"], ["*"], {}),
} if {
	name := sprintf("%s*-%s-ops", [prefix, cfg.env])
	roles := [sprintf("arn:%s:iam::%s:role/%s-%s", [partition, account, name, n]) | some n in ["heartbeat", "chat"]]
	read_policy := sprintf("arn:%s:iam::%s:policy/%s-chat-read", [partition, account, name])
	bounded := {"StringEquals": {"iam:PermissionsBoundary": boundary_arn}}
}

# security-tooling の頁は deployment-identity/ADR-0201 決定23を参照。
page_expected("security-tooling", 0, prefix) := {
	statement(["events:PutRule", "events:TagResource"], [rule], req),
	statement(["events:DeleteRule", "events:DescribeRule", "events:ListTagsForResource", "events:ListTargetsByRule", "events:RemoveTargets"], [rule], {}),
	statement(["events:PutTargets"], [rule], {"ForAllValues:ArnLike": {"events:TargetArn": [topic]}, "Null": {"events:TargetArn": "false"}}),
	statement(["sqs:CreateQueue", "sqs:TagQueue"], [queue], req),
	statement(["sqs:DeleteQueue", "sqs:GetQueueAttributes", "sqs:ListQueueTags", "sqs:SetQueueAttributes"], [queue], {}),
	statement(["sns:CreateTopic", "sns:TagResource"], [topic], req),
	statement(["kms:CreateAlias", "kms:DeleteAlias"], array.concat([sprintf("arn:%s:kms:%s:%s:alias/%s", [partition, region, account, n]) | some n in [notification, sprintf("%s-dlq", [name])]], [key_arn]), {}),
	statement(["cloudwatch:PutMetricAlarm", "cloudwatch:TagResource"], alarms, object.union(req, {"ForAllValues:StringLike": {"cloudwatch:AlarmActions": topic}})),
	statement(["cloudwatch:DeleteAlarms", "sns:DeleteTopic", "sns:SetTopicAttributes"], array.concat([topic], alarms), resource_tag_condition("security-tooling", prefix)),
	statement(["cloudwatch:ListTagsForResource", "sns:GetTopicAttributes", "sns:ListTagsForResource"], array.concat([topic], alarms), read_tag_condition("security-tooling", prefix)),
} | {statement([a], ["*"], {"StringEquals": {"aws:RequestedRegion": region}}) | some a in ["events:ListRules", "sqs:ListQueues"]} if {
	req := request_tag_condition("security-tooling", prefix)
	name := sprintf("%s*-security-sec-guardduty", [prefix])
	notification := sprintf("%s*-security-ops-notification", [prefix])
	rule := sprintf("arn:%s:events:%s:%s:rule/%s", [partition, region, account, name])
	queue := sprintf("arn:%s:sqs:%s:%s:%s-dlq", [partition, region, account, name])
	topic := sprintf("arn:%s:sns:%s:%s:%s", [partition, region, account, notification])
	alarms := [sprintf("arn:%s:cloudwatch:%s:%s:alarm:%s-%s", [partition, region, account, name, n]) | some n in ["failed", "dlq-sent", "dlq-failed", "success-rate"]]
}

# inline policy の Allow は、usecase に依らない文と、inline に置く usecase の文とちょうど同じ。頁の文は頁ごとに比べる。全体の和で
# 比べると、文を inline policy と頁の間、頁と頁の間で移しても通る。
expected := common_expected | {s | some u, c in usecases; not u in object.keys(managed_pages); not u in dedicated; some s in usecase_expected(u, c.prefix)}

# not の中に関数の呼び出しを直に書くと、呼び出しが未定義のときに規則ごと未定義になる。
has_expected(u, prefix) if {
	not u in object.keys(managed_pages)
	count(usecase_expected(u, prefix)) > 0
}

has_expected(u, _) if u in dedicated

has_expected(u, prefix) if {
	n := managed_pages[u]
	every i in numbers.range(0, n - 1) {
		has_page_expected(u, i, prefix)
	}
}

has_page_expected(u, i, prefix) if count(page_expected(u, i, prefix)) > 0

# usecase の表（listed_usecases）に在って文の一覧（usecase_expected・page_expected）を持たない usecase は、その複製の文を 07 が
# 一覧の外と読むだけで、08 が欠けを見ない。
deny contains msg if {
	expected_known
	some u, c in usecases
	not has_expected(u, c.prefix)
	msg := sprintf("[PLAN-INTEG-00] %s: usecase %s の、決定23 の文の一覧がありません。その usecase の文の欠けを見られません", [cfg.policy, u])
}

present := {normalized(s) | some s in inline_allows}

deny contains msg if {
	expected_known
	some s in inline_allows
	not normalized(s) in expected
	msg := sprintf("[PLAN-INTEG-07] %s: 検証の role の Allow の文（Sid %v）が、決定23 の文の一覧にありません。Action・Resource・Condition のどれかが一覧の文と違います", [cfg.policy, object.get(s, "Sid", "")])
}

# 08: 一覧に在って、文書に無い文（Action を1つ、Resource を1つ消した文も、一覧の文と違うので欠けと読む）。
deny contains msg if {
	expected_known
	some e in expected
	not e in present
	msg := sprintf("[PLAN-INTEG-08] %s: 検証の role の文書に、決定23 の文（Action %v、Resource %v）がありません", [cfg.policy, sort([a | some a in e.actions]), sort([r | some r in e.resources])])
}

page_present(a) := {normalized(s) | some s in page_statements(a); s.Effect == "Allow"}

deny contains msg if {
	expected_known
	some pg in pages
	e := page_expected(pg.usecase, pg.index, usecases[pg.usecase].prefix)
	some s in page_statements(pg.address)
	s.Effect == "Allow"
	not normalized(s) in e
	msg := sprintf("[PLAN-INTEG-07] %s: 検証の role の usecase %s の %d 枚目の Allow の文（Sid %v）が、決定23 の文の一覧にありません。Action・Resource・Condition のどれかが一覧の文と違うか、ほかの頁の文です", [pg.address, pg.usecase, pg.index + 1, object.get(s, "Sid", "")])
}

deny contains msg if {
	expected_known
	some pg in pages
	some e in page_expected(pg.usecase, pg.index, usecases[pg.usecase].prefix)
	not e in page_present(pg.address)
	msg := sprintf("[PLAN-INTEG-08] %s: 検証の role の usecase %s の %d 枚目に、決定23 の文（Action %v、Resource %v）がありません", [pg.address, pg.usecase, pg.index + 1, sort([a | some a in e.actions]), sort([r | some r in e.resources])])
}

# --- 09: 頁の宣言と、plan の customer managed policy ---

declared_pages(u) := object.get(usecases[u], "integration_policies", null)

pages_well_declared(u) if {
	a := declared_pages(u)
	is_array(a)
	count(a) == managed_pages[u]
	count({x | some x in a}) == count(a)
	every x in a {
		in_module(x)
	}
}

deny contains msg if {
	active
	is_object(usecases)
	some u, n in managed_pages
	u in object.keys(usecases)
	not pages_well_declared(u)
	msg := sprintf("[PLAN-INTEG-09] data.policy_plan.deployment_identity.replica_usecases の %s の integration_policies が、deployment_identity.module の下の、互いに違う %d 個の address の配列ではありません。頁の文を見られません", [u, n])
}

deny contains msg if {
	active
	is_object(usecases)
	some u, c in usecases
	not u in object.keys(managed_pages)
	"integration_policies" in object.keys(c)
	msg := sprintf("[PLAN-INTEG-09] data.policy_plan.deployment_identity.replica_usecases の %s は、検証の role の文を customer managed policy に置かない usecase です。integration_policies を宣言しないでください", [u])
}

deny contains msg if {
	active
	some pg in pages
	not after(pg.address)
	msg := sprintf("[PLAN-INTEG-09] env %s の instance に、宣言の頁 %s がありません", [cfg.env, pg.address])
}

deny contains msg if {
	active
	some pg in pages
	after(pg.address)
	count(page_statements(pg.address)) == 0
	msg := sprintf("[PLAN-INTEG-09] %s の文書が読めないか、文を持ちません", [pg.address])
}

deny contains msg if {
	some pg in pages
	some s in page_statements(pg.address)
	object.get(s, "Effect", null) != "Allow"
	msg := sprintf("[PLAN-INTEG-09] %s: 頁に Allow でない文（Sid %v）が在ります。常駐を守る Deny は、外せる policy に置かず、inline policy に置きます", [pg.address, object.get(s, "Sid", "")])
}

page_name(pg) := sprintf("%s-%s", [role_name, pg.usecase]) if pg.index == 0

page_name(pg) := sprintf("%s-%s-%d", [role_name, pg.usecase, pg.index + 1]) if pg.index > 0

page_arn(pg) := sprintf("arn:%s:iam::%s:policy/%s", [partition, account, page_name(pg)])

page_identified(pg) if {
	p := after(pg.address)
	p.name == page_name(pg)
	p.arn == page_arn(pg)
}

deny contains msg if {
	is_string(project)
	role_arn_shaped
	some pg in pages
	after(pg.address)
	not page_identified(pg)
	msg := sprintf("[PLAN-INTEG-09] %s の name か arn が、頁の名前（%s）とその ARN ではありません。arn が plan で決まらないときは、tests/policy-input.tftest.hcl の override_resource で与えてください", [pg.address, page_name(pg)])
}

# --- 10: 頁が、検証の role にだけ付くこと ---

page_arns := {page_arn(pg) | some pg in pages}

attachments := [c.rc | some c in lib.changes; c.rc.type == "aws_iam_role_policy_attachment"]

exclusives := [c.rc | some c in lib.changes; c.rc.type == "aws_iam_role_policy_attachments_exclusive"]

# plan で決まらない値は after に載らない。載らない値を直に引くと規則ごと未定義になって黙るので、null として読み、違反の側に倒す。
attribute(rc, k) := object.get(rc.change.after, k, null)

# IAM の role の名前は大文字と小文字を区別しない。
same_role(x) if {
	is_string(x)
	lower(x) == lower(role_name)
}

attached_to_role(pg) if {
	n := count([a | some a in attachments; attribute(a, "policy_arn") == page_arn(pg); same_role(attribute(a, "role"))])
	n == 1
}

deny contains msg if {
	is_string(project)
	role_arn_shaped
	some pg in pages
	not attached_to_role(pg)
	msg := sprintf("[PLAN-INTEG-10] 頁 %s（%s）を検証の role（%s）に付ける aws_iam_role_policy_attachment が、ちょうど1つではありません", [pg.address, page_arn(pg), role_name])
}

deny contains msg if {
	is_string(project)
	role_arn_shaped
	some a in attachments
	same_role(attribute(a, "role"))
	not attribute(a, "policy_arn") in page_arns
	msg := sprintf("[PLAN-INTEG-10] %s が、宣言の頁のほかの policy（%v）か、plan で決まらない policy を検証の role に付けています", [a.address, attribute(a, "policy_arn")])
}

deny contains msg if {
	is_string(project)
	role_arn_shaped
	some a in attachments
	attribute(a, "policy_arn") in page_arns
	not same_role(attribute(a, "role"))
	msg := sprintf("[PLAN-INTEG-10] %s が、検証の role の頁（%v）を、ほかの role（%v）か、plan で決まらない role に付けています", [a.address, attribute(a, "policy_arn"), attribute(a, "role")])
}

exclusive_matches if {
	own := [e | some e in exclusives; same_role(attribute(e, "role_name"))]
	count(own) == 1
	is_array(attribute(own[0], "policy_arns"))
	{x | some x in attribute(own[0], "policy_arns")} == page_arns
}

deny contains msg if {
	is_string(project)
	role_arn_shaped
	after(cfg.role)
	not exclusive_matches
	msg := sprintf("[PLAN-INTEG-10] 検証の role（%s）の aws_iam_role_policy_attachments_exclusive が1つではないか、その policy_arns が宣言の頁（%v）とちょうど同じではありません", [role_name, sort([a | some a in page_arns])])
}

deny contains msg if {
	is_string(project)
	role_arn_shaped
	some e in exclusives
	not same_role(attribute(e, "role_name"))
	some x in lib.as_array(attribute(e, "policy_arns"))
	x in page_arns
	msg := sprintf("[PLAN-INTEG-10] %s が、検証の role の頁（%v）を、ほかの role（%v）か、plan で決まらない role の付与の集合に入れています", [e.address, x, attribute(e, "role_name")])
}

# role のほかの主体へ配る型。deployment-identity の module の下では、policy_arn が plan で決まらないものも受けない
# （頁を配っていないと読めない）。
other_attachment_types := {"aws_iam_policy_attachment", "aws_iam_user_policy_attachment", "aws_iam_group_policy_attachment"}

distributes_page(rc) if attribute(rc, "policy_arn") in page_arns

distributes_page(rc) if {
	in_module(rc.address)
	not is_string(attribute(rc, "policy_arn"))
}

deny contains msg if {
	is_string(project)
	role_arn_shaped
	some c in lib.changes
	c.rc.type in other_attachment_types
	distributes_page(c.rc)
	msg := sprintf("[PLAN-INTEG-10] %s が、検証の role の頁（%v）か、plan で決まらない policy を付けています。頁は aws_iam_role_policy_attachment で検証の role にだけ付けます", [c.rc.address, attribute(c.rc, "policy_arn")])
}

# aws_iam_policy_attachment は roles で role にも付ける。検証の role を名指すものは、policy に依らず受けない。
deny contains msg if {
	is_string(project)
	role_arn_shaped
	some c in lib.changes
	c.rc.type == "aws_iam_policy_attachment"
	some r in lib.as_array(attribute(c.rc, "roles"))
	same_role(r)
	msg := sprintf("[PLAN-INTEG-10] %s が、roles で検証の role（%s）に managed policy を付けています。頁は aws_iam_role_policy_attachment で付けます", [c.rc.address, role_name])
}
