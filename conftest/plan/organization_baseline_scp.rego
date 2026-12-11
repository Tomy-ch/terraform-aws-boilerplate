# organization-baseline の SCP・RCP の形と付け先（organization-baseline/ADR-0101、ADR-0301 決定19、ADR-0602 決定11。
# conftest/plan/README.md の plan.organization_baseline_scp）。付け先は OU と Root の address と plan の値で判定する（ADR-0402 決定13）。
package plan.organization_baseline_scp

import data.plan.lib

ob := object.get(data.policy_plan, "organization_baseline", {})

policy_addresses := object.get(ob, "policies", {})

declared_targets := object.get(ob, "attachments", {})

ou_addresses := object.get(ob, "organizational_units", {})

# メンバーアカウントの env から、その address と置く OU の名前（organizational_units の key）へ。
accounts := object.get(ob, "accounts", {})

task_actions := {lower(a) | some a in object.get(ob, "assume_root_task_actions", [])}

break_glass := object.get(ob, "break_glass", {})

# 規則が名指しで読む policy と OU。宣言から消えると、その規則が黙るので、必須として列挙する。
required_policies := statement_policies | {"inspector-scans", "guardduty-enablement"}

# 文書が Statement を持つ policy。Inspector と GuardDuty の policy の文書は Statement を持たない。
statement_policies := {
	"deny-leave-and-close", "deny-root-user", "deny-state-write", "protect-governance-roles", "deny-guardduty-stop",
	"deny-baseline-stop", "deny-enable-region", "protect-log-vault",
	"data-perimeter-prod-resources", "data-perimeter-org-principals", "data-perimeter-prod-principals",
	"deny-detection-stop",
}

# Inspector の policy の宣言（organization-baseline/ADR-0101 決定13、security-tooling/ADR-0401 決定2）。
inspector_decl := object.get(ob, "inspector", null)

# GuardDuty の policy の宣言（organization-baseline/ADR-0101 決定14、security-tooling/ADR-0402 決定2）。
guardduty_decl := object.get(ob, "guardduty", null)

# リージョンの集合は repository-wide/ADR-0209 の写し（data.policy_plan.default_regions。正は modules/default-regions）。
default_region_list := object.get(object.get(data.policy_plan, "default_regions", {}), "aws", null)

required_ous := {"Workloads", "Prod", "PolicyStaging"}

after(address) := c.rc.change.after if {
	some c in lib.changes
	c.rc.address == address
}

organization := after(object.get(ob, "organization", ""))

root_id := organization.roots[0].id

target_names[root_id] := "Root"

root_id_known if is_string(root_id)

attachment_declared(key) if {
	is_array(declared_targets[key])
	count(declared_targets[key]) > 0
}

target_names[id] := name if {
	some name, address in ou_addresses
	id := after(address).id
	is_string(id)
}

# アカウントを付け先にした attachment は env の名前で読む（立ち上げを終えたアカウントの deny-bootstrap-role）。
target_names[id] := env if {
	some env, a in accounts
	id := after(a.address).id
	is_string(id)
}

# 管理アカウントへの直の付けは Management と読む（organization-baseline/ADR-0101 決定14）。メンバーのアカウントの ID と重なる
# 宣言の組み立ての誤りは PLAN-ORG-00 が拒み、名前を2つ持たせない。
management_id := organization.master_account_id

management_is_member if {
	some a in accounts
	after(a.address).id == management_id
}

target_names[management_id] := "Management" if {
	is_string(management_id)
	not management_is_member
}

policy_ids[id] := key if {
	some key, address in policy_addresses
	id := after(address).id
	is_string(id)
}

content(key) := json.unmarshal(after(policy_addresses[key]).content) if {
	is_string(after(policy_addresses[key]).content)
	json.is_valid(after(policy_addresses[key]).content)
}

statements(key) := lib.statements(content(key))

# Statement の無い文書でも件数を数えられる形。statements(key) は Statement が無いと未定義になり、規則ごと黙る。
statement_count(key) := count(lib.as_array(object.get(content(key), "Statement", [])))

policy_types := {"SERVICE_CONTROL_POLICY", "RESOURCE_CONTROL_POLICY", "DECLARATIVE_POLICY_EC2", "INSPECTOR_POLICY", "GUARDDUTY_POLICY"}

policy_changes contains c if {
	some c in lib.changes
	c.rc.type == "aws_organizations_policy"
}

attachment_changes contains c if {
	some c in lib.changes
	c.rc.type == "aws_organizations_policy_attachment"
}

attachments contains {"address": c.rc.address, "policy": policy_ids[pid], "target": object.get(target_names, tid, unresolved_target(tid))} if {
	some c in attachment_changes
	pid := c.rc.change.after.policy_id
	tid := c.rc.change.after.target_id
}

# 名前へ戻せない付け先の ID は、その文字列のまま読む。宣言の付け先の名前と同じ文字列（Root・Management・OU・env の名前）は、
# plan の値から解けた名前と取り違えないよう印を付ける。Management は master_account_id との一致からだけ生まれる。
unresolved_target(tid) := sprintf("%s（付け先の ID として解けない）", [tid]) if declared_target_name(tid)

unresolved_target(tid) := tid if not declared_target_name(tid)

declared_target_name(n) if {
	some _, names in declared_targets
	n in names
}

attached_targets(key) := {a.target | some a in attachments; a.policy == key}

break_glass_pattern := sprintf("arn:aws:iam::*:role%s%s", [role.path, role.name]) if {
	role := after(object.get(break_glass, "role", ""))
}

prod_path := sprintf("%s/%s/%s/%s/", [organization.id, root_id, after(ou_addresses.Workloads).id, after(ou_addresses.Prod).id])

deny contains msg if {
	not is_object(object.get(data.policy_plan, "organization_baseline", null))
	msg := "[PLAN-ORG-00] 宣言 data.policy_plan.organization_baseline がありません"
}

deny contains msg if {
	is_object(object.get(data.policy_plan, "organization_baseline", null))
	some key in required_policies
	not policy_addresses[key]
	msg := sprintf("[PLAN-ORG-00] 宣言の policies に %s がありません", [key])
}

deny contains msg if {
	is_object(object.get(data.policy_plan, "organization_baseline", null))
	some name in required_ous
	not ou_addresses[name]
	msg := sprintf("[PLAN-ORG-00] 宣言の organizational_units に %s がありません", [name])
}

deny contains msg if {
	is_object(object.get(data.policy_plan, "organization_baseline", null))
	some key in required_policies
	not attachment_declared(key)
	msg := sprintf("[PLAN-ORG-00] 宣言の attachments に %s の付け先の空でない並びがありません", [key])
}

# 宣言の外の policy も見る。種類の決まらない policy は、種類で絞る規則のどれにも掛からない。
deny contains msg if {
	some c in policy_changes
	not object.get(c.rc.change.after, "type", null) in policy_types
	msg := sprintf("[PLAN-ORG-00] policy %s の種類が SCP・RCP・EC2 の declarative policy・Inspector の policy・GuardDuty の policy のどれでもないか、plan で決まりません", [c.rc.address])
}

deny contains msg if {
	is_object(object.get(data.policy_plan, "organization_baseline", null))
	not inspector_decl_valid
	msg := "[PLAN-ORG-00] 宣言 organization_baseline.inspector の scan_types（空でない文字列の並び）か lambda_code_unavailable_regions（文字列の並び）が無いか、形が違います"
}

deny contains msg if {
	is_object(object.get(data.policy_plan, "organization_baseline", null))
	not strings_nonempty(default_region_list)
	msg := "[PLAN-ORG-00] 宣言 default_regions.aws が無いか、空か、文字列の並びではありません"
}

deny contains msg if {
	management_is_member
	msg := "[PLAN-ORG-00] 組織の管理アカウントの ID が、宣言のメンバーアカウントの ID と同じです"
}

deny contains msg if {
	is_object(object.get(data.policy_plan, "organization_baseline", null))
	not guardduty_decl_valid
	msg := "[PLAN-ORG-00] 宣言 organization_baseline.guardduty の features（foundational を含み runtime_monitoring を含まない、重複と空の文字列の無い並び）か runtime_agents（重複と空の文字列の無い並び）が無いか、形が違います"
}

strings_nonempty(xs) if {
	strings(xs)
	count(xs) > 0
}

strings(xs) if {
	is_array(xs)
	every x in xs {
		is_string(x)
	}
}

inspector_decl_valid if {
	strings_nonempty(inspector_decl.scan_types)
	strings(inspector_decl.lambda_code_unavailable_regions)
}

# runtime_monitoring を常に有効にするので、同じブロックに foundational が要る（Organizations User Guide の GuardDuty
# policy syntax の "Within any block, foundational must be enabled if any other feature in that same block is enabled."）。
# 期待のブロックは並びを object にして組むので、重複・空の文字列・features の中の runtime_monitoring は object の中で消える。
# 組む前に拒む。
guardduty_decl_valid if {
	unique_names(guardduty_decl.features)
	"foundational" in guardduty_decl.features
	not "runtime_monitoring" in guardduty_decl.features
	unique_names(guardduty_decl.runtime_agents)
}

unique_names(xs) if {
	strings_nonempty(xs)
	every x in xs {
		x != ""
	}
	count(xs) == count({x | some x in xs})
}

deny contains msg if {
	is_object(object.get(data.policy_plan, "organization_baseline", null))
	some address in array.concat(
		[object.get(ob, "organization", ""), object.get(break_glass, "role", "")],
		array.concat(
			array.concat([a | some _, a in ou_addresses], [a | some _, a in policy_addresses]),
			[a.address | some _, a in accounts],
		),
	)
	not after(address)
	msg := sprintf("[PLAN-ORG-00] 宣言した %s が入力にありません", [address])
}

deny contains msg if {
	organization
	not root_id_known
	msg := "[PLAN-ORG-00] 組織の Root の ID が plan で決まりません"
}

deny contains msg if {
	some key, _ in policy_addresses
	after(policy_addresses[key])
	not content(key)
	msg := sprintf("[PLAN-ORG-00] policy %s の文書が plan で決まらないか、JSON として読めません", [key])
}

deny contains msg if {
	some key in statement_policies
	content(key)
	statement_count(key) == 0
	msg := sprintf("[PLAN-ORG-00] policy %s が文を持ちません", [key])
}

deny contains msg if {
	some key, targets in declared_targets
	got := attached_targets(key)
	got != {t | some t in targets}
	msg := sprintf("[PLAN-ORG-01] policy %s の付け先 %v が宣言 %v と違います", [key, got, targets])
}

deny contains msg if {
	some key, _ in declared_targets
	count([a | some a in attachments; a.policy == key]) != count(attached_targets(key))
	msg := sprintf("[PLAN-ORG-01] policy %s が同じ付け先に2回付いています", [key])
}

deny contains msg if {
	some a in attachments
	not a.policy in object.keys(declared_targets)
	msg := sprintf("[PLAN-ORG-01] %s の付け先が宣言にありません（policy %s）", [a.address, a.policy])
}

# 決まらない値は after に現れないので、文字列でないことで拾う（欠けた値も同じに扱う）。
deny contains msg if {
	some c in attachment_changes
	some attr in ["policy_id", "target_id"]
	not is_string(object.get(c.rc.change.after, attr, null))
	msg := sprintf("[PLAN-ORG-01] %s の %s が plan で決まらないか、ありません", [c.rc.address, attr])
}

deny contains msg if {
	some c in attachment_changes
	is_string(c.rc.change.after.policy_id)
	not policy_ids[c.rc.change.after.policy_id]
	msg := sprintf("[PLAN-ORG-01] %s が宣言の外の policy を付けます", [c.rc.address])
}

deny contains msg if {
	some a in attachments
	a.target == "Root"
	a.policy != "deny-leave-and-close"
	msg := sprintf("[PLAN-ORG-02] Root に %s が付いています。Root に付けてよいのは離脱と閉鎖の拒否だけです", [a.policy])
}

deny contains msg if {
	content("deny-leave-and-close")
	not leave_and_close_shape
	msg := "[PLAN-ORG-02] deny-leave-and-close が organizations:LeaveOrganization と account:CloseAccount を、Resource \"*\"・条件なしで拒んでいません"
}

leave_and_close_shape if {
	some s in statements("deny-leave-and-close")
	s.Effect == "Deny"
	{a | some a in lib.lower_all(s.Action)} == {"organizations:leaveorganization", "account:closeaccount"}
	s.Resource == "*"
	not s.Condition
}

deny contains msg if {
	content("deny-root-user")
	not root_user_shape
	msg := "[PLAN-ORG-03] deny-root-user が、aws:AssumedRoot の無い root の要求だけを拒む形（ArnLike aws:PrincipalArn = arn:aws:iam::*:root、Null aws:AssumedRoot = true）ではありません"
}

root_user_shape if {
	some s in statements("deny-root-user")
	s.Effect == "Deny"
	s.Condition == {"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::*:root"}, "Null": {"aws:AssumedRoot": "true"}}
}

scp_keys := {key | some key, _ in policy_addresses; after(policy_addresses[key]).type == "SERVICE_CONTROL_POLICY"}

rcp_keys := {key | some key, _ in policy_addresses; after(policy_addresses[key]).type == "RESOURCE_CONTROL_POLICY"}

covers(patterns, action) if {
	some p in lib.lower_all(patterns)
	glob.match(p, [], action)
}

# denies は、文 s が action を拒む Action に含むか。NotAction の文は、一覧に当たらない Action を拒む。
denies(s, action) if {
	object.get(s, "NotAction", null) == null
	covers(object.get(s, "Action", []), action)
}

denies(s, action) if {
	not_actions := object.get(s, "NotAction", null)
	not_actions != null
	not covers(not_actions, action)
}

star_resource(s) if lib.as_array(object.get(s, "Resource", null)) == ["*"]

# NotAction を使えるのは、文の形のすべてを専用の規則が閉じる policy（PLAN-ORG-15）の、Action と NotResource を持たない
# Resource "*" の Deny だけ。ほかの policy の規則は Action だけを読むので、NotAction の文を足すと拒む範囲が黙って広がる。
not_action_policies := {"deny-enable-region"}

deny contains msg if {
	some key in (scp_keys | rcp_keys)
	some s in statements(key)
	"NotAction" in object.keys(s)
	not notaction_allowed(key, s)
	msg := sprintf("[PLAN-ORG-04] policy %s の文 %v が NotAction を使っています。NotAction を使えるのは %v の、Action と NotResource を持たない Resource \"*\" の Deny で、空でない文字列の並びだけです", [key, object.get(s, "Sid", ""), not_action_policies])
}

notaction_allowed(key, s) if {
	key in not_action_policies
	s.Effect == "Deny"
	star_resource(s)
	not "Action" in object.keys(s)
	not "NotResource" in object.keys(s)
	is_array(s.NotAction)
	count(s.NotAction) > 0
	every a in s.NotAction {
		is_string(a)
	}
}

spares_root_session(s) if s.Condition.Null["aws:AssumedRoot"] == "true"

spares_root_session(s) if {
	values := lib.as_array(s.Condition.ArnLike["aws:PrincipalArn"])
	count(values) > 0
	every v in values {
		contains(v, ":role/")
	}
}

spares_root_session(s) if s.Condition["ForAnyValue:StringLike"]["aws:ResourceOrgPaths"] == sprintf("%s*", [prod_path])

deny contains msg if {
	some key in scp_keys
	some s in statements(key)
	s.Effect == "Deny"
	some action in task_actions
	denies(s, action)
	not spares_root_session(s)
	msg := sprintf("[PLAN-ORG-04] SCP %s が、sts:AssumeRoot の回復の Action %s を root のセッションに拒みます", [key, action])
}

deny contains msg if {
	count(task_actions) == 0
	msg := "[PLAN-ORG-04] 宣言 assume_root_task_actions が空です"
}

state_writer_pattern := `^arn:aws:iam::\*:role/[a-z0-9]+-(security|log-archive|sandbox|dev|stg|prd)-ci-(apply|apply-identity|unlock|unlock-identity)$`

state_write_exceptions := {v | some s in statements("deny-state-write"); some v in lib.as_array(s.Condition.ArnNotLike["aws:PrincipalArn"])}

deny contains msg if {
	content("deny-state-write")
	some v in state_write_exceptions
	v != break_glass_pattern
	not regex.match(state_writer_pattern, v)
	msg := sprintf("[PLAN-ORG-05] deny-state-write の例外 %s が、メンバーの env の CI の apply 系と lock の解除の role でも break-glass の role でもありません", [v])
}

deny contains msg if {
	some s in statements("deny-state-write")
	not state_write_shape(s)
	msg := sprintf("[PLAN-ORG-05] deny-state-write の文 %v が、条件が ArnNotLike の aws:PrincipalArn だけの Deny ではありません（ほかの演算子や key の例外を足さない）", [object.get(s, "Sid", "")])
}

state_write_shape(s) if {
	s.Effect == "Deny"
	object.keys(s.Condition) == {"ArnNotLike"}
	object.keys(s.Condition.ArnNotLike) == {"aws:PrincipalArn"}
}

deny contains msg if {
	content("deny-state-write")
	not break_glass_pattern in state_write_exceptions
	msg := "[PLAN-ORG-05] deny-state-write が break-glass の role を例外にしていません（回復を妨げる）"
}

deny contains msg if {
	some key in scp_keys
	key != "deny-state-write"
	some s in statements(key)
	some op, keys in object.get(s, "Condition", {})
	contains(lower(op), "not")
	some v in lib.as_array(object.get(keys, "aws:PrincipalArn", []))
	v == break_glass_pattern
	msg := sprintf("[PLAN-ORG-05] SCP %s が break-glass の role を例外にしています。例外は state の書き込みの拒否に限ります", [key])
}

deny contains msg if {
	content("protect-governance-roles")
	not governance_roles_shape
	msg := "[PLAN-ORG-06] protect-governance-roles が、StackSet の実行の role のほかを外さずに break-glass の role を守る形ではありません"
}

stacksets_exec_pattern := "arn:aws:iam::*:role/stacksets-exec-*"

governance_roles_shape if {
	some s in statements("protect-governance-roles")
	s.Effect == "Deny"
	s.Resource == break_glass_pattern
	not s.Condition
}

# 外せるのは StackSet の実行の role だけで、その名前の role はメンバーの主体に作らせない（organization-baseline/ADR-0202）。
governance_roles_shape if {
	some s in statements("protect-governance-roles")
	s.Effect == "Deny"
	s.Resource == break_glass_pattern
	s.Condition == {"ArnNotLike": {"aws:PrincipalArn": stacksets_exec_pattern}}
	stacksets_exec_protected
}

stacksets_exec_protected if {
	some s in statements("protect-governance-roles")
	s.Effect == "Deny"
	s.Resource == stacksets_exec_pattern
	not s.Condition
	every a in {"iam:create*", "iam:update*", "iam:put*", "iam:attach*", "iam:passrole"} {
		a in lib.lower_all(s.Action)
	}
}

# メンバーの IAM Identity Center の role と SAML provider への書き込みの拒否（organization-baseline/ADR-0101 決定5）。PolicyStaging で
# 試す間は protect-identity-center-roles に、広げた後は protect-governance-roles に在る。
identity_center_resources := {"arn:aws:iam::*:role/aws-reserved/sso.amazonaws.com/*", "arn:aws:iam::*:saml-provider/AWSSSO_*"}

identity_center_actions := {"iam:Attach*", "iam:Create*", "iam:Delete*", "iam:Detach*", "iam:PassRole", "iam:Put*", "iam:Tag*", "iam:Untag*", "iam:Update*"}

deny contains msg if {
	content("protect-governance-roles")
	some resource in identity_center_resources
	not identity_center_protected(resource)
	msg := sprintf("[PLAN-ORG-16] protect-identity-center-roles か protect-governance-roles に、%s への書き込みの動詞（%v）を条件なしに拒む文がありません", [resource, sort(identity_center_actions)])
}

identity_center_protected(resource) if {
	some key in {"protect-identity-center-roles", "protect-governance-roles"}
	some s in statements(key)
	s.Effect == "Deny"
	s.Resource == resource
	not s.Condition
	{a | some a in lib.as_array(s.Action)} == identity_center_actions
}

deny contains msg if {
	content("data-perimeter-prod-resources")
	not prod_resources_shape
	msg := sprintf("[PLAN-ORG-07] data-perimeter-prod-resources に、Action と Resource が * で NotResource が無く、条件が ForAnyValue:StringLike の aws:ResourceOrgPaths = %s* だけの Deny の文がありません", [prod_path])
}

prod_resources_shape if {
	some s in statements("data-perimeter-prod-resources")
	s.Effect == "Deny"
	s.Action == "*"
	s.Resource == "*"
	not s.NotResource
	s.Condition == {"ForAnyValue:StringLike": {"aws:ResourceOrgPaths": sprintf("%s*", [prod_path])}}
}

deny contains msg if {
	some s in statements("data-perimeter-prod-principals")
	not s.Condition["ForAllValues:StringNotLike"]["aws:PrincipalOrgPaths"] == sprintf("%s*", [prod_path])
	msg := sprintf("[PLAN-ORG-07] data-perimeter-prod-principals の文 %v が Prod の OU の path で限っていません", [object.get(s, "Sid", "")])
}

deny contains msg if {
	some s in statements("data-perimeter-org-principals")
	not s.Condition.StringNotEqualsIfExists["aws:PrincipalOrgID"] == organization.id
	msg := sprintf("[PLAN-ORG-07] data-perimeter-org-principals の文 %v が組織の ID で限っていません", [object.get(s, "Sid", "")])
}

deny contains msg if {
	some key in rcp_keys
	some s in statements(key)
	not s.Condition.BoolIfExists["aws:PrincipalIsAWSService"] == "false"
	msg := sprintf("[PLAN-ORG-07] RCP %s の文 %v が AWS のサービスの主体を外していません", [key, object.get(s, "Sid", "")])
}

# GitHub の OIDC と Identity Center の到達がこの2つの引き受けを使う。
deny contains msg if {
	some key in rcp_keys
	some s in statements(key)
	some action in {"sts:assumerolewithwebidentity", "sts:assumerolewithsaml"}
	denies(s, action)
	msg := sprintf("[PLAN-ORG-07] RCP %s が %s を拒みます", [key, action])
}

# 他の Action まで拒むと、sandbox の掃除を妨げる。
deny contains msg if {
	some s in statements("deny-guardduty-stop")
	some a in lib.lower_all(object.get(s, "Action", []))
	not startswith(a, "guardduty:")
	msg := sprintf("[PLAN-ORG-08] deny-guardduty-stop が GuardDuty の外の Action %s を拒みます", [a])
}

deny contains msg if {
	content("deny-guardduty-stop")
	not guardduty_stop_shape
	msg := "[PLAN-ORG-08] deny-guardduty-stop が guardduty:DeleteDetector を拒んでいません"
}

guardduty_stop_shape if {
	some s in statements("deny-guardduty-stop")
	s.Effect == "Deny"
	"guardduty:deletedetector" in lib.lower_all(object.get(s, "Action", []))
}

# account-baseline の設定を止める Action（account-baseline/ADR-0201 決定1）。例外の違う Config の Action と、そのほかに分ける（同 決定2）。
baseline_actions := {
	"config": {
		"config:deleteconfigurationrecorder", "config:deletedeliverychannel", "config:deleteretentionconfiguration",
		"config:putconfigurationrecorder", "config:putdeliverychannel", "config:putretentionconfiguration",
		"config:stopconfigurationrecorder",
	},
	"other": {
		"access-analyzer:createarchiverule", "access-analyzer:deleteanalyzer", "access-analyzer:updatearchiverule",
		"ec2:createvpcblockpublicaccessexclusion", "ec2:disableebsencryptionbydefault",
		"ec2:modifyvpcblockpublicaccessexclusion", "ec2:modifyvpcblockpublicaccessoptions",
		"ecr:putregistryscanningconfiguration",
		"elasticmapreduce:putblockpublicaccessconfiguration", "iam:createaccountalias", "iam:deleteaccountalias",
		"s3:putaccountpublicaccessblock",
		"ssm:resetservicesetting", "ssm:updateservicesetting",
	},
}

baseline_kind_labels := {"config": "Config", "other": "そのほか"}

baseline_statements := lib.as_array(object.get(content("deny-baseline-stop"), "Statement", []))

baseline_action_list(s) := lib.as_array(object.get(s, "Action", []))

baseline_action_set(s) := {lower(a) | some a in baseline_action_list(s); is_string(a)}

# 文の種類。両方の Action に跨る文と、どちらも含まない文は、種類を持たない。
baseline_kind(s) := "config" if {
	count(baseline_action_set(s) & baseline_actions.config) > 0
	count(baseline_action_set(s) & baseline_actions.other) == 0
}

baseline_kind(s) := "other" if {
	count(baseline_action_set(s) & baseline_actions.other) > 0
	count(baseline_action_set(s) & baseline_actions.config) == 0
}

baseline_exception_list(s) := lib.as_array(object.get(object.get(object.get(s, "Condition", {}), "ArnNotLike", {}), "aws:PrincipalArn", []))

# 期待する例外は、文書の外の値（policy の name の project、plan の sandbox のアカウントの ID）から組む。
baseline_project := m[0][1] if {
	m := regex.find_all_string_submatch_n(`^([a-z0-9]+)-deny-baseline-stop$`, after(policy_addresses["deny-baseline-stop"]).name, 1)
}

baseline_sandbox_id := id if {
	id := after(accounts.sandbox.address).id
	is_string(id)
	regex.match(`^[0-9]{12}$`, id)
}

baseline_apply_roles := {sprintf("arn:aws:iam::*:role/%s-%s-ci-apply", [baseline_project, env]) |
	some env in {"security", "log-archive", "sandbox", "dev", "stg", "prd"}
} if {
	baseline_project
}

baseline_exception_labels := {
	"config": "メンバーの env の CI の apply の role と sandbox の Config の検証の role",
	"other": "メンバーの env の CI の apply の role",
}

baseline_expected_exceptions("other") := baseline_apply_roles

baseline_expected_exceptions("config") := baseline_apply_roles | {sprintf("arn:aws:iam::%s:role/%s-sandbox-ci-integration-config", [baseline_sandbox_id, baseline_project])}

deny contains msg if {
	n := count(baseline_statements)
	n != 2
	msg := sprintf("[PLAN-ORG-09] deny-baseline-stop の文が %d つです。Config の Action の文と、そのほかの Action の文の2つだけにしてください", [n])
}

deny contains msg if {
	some i, s in baseline_statements
	not object.keys(s) == {"Sid", "Effect", "Action", "Resource", "Condition"}
	msg := sprintf("[PLAN-ORG-09] deny-baseline-stop の Statement[%d] の key が Sid・Effect・Action・Resource・Condition の5つではありません", [i])
}

deny contains msg if {
	some i, s in baseline_statements
	not baseline_denies_all_resources(s)
	msg := sprintf("[PLAN-ORG-09] deny-baseline-stop の Statement[%d] が Effect Deny・Resource \"*\" ではありません", [i])
}

baseline_denies_all_resources(s) if {
	s.Effect == "Deny"
	s.Resource == "*"
}

deny contains msg if {
	some i, s in baseline_statements
	not baseline_distinct_strings([lower(a) | some a in baseline_action_list(s); is_string(a)], baseline_action_list(s))
	msg := sprintf("[PLAN-ORG-09] deny-baseline-stop の Statement[%d] の Action に、文字列でない要素か、同じ Action の重複が在ります", [i])
}

# strings は xs の文字列の要素（比べる形にしたもの）。文字列でない要素が在れば数が合わない。
baseline_distinct_strings(strings, xs) if {
	count(strings) == count(xs)
	count({x | some x in strings}) == count(xs)
}

deny contains msg if {
	some i, s in baseline_statements
	not baseline_kind(s)
	msg := sprintf("[PLAN-ORG-09] deny-baseline-stop の Statement[%d] の Action が、Config の Action とそのほかの Action に跨るか、どちらも含みません", [i])
}

deny contains msg if {
	some i, s in baseline_statements
	kind := baseline_kind(s)
	got := baseline_action_set(s)
	want := baseline_actions[kind]
	got != want
	msg := sprintf(
		"[PLAN-ORG-09] deny-baseline-stop の Statement[%d]（%s の Action）の Action が、account-baseline/ADR-0201 決定1 の一覧と一致しません（余分 %v、不足 %v）",
		[i, baseline_kind_labels[kind], got - want, want - got],
	)
}

# Effect と Resource の形は上の規則が文ごとに見るので、ここは全文の Action から集める。
deny contains msg if {
	content("deny-baseline-stop")
	denied := {a | some s in baseline_statements; some a in baseline_action_set(s)}
	some a in ((baseline_actions.config | baseline_actions.other) - denied)
	msg := sprintf("[PLAN-ORG-09] deny-baseline-stop が %s を拒んでいません", [a])
}

# 同じ Action が両方の文に在ると、例外の狭い方の文が拒み、Config の検証の role の例外が効かない。
deny contains msg if {
	some i, s in baseline_statements
	some j, t in baseline_statements
	i < j
	some a in (baseline_action_set(s) & baseline_action_set(t))
	msg := sprintf("[PLAN-ORG-09] deny-baseline-stop の Action %s が2つ以上の文に在ります", [a])
}

deny contains msg if {
	some i, s in baseline_statements
	not baseline_condition_shape(s)
	msg := sprintf("[PLAN-ORG-09] deny-baseline-stop の Statement[%d] の条件が、ArnNotLike の aws:PrincipalArn だけではありません", [i])
}

baseline_condition_shape(s) if {
	object.keys(s.Condition) == {"ArnNotLike"}
	object.keys(s.Condition.ArnNotLike) == {"aws:PrincipalArn"}
}

deny contains msg if {
	some i, s in baseline_statements
	not baseline_distinct_strings([v | some v in baseline_exception_list(s); is_string(v)], baseline_exception_list(s))
	msg := sprintf("[PLAN-ORG-09] deny-baseline-stop の Statement[%d] の例外に、文字列でない要素か、同じ値の重複が在ります", [i])
}

deny contains msg if {
	some i, s in baseline_statements
	kind := baseline_kind(s)
	want := baseline_expected_exceptions(kind)
	got := {v | some v in baseline_exception_list(s); is_string(v)}
	got != want
	msg := sprintf(
		"[PLAN-ORG-09] deny-baseline-stop の Statement[%d]（%s の Action）の例外が、%s の集合と一致しません（余分 %v、不足 %v）",
		[i, baseline_kind_labels[kind], baseline_exception_labels[kind], got - want, want - got],
	)
}

deny contains msg if {
	content("deny-baseline-stop")
	not baseline_sandbox_id
	msg := "[PLAN-ORG-09] deny-baseline-stop の Config の文の例外に要る sandbox のアカウントの ID が、宣言の accounts と plan から12桁に決まりません"
}

deny contains msg if {
	content("deny-baseline-stop")
	not baseline_project
	msg := "[PLAN-ORG-09] deny-baseline-stop の policy の name から project が決まりません（<project>-deny-baseline-stop の形ではありません）"
}

# account-baseline/ADR-0201 決定4。
deny contains msg if {
	content("deny-enable-region")
	not enable_region_shape
	msg := "[PLAN-ORG-09] deny-enable-region が、条件なしに account:EnableRegion を拒む形ではありません"
}

enable_region_shape if {
	some s in statements("deny-enable-region")
	s.Effect == "Deny"
	"account:enableregion" in lib.lower_all(object.get(s, "Action", []))
	not s.Condition
}

# 証跡の保管庫を守る SCP（audit-evidence/ADR-0105）。Action ごとに、拒む Resource の種類を持つ。
# project の token は例外の role の名前から読み、Resource と alias の pattern を同じ token で組む。
vault_exception_projects contains project if {
	some s in statements("protect-log-vault")
	some v in lib.as_array(object.get(object.get(object.get(s, "Condition", {}), "ArnNotLike", {}), "aws:PrincipalArn", []))
	m := regex.find_all_string_submatch_n(`^arn:aws:iam::\*:role/([a-z0-9]+)-log-archive-ci-apply$`, v, 1)
	project := m[0][1]
}

vault_project := project if {
	count(vault_exception_projects) == 1
	some project in vault_exception_projects
}

deny contains msg if {
	content("protect-log-vault")
	count(vault_exception_projects) != 1
	msg := sprintf("[PLAN-ORG-11] protect-log-vault の例外の role から project が1つに決まりません（%v）", [vault_exception_projects])
}

vault_resources := {
	"bucket": sprintf(`^arn:aws:s3:::%s-log-archive-audit-\*$`, [vault_project]),
	"key": `^arn:aws:kms:\*:\*:key/\*$`,
	"alias": sprintf(`^arn:aws:kms:\*:\*:alias/%s-log-archive-audit\*$`, [vault_project]),
	"log-group": sprintf(`^arn:aws:logs:\*:\*:log-group:%s-log-archive-audit\*$`, [vault_project]),
	"delivery-source": sprintf(`^arn:aws:logs:\*:\*:delivery-source:%s-log-archive-audit\*$`, [vault_project]),
	"delivery-destination": sprintf(`^arn:aws:logs:\*:\*:delivery-destination:%s-log-archive-audit\*$`, [vault_project]),
	"delivery": `^arn:aws:logs:\*:\*:delivery:\*$`,
	"resource-policy": `^\*$`,
	"alarm": sprintf(`^arn:aws:cloudwatch:\*:\*:alarm:%s-log-archive-audit\*$`, [vault_project]),
	# Bucket と同じ pattern。例外の集合が違うので、種類を分ける。
	"inventory": sprintf(`^arn:aws:s3:::%s-log-archive-audit-\*$`, [vault_project]),
	"role": sprintf(`^arn:aws:iam::\*:role/%s-log-archive-audit-\*$`, [vault_project]),
	"replication-role": sprintf(`^arn:aws:iam::\*:role/%s-log-archive-audit-cfg-replication$`, [vault_project]),
	"guardduty-replication-role": sprintf(`^arn:aws:iam::\*:role/%s-log-archive-audit-gd-replication$`, [vault_project]),
}

vault_ci_apply := sprintf("arn:aws:iam::*:role/%s-log-archive-ci-apply", [vault_project])

# 受けの Bucket（Config と GuardDuty）ごとの Batch Replication の role（audit-evidence/ADR-0106 決定8）。
vault_batch_replications := {sprintf("arn:aws:iam::*:role/%s-log-archive-audit-%s-batch-replication", [vault_project, k]) | some k in {"cfg", "gd"}}

# 例外にしてよい主体（audit-evidence/ADR-0105 決定2）。
vault_exceptions(kind) := {vault_ci_apply} | vault_batch_replications if kind == "inventory"

vault_exceptions(kind) := {vault_ci_apply} if kind != "inventory"

vault_bucket_actions := {
	"s3:allowvendedlogdeliveryforresource", "s3:deletebucket", "s3:deletebucketpolicy", "s3:deletebucketwebsite",
	"s3:putaccelerateconfiguration", "s3:putanalyticsconfiguration", "s3:putbucketacl", "s3:putbucketcors",
	"s3:putbucketlogging", "s3:putbucketnotification", "s3:putbucketobjectlockconfiguration",
	"s3:putbucketownershipcontrols", "s3:putbucketpolicy", "s3:putbucketpublicaccessblock", "s3:putbucketversioning",
	"s3:putbucketwebsite", "s3:putencryptionconfiguration", "s3:putintelligenttieringconfiguration",
	"s3:putlifecycleconfiguration", "s3:putmetricsconfiguration", "s3:putreplicationconfiguration",
}

# Service Authorization Reference の resource の種類。DeleteDeliverySource は delivery-destination と載るので、両方で見る。
vault_required contains [a, "bucket"] if some a in vault_bucket_actions

vault_required contains [a, "key"] if {
	some a in {"kms:creategrant", "kms:disablekey", "kms:disablekeyrotation", "kms:putkeypolicy", "kms:schedulekeydeletion"}
}

vault_required contains [a, "alias"] if some a in {"kms:createalias", "kms:deletealias", "kms:updatealias"}

vault_required contains [a, "log-group"] if {
	some a in {
		"logs:associatekmskey", "logs:deletedataprotectionpolicy", "logs:deleteloggroup", "logs:deletelogstream", "logs:deleteretentionpolicy",
		"logs:disassociatekmskey", "logs:putdataprotectionpolicy", "logs:putloggroupdeletionprotection", "logs:putretentionpolicy",
		"logs:putsubscriptionfilter", "logs:puttransformer",
	}
}

vault_required contains [a, k] if {
	some a in {"logs:createdelivery", "logs:deletedeliverysource"}
	some k in {"delivery-source", "delivery-destination"}
}

vault_required contains [a, "delivery-source"] if some a in {"logs:putdeliverysource"}

vault_required contains [a, "delivery-destination"] if {
	some a in {
		"logs:deletedeliverydestination", "logs:deletedeliverydestinationpolicy", "logs:putdeliverydestination",
		"logs:putdeliverydestinationpolicy",
	}
}

vault_required contains [a, "delivery"] if some a in {"logs:createdelivery", "logs:deletedelivery", "logs:updatedeliveryconfiguration"}

vault_required contains [a, "resource-policy"] if some a in {"logs:deleteresourcepolicy", "logs:putresourcepolicy"}

vault_required contains ["s3:putinventoryconfiguration", "inventory"]

vault_required contains [a, "role"] if {
	some a in {
		"iam:attachrolepolicy", "iam:deleterole", "iam:deleterolepermissionsboundary", "iam:deleterolepolicy",
		"iam:detachrolepolicy", "iam:putrolepermissionsboundary", "iam:putrolepolicy", "iam:updateassumerolepolicy",
		"iam:updaterole", "iam:updateroledescription",
	}
}

vault_required contains ["iam:passrole", "replication-role"]

vault_required contains ["iam:passrole", "guardduty-replication-role"]

vault_required contains [a, "alarm"] if {
	some a in {
		"cloudwatch:deletealarms", "cloudwatch:disablealarmactions", "cloudwatch:putalarmmuterule", "cloudwatch:putlogalarm",
		"cloudwatch:putmetricalarm", "cloudwatch:setalarmstate",
	}
}

# 種類ごとに許す条件の根拠は audit-evidence/ADR-0105 決定4-6。
vault_operators(kind) := {"ArnNotLike", "Null"} if kind == "bucket"

vault_operators(kind) := {"ArnNotLike", "ForAnyValue:StringLike"} if kind == "key"

vault_operators(kind) := {"ArnNotLike", "StringEquals"} if kind == "resource-policy"

vault_operators(kind) := {"ArnNotLike"} if not kind in {"bucket", "key", "resource-policy"}

vault_required_operator := {"key": "ForAnyValue:StringLike", "resource-policy": "StringEquals"}

vault_denied contains [a, kind] if {
	some s in statements("protect-log-vault")
	s.Effect == "Deny"
	some kind, pattern in vault_resources
	some r in lib.as_array(object.get(s, "Resource", []))
	regex.match(pattern, r)
	operators := object.keys(object.get(s, "Condition", {}))
	count(operators - vault_operators(kind)) == 0
	"ArnNotLike" in operators
	every v in lib.as_array(s.Condition.ArnNotLike["aws:PrincipalArn"]) {
		v in vault_exceptions(kind)
	}
	every op in {o | some k, o in vault_required_operator; k == kind} {
		op in operators
	}
	some a in lib.lower_all(object.get(s, "Action", []))
}

deny contains msg if {
	content("protect-log-vault")
	some pair in (vault_required - vault_denied)
	msg := sprintf("[PLAN-ORG-11] protect-log-vault が %s を %s について拒んでいません", pair)
}

log_archive_account_id := after(accounts["log-archive"].address).id

deny contains msg if {
	some s in statements("protect-log-vault")
	some op, keys in object.get(s, "Condition", {})
	not vault_condition_shape(op, keys)
	msg := sprintf("[PLAN-ORG-11] protect-log-vault の条件 %s が、log-archive の CI の apply の role か Batch Replication の role を外す形、保管庫の alias に限る形、log-archive のアカウントに限る形、sts:AssumeRoot の root のセッションを外す形のどれでもありません", [op])
}

vault_condition_shape("ArnNotLike", keys) if {
	object.keys(keys) == {"aws:PrincipalArn"}
	count(lib.as_array(keys["aws:PrincipalArn"])) > 0
	every v in lib.as_array(keys["aws:PrincipalArn"]) {
		vault_exception_shape(v)
	}
}

vault_condition_shape("ForAnyValue:StringLike", keys) if {
	object.keys(keys) == {"kms:ResourceAliases"}
	count(lib.as_array(keys["kms:ResourceAliases"])) > 0
	every v in lib.as_array(keys["kms:ResourceAliases"]) {
		v == sprintf("alias/%s-log-archive-audit*", [vault_project])
	}
}

vault_condition_shape("Null", keys) if keys == {"aws:AssumedRoot": "true"}

vault_condition_shape("StringEquals", keys) if {
	object.keys(keys) == {"aws:PrincipalAccount"}
	is_string(log_archive_account_id)
	lib.as_array(keys["aws:PrincipalAccount"]) == [log_archive_account_id]
}

vault_exception_shape(v) if regex.match(`^arn:aws:iam::\*:role/[a-z0-9]+-log-archive-ci-apply$`, v)

vault_exception_shape(v) if v in vault_batch_replications

# 組織の検知を止める操作と隠す操作を拒む SCP（security-tooling/ADR-0201）。例外は security のアカウントの CI の apply の role で、
# アカウントの ID は plan の security のアカウントから、project は例外の role の名前から読む。
security_account_id := after(accounts.security.address).id

security_account_id_known if is_string(security_account_id)

deny contains msg if {
	content("deny-detection-stop")
	not security_account_id_known
	msg := "[PLAN-ORG-12] deny-detection-stop の例外に使う security のアカウントの ID が plan で決まりません"
}

detection_exception_projects contains project if {
	some s in statements("deny-detection-stop")
	some v in lib.as_array(object.get(object.get(object.get(s, "Condition", {}), "ArnNotLike", {}), "aws:PrincipalArn", []))
	m := regex.find_all_string_submatch_n(`^arn:aws:iam::[0-9]{12}:role/([a-z0-9]+)-security-ci-apply$`, v, 1)
	project := m[0][1]
}

detection_project := project if {
	count(detection_exception_projects) == 1
	some project in detection_exception_projects
}

deny contains msg if {
	content("deny-detection-stop")
	count(detection_exception_projects) != 1
	msg := sprintf("[PLAN-ORG-12] deny-detection-stop の例外の role から project が1つに決まりません（%v）", [detection_exception_projects])
}

# 文書の中の project は、検査の対象そのものである。plan の policy の名前（<project>-deny-detection-stop）から読んだ project と
# 一致することを求め、文書の中の project をそろえて書き換えた形を通さない。
detection_named_project := trim_suffix(name, "-deny-detection-stop") if {
	name := after(policy_addresses["deny-detection-stop"]).name
	is_string(name)
	endswith(name, "-deny-detection-stop")
}

deny contains msg if {
	content("deny-detection-stop")
	not detection_named_project
	msg := "[PLAN-ORG-12] deny-detection-stop の名前が plan で決まらないか、<project>-deny-detection-stop の形ではありません"
}

deny contains msg if {
	content("deny-detection-stop")
	detection_project != detection_named_project
	msg := sprintf("[PLAN-ORG-12] deny-detection-stop の例外の role の project %s が、policy の名前の project %s と違います", [detection_project, detection_named_project])
}

detection_ci_apply := sprintf("arn:aws:iam::%s:role/%s-security-ci-apply", [security_account_id, detection_project]) if is_string(security_account_id)

detection_prefix := sprintf("%s-security-sec-cloudtrail-logs", [detection_project])

detection_resources := {
	"any": `^\*$`,
	"trail": sprintf(`^arn:aws:cloudtrail:\*:\*:trail/%s-organization$`, [detection_project]),
	"log-group": sprintf(`^arn:aws:logs:\*:\*:log-group:%s\*$`, [detection_prefix]),
	"alarm": sprintf(`^arn:aws:cloudwatch:\*:\*:alarm:%s\*$`, [detection_prefix]),
	"key": `^arn:aws:kms:\*:\*:key/\*$`,
	"alias": sprintf(`^arn:aws:kms:\*:\*:alias/%s\*$`, [detection_prefix]),
	"role": sprintf(`^arn:aws:iam::\*:role/%s\*$`, [detection_prefix]),
	"config-role": sprintf(`^arn:aws:iam::\*:role/%s-security-sec-config-org$`, [detection_project]),
	"notification-rule": sprintf(`^arn:aws:events:\*:\*:rule/%s-security-sec-guardduty$`, [detection_project]),
	"notification-rule-prefix": sprintf(`^arn:aws:events:\*:\*:rule/%s-security-sec-guardduty-\*$`, [detection_project]),
	"notification-alarm": sprintf(`^arn:aws:cloudwatch:\*:\*:alarm:%s-security-sec-guardduty-\*$`, [detection_project]),
	"notification-queue": sprintf(`^arn:aws:sqs:\*:\*:%s-security-sec-guardduty-\*$`, [detection_project]),
	"notification-key": `^arn:aws:kms:\*:\*:key/\*$`,
	"notification-alias": sprintf(`^arn:aws:kms:\*:\*:alias/%s-security-sec-guardduty-\*$`, [detection_project]),
}

# 鍵の文は2つで、Resource はどちらも key/* である。どの鍵の文かは、kms:ResourceAliases の値で分かれる。
detection_key_aliases := {
	"key": sprintf("alias/%s*", [detection_prefix]),
	"notification-key": sprintf("alias/%s-security-sec-guardduty-*", [detection_project]),
}

# Resource "*" の文が拒んでよいサービス。ほかのサービスの Action を拒むと、sandbox の掃除を妨げる。
detection_wildcard_services := {"guardduty", "inspector2", "macie2", "securityhub", "config"}

detection_required contains [a, "any"] if {
	some a in {
		"guardduty:createdetector", "guardduty:createfilter", "guardduty:createipset", "guardduty:createtrustedentityset",
		"guardduty:deletedetector", "guardduty:deletemembers", "guardduty:disassociatefromadministratoraccount",
		"guardduty:disassociatefrommasteraccount", "guardduty:disassociatemembers", "guardduty:stopmonitoringmembers",
		"guardduty:updatedetector", "guardduty:updatefilter", "guardduty:updateipset", "guardduty:updatemalwarescansettings",
		"guardduty:updatememberdetectors", "guardduty:updateorganizationconfiguration", "guardduty:updatetrustedentityset",
		"inspector2:createfilter", "inspector2:disable", "inspector2:disassociatemember", "inspector2:enable",
		"inspector2:updateconfiguration", "inspector2:updateec2deepinspectionconfiguration", "inspector2:updatefilter",
		"inspector2:updateorgec2deepinspectionconfiguration", "inspector2:updateorganizationconfiguration",
		"macie2:batchupdateautomateddiscoveryaccounts", "macie2:createallowlist", "macie2:createfindingsfilter",
		"macie2:deletemember", "macie2:disablemacie", "macie2:disassociatefromadministratoraccount",
		"macie2:disassociatefrommasteraccount", "macie2:disassociatemember", "macie2:enablemacie",
		"macie2:putclassificationexportconfiguration", "macie2:putfindingspublicationconfiguration",
		"macie2:updateallowlist", "macie2:updateautomateddiscoveryconfiguration", "macie2:updateclassificationscope",
		"macie2:updatefindingsfilter", "macie2:updatemaciesession", "macie2:updatemembersession",
		"macie2:updateorganizationconfiguration", "macie2:updateresourceprofile", "macie2:updateresourceprofiledetections",
		"macie2:updatesensitivityinspectiontemplate",
		"securityhub:batchdisablestandards", "securityhub:batchupdateautomationrules",
		"securityhub:batchupdatestandardscontrolassociations", "securityhub:createautomationrule",
		"securityhub:createfindingaggregator", "securityhub:deleteconfigurationpolicy", "securityhub:deletefindingaggregator",
		"securityhub:deletemembers", "securityhub:disableimportfindingsforproduct", "securityhub:disablesecurityhub",
		"securityhub:disassociatefromadministratoraccount", "securityhub:disassociatefrommasteraccount",
		"securityhub:disassociatemembers", "securityhub:enablesecurityhub", "securityhub:startconfigurationpolicydisassociation",
		"securityhub:updateconfigurationpolicy", "securityhub:updatefindingaggregator",
		"securityhub:updateorganizationconfiguration", "securityhub:updatesecuritycontrol",
		"securityhub:updatesecurityhubconfiguration", "securityhub:updatestandardscontrol",
		"config:deleteconfigurationaggregator", "config:putconfigurationaggregator",
	}
}

detection_required contains [a, "trail"] if some a in {"cloudtrail:puteventselectors", "cloudtrail:putinsightselectors", "cloudtrail:updatetrail"}

detection_required contains [a, "log-group"] if {
	some a in {
		"logs:associatekmskey", "logs:deletedataprotectionpolicy", "logs:deleteloggroup", "logs:deletelogstream",
		"logs:deletemetricfilter", "logs:deleteretentionpolicy", "logs:disassociatekmskey", "logs:putdataprotectionpolicy",
		"logs:putloggroupdeletionprotection", "logs:putmetricfilter", "logs:putretentionpolicy", "logs:puttransformer",
	}
}

detection_required contains [a, "alarm"] if {
	some a in {"cloudwatch:deletealarms", "cloudwatch:disablealarmactions", "cloudwatch:putalarmmuterule", "cloudwatch:putmetricalarm"}
}

detection_required contains [a, kind] if {
	some kind, _ in detection_key_aliases
	some a in {"kms:disablekey", "kms:putkeypolicy", "kms:schedulekeydeletion"}
}

detection_required contains [a, kind] if {
	some kind in {"alias", "notification-alias"}
	some a in {"kms:deletealias", "kms:updatealias"}
}

detection_required contains [a, kind] if {
	some kind in {"role", "config-role"}
	some a in {
		"iam:attachrolepolicy", "iam:deleterole", "iam:deleterolepermissionsboundary", "iam:deleterolepolicy",
		"iam:detachrolepolicy", "iam:putrolepermissionsboundary", "iam:putrolepolicy", "iam:updateassumerolepolicy",
	}
}

detection_required contains [a, kind] if {
	some kind in {"notification-rule", "notification-rule-prefix"}
	some a in {"events:deleterule", "events:disablerule", "events:putrule", "events:puttargets", "events:removetargets"}
}

detection_required contains [a, "notification-alarm"] if {
	some a in {"cloudwatch:deletealarms", "cloudwatch:disablealarmactions", "cloudwatch:putalarmmuterule", "cloudwatch:putmetricalarm"}
}

detection_required contains [a, "notification-queue"] if {
	some a in {
		"sqs:addpermission", "sqs:deletemessage", "sqs:deletequeue", "sqs:purgequeue", "sqs:removepermission",
		"sqs:setqueueattributes", "sqs:startmessagemovetask",
	}
}

detection_unconditional := {["cloudtrail:deletetrail", "trail"], ["cloudtrail:stoplogging", "trail"]}

detection_operators(kind) := {"ArnNotLike", "ForAnyValue:StringLike"} if detection_key_aliases[kind]

detection_operators(kind) := {"ArnNotLike", "Null"} if kind == "notification-queue"

detection_operators(kind) := {"ArnNotLike"} if {
	not detection_key_aliases[kind]
	kind != "notification-queue"
}

detection_kind_condition(_, kind) if not detection_key_aliases[kind]

detection_kind_condition(s, kind) if {
	values := lib.as_array(s.Condition["ForAnyValue:StringLike"]["kms:ResourceAliases"])
	count(values) > 0
	every v in values {
		v == detection_key_aliases[kind]
	}
}

detection_statement_resource(s, kind) if {
	some r in lib.as_array(object.get(s, "Resource", []))
	regex.match(detection_resources[kind], r)
}

detection_denied contains [a, kind] if {
	some s in statements("deny-detection-stop")
	s.Effect == "Deny"
	some kind, _ in detection_resources
	detection_statement_resource(s, kind)
	detection_kind_condition(s, kind)
	operators := object.keys(object.get(s, "Condition", {}))
	count(operators - detection_operators(kind)) == 0
	every op in detection_operators(kind) {
		op in operators
	}
	every v in lib.as_array(s.Condition.ArnNotLike["aws:PrincipalArn"]) {
		v == detection_ci_apply
	}
	some a in lib.lower_all(object.get(s, "Action", []))
}

detection_stopped contains [a, kind] if {
	some s in statements("deny-detection-stop")
	s.Effect == "Deny"
	not s.Condition
	some kind, _ in detection_resources
	detection_statement_resource(s, kind)
	some a in lib.lower_all(object.get(s, "Action", []))
}

deny contains msg if {
	content("deny-detection-stop")
	some pair in (detection_required - detection_denied)
	msg := sprintf("[PLAN-ORG-12] deny-detection-stop が %s を %s について拒んでいません", pair)
}

deny contains msg if {
	content("deny-detection-stop")
	some pair in (detection_unconditional - detection_stopped)
	msg := sprintf("[PLAN-ORG-12] deny-detection-stop が %s を %s について条件なしに拒んでいません", pair)
}

# 決定の Resource に並べて広い Resource を足した文は、必要な組をすべて拒んだまま、決定の外も拒む。
deny contains msg if {
	some s in statements("deny-detection-stop")
	some r in lib.as_array(object.get(s, "Resource", []))
	not detection_resource_known(r)
	msg := sprintf("[PLAN-ORG-12] deny-detection-stop の Resource %v が、決定の Resource のどれでもありません", [r])
}

# 文の Resource は、同じサービスの Action ごとに、決定がその Action に組にした Resource でなければならない。ほかの文の Resource
# （鍵の ARN など）を並べると、必要な組を残したまま、条件の無い広い Resource でその Action を拒める。サービスの違う組は、
# 要求が当たらないので見ない（通知の文は2つのサービスの Action と Resource を1つの文に持つ）。
deny contains msg if {
	some s in statements("deny-detection-stop")
	some r in lib.as_array(object.get(s, "Resource", []))
	is_string(r)
	some a in lib.lower_all(object.get(s, "Action", []))
	split(r, ":")[2] == split(a, ":")[0]
	not detection_pair_decided(a, r)
	msg := sprintf("[PLAN-ORG-12] deny-detection-stop が %s を、決定がその Action に組にしていない Resource %v について拒みます", [a, r])
}

# 文の Action は、その文の Resource のどれかと、決定の組になっていなければならない。Action に "*" やほかのサービスの
# Action を足すと、必要な組を残したまま、決定の Resource について決定の外の操作を拒める。
deny contains msg if {
	some s in statements("deny-detection-stop")
	some a in lib.lower_all(object.get(s, "Action", []))
	not detection_action_decided(s, a)
	msg := sprintf("[PLAN-ORG-12] deny-detection-stop が、その文の Resource について決定に無い Action %s を拒みます", [a])
}

detection_action_decided(s, a) if {
	some r in lib.as_array(object.get(s, "Resource", []))
	is_string(r)
	detection_pair_decided(a, r)
}

# 決定の組を拒む文は、どれも、その種類の条件の演算子をちょうど持たなければならない。正しい文を残したまま、同じ組を
# 条件なしに（または alias の条件を欠いて）拒む文を足すと、例外の主体も、trail と無関係な鍵も拒める。
deny contains msg if {
	some s in statements("deny-detection-stop")
	some pair in detection_required
	pair[0] in lib.lower_all(object.get(s, "Action", []))
	detection_statement_resource(s, pair[1])
	object.keys(object.get(s, "Condition", {})) != detection_operators(pair[1])
	msg := sprintf("[PLAN-ORG-12] deny-detection-stop の文が %s を %s について、決定の条件の演算子（%v）と違う条件で拒みます", [pair[0], pair[1], detection_operators(pair[1])])
}

deny contains msg if {
	some s in statements("deny-detection-stop")
	some pair in detection_unconditional
	pair[0] in lib.lower_all(object.get(s, "Action", []))
	detection_statement_resource(s, pair[1])
	"Condition" in object.keys(s)
	msg := sprintf("[PLAN-ORG-12] deny-detection-stop の文が %s を %s について、条件つきで拒みます", pair)
}

detection_pair_decided(a, r) if {
	some pair in (detection_required | detection_unconditional)
	pair[0] == a
	regex.match(detection_resources[pair[1]], r)
}

# NotResource は、名指した resource の外をすべて拒むので、Resource の検査を通らずに決定の外を拒める。
deny contains msg if {
	some s in statements("deny-detection-stop")
	"NotResource" in object.keys(s)
	msg := "[PLAN-ORG-12] deny-detection-stop の文が NotResource を使っています"
}

detection_resource_known(r) if {
	is_string(r)
	some _, pattern in detection_resources
	regex.match(pattern, r)
}

deny contains msg if {
	some s in statements("deny-detection-stop")
	"*" in lib.as_array(object.get(s, "Resource", []))
	some a in lib.lower_all(object.get(s, "Action", []))
	not split(a, ":")[0] in detection_wildcard_services
	msg := sprintf("[PLAN-ORG-12] deny-detection-stop の Resource \"*\" の文が、検知のサービスの外の Action %s を拒みます", [a])
}

deny contains msg if {
	some s in statements("deny-detection-stop")
	some op, keys in object.get(s, "Condition", {})
	not detection_condition_shape(op, keys)
	msg := sprintf("[PLAN-ORG-12] deny-detection-stop の条件 %s が、security のアカウントの CI の apply の role だけを外す形でも、組織の trail の鍵か通知の鍵の alias に限る形でも、sts:AssumeRoot の root のセッションを外す形でもありません", [op])
}

detection_condition_shape("ArnNotLike", keys) if {
	object.keys(keys) == {"aws:PrincipalArn"}
	count(lib.as_array(keys["aws:PrincipalArn"])) > 0
	every v in lib.as_array(keys["aws:PrincipalArn"]) {
		v == detection_ci_apply
	}
}

detection_condition_shape("Null", keys) if keys == {"aws:AssumedRoot": "true"}

detection_condition_shape("ForAnyValue:StringLike", keys) if {
	object.keys(keys) == {"kms:ResourceAliases"}
	count(lib.as_array(keys["kms:ResourceAliases"])) > 0
	every v in lib.as_array(keys["kms:ResourceAliases"]) {
		some _, alias in detection_key_aliases
		v == alias
	}
}

deny contains msg if {
	some s in statements("deny-detection-stop")
	"ForAnyValue:StringLike" in object.keys(object.get(s, "Condition", {}))
	every kind, _ in detection_key_aliases {
		not detection_kind_condition(s, kind)
	}
	msg := "[PLAN-ORG-12] deny-detection-stop の鍵の文の kms:ResourceAliases が、組織の trail の鍵か通知の鍵のどちらか1つを名指していません"
}

deny contains msg if {
	some env, a in accounts
	not ou_addresses[a.ou]
	msg := sprintf("[PLAN-ORG-10] アカウント %s の OU %v が宣言の organizational_units にありません", [env, a.ou])
}

deny contains msg if {
	some env, a in accounts
	after(a.address)
	ou_id := after(ou_addresses[a.ou]).id
	object.get(after(a.address), "parent_id", null) != ou_id
	msg := sprintf("[PLAN-ORG-10] アカウント %s が宣言した OU %s に置かれていないか、置き先が plan で決まりません", [env, a.ou])
}

# Inspector の有効化の policy（organization-baseline/ADR-0101 決定13。scan type とリージョンは security-tooling/ADR-0401 決定2）。
inspector_key := "inspector-scans"

inspector_changes := [c | some c in policy_changes; object.get(c.rc.change.after, "type", null) == "INSPECTOR_POLICY"]

# 付けずに作った2個目の Inspector の policy は PLAN-ORG-01 に現れないので、種類で数える。入力のファイルを跨いだ同じ address も数える。
deny contains msg if {
	some c in inspector_changes
	c.rc.address != object.get(policy_addresses, inspector_key, "")
	msg := sprintf("[PLAN-ORG-13] Inspector の policy %s が、宣言の %s ではありません", [c.rc.address, inspector_key])
}

deny contains msg if {
	policy_addresses[inspector_key]
	count([c | some c in inspector_changes; c.rc.address == policy_addresses[inspector_key]]) != 1
	msg := sprintf("[PLAN-ORG-13] 宣言の %s が、種類 INSPECTOR_POLICY の policy として入力にちょうど1つありません", [inspector_key])
}

enabled_policy_types := object.get(organization, "enabled_policy_types", null)

deny contains msg if {
	organization
	not strings(enabled_policy_types)
	msg := "[PLAN-ORG-13] 組織の enabled_policy_types が plan で決まらないか、ありません"
}

deny contains msg if {
	strings(enabled_policy_types)
	some c in policy_changes
	t := object.get(c.rc.change.after, "type", null)
	is_string(t)
	not t in enabled_policy_types
	msg := sprintf("[PLAN-ORG-13] policy %s の種類 %s が、組織の enabled_policy_types %v に無い", [c.rc.address, t, enabled_policy_types])
}

region_keys := {"enable_in_regions", "disable_in_regions"}

code_key := "lambda_code_scanning"

code_parent := "lambda_standard_scanning"

inspector_doc := content(inspector_key)

enablement := inspector_doc.inspector.enablement

deny contains msg if {
	inspector_doc
	object.keys(inspector_doc) != {"inspector"}
	msg := sprintf("[PLAN-ORG-13] %s の文書の最上位が inspector だけではありません（%v）", [inspector_key, object.keys(inspector_doc)])
}

deny contains msg if {
	inspector_doc
	object.keys(object.get(inspector_doc, "inspector", {})) != {"enablement"}
	msg := sprintf("[PLAN-ORG-13] %s の文書の inspector が enablement だけを持ちません", [inspector_key])
}

deny contains msg if {
	inspector_decl_valid
	is_object(enablement)
	object.keys(enablement) != {k | some k in inspector_decl.scan_types}
	msg := sprintf("[PLAN-ORG-13] %s の scan type %v が宣言 %v と違います", [inspector_key, object.keys(enablement), inspector_decl.scan_types])
}

deny contains msg if {
	inspector_doc
	not is_object(object.get(object.get(inspector_doc, "inspector", {}), "enablement", null))
	msg := sprintf("[PLAN-ORG-13] %s の文書の enablement が object ではありません", [inspector_key])
}

scan_entries[name] := v if {
	some name, v in enablement
}

scan_entries[sprintf("%s.%s", [code_parent, code_key])] := v if {
	v := enablement[code_parent][code_key]
}

wanted_keys(name) := region_keys | {code_key} if name == code_parent

wanted_keys(name) := region_keys if name != code_parent

deny contains msg if {
	some name, v in scan_entries
	not is_object(v)
	msg := sprintf("[PLAN-ORG-13] %s の %s が object ではありません", [inspector_key, name])
}

deny contains msg if {
	some name, v in scan_entries
	is_object(v)
	object.keys(v) != wanted_keys(name)
	msg := sprintf("[PLAN-ORG-13] %s の %s の key %v が %v と違います", [inspector_key, name, object.keys(v), wanted_keys(name)])
}

deny contains msg if {
	is_object(enablement)
	not enablement[code_parent][code_key]
	inspector_decl_valid
	code_parent in inspector_decl.scan_types
	msg := sprintf("[PLAN-ORG-13] %s に %s.%s がありません", [inspector_key, code_parent, code_key])
}

assigned(v, k) := v[k]["@@assign"] if {
	object.keys(v[k]) == {"@@assign"}
	strings(v[k]["@@assign"])
}

deny contains msg if {
	some name, v in scan_entries
	is_object(v)
	some k in region_keys
	not assigned(v, k)
	msg := sprintf("[PLAN-ORG-13] %s の %s の %s が、@@assign だけの文字列の並びではありません", [inspector_key, name, k])
}

deny contains msg if {
	some name, v in scan_entries
	some k in region_keys
	xs := assigned(v, k)
	count(xs) != count({x | some x in xs})
	msg := sprintf("[PLAN-ORG-13] %s の %s の %s に重複があります", [inspector_key, name, k])
}

deny contains msg if {
	some name, v in scan_entries
	xs := assigned(v, "disable_in_regions")
	count(xs) > 0
	msg := sprintf("[PLAN-ORG-13] %s の %s の disable_in_regions が空ではありません（%v）", [inspector_key, name, xs])
}

region_set := {r | some r in default_region_list}

code_unavailable := {r | some r in inspector_decl.lambda_code_unavailable_regions}

# Inspector の scan を有効にするリージョンは、委任管理者を指定する使うリージョン（security-tooling/ADR-0401 決定2、
# repository-wide/ADR-0209 決定1・8）。写しは SCP の条件と同じ宣言 unused_regions.used_regions を読む。
wanted_regions(name) := declared_used_regions - code_unavailable if name == sprintf("%s.%s", [code_parent, code_key])

wanted_regions(name) := declared_used_regions if name != sprintf("%s.%s", [code_parent, code_key])

deny contains msg if {
	count(declared_used_regions) > 0
	inspector_decl_valid
	some name, v in scan_entries
	xs := assigned(v, "enable_in_regions")
	got := {x | some x in xs}
	got != wanted_regions(name)
	msg := sprintf("[PLAN-ORG-13] %s の %s の enable_in_regions が %v と違います（余分 %v、不足 %v）", [inspector_key, name, wanted_regions(name), got - wanted_regions(name), wanted_regions(name) - got])
}

deny contains msg if {
	strings_nonempty(default_region_list)
	inspector_decl_valid
	extra := code_unavailable - region_set
	count(extra) > 0
	msg := sprintf("[PLAN-ORG-13] 宣言の lambda_code_unavailable_regions に default_regions.aws の外のリージョン %v があります", [extra])
}

# GuardDuty の有効化の policy（organization-baseline/ADR-0101 決定14。保護プランとリージョンは security-tooling/ADR-0402
# 決定2・3）。リージョンのブロックは default を継がないので、どのブロックも宣言の保護プランをすべて持つ。
guardduty_key := "guardduty-enablement"

guardduty_changes := [c | some c in policy_changes; object.get(c.rc.change.after, "type", null) == "GUARDDUTY_POLICY"]

# 付けずに作った2個目は PLAN-ORG-01 に現れないので、種類で数える（PLAN-ORG-13 と同じ理由）。
deny contains msg if {
	some c in guardduty_changes
	c.rc.address != object.get(policy_addresses, guardduty_key, "")
	msg := sprintf("[PLAN-ORG-14] GuardDuty の policy %s が、宣言の %s ではありません", [c.rc.address, guardduty_key])
}

deny contains msg if {
	policy_addresses[guardduty_key]
	count([c | some c in guardduty_changes; c.rc.address == policy_addresses[guardduty_key]]) != 1
	msg := sprintf("[PLAN-ORG-14] 宣言の %s が、種類 GUARDDUTY_POLICY の policy として入力にちょうど1つありません", [guardduty_key])
}

guardduty_doc := content(guardduty_key)

guardduty_enablement := guardduty_doc.guardduty.enablement

enabled_status := {"status": {"@@assign": "enabled"}}

guardduty_block := object.union(
	{f: enabled_status | some f in guardduty_decl.features},
	{"runtime_monitoring": object.union(enabled_status, {"additional_configuration": {a: enabled_status | some a in guardduty_decl.runtime_agents}})},
)

deny contains msg if {
	guardduty_doc
	object.keys(guardduty_doc) != {"guardduty"}
	msg := sprintf("[PLAN-ORG-14] %s の文書の最上位が guardduty だけではありません（%v）", [guardduty_key, object.keys(guardduty_doc)])
}

deny contains msg if {
	guardduty_doc
	object.keys(object.get(guardduty_doc, "guardduty", {})) != {"enablement"}
	msg := sprintf("[PLAN-ORG-14] %s の文書の guardduty が enablement だけを持ちません", [guardduty_key])
}

deny contains msg if {
	guardduty_doc
	not is_object(object.get(object.get(guardduty_doc, "guardduty", {}), "enablement", null))
	msg := sprintf("[PLAN-ORG-14] %s の文書の enablement が object ではありません", [guardduty_key])
}

# ブロックは使うリージョンだけ（repository-wide/ADR-0209 決定1・8）。default は集合の外と将来のリージョンに当たるので置かない。
deny contains msg if {
	count(declared_used_regions) > 0
	is_object(guardduty_enablement)
	got := object.keys(guardduty_enablement)
	got != declared_used_regions
	msg := sprintf("[PLAN-ORG-14] %s のブロック %v が使うリージョン %v と違います（余分 %v、不足 %v）", [guardduty_key, got, declared_used_regions, got - declared_used_regions, declared_used_regions - got])
}

# 値は @@assign の enabled だけ。disabled と子の policy の演算子の制限は置かない（security-tooling/ADR-0402 決定4）。
deny contains msg if {
	guardduty_decl_valid
	is_object(guardduty_enablement)
	some region, block in guardduty_enablement
	block != guardduty_block
	msg := sprintf("[PLAN-ORG-14] %s の %s のブロックが、宣言の保護プランと agent の管理をすべて @@assign の enabled で持つ形と違います", [guardduty_key, region])
}

# 使うリージョンの外への要求の拒否（repository-wide/ADR-0209、organization-baseline/ADR-0101）。宣言 unused_regions の
# not_actions は AWS の例の SCP の NotAction、used_regions は使うリージョン。
unused_regions := object.get(ob, "unused_regions", {})

declared_used_regions := {r | some r in lib.as_array(object.get(unused_regions, "used_regions", []))}

declared_not_actions := {a | some a in lib.as_array(object.get(unused_regions, "not_actions", []))}

unused_exception_pattern := `^arn:aws:iam::([0-9]{12}):role/([a-z0-9]+)-(security|log-archive|sandbox|dev|stg|prd)-ci-(plan|apply)$`

deny contains msg if {
	not is_object(unused_regions)
	msg := "[PLAN-ORG-15] 宣言 unused_regions がオブジェクトではありません"
}

deny contains msg if {
	count(declared_used_regions) == 0
	msg := "[PLAN-ORG-15] 宣言 unused_regions.used_regions が空です"
}

deny contains msg if {
	count(declared_not_actions) == 0
	msg := "[PLAN-ORG-15] 宣言 unused_regions.not_actions が空です"
}

deny contains msg if {
	count(declared_used_regions) > 0
	not "us-east-1" in declared_used_regions
	msg := "[PLAN-ORG-15] 宣言 unused_regions.used_regions に us-east-1 がありません"
}

# 写しは集合へ畳む前に形を見る。単値・重複・既定で有効な集合の外の値を、畳んだ集合の比較で見逃さない。
used_region_values := object.get(unused_regions, "used_regions", null)

deny contains msg if {
	count(declared_used_regions) > 0
	not well_formed_used_regions
	msg := "[PLAN-ORG-15] 宣言 unused_regions.used_regions が、重複の無い文字列の並びで、default_regions.aws の内に在る形ではありません"
}

well_formed_used_regions if {
	is_array(used_region_values)
	every r in used_region_values {
		is_string(r)
		r in default_region_list
	}
	count({r | some r in used_region_values}) == count(used_region_values)
}

# 使うリージョンの外への要求の拒否の文は、deny-enable-region の NotAction の文（organization-baseline/ADR-0101 決定12）。
# DenyEnableRegion の文の形は PLAN-ORG-09 が見る。
unused_regions_statements := [s | some s in statements("deny-enable-region"); "NotAction" in object.keys(s)]

deny contains msg if {
	content("deny-enable-region")
	count(unused_regions_statements) != 1
	msg := "[PLAN-ORG-15] deny-enable-region の、使うリージョンの外への要求の拒否の文（NotAction の文）が1つではありません"
}

deny contains msg if {
	content("deny-enable-region")
	count(statements("deny-enable-region")) != 2
	msg := "[PLAN-ORG-15] deny-enable-region の文が、opt-in のリージョンの有効化の拒否と、使うリージョンの外への要求の拒否の2つではありません"
}

deny contains msg if {
	some s in unused_regions_statements
	not unused_regions_frame(s)
	msg := "[PLAN-ORG-15] deny-enable-region の使うリージョンの外への要求の拒否の文が、Sid・Effect・NotAction・Resource・Condition だけを持つ、Resource \"*\" の Deny ではありません"
}

unused_regions_frame(s) if {
	object.keys(s) - {"Sid", "Effect", "NotAction", "Resource", "Condition"} == set()
	s.Effect == "Deny"
	star_resource(s)
	object.get(s, "Action", null) == null
	object.get(s, "NotResource", null) == null
}

deny contains msg if {
	some s in unused_regions_statements
	listed := lib.as_array(object.get(s, "NotAction", []))
	got := {a | some a in listed}
	not unused_not_actions_match(listed, got)
	msg := sprintf("[PLAN-ORG-15] deny-enable-region の使うリージョンの外への要求の拒否の NotAction が宣言の一覧と違います（余分 %v、不足 %v）", [got - declared_not_actions, declared_not_actions - got])
}

# 集合の比較は重複を消すので、件数も宣言と同じことを求める。
unused_not_actions_match(listed, got) if {
	got == declared_not_actions
	count(listed) == count(got)
	count(lib.as_array(object.get(unused_regions, "not_actions", []))) == count(declared_not_actions)
}

deny contains msg if {
	some s in unused_regions_statements
	got := object.keys(object.get(s, "Condition", {}))
	got != {"StringNotEquals", "ArnNotLike", "Null"}
	msg := sprintf("[PLAN-ORG-15] deny-enable-region の使うリージョンの外への要求の拒否の条件の演算子 %v が、StringNotEquals・ArnNotLike・Null ではありません", [got])
}

deny contains msg if {
	some s in unused_regions_statements
	not unused_regions_requested(s)
	msg := sprintf("[PLAN-ORG-15] deny-enable-region の使うリージョンの外への要求の拒否の条件が、aws:RequestedRegion が宣言の使うリージョン %v の外のときだけを拒む形ではありません", [declared_used_regions])
}

unused_regions_requested(s) if {
	c := s.Condition.StringNotEquals
	object.keys(c) == {"aws:RequestedRegion"}
	{r | some r in lib.as_array(c["aws:RequestedRegion"])} == declared_used_regions
}

deny contains msg if {
	some s in unused_regions_statements
	not s.Condition.Null == {"aws:AssumedRoot": "true"}
	msg := "[PLAN-ORG-15] deny-enable-region の使うリージョンの外への要求の拒否が、条件 Null aws:AssumedRoot = true で sts:AssumeRoot の特権のセッションを外していません（organization-baseline/ADR-0101 決定8）"
}

deny contains msg if {
	some s in unused_regions_statements
	not unused_regions_exceptions(s)
	msg := "[PLAN-ORG-15] deny-enable-region の使うリージョンの外への要求の拒否の例外が、1つの project の、メンバーの env（security・log-archive・sandbox・dev・stg・prd）の CI の plan と apply の role の、アカウントの ID を持つ ARN のちょうど12と、v1.0.0 までは同じ env の break-glass の role の6つではありません"
}

unused_regions_exception_projects contains m[2] if {
	some s in unused_regions_statements
	some v in lib.as_array(object.get(object.get(object.get(s, "Condition", {}), "ArnNotLike", {}), "aws:PrincipalArn", []))
	m := regex.find_all_string_submatch_n(unused_exception_pattern, v, 1)[0]
}

# 例外の role の project は、plan の policy の名前（<project>-deny-enable-region）から読んだ project と一致させる。
unused_regions_named_project := trim_suffix(name, "-deny-enable-region") if {
	name := after(policy_addresses["deny-enable-region"]).name
	is_string(name)
	endswith(name, "-deny-enable-region")
}

deny contains msg if {
	count(unused_regions_statements) > 0
	not unused_regions_named_project
	msg := "[PLAN-ORG-15] deny-enable-region の名前が plan で決まらないか、<project>-deny-enable-region の形ではありません"
}

deny contains msg if {
	some project in unused_regions_exception_projects
	project != unused_regions_named_project
	msg := sprintf("[PLAN-ORG-15] deny-enable-region の使うリージョンの外への要求の拒否の例外の role の project %s が、policy の名前の project %s と違います", [project, unused_regions_named_project])
}

unused_regions_exceptions(s) if {
	c := s.Condition.ArnNotLike
	object.keys(c) == {"aws:PrincipalArn"}
	values := lib.as_array(c["aws:PrincipalArn"])
	ci := [v | some v in values; regex.match(unused_exception_pattern, v)]
	parts := {[m[2], m[3], m[4]] | some v in ci; m := regex.find_all_string_submatch_n(unused_exception_pattern, v, 1)[0]}
	count(parts) == 12
	count(ci) == 12
	count({x[0] | some x in parts}) == 1

	# CI の role の形でない例外は、宣言の追加の例外とちょうど同じ集合で、件数も同じ。
	{v | some v in values; not regex.match(unused_exception_pattern, v)} == unused_extra_exceptions
	count(values) == 12 + count(unused_extra_exceptions)
}

# CI の role のほかの例外。v1.0.0 で但し書きの行を消すと空に戻り、例外は CI の role の 12 だけになる。
default unused_extra_exceptions := set()

# v1.0.0 までは、メンバーの env の break-glass の role の6つ（organization-baseline/ADR-0101 決定9 の但し書き）。 v1.0.0 で削除: #141
# env ごとの宣言のアカウントの ID と、plan の break-glass の role の path と名前で組む。 v1.0.0 で削除: #141
unused_extra_exceptions := want if { # v1.0.0 で削除: #141
	role := after(object.get(break_glass, "role", "")) # v1.0.0 で削除: #141
	want := {sprintf("arn:aws:iam::%s:role%s%s", [declared_account_id(env), role.path, role.name]) | some env in ["security", "log-archive", "sandbox", "dev", "stg", "prd"]} # v1.0.0 で削除: #141
	count(want) == 6 # v1.0.0 で削除: #141
} # v1.0.0 で削除: #141

# 6つを組めないと、追加の例外は既定の空になり、CI の role の 12 だけの文も通るので、組めないことを落とす。 v1.0.0 で削除: #141
deny contains "[PLAN-ORG-15] v1.0.0 までの break-glass の role の例外の6つを、宣言のアカウントの ID と plan の break-glass の role の path と名前から組めません" if unused_break_glass_missing # v1.0.0 で削除: #141

unused_break_glass_missing if count([s | some s in unused_regions_statements]) * (6 - count(unused_extra_exceptions)) != 0 # v1.0.0 で削除: #141

declared_account_id(env) := after(accounts[env].address).id

# not の中の関数の呼び出しは not の外へ出されるので、ID が未定義のとき規則ごと黙る。比べは別の規則に置く。
declared_account_id_is(env, id) if declared_account_id(env) == id

# 例外の ARN のアカウントは、その env の宣言したアカウントの plan の ID でなければならない（名前だけでは、別のアカウントの
# 同じ名前の role も外す）。
deny contains msg if {
	some s in unused_regions_statements
	some v in lib.as_array(object.get(object.get(object.get(s, "Condition", {}), "ArnNotLike", {}), "aws:PrincipalArn", []))
	m := regex.find_all_string_submatch_n(unused_exception_pattern, v, 1)[0]
	not declared_account_id_is(m[3], m[1])
	msg := sprintf("[PLAN-ORG-15] deny-enable-region の使うリージョンの外への要求の拒否の例外 %s のアカウントが、宣言の %s のアカウントの ID ではないか、その ID が plan で決まりません", [v, m[3]])
}
