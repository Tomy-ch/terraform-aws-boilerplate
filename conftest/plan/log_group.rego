# CloudWatch Logs の Log Group の保持の明示（docs/v1.0-plan/scope.md 第9.3節）と、Log Group に付ける resource policy を
# 配送するサービスと同じアカウントの送り手に限ること（ADR-0301 決定1・18・20）を、型で全件を見る。
# 保持の 0 を見る Security の道具が無いので Policy が持つ（ADR-0402 決定4。道具ごとの内訳は conftest/plan/README.md）。
package plan.log_group

import data.plan.lib

decl := object.get(data.policy_plan, "log_group", {})

declared(key) := [a | some a in object.get(decl, key, []); is_string(a); a != ""]

well_formed(key) if {
	is_array(object.get(decl, key, null))
	count(decl[key]) > 0
	count(declared(key)) == count(decl[key])
}

deny contains msg if {
	some key in ["log_groups", "resource_policies"]
	not well_formed(key)
	msg := sprintf("[PLAN-LOGS-00] 宣言 log_group.%s が、空でない文字列の空でない配列ではありません", [key])
}

# lib.changes は forget を除かないので使わない。削除と管理からの除外だけの変更は、変更後の resource を持たない。
kept(type) := {{"path": f.path, "rc": rc} |
	some f in input
	some rc in f.contents.resource_changes
	object.get(rc, "mode", "managed") == "managed"
	rc.type == type
	some a in rc.change.actions
	not a in {"delete", "forget"}
}

log_groups := kept("aws_cloudwatch_log_group")

after(c) := c.rc.change.after if is_object(c.rc.change.after)

after(c) := {} if not is_object(c.rc.change.after)

unknown(c, attr) if lib.unknown_value(object.get(object.get(c.rc.change, "after_unknown", {}), attr, false))

# resource_arn を持つ policy はその Log Group だけに付く。policy_name だけの policy はアカウント単位で、使う usecase の
# Policy が見る（dns-zone の query log は PLAN-DNS-02）。
scoped_policies contains c if {
	some c in kept("aws_cloudwatch_log_resource_policy")
	unknown(c, "resource_arn")
}

scoped_policies contains c if {
	some c in kept("aws_cloudwatch_log_resource_policy")
	is_string(object.get(after(c), "resource_arn", null))
}

present(addresses, address) if {
	some c in addresses
	lib.strip_index(c.rc.address) == address
}

deny contains msg if {
	some address in declared("log_groups")
	not present(log_groups, address)
	msg := sprintf("[PLAN-LOGS-00] 宣言した Log Group %s が入力にありません", [address])
}

deny contains msg if {
	some address in declared("resource_policies")
	not present(scoped_policies, address)
	msg := sprintf("[PLAN-LOGS-00] 宣言した resource_arn を持つ resource policy %s が入力にありません", [address])
}

retention(c) := object.get(after(c), "retention_in_days", null)

deny contains msg if {
	some c in log_groups
	not unknown(c, "retention_in_days")
	not retained(retention(c))
	msg := sprintf("[PLAN-LOGS-01] %s: %s の retention_in_days が %v です。1 以上の日数を書いてください（0 は無期限）", [c.path, c.rc.address, retention(c)])
}

retained(n) if {
	is_number(n)
	n > 0
}

deny contains msg if {
	some c in log_groups
	unknown(c, "retention_in_days")
	msg := sprintf("[PLAN-LOGS-04] %s: %s の retention_in_days が plan で決まりません", [c.path, c.rc.address])
}

deny contains msg if {
	some c in scoped_policies
	unknown(c, "resource_arn")
	not derived_arn(c)
	msg := sprintf("[PLAN-LOGS-04] %s: %s の resource_arn が plan で決まらず、同じ module の Log Group の arn だけを参照する形で、その名前と plan の前に読んだ partition・region・account から組むこともできません", [c.path, c.rc.address])
}

# arn:<partition>:logs:<region>:<account>:log-group:<name>（末尾の :* は付けても付けなくてもよい）
log_group_arn(c) := arn if {
	raw := object.get(after(c), "resource_arn", null)
	is_string(raw)
	arn := trim_suffix(raw, ":*")
	parts := split(arn, ":")
	count(parts) == 7
	parts[0] == "arn"
	parts[2] == "logs"
	parts[5] == "log-group"
	parts[6] != ""
	lib.fixed_value(arn)
}

log_group_arn(c) := derived_arn(c) if unknown(c, "resource_arn")

# 作成の plan では Log Group の ARN が決まらない（plan.audit_evidence の Bucket の ARN と同じ）。configuration の
# resource_arn が同じ module の Log Group 1つの arn だけを参照するときに限り、その Log Group の名前と、同じ module で
# Log Group と同じ provider の構成が plan の前に読んだ data（aws_partition・aws_region・aws_caller_identity）から組む。
# どれかが1つに決まらなければ組まない（ADR-0402 決定11）。参照の一覧は式の形を持たないので、関数や文字列の結合で
# 変形した式は、素の参照と見分けられない。
derived_arn(c) := sprintf("arn:%s:logs:%s:%s:log-group:%s", [one_value(c, "aws_partition", "partition"), one_value(c, "aws_region", "region"), one_value(c, "aws_caller_identity", "account_id"), parent_name(c)]) if {
	regex.match(`^aws[a-z-]*$`, one_value(c, "aws_partition", "partition"))
	regex.match(`^[a-z]{2}(-[a-z]+)+-[0-9]+$`, one_value(c, "aws_region", "region"))
	regex.match(`^[0-9]{12}$`, one_value(c, "aws_caller_identity", "account_id"))
}

contents(c) := f.contents if {
	some f in input
	f.path == c.path
}

module_of(c) := lib.strip_index(object.get(c.rc, "module_address", ""))

local_address(c) := lib.strip_index(c.rc.address) if module_of(c) == ""

local_address(c) := trim_prefix(lib.strip_index(c.rc.address), concat("", [module_of(c), "."])) if module_of(c) != ""

module_names(maddr) := [] if maddr == ""

module_names(maddr) := [p | some i, p in split(maddr, "."); i % 2 == 1] if maddr != ""

config_module(c) := object.get(contents(c), array.concat(["configuration", "root_module"], [s | some n in module_names(module_of(c)); some s in ["module_calls", n, "module"]]), null)

parent_refs(c) := refs if {
	some r in object.get(config_module(c), "resources", [])
	r.address == local_address(c)
	refs := object.get(r, ["expressions", "resource_arn", "references"], null)
	is_array(refs)
}

parent_group(c) := g if {
	refs := parent_refs(c)
	groups := {m[1] | some x in refs; m := regex.find_all_string_submatch_n(`^aws_cloudwatch_log_group\.([A-Za-z0-9_-]+)(\.arn)?$`, x, 1)[0]}
	count(groups) == 1
	some g in groups
	concat("", ["aws_cloudwatch_log_group.", g, ".arn"]) in refs
	every x in refs { x in {concat("", ["aws_cloudwatch_log_group.", g, ".arn"]), concat("", ["aws_cloudwatch_log_group.", g])} }
}

parent_name(c) := name if {
	lg := parent_change(c)
	name := object.get(after(lg), "name", null)
	is_string(name)
	name != ""
	lib.fixed_value(name)
}

parent_change(c) := lg if {
	full := trim_prefix(concat("", [module_of(c), ".aws_cloudwatch_log_group.", parent_group(c)]), ".")
	matches := [x | some x in log_groups; x.path == c.path; lib.strip_index(x.rc.address) == full]
	count(matches) == 1
	lg := matches[0]
}

config_resource(c, address) := r if {
	rs := [x | some x in object.get(config_module(c), "resources", []); x.address == address]
	count(rs) == 1
	r := rs[0]
}

# Log Group を作る provider の構成と同じ構成で読む data だけを使う。別の alias の data は別のリージョンかアカウントを読む。
parent_provider(c) := k if {
	k := config_resource(c, concat("", ["aws_cloudwatch_log_group.", parent_group(c)])).provider_config_key
	is_string(k)
}

data_name(c, type) := n if {
	names := {object.get(r, "name", null) |
		some r in object.get(config_module(c), "resources", [])
		object.get(r, "mode", "") == "data"
		r.type == type
		object.get(r, "provider_config_key", null) == parent_provider(c)
	}
	count(names) == 1
	some n in names
	is_string(n)
}

# 同じ module の instance が2つ以上あれば、どの値を使うか決まらないので組まない。
prior_module(c) := m if {
	ms := [x |
		walk(object.get(contents(c), ["prior_state", "values", "root_module"], {}), [path, x])
		prior_module_path(path)
		is_object(x)
		lib.strip_index(object.get(x, "address", "")) == module_of(c)
	]
	count(ms) == 1
	m := ms[0]
}

# root_module か、child_modules を辿った先の module だけを読む。resource の値の中の object を module と読まない。
prior_module_path(path) if {
	every i, p in path {
		prior_step(i, p)
	}
}

prior_step(i, p) if {
	i % 2 == 0
	p == "child_modules"
}

prior_step(i, _) if i % 2 == 1

one_value(c, type, attr) := v if {
	address := trim_prefix(concat("", [module_of(c), ".data.", type, ".", data_name(c, type)]), ".")
	values := [x |
		some r in object.get(prior_module(c), "resources", [])
		object.get(r, "mode", "") == "data"
		r.address == address
		x := object.get(object.get(r, "values", {}), attr, null)
	]
	count(values) == 1
	v := values[0]
	is_string(v)
}

arn_part(arn, i) := split(arn, ":")[i]

# plan.input と別に掛けても、文を読めない policy を 02・03 が 0 文として通さない。
readable_policy(c) if {
	some d in lib.readable
	d.document.address == c.rc.address
	d.document.path == c.path
	is_object(d.body)
	"Statement" in object.keys(d.body)
	every s in lib.statements(d.body) { well_formed_statement(s) }
}

well_formed_statement(s) if {
	is_object(s)
	s.Effect in {"Allow", "Deny"}
	some k in {"Action", "NotAction"}
	k in object.keys(s)
}

resolved(c) if not unknown(c, "resource_arn")

resolved(c) if derived_arn(c)

deny contains msg if {
	some c in scoped_policies
	resolved(c)
	not readable_policy(c)
	msg := sprintf("[PLAN-LOGS-04] %s: %s の policy_document が plan で決まらないか、JSON として読めません", [c.path, c.rc.address])
}

allows contains {"c": c, "s": s} if {
	some c in scoped_policies
	resolved(c)
	some d in lib.readable
	d.document.address == c.rc.address
	d.document.path == c.path
	some s in lib.statements(d.body)
	s.Effect == "Allow"
}

where(a) := sprintf("%s: %s の文 %v", [a.c.path, a.c.rc.address, object.get(a.s, "Sid", "(Sid なし)")])

deny contains msg if {
	some c in scoped_policies
	not unknown(c, "resource_arn")
	not log_group_arn(c)
	msg := sprintf("[PLAN-LOGS-02] %s: %s の resource_arn %v が Log Group の ARN ではありません", [c.path, c.rc.address, object.get(after(c), "resource_arn", null)])
}

services(s) := [v | some v in lib.as_array(object.get(object.get(s, "Principal", {}), "Service", []))] if is_object(object.get(s, "Principal", null))

service_principal(s) if {
	p := object.get(s, "Principal", null)
	is_object(p)
	object.keys(p) == {"Service"}
	count(services(s)) > 0
	every v in services(s) {
		is_string(v)
		endswith(v, ".amazonaws.com")
		not lib.iam_wildcard(v)
	}
}

deny contains msg if {
	some a in allows
	not service_principal(a.s)
	msg := sprintf("[PLAN-LOGS-02] %s の Principal が AWS のサービスだけではありません", [where(a)])
}

allowed_operators := {"aws:sourceaccount": {"stringequals"}, "aws:sourcearn": {"arnlike", "arnequals"}}

deny contains msg if {
	some a in allows
	some op, kv in object.get(a.s, "Condition", {})
	some k, _ in kv
	not lower(op) in object.get(allowed_operators, lower(k), set())
	msg := sprintf("[PLAN-LOGS-02] %s の Condition が %s の %s を持ちます。aws:SourceAccount は StringEquals、aws:SourceArn は ArnLike か ArnEquals だけで限ってください", [where(a), op, k])
}

condition_values(s, key) := [v |
	some op, kv in object.get(s, "Condition", {})
	some k, vs in kv
	lower(k) == key
	some v in lib.as_array(vs)
]

deny contains msg if {
	some a in allows
	arn := log_group_arn(a.c)
	values := condition_values(a.s, "aws:sourceaccount")
	not same_account(values, arn_part(arn, 4))
	msg := sprintf("[PLAN-LOGS-02] %s の aws:SourceAccount %v が、Log Group のアカウント %s だけではありません", [where(a), values, arn_part(arn, 4)])
}

same_account(values, account) if {
	count(values) > 0
	every v in values { v == account }
}

deny contains msg if {
	some a in allows
	count(condition_values(a.s, "aws:sourcearn")) == 0
	msg := sprintf("[PLAN-LOGS-02] %s が aws:SourceArn で送り手を限っていません", [where(a)])
}

deny contains msg if {
	some a in allows
	arn := log_group_arn(a.c)
	some v in condition_values(a.s, "aws:sourcearn")
	not source_arn_ok(a.s, v, arn)
	msg := sprintf("[PLAN-LOGS-02] %s の aws:SourceArn %v が、Log Group と同じ partition・region・アカウントの1つの送り手を指していません", [where(a), v])
}

source_arn_ok(s, v, arn) if {
	lib.fixed_value(v)
	parts := split(v, ":")
	count(parts) >= 6
	parts[0] == "arn"
	parts[1] == arn_part(arn, 1)
	parts[3] == arn_part(arn, 3)
	parts[4] == arn_part(arn, 4)
	delivery_source_ok(s, parts)
}

delivery_source_ok(s, _) if not "delivery.logs.amazonaws.com" in services(s)

delivery_source_ok(s, parts) if {
	"delivery.logs.amazonaws.com" in services(s)
	parts[2] == "logs"
	parts[5] == "delivery-source"
	count(parts) == 7
	parts[6] != ""
}

write_actions := {"logs:createlogstream", "logs:putlogevents"}

deny contains msg if {
	some a in allows
	some action in lib.lower_all(object.get(a.s, "Action", []))
	not action in write_actions
	msg := sprintf("[PLAN-LOGS-03] %s が Action %q を許可しています。logs:CreateLogStream と logs:PutLogEvents だけにしてください", [where(a), action])
}

deny contains msg if {
	some a in allows
	some k in {"NotAction", "NotResource", "NotPrincipal"}
	k in object.keys(a.s)
	msg := sprintf("[PLAN-LOGS-03] %s が %s を持ちます", [where(a), k])
}

deny contains msg if {
	some a in allows
	arn := log_group_arn(a.c)
	resources := lib.as_array(object.get(a.s, "Resource", []))
	not only_streams(resources, arn)
	msg := sprintf("[PLAN-LOGS-03] %s の Resource %v が、%s:log-stream:* だけではありません", [where(a), resources, arn])
}

only_streams(resources, arn) if {
	count(resources) > 0
	every r in resources { r == concat("", [arn, ":log-stream:*"]) }
}
