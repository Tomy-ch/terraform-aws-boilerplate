# private-aws-access の VPC Endpoint の security invariant（ADR-0301 決定7・14・18、private-aws-access/ADR-0101・0201）。
# Security の道具は endpoint policy の条件・endpoint と Security Group の対応・規則の送信元を見ない（ADR-0402 決定3・4）。
# reference の構成を、宣言（どの endpoint がどの Action を通し、どの Security Group がどの消費者を受けるか）と両方向で突き合わせる（同 決定6・13）。
package plan.private_aws_access

import data.plan.lib

cfg := object.get(data.policy_plan, "private_aws_access", {})

statement_keys := {"Sid", "Effect", "Principal", "Action", "Resource", "Condition"}

use_case_changes contains c.rc if {
	some c in lib.changes
	startswith(lib.strip_index(c.rc.address), cfg.module_prefix)
}

# 結合した入力のうち、接頭辞の下の変更を持つ root。2つ以上あると、片方の欠落をもう片方が埋める。
use_case_paths contains c.path if {
	some c in lib.changes
	startswith(lib.strip_index(c.rc.address), cfg.module_prefix)
}

unknown_attr(rc, attr) if lib.unknown_value(object.get(rc.change.after_unknown, attr, false))

of_type(t) := {rc | some rc in use_case_changes; rc.type == t}

after(address) := rc.change.after if {
	some rc in use_case_changes
	rc.address == address
}

present(address) if {
	some rc in use_case_changes
	rc.address == address
}

under_prefix(address) if {
	is_string(address)
	startswith(address, cfg.module_prefix)
}

strings(xs) if {
	is_array(xs)
	count(xs) >= 1
	every x in xs {
		is_string(x)
		x != ""
	}
}

prefix_ok if {
	is_string(object.get(cfg, "module_prefix", null))
	startswith(cfg.module_prefix, "module.")
	endswith(cfg.module_prefix, ".")
}

interface_ok if {
	is_object(object.get(cfg, "interface_endpoints", null))
	count(cfg.interface_endpoints) >= 1
	every address, e in cfg.interface_endpoints {
		under_prefix(address)
		is_string(object.get(e, "service", null))
		e.service != ""
		strings(object.get(e, "actions", null))
		strings(object.get(e, "security_groups", null))
		every sg in e.security_groups {
			sg in object.keys(cfg.security_groups)
		}
	}
}

well_formed if {
	prefix_ok
	strings(object.get(cfg, "allowed_types", null))
	regex.match(`^[0-9]{12}$`, object.get(cfg, "account", ""))
	regex.match(`^[a-z0-9-]+$`, object.get(cfg, "region", ""))
	is_object(object.get(cfg, "security_groups", null))
	count(cfg.security_groups) >= 1
	every address, consumers in cfg.security_groups {
		under_prefix(address)
		strings(consumers)
	}
	interface_ok
	under_prefix(object.get(object.get(cfg, "gateway_endpoint", {}), "address", null))
	strings(object.get(cfg.gateway_endpoint, "route_table_ids", null))
	regex.match(`^arn:aws[a-z-]*:s3:::[a-z0-9.-]+/\*$`, object.get(cfg.gateway_endpoint, "layer_objects_arn", ""))
	under_prefix(object.get(cfg, "alarms", null))
	strings(object.get(cfg, "subnet_ids", null))
	is_array(object.get(cfg, "principal_only_actions", null))
	every a in cfg.principal_only_actions {
		is_string(a)
		a != ""
	}
}

declared_endpoints := object.keys(cfg.interface_endpoints) | {cfg.gateway_endpoint.address}

deny contains msg if {
	not well_formed
	msg := "[PLAN-PAA-00] data.policy_plan.private_aws_access の宣言が欠けているか形が違います"
}

deny contains msg if {
	well_formed
	some address in declared_endpoints | object.keys(cfg.security_groups)
	not present(address)
	msg := sprintf("[PLAN-PAA-00] 宣言した resource（%s）が入力にありません", [address])
}

deny contains msg if {
	well_formed
	some rc in of_type("aws_vpc_endpoint")
	not rc.address in declared_endpoints
	msg := sprintf("[PLAN-PAA-00] 宣言に無い VPC Endpoint（%s）があります", [rc.address])
}

deny contains msg if {
	well_formed
	some rc in of_type("aws_security_group")
	not rc.address in object.keys(cfg.security_groups)
	msg := sprintf("[PLAN-PAA-00] 宣言に無い Security Group（%s）があります", [rc.address])
}

deny contains msg if {
	well_formed
	count(use_case_paths) > 1
	msg := sprintf("[PLAN-PAA-00] %s の下の変更が、2つ以上の root（%v）にあります", [cfg.module_prefix, sort([p | some p in use_case_paths])])
}

principal_only_used contains a if {
	some rc in of_type("aws_vpc_endpoint")
	some st in allows(rc)
	principal_only(st)
	some a in actions_of(st)
}

# 使われていない例外を残さない。残すと、後でその Action の文から資源の側の条件が外れても通る。
deny contains msg if {
	well_formed
	some a in cfg.principal_only_actions
	not lower(a) in principal_only_used
	msg := sprintf("[PLAN-PAA-00] principal_only_actions の %s を、主体だけを限る文のどれも使っていません", [a])
}

deny contains msg if {
	well_formed
	some rc in of_type("aws_cloudwatch_metric_alarm")
	lib.strip_index(rc.address) != cfg.alarms
	msg := sprintf("[PLAN-PAA-00] 宣言に無い alarm（%s）があります", [rc.address])
}

policy_statements(rc) := sts if {
	is_string(object.get(rc.change.after, "policy", null))
	not lib.unknown_value(object.get(rc.change.after_unknown, "policy", false))
	json.is_valid(rc.change.after.policy)
	sts := lib.statements(json.unmarshal(rc.change.after.policy))
	count(sts) >= 1
	every st in sts {
		is_object(st)
		object.get(st, "Effect", null) in {"Allow", "Deny"}
	}
}

# 文書が plan で決まらないか読めないときも落とす。付けない endpoint は、すべての主体にすべての操作を通す。
deny contains msg if {
	well_formed
	some rc in of_type("aws_vpc_endpoint")
	not policy_statements(rc)
	msg := sprintf("[PLAN-PAA-01] VPC Endpoint（%s）の policy が無いか、plan で決まらないか、Effect が Allow か Deny の文を1つ以上持つ JSON ではありません", [rc.address])
}

allows(rc) := [st | some st in policy_statements(rc); st.Effect == "Allow"]

actions_of(st) := {a | some a in lib.lower_all(st.Action)}

plain(st) if {
	count(object.keys(st) - statement_keys) == 0
	count(actions_of(st)) >= 1
}

both_sides(st) if {
	plain(st)
	lib.as_array(st.Resource) == ["*"]
	st.Condition == {"StringEquals": {"aws:PrincipalAccount": cfg.account, "aws:ResourceAccount": cfg.account}}
}

# 資源の側の条件を外すことを確かめて宣言した Action に限る（private-aws-access/ADR-0201 決定7）。
principal_only(st) if {
	plain(st)
	lib.as_array(st.Resource) == ["*"]
	st.Condition == {"StringEquals": {"aws:PrincipalAccount": cfg.account}}
	count(actions_of(st) - {lower(a) | some a in cfg.principal_only_actions}) == 0
}

layer_download(st) if {
	plain(st)
	not "Condition" in object.keys(st)
	actions_of(st) == {"s3:getobject"}
	lib.as_array(st.Resource) == [cfg.gateway_endpoint.layer_objects_arn]
}

deny contains msg if {
	well_formed
	some address, _ in cfg.interface_endpoints
	some rc in of_type("aws_vpc_endpoint")
	rc.address == address
	some i, st in allows(rc)
	not both_sides(st)
	not principal_only(st)
	msg := sprintf("[PLAN-PAA-02] VPC Endpoint（%s）の Allow の文 %d が、主体（aws:PrincipalAccount）と資源（aws:ResourceAccount）の両方を宣言のアカウントに StringEquals で限る形でも、宣言した Action に限って主体だけを限る形でもありません", [address, i])
}

deny contains msg if {
	well_formed
	some rc in of_type("aws_vpc_endpoint")
	rc.address == cfg.gateway_endpoint.address
	some i, st in allows(rc)
	not layer_download(st)
	msg := sprintf("[PLAN-PAA-02] S3 の gateway 型の VPC Endpoint（%s）の Allow の文 %d が、宣言した layer の Bucket への s3:GetObject だけを条件なしで許す形ではありません", [rc.address, i])
}

deny contains msg if {
	well_formed
	some rc in of_type("aws_vpc_endpoint")
	rc.address == cfg.gateway_endpoint.address
	policy_statements(rc)
	n := count([st | some st in allows(rc); layer_download(st)])
	n != 1
	msg := sprintf("[PLAN-PAA-02] S3 の gateway 型の VPC Endpoint（%s）が、layer の Bucket の読み取りの文をちょうど1つではなく %d 個持ちます", [rc.address, n])
}

# gateway 型は "*" のほかの Principal を受けない。interface 型でも、主体は条件キーで限る（private-aws-access/ADR-0201 決定3）。
deny contains msg if {
	well_formed
	some rc in of_type("aws_vpc_endpoint")
	some i, st in policy_statements(rc)
	not object.get(st, "Principal", null) == "*"
	msg := sprintf("[PLAN-PAA-03] VPC Endpoint（%s）の文 %d の Principal が \"*\" ではありません", [rc.address, i])
}

deny contains msg if {
	well_formed
	some rc in use_case_changes
	not rc.type in {t | some t in cfg.allowed_types}
	msg := sprintf("[PLAN-PAA-04] private-aws-access の下に宣言の外の型の resource（%s）があります", [rc.address])
}

security_group_id(address) := id if {
	id := object.get(after(address), "id", null)
	is_string(id)
	not lib.unknown_value(object.get(after_unknown(address), "id", false))
}

after_unknown(address) := rc.change.after_unknown if {
	some rc in use_case_changes
	rc.address == address
}

known_set(a, attr) := {x | some x in a[attr]} if {
	is_array(object.get(a, attr, null))
	count(a[attr]) >= 1
	every x in a[attr] {
		is_string(x)
	}
}

interface_shape_ok(address, e) if {
	a := after(address)
	a.vpc_endpoint_type == "Interface"
	a.service_name == sprintf("com.amazonaws.%s.%s", [cfg.region, e.service])
	a.private_dns_enabled == true
	known_set(a, "subnet_ids") == {s | some s in cfg.subnet_ids}
	known_set(a, "security_group_ids") == {security_group_id(sg) | some sg in e.security_groups}
	count(known_set(a, "security_group_ids")) == count(e.security_groups)
}

deny contains msg if {
	well_formed
	some address, e in cfg.interface_endpoints
	present(address)
	not interface_shape_ok(address, e)
	msg := sprintf("[PLAN-PAA-05] VPC Endpoint（%s）が、%s の interface 型で、private DNS を有効にし、宣言した subnet の全部に置き、宣言した Security Group だけを付けた形ではありません", [address, e.service])
}

gateway_shape_ok if {
	a := after(cfg.gateway_endpoint.address)
	a.vpc_endpoint_type == "Gateway"
	a.service_name == sprintf("com.amazonaws.%s.s3", [cfg.region])
	known_set(a, "route_table_ids") == {r | some r in cfg.gateway_endpoint.route_table_ids}
}

deny contains msg if {
	well_formed
	present(cfg.gateway_endpoint.address)
	not gateway_shape_ok
	msg := sprintf("[PLAN-PAA-05] VPC Endpoint（%s）が、S3 の gateway 型で、宣言した Route Table の全部にだけ関連付いた形ではありません", [cfg.gateway_endpoint.address])
}

rule_shape_ok(rc) if {
	a := rc.change.after
	a.ip_protocol == "tcp"
	a.from_port == 443
	a.to_port == 443
	is_string(a.referenced_security_group_id)
	is_string(a.security_group_id)
	every attr in ["cidr_ipv4", "cidr_ipv6", "prefix_list_id"] {
		object.get(a, attr, null) == null
	}
	every attr in ["ip_protocol", "from_port", "to_port", "referenced_security_group_id", "security_group_id", "cidr_ipv4", "cidr_ipv6", "prefix_list_id"] {
		not unknown_attr(rc, attr)
	}
}

deny contains msg if {
	well_formed
	some rc in of_type("aws_vpc_security_group_ingress_rule")
	not rule_shape_ok(rc)
	msg := sprintf("[PLAN-PAA-06] ingress の規則（%s）が、Security Group の参照だけで 443/tcp を許す形ではありません", [rc.address])
}

declared_pairs := {[security_group_id(address), consumer] |
	some address, consumers in cfg.security_groups
	some consumer in consumers
}

actual_pairs := {[rc.change.after.security_group_id, rc.change.after.referenced_security_group_id] |
	some rc in of_type("aws_vpc_security_group_ingress_rule")
	rule_shape_ok(rc)
}

# 件数も合わせる。同じ組の規則が2つあると、AWS は2つ目を重複として拒む。
pairs_ok if {
	count(declared_pairs) == sum([count(consumers) | some _, consumers in cfg.security_groups])
	declared_pairs == actual_pairs
	count(of_type("aws_vpc_security_group_ingress_rule")) == count(declared_pairs)
}

deny contains msg if {
	well_formed
	not pairs_ok
	msg := "[PLAN-PAA-06] ingress の規則の集合（守られる Security Group と送信元の Security Group の組）が、宣言した消費者の集合と一致しません"
}

deny contains msg if {
	well_formed
	some rc in of_type("aws_security_group")
	some dir in ["ingress", "egress"]
	not inline_empty(rc, dir)
	msg := sprintf("[PLAN-PAA-06] Security Group（%s）の inline の %s が、空と plan で決まっていません", [rc.address, dir])
}

inline_empty(rc, dir) if {
	object.get(rc.change.after, dir, null) in [[], null]
	not unknown_attr(rc, dir)
}

allowed_actions(rc) := {a |
	some st in allows(rc)
	some a in actions_of(st)
}

deny contains msg if {
	well_formed
	some address, e in cfg.interface_endpoints
	some rc in of_type("aws_vpc_endpoint")
	rc.address == address
	policy_statements(rc)
	allowed_actions(rc) != {lower(a) | some a in e.actions}
	msg := sprintf("[PLAN-PAA-07] VPC Endpoint（%s）の policy が許す Action の集合が、宣言した Action の集合と一致しません", [address])
}

alarms := {rc | some rc in of_type("aws_cloudwatch_metric_alarm"); lib.strip_index(rc.address) == cfg.alarms}

alarm_ok(rc) if {
	a := rc.change.after
	a.namespace == "AWS/PrivateLinkEndpoints"
	a.metric_name == "PacketsDropped"
	a.dimensions["Endpoint Type"] == "Interface"
	is_string(a.dimensions["Service Name"])
	is_string(a.dimensions["VPC Id"])
	object.keys(a.dimensions) | {k | some k, _ in object.get(rc.change.after_unknown, "dimensions", {})} == {"Endpoint Type", "Service Name", "VPC Endpoint Id", "VPC Id"}
	endpoint_dimension_ok(rc)
	a.statistic == "Sum"
	a.comparison_operator == "GreaterThanThreshold"
	a.threshold == 0
	a.actions_enabled == true
}

# endpoint の ID は作成まで決まらない。決まっているなら文字列、決まっていないなら plan が未知と告げていること。
endpoint_dimension_ok(rc) if is_string(rc.change.after.dimensions["VPC Endpoint Id"])

endpoint_dimension_ok(rc) if {
	not "VPC Endpoint Id" in object.keys(rc.change.after.dimensions)
	rc.change.after_unknown.dimensions["VPC Endpoint Id"] == true
}

alarms_cover_endpoints if {
	count(alarms) == count(cfg.interface_endpoints)
	every rc in alarms {
		alarm_ok(rc)
	}
	{rc.change.after.dimensions["Service Name"] | some rc in alarms} == {sprintf("com.amazonaws.%s.%s", [cfg.region, e.service]) | some _, e in cfg.interface_endpoints}
}

deny contains msg if {
	well_formed
	not alarms_cover_endpoints
	msg := sprintf("[PLAN-PAA-08] alarm（%s）が、宣言した interface 型の VPC Endpoint ごとに1つ、その endpoint の PacketsDropped の合計が 0 を超えたら鳴る、action の有効な形ではありません", [cfg.alarms])
}
