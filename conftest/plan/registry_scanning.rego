# ECR の registry のスキャンの設定の件数と値を検査する。削除と置換は plan.stateful_protection が扱う（conftest/plan/README.md の plan.registry_scanning）。
package plan.registry_scanning

import data.plan.lib

default decl := null

decl := data.policy_plan.registry_scanning

default used_region_list := null

# 使うリージョンの写しは organization-baseline の SCP の条件と同じもの（repository-wide/ADR-0209 決定6）。
used_region_list := data.policy_plan.organization_baseline.unused_regions.used_regions

default anchor_type := null

anchor_type := data.policy_plan.account_baseline.regional.analyzer

well_formed_decl if {
	is_object(decl)
	is_string(decl.type)
	decl.type != ""
	is_array(decl.excluded_envs)
	every e in decl.excluded_envs {
		is_string(e)
	}
	is_object(decl.reference)
	is_string(decl.reference.root)
	decl.reference.root != ""
	is_object(decl.reference.instances)
	count(decl.reference.instances) > 0
	every _, e in decl.reference.instances {
		e in envs
	}
	is_string(anchor_type)
	anchor_type != ""
	is_array(used_region_list)
	count(used_region_list) > 0
	every r in used_region_list {
		is_string(r)
	}
}

used_regions := {r | some r in used_region_list}

instance_of(address) := regex.find_n(`^module\.[^.\[]+(\[[^\]]*\])?`, address, 1)[0]

# env は analyzer の名前（<project>-<env>-external。account-baseline の README）の env の token から読む。
envs := ["admin", "security", "log-archive", "dev", "stg", "prd", "sandbox"]

env_of(name) := e if {
	is_string(name)
	some e in envs
	endswith(name, sprintf("-%s-external", [e]))
}

# account-baseline の analyzer は type が ACCOUNT のもの（account-baseline/ADR-0101）。同じ型の、組織を対象にする analyzer
# （security-tooling/ADR-0303。type が ORGANIZATION）は、instance の目印にしない。
instances contains {"path": c.path, "instance": instance_of(c.rc.address), "name": object.get(c.rc.change.after, "analyzer_name", null)} if {
	some c in lib.changes
	c.rc.type == anchor_type
	is_object(c.rc.change.after)
	object.get(c.rc.change.after, "type", null) == "ACCOUNT"
}

configs(path, instance) := [c |
	some c in lib.changes
	c.path == path
	c.rc.type == decl.type
	instance_of(c.rc.address) == instance
]

expected_regions(env) := set() if env in decl.excluded_envs

expected_regions(env) := used_regions if not env in decl.excluded_envs

region_of(c) := object.get(object.get(c.rc.change, "after", {}), "region", null)

wanted_rules := [{"scan_frequency": "CONTINUOUS_SCAN", "repository_filter": [{"filter": "*", "filter_type": "WILDCARD"}]}]

rules_ok(after) if {
	rules := object.get(after, "rule", null)
	is_array(rules)
	every r in rules {
		is_array(object.get(r, "repository_filter", null))
	}
	[{"scan_frequency": object.get(r, "scan_frequency", null), "repository_filter": [{"filter": object.get(f, "filter", null), "filter_type": object.get(f, "filter_type", null)} | some f in r.repository_filter]} | some r in rules] == wanted_rules
}

unknown(c, key) if lib.unknown_value(object.get(object.get(c.rc.change, "after_unknown", {}), key, false))

deny contains msg if {
	not well_formed_decl
	msg := "[PLAN-RSC-00] 宣言 registry_scanning（type と excluded_envs）か、account_baseline.regional.analyzer か、organization_baseline.unused_regions.used_regions が無いか、形が違います"
}

deny contains msg if {
	well_formed_decl
	count(instances) == 0
	msg := sprintf("[PLAN-RSC-04] 入力に account-baseline の instance（%s の変更）がありません。registry のスキャンの設定を確かめる相手がいません", [anchor_type])
}

deny contains msg if {
	well_formed_decl
	some i in instances
	not env_of(i.name)
	msg := sprintf("[PLAN-RSC-04] %s: %s の analyzer の名前 %v から env を読めません（<project>-<env>-external）", [i.path, i.instance, i.name])
}

deny contains msg if {
	well_formed_decl
	some i in instances
	env := env_of(i.name)
	cs := configs(i.path, i.instance)
	found := [region_of(c) | some c in cs]
	want := expected_regions(env)
	not exactly_once(found, want)
	msg := sprintf("[PLAN-RSC-01] %s: %s（env %s）の registry のスキャンの設定のリージョン %v が、使うリージョンのそれぞれにちょうど1つではありません（期待 %v。管理アカウントは0。account-baseline/ADR-0105 決定2）", [i.path, i.instance, env, found, sort(want)])
}

# 設定は在るが、同じ file と instance の analyzer が無い。instance の env を読めないので、期待に当てられない。
deny contains msg if {
	well_formed_decl
	some c in lib.changes
	c.rc.type == decl.type
	not has_instance(c.path, instance_of(c.rc.address))
	msg := sprintf("[PLAN-RSC-04] %s: %s に対応する account-baseline の instance（%s の変更）がありません", [c.path, c.rc.address, anchor_type])
}

has_instance(path, instance) if {
	some i in instances
	i.path == path
	i.instance == instance
}

# reference の plan（root の名前が宣言の root）は、宣言した instance と env の組をすべて持つ。1つ欠けると、その env の
# 期待を一度も確かめずに通る。
deny contains msg if {
	well_formed_decl
	some f in input
	lib.root_name(f.path) == decl.reference.root
	some instance, env in decl.reference.instances
	not reference_instance(f.path, instance, env)
	msg := sprintf("[PLAN-RSC-05] %s: 宣言した reference の instance %s（env %s）の analyzer がありません", [f.path, instance, env])
}

reference_instance(path, instance, env) if {
	some i in instances
	i.path == path
	i.instance == instance
	env_of(i.name) == env
}

exactly_once(found, want) if {
	count(found) == count(want)
	{r | some r in found} == want
}

deny contains msg if {
	well_formed_decl
	some i in instances
	some c in configs(i.path, i.instance)
	not unknown(c, "scan_type")
	not unknown(c, "rule")
	after := c.rc.change.after
	not values_ok(after)
	msg := sprintf("[PLAN-RSC-02] %s: %s が、ENHANCED・継続スキャン・filter *（WILDCARD）の規則1つになっていません（scan_type %v、rule %v。account-baseline/ADR-0105 決定1）", [c.path, c.rc.address, object.get(after, "scan_type", null), object.get(after, "rule", null)])
}

values_ok(after) if {
	object.get(after, "scan_type", null) == "ENHANCED"
	rules_ok(after)
}

deny contains msg if {
	well_formed_decl
	some i in instances
	some c in configs(i.path, i.instance)
	some key in ["scan_type", "rule", "region"]
	unknown(c, key)
	msg := sprintf("[PLAN-RSC-03] %s: %s の %s が plan で決まりません", [c.path, c.rc.address, key])
}
