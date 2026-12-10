package plan.registry_scanning_test

import data.plan.registry_scanning as p

ob_decl := {"unused_regions": {"used_regions": ["ap-northeast-1", "us-east-1"]}}

ab_decl := {"regional": {"analyzer": "aws_accessanalyzer_analyzer"}}

rs_decl := {"type": "aws_ecr_registry_scanning_configuration", "excluded_envs": ["admin"]}

plan_of(path, rcs) := [{"path": path, "contents": {"plan_format_version": "1.2", "resource_changes": rcs}}]

rule(freq, filters) := {"scan_frequency": freq, "repository_filter": [{"filter": f, "filter_type": t} | some x in filters; f := x[0]; t := x[1]]}

good_rules := [rule("CONTINUOUS_SCAN", [["*", "WILDCARD"]])]

rsc(instance, region, after) := {
	"address": sprintf("%s.module.registry_scanning[0].aws_ecr_registry_scanning_configuration.this[%q]", [instance, region]),
	"mode": "managed",
	"type": "aws_ecr_registry_scanning_configuration",
	"change": {"actions": ["create"], "after": object.union({"region": region}, after), "after_unknown": {}},
}

good(instance, region) := rsc(instance, region, {"scan_type": "ENHANCED", "rule": good_rules})

analyzer(instance, env) := {
	"address": sprintf("%s.module.regional_controls.aws_accessanalyzer_analyzer.this[\"ap-northeast-1\"]", [instance]),
	"mode": "managed",
	"type": "aws_accessanalyzer_analyzer",
	"change": {"actions": ["create"], "after": {"analyzer_name": sprintf("tabp-%s-external", [env]), "region": "ap-northeast-1"}, "after_unknown": {}},
}

member(instance, env) := [analyzer(instance, env), good(instance, "ap-northeast-1"), good(instance, "us-east-1")]

reference := plan_of("tmp/tf-policy/account-baseline.json", array.concat(
	array.concat(member("module.account_baseline_dev", "dev"), member("module.account_baseline_sandbox", "sandbox")),
	[analyzer("module.account_baseline_admin", "admin")],
))

denies(files) := msgs if {
	msgs := p.deny with input as files with data.policy_plan.organization_baseline as ob_decl with data.policy_plan.account_baseline as ab_decl with data.policy_plan.registry_scanning as rs_decl
}

only(id, msgs) if {
	count(msgs) > 0
	every m in msgs {
		startswith(m, id)
	}
}

ref_with(rcs) := plan_of("tmp/tf-policy/account-baseline.json", rcs)

# --- 通る形 ---

test_pass_reference if {
	count(denies(reference)) == 0
}

# 実 plan（env の root）。apply の後の読み戻しは no-op で、after に値を持つ。
test_pass_real_plan_readback if {
	rcs := [object.union(r, {"change": object.union(r.change, {"actions": ["no-op"]})}) | some r in member("module.account_baseline", "dev")]
	count(denies(plan_of("tmp/ci-policy/dev-workload.json", rcs))) == 0
}

# 規則の filter の順や、ほかの usecase の plan が入力に在っても変わらない。
test_pass_with_other_usecase_plans if {
	other := plan_of("tmp/tf-policy/image-registry.json", [{"address": "module.x.aws_ecr_repository.this", "mode": "managed", "type": "aws_ecr_repository", "change": {"actions": ["create"], "after": {}, "after_unknown": {}}}])
	count(denies(array.concat(reference, other))) == 0
}

# --- PLAN-RSC-01: 使うリージョンのそれぞれにちょうど1つ ---

test_violation_member_missing_region if {
	only("[PLAN-RSC-01]", denies(ref_with([analyzer("module.account_baseline_dev", "dev"), good("module.account_baseline_dev", "ap-northeast-1")])))
}

test_violation_member_zero if {
	only("[PLAN-RSC-01]", denies(ref_with([analyzer("module.account_baseline_dev", "dev")])))
}

test_violation_member_extra_region if {
	only("[PLAN-RSC-01]", denies(ref_with(array.concat(member("module.account_baseline_dev", "dev"), [good("module.account_baseline_dev", "eu-west-1")]))))
}

test_violation_member_duplicate_region if {
	dup := object.union(good("module.account_baseline_dev", "us-east-1"), {"address": "module.account_baseline_dev.module.other.aws_ecr_registry_scanning_configuration.this[\"us-east-1\"]"})
	only("[PLAN-RSC-01]", denies(ref_with(array.concat(member("module.account_baseline_dev", "dev"), [dup]))))
}

test_violation_admin_has_one if {
	only("[PLAN-RSC-01]", denies(ref_with([analyzer("module.account_baseline_admin", "admin"), good("module.account_baseline_admin", "ap-northeast-1")])))
}

# --- PLAN-RSC-02: 値 ---

test_violation_values if {
	every after in [
		{"scan_type": "BASIC", "rule": good_rules},
		{"scan_type": "ENHANCED", "rule": [rule("SCAN_ON_PUSH", [["*", "WILDCARD"]])]},
		{"scan_type": "ENHANCED", "rule": [rule("CONTINUOUS_SCAN", [["tabp-dev/*", "WILDCARD"]])]},
		{"scan_type": "ENHANCED", "rule": [rule("CONTINUOUS_SCAN", [["*", "WILDCARD"], ["app", "WILDCARD"]])]},
		{"scan_type": "ENHANCED", "rule": [rule("CONTINUOUS_SCAN", [])]},
		{"scan_type": "ENHANCED", "rule": array.concat(good_rules, [rule("SCAN_ON_PUSH", [["*", "WILDCARD"]])])},
		{"scan_type": "ENHANCED", "rule": []},
		{"scan_type": "ENHANCED", "rule": null},
		{"scan_type": "ENHANCED"},
		{"rule": good_rules},
	] {
		rcs := [analyzer("module.account_baseline_dev", "dev"), rsc("module.account_baseline_dev", "ap-northeast-1", after), good("module.account_baseline_dev", "us-east-1")]
		only("[PLAN-RSC-02]", denies(ref_with(rcs)))
	}
}

# --- PLAN-RSC-03: plan で決まらない値 ---

test_violation_unknown if {
	every key in ["scan_type", "rule", "region"] {
		bad := object.union(good("module.account_baseline_dev", "ap-northeast-1"), {"change": object.union(good("module.account_baseline_dev", "ap-northeast-1").change, {"after_unknown": {key: true}})})
		fixture_has("[PLAN-RSC-03]", denies(ref_with([analyzer("module.account_baseline_dev", "dev"), bad, good("module.account_baseline_dev", "us-east-1")])))
	}
}

# --- PLAN-RSC-04: 入力に account-baseline の instance が無い ---

test_violation_no_instance if {
	only("[PLAN-RSC-04]", denies(plan_of("tmp/ci-policy/dev-workload.json", [])))
}

# env を analyzer の名前から読めない instance は、どちらの期待にも当てない。
test_violation_env_unreadable if {
	bad := object.union(analyzer("module.account_baseline_dev", "dev"), {"change": {"actions": ["create"], "after": {"analyzer_name": "other"}, "after_unknown": {}}})
	only("[PLAN-RSC-04]", denies(ref_with([bad, good("module.account_baseline_dev", "ap-northeast-1"), good("module.account_baseline_dev", "us-east-1")])))
}

# --- PLAN-RSC-00: 宣言 ---

test_violation_decl_malformed if {
	every bad in [null, {"type": ""}, {"type": "aws_ecr_registry_scanning_configuration"}, {"type": "aws_ecr_registry_scanning_configuration", "excluded_envs": "admin"}] {
		msgs := p.deny with input as reference with data.policy_plan.organization_baseline as ob_decl with data.policy_plan.account_baseline as ab_decl with data.policy_plan.registry_scanning as bad
		fixture_has("[PLAN-RSC-00]", msgs)
	}
	every bad_ob in [null, {"unused_regions": {"used_regions": []}}, {"unused_regions": {"used_regions": "us-east-1"}}] {
		msgs := p.deny with input as reference with data.policy_plan.organization_baseline as bad_ob with data.policy_plan.account_baseline as ab_decl with data.policy_plan.registry_scanning as rs_decl
		fixture_has("[PLAN-RSC-00]", msgs)
	}
}

# 実の宣言は、admin を外し、型を名指す。
test_declared if {
	data.policy_plan.registry_scanning == {"type": "aws_ecr_registry_scanning_configuration", "excluded_envs": ["admin"]}
}

fixture_has(id, msgs) if {
	some m in msgs
	startswith(m, id)
}
