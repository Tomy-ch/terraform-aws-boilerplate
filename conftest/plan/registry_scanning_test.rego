package plan.registry_scanning_test

import data.plan.registry_scanning as p

ob_decl := {"unused_regions": {"used_regions": ["ap-northeast-1", "us-east-1"]}}

ab_decl := {"regional": {"analyzer": "aws_accessanalyzer_analyzer"}}

reference_instances := {"module.account_baseline_dev": "dev", "module.account_baseline_sandbox": "sandbox", "module.account_baseline_admin": "admin"}

rs_decl := {"type": "aws_ecr_registry_scanning_configuration", "excluded_envs": ["admin"], "reference": {"root": "account-baseline", "instances": reference_instances}}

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
	"change": {"actions": ["create"], "after": {"analyzer_name": sprintf("tabp-%s-external", [env]), "region": "ap-northeast-1", "type": "ACCOUNT"}, "after_unknown": {}},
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

# reference の宣言（PLAN-RSC-05）に当たらない名前のファイル。1つの instance の分岐だけを見る。
ref_with(rcs) := plan_of("tmp/tf-policy/x.json", rcs)

reference_with(rcs) := plan_of("tmp/tf-policy/account-baseline.json", rcs)

test_pass_reference if {
	count(denies(reference)) == 0
}

# 実 plan（env の root）。apply の後の読み戻しは no-op で、after に値を持つ。
test_pass_real_plan_readback if {
	every env in ["security", "log-archive", "dev", "stg", "prd", "sandbox"] {
		rcs := [noop(r) | some r in member("module.account_baseline", env)]
		count(denies(plan_of(sprintf("tmp/ci-policy/%s-workload.json", [env]), rcs))) == 0
	}
}

noop(r) := object.union(r, {"change": object.union(r.change, {"actions": ["no-op"]})})

# apply の後の読み戻しでも、値が BASIC なら落ちる（no-op を値の検査から外さない）。
test_violation_real_plan_readback_basic if {
	bad := noop(rsc("module.account_baseline", "us-east-1", {"scan_type": "BASIC", "rule": []}))
	rcs := [noop(analyzer("module.account_baseline", "dev")), noop(good("module.account_baseline", "ap-northeast-1")), bad]
	msgs := denies(plan_of("tmp/ci-policy/dev-workload.json", rcs))
	only("[PLAN-RSC-02]", msgs)
	some m in msgs
	contains(m, bad.address)
}

test_pass_with_other_usecase_plans if {
	other := plan_of("tmp/tf-policy/image-registry.json", [{"address": "module.x.aws_ecr_repository.this", "mode": "managed", "type": "aws_ecr_repository", "change": {"actions": ["create"], "after": {}, "after_unknown": {}}}])
	count(denies(array.concat(reference, other))) == 0
}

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
		{"scan_type": "ENHANCED", "rule": [{"scan_frequency": "CONTINUOUS_SCAN", "repository_filter": {"filter": "*", "filter_type": "WILDCARD"}}]},
	] {
		rcs := [analyzer("module.account_baseline_dev", "dev"), rsc("module.account_baseline_dev", "ap-northeast-1", after), good("module.account_baseline_dev", "us-east-1")]
		only("[PLAN-RSC-02]", denies(ref_with(rcs)))
	}
}

test_violation_nested_unknown_in_rule if {
	base := good("module.account_baseline_dev", "ap-northeast-1")
	bad := object.union(base, {"change": object.union(base.change, {"after_unknown": {"rule": [{"repository_filter": [{"filter": true}]}]}})})
	msgs := denies(ref_with([analyzer("module.account_baseline_dev", "dev"), bad, good("module.account_baseline_dev", "us-east-1")]))
	some m in msgs
	startswith(m, "[PLAN-RSC-03]")
	contains(m, bad.address)
	contains(m, " の rule が")
}

test_violation_unknown if {
	every key in ["scan_type", "rule", "region"] {
		bad := object.union(good("module.account_baseline_dev", "ap-northeast-1"), {"change": object.union(good("module.account_baseline_dev", "ap-northeast-1").change, {"after_unknown": {key: true}})})
		fixture_has("[PLAN-RSC-03]", denies(ref_with([analyzer("module.account_baseline_dev", "dev"), bad, good("module.account_baseline_dev", "us-east-1")])))
	}
}

# --- PLAN-RSC-04 ---

# analyzer の無い instance の設定は、ほかの instance が正しくても検査の外に落とさない。
test_violation_config_without_instance if {
	orphan := rsc("module.account_baseline_sandbox", "us-east-1", {"scan_type": "BASIC", "rule": []})
	msgs := denies(plan_of("tmp/ci-policy/dev-workload.json", array.concat(member("module.account_baseline", "dev"), [orphan])))
	only("[PLAN-RSC-04]", msgs)
	some m in msgs
	contains(m, orphan.address)
}

# reference の plan は、宣言した instance と env の組がすべて在る。1つ欠けると落ちる。
test_violation_reference_instance_missing if {
	every missing in ["module.account_baseline_dev", "module.account_baseline_sandbox", "module.account_baseline_admin"] {
		rcs := [r | some r in reference[0].contents.resource_changes; not startswith(r.address, sprintf("%s.", [missing]))]
		msgs := denies(reference_with(rcs))
		only("[PLAN-RSC-05]", msgs)
		some m in msgs
		contains(m, missing)
	}
}

# reference の instance の env が宣言と違えば落ちる。
test_violation_reference_instance_env_mismatch if {
	rcs := array.concat(
		array.concat(member("module.account_baseline_dev", "stg"), member("module.account_baseline_sandbox", "sandbox")),
		[analyzer("module.account_baseline_admin", "admin")],
	)
	only("[PLAN-RSC-05]", denies(reference_with(rcs)))
}

test_violation_no_instance if {
	only("[PLAN-RSC-04]", denies(plan_of("tmp/ci-policy/dev-workload.json", [])))
}

# env を analyzer の名前から読めない instance は、どちらの期待にも当てない。
test_violation_env_unreadable if {
	bad := object.union(analyzer("module.account_baseline_dev", "dev"), {"change": {"actions": ["create"], "after": {"analyzer_name": "other"}, "after_unknown": {}}})
	only("[PLAN-RSC-04]", denies(ref_with([bad, good("module.account_baseline_dev", "ap-northeast-1"), good("module.account_baseline_dev", "us-east-1")])))
}

test_violation_decl_malformed if {
	every bad in [
		null, {"type": ""}, {"type": "aws_ecr_registry_scanning_configuration"},
		object.union(rs_decl, {"excluded_envs": "admin"}),
		object.remove(rs_decl, ["reference"]),
		json.patch(rs_decl, [{"op": "replace", "path": "/reference/instances", "value": {}}]),
		object.union(rs_decl, {"reference": {"root": "", "instances": reference_instances}}),
		json.patch(rs_decl, [{"op": "replace", "path": "/reference/instances", "value": {"module.account_baseline_dev": "nope"}}]),
	] {
		msgs := p.deny with input as reference with data.policy_plan.organization_baseline as ob_decl with data.policy_plan.account_baseline as ab_decl with data.policy_plan.registry_scanning as bad
		fixture_has("[PLAN-RSC-00]", msgs)
	}
	every bad_ob in [null, {"unused_regions": {"used_regions": []}}, {"unused_regions": {"used_regions": "us-east-1"}}] {
		msgs := p.deny with input as reference with data.policy_plan.organization_baseline as bad_ob with data.policy_plan.account_baseline as ab_decl with data.policy_plan.registry_scanning as rs_decl
		fixture_has("[PLAN-RSC-00]", msgs)
	}
}

test_declared if {
	data.policy_plan.registry_scanning == rs_decl
}

fixture_has(id, msgs) if {
	some m in msgs
	startswith(m, id)
}

# 組織を対象にする analyzer（security-tooling/ADR-0303）は、account-baseline の instance の目印にしない。security の workload の
# plan は、account-baseline の ACCOUNT の analyzer と、security-tooling の ORGANIZATION の analyzer を両方持つ。
org_analyzer(region, action) := {
	"address": sprintf("module.security_tooling.module.access_analyzer.aws_accessanalyzer_analyzer.this[%q]", [region]),
	"mode": "managed",
	"type": "aws_accessanalyzer_analyzer",
	"change": {"actions": [action], "after": {"analyzer_name": "tabp-organization-external", "region": region, "type": "ORGANIZATION"}, "after_unknown": {}},
}

security_workload(rcs) := plan_of("tmp/tf-policy/security-workload.json", rcs)

test_pass_account_and_organization_analyzers if {
	every action in ["create", "no-op"] {
		count(denies(security_workload(array.concat(member("module.account_baseline", "security"), [org_analyzer("ap-northeast-1", action), org_analyzer("us-east-1", action)])))) == 0
	}
}

test_violation_organization_analyzer_only if {
	msgs := denies(security_workload([org_analyzer("ap-northeast-1", "create"), good("module.account_baseline", "ap-northeast-1"), good("module.account_baseline", "us-east-1")]))
	"[PLAN-RSC-04] 入力に account-baseline の instance（aws_accessanalyzer_analyzer の変更）がありません。registry のスキャンの設定を確かめる相手がいません" in msgs
	count({m | some m in msgs; contains(m, "tabp-organization-external")}) == 0
}

# type が ACCOUNT でない account-baseline の analyzer は目印にならず、設定は相手を欠く。
test_violation_account_baseline_analyzer_not_account_type if {
	a := json.patch(analyzer("module.account_baseline", "security"), [{"op": "replace", "path": "/change/after/type", "value": "ORGANIZATION"}])
	msgs := denies(security_workload([a, good("module.account_baseline", "ap-northeast-1"), good("module.account_baseline", "us-east-1")]))
	fixture_has(sprintf("[PLAN-RSC-04] tmp/tf-policy/security-workload.json: %s に対応する account-baseline の instance", ["module.account_baseline.module.registry_scanning[0].aws_ecr_registry_scanning_configuration.this[\"ap-northeast-1\"]"]), msgs)
}

fixture_has(prefix, msgs) if {
	some m in msgs
	startswith(m, prefix)
}

# type が ACCOUNT でない analyzer（欄が無いもの、内部アクセスの analyzer）は目印にしない。目印が0件になり、両リージョンの設定に
# 対応する instance が無いことを報告する。
test_violation_non_account_types_not_markers if {
	every typed in [
		json.patch(analyzer("module.account_baseline", "security"), [{"op": "remove", "path": "/change/after/type"}]),
		json.patch(analyzer("module.account_baseline", "security"), [{"op": "replace", "path": "/change/after/type", "value": "ACCOUNT_INTERNAL_ACCESS"}]),
	] {
		msgs := denies(security_workload([typed, good("module.account_baseline", "ap-northeast-1"), good("module.account_baseline", "us-east-1")]))
		msgs == {
			"[PLAN-RSC-04] 入力に account-baseline の instance（aws_accessanalyzer_analyzer の変更）がありません。registry のスキャンの設定を確かめる相手がいません",
			"[PLAN-RSC-04] tmp/tf-policy/security-workload.json: module.account_baseline.module.registry_scanning[0].aws_ecr_registry_scanning_configuration.this[\"ap-northeast-1\"] に対応する account-baseline の instance（aws_accessanalyzer_analyzer の変更）がありません",
			"[PLAN-RSC-04] tmp/tf-policy/security-workload.json: module.account_baseline.module.registry_scanning[0].aws_ecr_registry_scanning_configuration.this[\"us-east-1\"] に対応する account-baseline の instance（aws_accessanalyzer_analyzer の変更）がありません",
		}
	}
}
