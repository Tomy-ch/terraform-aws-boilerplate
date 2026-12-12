package plan.stateful_protection_test

import data.plan.fixture
import data.plan.stateful_protection

decl := {"protected_types": ["aws_s3_bucket", "aws_s3_bucket_lifecycle_configuration", "aws_ecr_lifecycle_policy"], "allow": {}}

bucket := "module.state_backend.module.s3.aws_s3_bucket.this"

change(address, type, actions) := {"address": address, "type": type, "change": {"actions": actions}}

plan_at(path, rcs) := [{"path": path, "contents": {"resource_changes": rcs}}]

plan_with_state(path, rcs, addresses) := [{"path": path, "contents": {
	"resource_changes": rcs,
	"prior_state": {"values": {"root_module": {"child_modules": [{"address": "module.state_backend", "resources": [{"address": a, "mode": "managed"} | some a in addresses]}]}}},
}}]

test_violation_delete_of_protected_type if {
	msgs := stateful_protection.deny with input as fixture.plan([change(bucket, "aws_s3_bucket", ["delete"])]) with data.policy_plan.stateful_protection as decl
	fixture.has("[PLAN-STATE-01]", msgs)
}

test_violation_replace_of_protected_type if {
	msgs := stateful_protection.deny with input as fixture.plan([change(bucket, "aws_s3_bucket", ["delete", "create"])]) with data.policy_plan.stateful_protection as decl
	some m in msgs
	contains(m, "[PLAN-STATE-01]")
	contains(m, "置換")
}

test_violation_create_before_destroy_replace if {
	msgs := stateful_protection.deny with input as fixture.plan([change(bucket, "aws_s3_bucket", ["create", "delete"])]) with data.policy_plan.stateful_protection as decl
	fixture.has("[PLAN-STATE-01]", msgs)
}

test_pass_delete_of_unprotected_type if {
	msgs := stateful_protection.deny with input as fixture.plan([change("aws_iam_role.x", "aws_iam_role", ["delete"])]) with data.policy_plan.stateful_protection as decl
	count(msgs) == 0
}

test_pass_update_of_protected_type if {
	msgs := stateful_protection.deny with input as fixture.plan([change(bucket, "aws_s3_bucket", ["update"]), change("b", "aws_s3_bucket", ["no-op"])]) with data.policy_plan.stateful_protection as decl
	count(msgs) == 0
}

test_pass_data_source_is_not_a_removal if {
	rc := object.union(change(bucket, "aws_s3_bucket", ["delete"]), {"mode": "data"})
	msgs := stateful_protection.deny with input as fixture.plan([rc]) with data.policy_plan.stateful_protection as decl
	count(msgs) == 0
}

# 宣言（decl.json）を差し替えずに読む。state の鍵の2型が保護の対象から外れると、ここが落ちる。
test_violation_delete_of_state_key_under_declaration if {
	msgs := stateful_protection.deny with input as plan_at("tmp/ci-plan/admin-identity.json", [
		change("module.state_backend.module.kms.aws_kms_key.this", "aws_kms_key", ["delete"]),
		change("module.state_backend.module.kms.aws_kms_key_policy.this", "aws_kms_key_policy", ["delete"]),
	])
	count({m | some m in msgs; contains(m, "[PLAN-STATE-01]")}) == 2
}

# 宣言（decl.json と層の宣言の singletons）を差し替えずに読む。account-baseline の宣言に在る型が保護の対象から外れると、ここが落ちる。
account_baseline_types := (({t | some t, owners in data.layer_decl.singletons; "account-baseline" in owners} | {t | some t in data.policy_plan.account_baseline.regional}) | {t | some t in data.policy_plan.account_baseline.config}) | {"aws_iam_service_linked_role"}

test_pass_account_baseline_types_are_protected if {
	count({t | some t, owners in data.layer_decl.singletons; "account-baseline" in owners}) > 0
	data.policy_plan.account_baseline.public_access_block in account_baseline_types
	count(account_baseline_types - {t | some t in data.policy_plan.stateful_protection.protected_types}) == 0
}

test_violation_delete_of_account_baseline_settings_under_declaration if {
	msgs := stateful_protection.deny with input as plan_at("tmp/ci-plan/dev.json", [change(sprintf("module.account_baseline.%s.this", [t]), t, ["delete"]) | some t in account_baseline_types])
	count({m | some m in msgs; contains(m, "[PLAN-STATE-01]")}) == count(account_baseline_types)
}

# 宣言（decl.json）を差し替えずに読む。security の Macie の session（security-tooling/ADR-0403 決定3）が保護の対象から外れると、
# ここが落ちる。
macie_sessions := [sprintf("module.security_tooling.module.macie.aws_macie2_account.this[%q]", [r]) | some r in ["ap-northeast-1", "us-east-1"]]

test_violation_delete_and_replace_of_macie_session_under_declaration if {
	every actions in [["delete"], ["delete", "create"], ["create", "delete"]] {
		msgs := stateful_protection.deny with input as plan_at("tmp/ci-plan/security.json", [change(a, "aws_macie2_account", actions) | some a in macie_sessions])
		count({m | some m in msgs; contains(m, "[PLAN-STATE-01]")}) == count(macie_sessions)
	}
}

# 層の宣言（conftest/hcl/layer/decl.json）の Macie の2つの型が、security-tooling だけを持ち主にし、attachment 型でないこと。
# conftest/hcl/layer/singleton_test.rego の写しはこれと同じ値を持つ。
test_pass_macie_types_are_security_tooling_singletons if {
	every t in ["aws_macie2_account", "aws_macie2_organization_configuration"] {
		data.layer_decl.singletons[t] == ["security-tooling"]
		data.layer_decl.not_attachments[t] != ""
		not data.layer_decl.attachments[t]
	}
}

test_pass_update_of_macie_session_under_declaration if {
	msgs := stateful_protection.deny with input as plan_at("tmp/ci-plan/security.json", [change(a, "aws_macie2_account", ["update"]) | some a in macie_sessions])
	count({m | some m in msgs; contains(m, "[PLAN-STATE-01]")}) == 0
}

test_pass_allowed_removal_in_its_root if {
	d := {"protected_types": ["aws_s3_bucket", "aws_s3_bucket_lifecycle_configuration", "aws_ecr_lifecycle_policy"], "allow": {"admin-identity": [{"address": bucket, "reason": "作り直す"}]}}
	msgs := stateful_protection.deny with input as plan_at("tmp/ci-plan/admin-identity.json", [change(bucket, "aws_s3_bucket", ["delete"])]) with data.policy_plan.stateful_protection as d
	count(msgs) == 0
}

test_violation_allow_of_another_root_does_not_apply if {
	d := {"protected_types": ["aws_s3_bucket", "aws_s3_bucket_lifecycle_configuration", "aws_ecr_lifecycle_policy"], "allow": {"workload": [{"address": bucket, "reason": "作り直す"}]}}
	msgs := stateful_protection.deny with input as plan_at("tmp/ci-plan/admin-identity.json", [change(bucket, "aws_s3_bucket", ["delete"])]) with data.policy_plan.stateful_protection as d
	fixture.has("[PLAN-STATE-01] tmp/ci-plan/admin-identity.json", msgs)
}

test_violation_unmatched_allow_entry_in_state if {
	d := {"protected_types": ["aws_s3_bucket", "aws_s3_bucket_lifecycle_configuration", "aws_ecr_lifecycle_policy"], "allow": {"admin-identity": [{"address": bucket, "reason": "作り直す"}]}}
	msgs := stateful_protection.deny with input as plan_with_state("tmp/ci-plan/admin-identity.json", [change(bucket, "aws_s3_bucket", ["no-op"])], [bucket]) with data.policy_plan.stateful_protection as d
	fixture.has("[PLAN-STATE-02]", msgs)
	not fixture.has("[PLAN-STATE-11]", msgs)
}

test_violation_allow_entry_absent_from_state if {
	d := {"protected_types": ["aws_s3_bucket", "aws_s3_bucket_lifecycle_configuration", "aws_ecr_lifecycle_policy"], "allow": {"admin-identity": [{"address": bucket, "reason": "手放す"}]}}
	other := "module.state_backend.module.kms.aws_kms_key.this"
	msgs := stateful_protection.deny with input as plan_with_state("tmp/ci-plan/admin-identity.json", [change(other, "aws_kms_key", ["no-op"])], [other]) with data.policy_plan.stateful_protection as d
	fixture.has("[PLAN-STATE-11] tmp/ci-plan/admin-identity.json: 許可の宣言 module.state_backend.module.s3.aws_s3_bucket.this", msgs)
	not fixture.has("[PLAN-STATE-02]", msgs)
}

test_violation_allow_entry_without_prior_state if {
	d := {"protected_types": ["aws_s3_bucket", "aws_s3_bucket_lifecycle_configuration", "aws_ecr_lifecycle_policy"], "allow": {"admin-identity": [{"address": bucket, "reason": "作り直す"}]}}
	msgs := stateful_protection.deny with input as plan_at("tmp/ci-plan/admin-identity.json", [change(bucket, "aws_s3_bucket", ["create"])]) with data.policy_plan.stateful_protection as d
	fixture.has("[PLAN-STATE-11]", msgs)
	not fixture.has("[PLAN-STATE-02]", msgs)
}

test_violation_allow_entry_only_inside_resource_values if {
	d := {"protected_types": ["aws_s3_bucket", "aws_s3_bucket_lifecycle_configuration", "aws_ecr_lifecycle_policy"], "allow": {"admin-identity": [{"address": bucket, "reason": "手放す"}]}}
	other := "module.state_backend.module.kms.aws_kms_key.this"
	in_values := [{"path": "tmp/ci-plan/admin-identity.json", "contents": {
		"resource_changes": [change(other, "aws_kms_key", ["no-op"])],
		"prior_state": {"values": {"root_module": {"resources": [{"address": other, "mode": "managed", "values": {"tags": {"mode": "managed", "address": bucket}}}]}}},
	}}]
	msgs := stateful_protection.deny with input as in_values with data.policy_plan.stateful_protection as d
	fixture.has("[PLAN-STATE-11]", msgs)
	not fixture.has("[PLAN-STATE-02]", msgs)
}

test_violation_allow_entry_in_root_and_nested_modules_is_in_state if {
	d := {"protected_types": ["aws_s3_bucket", "aws_s3_bucket_lifecycle_configuration", "aws_ecr_lifecycle_policy"], "allow": {"admin-identity": [{"address": "aws_s3_bucket.root", "reason": "作り直す"}, {"address": bucket, "reason": "作り直す"}]}}
	nested := [{"path": "tmp/ci-plan/admin-identity.json", "contents": {
		"resource_changes": [change("aws_s3_bucket.root", "aws_s3_bucket", ["no-op"]), change(bucket, "aws_s3_bucket", ["no-op"])],
		"prior_state": {"values": {"root_module": {
			"resources": [{"address": "aws_s3_bucket.root", "mode": "managed"}],
			"child_modules": [{"address": "module.state_backend", "child_modules": [{"address": "module.state_backend.module.s3", "resources": [{"address": bucket, "mode": "managed"}]}]}],
		}}},
	}}]
	msgs := stateful_protection.deny with input as nested with data.policy_plan.stateful_protection as d
	count({m | some m in msgs; startswith(m, "[PLAN-STATE-02]")}) == 2
	not fixture.has("[PLAN-STATE-11]", msgs)
}

test_violation_allow_entries_in_and_out_of_state_split_into_02_and_11 if {
	gone := "module.state_backend.module.kms.aws_kms_key.this"
	d := {"protected_types": ["aws_s3_bucket", "aws_s3_bucket_lifecycle_configuration", "aws_ecr_lifecycle_policy"], "allow": {"admin-identity": [{"address": bucket, "reason": "作り直す"}, {"address": gone, "reason": "手放す"}]}}
	msgs := stateful_protection.deny with input as plan_with_state("tmp/ci-plan/admin-identity.json", [change(bucket, "aws_s3_bucket", ["no-op"])], [bucket]) with data.policy_plan.stateful_protection as d
	fixture.has(sprintf("[PLAN-STATE-02] tmp/ci-plan/admin-identity.json: 許可の宣言 %s が", [bucket]), msgs)
	fixture.has(sprintf("[PLAN-STATE-11] tmp/ci-plan/admin-identity.json: 許可の宣言 %s の", [gone]), msgs)
	count(msgs) == 2
}

test_pass_allow_entry_matching_delete_in_state if {
	d := {"protected_types": ["aws_s3_bucket", "aws_s3_bucket_lifecycle_configuration", "aws_ecr_lifecycle_policy"], "allow": {"admin-identity": [{"address": bucket, "reason": "作り直す"}]}}
	msgs := stateful_protection.deny with input as plan_with_state("tmp/ci-plan/admin-identity.json", [change(bucket, "aws_s3_bucket", ["delete"])], [bucket]) with data.policy_plan.stateful_protection as d
	count(msgs) == 0
}

test_pass_allow_entry_matching_forget_in_state if {
	d := {"protected_types": ["aws_s3_bucket", "aws_s3_bucket_lifecycle_configuration", "aws_ecr_lifecycle_policy"], "allow": {"admin-identity": [{"address": bucket, "reason": "手放す"}]}}
	msgs := stateful_protection.deny with input as plan_with_state("tmp/ci-plan/admin-identity.json", [change(bucket, "aws_s3_bucket", ["forget"])], [bucket]) with data.policy_plan.stateful_protection as d
	count(msgs) == 0
}

test_pass_allow_entry_of_absent_root_is_not_checked if {
	d := {"protected_types": ["aws_s3_bucket", "aws_s3_bucket_lifecycle_configuration", "aws_ecr_lifecycle_policy"], "allow": {"workload": [{"address": bucket, "reason": "作り直す"}]}}
	msgs := stateful_protection.deny with input as plan_at("tmp/ci-plan/admin-identity.json", [change(bucket, "aws_s3_bucket", ["no-op"])]) with data.policy_plan.stateful_protection as d
	count(msgs) == 0
}

test_violation_declaration_without_state_bucket_type if {
	msgs := stateful_protection.deny with input as fixture.plan([]) with data.policy_plan.stateful_protection as {"protected_types": ["aws_kms_key"], "allow": {}}
	fixture.has("[PLAN-STATE-00]", msgs)
}

test_violation_declaration_with_empty_reason if {
	d := {"protected_types": ["aws_s3_bucket", "aws_s3_bucket_lifecycle_configuration", "aws_ecr_lifecycle_policy"], "allow": {"p": [{"address": bucket, "reason": ""}]}}
	msgs := stateful_protection.deny with input as fixture.plan([]) with data.policy_plan.stateful_protection as d
	fixture.has("[PLAN-STATE-00]", msgs)
}

test_violation_declaration_missing if {
	msgs := stateful_protection.deny with input as fixture.plan([]) with data.policy_plan as {}
	fixture.has("[PLAN-STATE-00]", msgs)
}

test_violation_plan_without_resource_changes if {
	msgs := stateful_protection.deny with input as [{"path": "tmp/ci-plan/admin-identity.json", "contents": {"format_version": "1.2"}}] with data.policy_plan.stateful_protection as decl
	fixture.has("[PLAN-STATE-03] tmp/ci-plan/admin-identity.json: resource_changes が配列ではありません", msgs)
}

test_violation_resource_changes_not_array if {
	msgs := stateful_protection.deny with input as [{"path": "p.json", "contents": {"format_version": "1.2", "resource_changes": "abc"}}] with data.policy_plan.stateful_protection as decl
	fixture.has("[PLAN-STATE-03] p.json: resource_changes が配列ではありません", msgs)
}

test_violation_change_without_address if {
	msgs := stateful_protection.deny with input as fixture.plan([{"type": "aws_s3_bucket", "change": {"actions": ["delete"]}}]) with data.policy_plan.stateful_protection as decl
	fixture.has("[PLAN-STATE-03]", msgs)
}

test_violation_removal_without_type if {
	msgs := stateful_protection.deny with input as fixture.plan([{"address": bucket, "change": {"actions": ["delete"]}}]) with data.policy_plan.stateful_protection as decl
	fixture.has("[PLAN-STATE-03]", msgs)
}

test_violation_change_without_actions if {
	msgs := stateful_protection.deny with input as fixture.plan([{"address": bucket, "type": "aws_s3_bucket", "change": {}}]) with data.policy_plan.stateful_protection as decl
	fixture.has("[PLAN-STATE-03]", msgs)
}

test_pass_well_formed_changes if {
	msgs := stateful_protection.deny with input as fixture.plan([change("aws_iam_role.x", "aws_iam_role", ["create"])]) with data.policy_plan.stateful_protection as decl
	count(msgs) == 0
}

test_pass_root_of_nested_path if {
	stateful_protection.root_of("a/b/state-backend.json") == "state-backend"
	stateful_protection.root_of("p.json") == "p"
}

lifecycle := "module.state_backend.module.s3.aws_s3_bucket_lifecycle_configuration.this"

lifecycle_decl := {"protected_types": ["aws_s3_bucket", "aws_s3_bucket_lifecycle_configuration", "aws_ecr_lifecycle_policy"], "allow": {}}

rule(noncurrent, current) := {
	"id": "r",
	"status": "Enabled",
	"noncurrent_version_expiration": [{"noncurrent_days": noncurrent}],
	"expiration": [{"days": current}],
}

lifecycle_change(actions, before_rules, after_rules) := {
	"address": lifecycle,
	"type": "aws_s3_bucket_lifecycle_configuration",
	"change": {"actions": actions, "before": {"rule": before_rules}, "after": {"rule": after_rules}},
}

lifecycle_update(before_rules, after_rules) := lifecycle_change(["update"], before_rules, after_rules)

test_violation_shortened_noncurrent_days if {
	msgs := stateful_protection.deny with input as fixture.plan([lifecycle_update([rule(90, 0)], [rule(1, 0)])]) with data.policy_plan.stateful_protection as lifecycle_decl
	fixture.has("[PLAN-STATE-04]", msgs)
}

test_violation_shortened_current_days if {
	msgs := stateful_protection.deny with input as fixture.plan([lifecycle_update([rule(7, 7)], [rule(7, 3)])]) with data.policy_plan.stateful_protection as lifecycle_decl
	fixture.has("[PLAN-STATE-04]", msgs)
}

test_violation_current_expiration_added if {
	msgs := stateful_protection.deny with input as fixture.plan([lifecycle_update([rule(90, 0)], [rule(90, 365)])]) with data.policy_plan.stateful_protection as lifecycle_decl
	fixture.has("[PLAN-STATE-04]", msgs)
}

test_violation_shortened_by_a_renamed_rule if {
	renamed := object.union(rule(1, 0), {"id": "other"})
	msgs := stateful_protection.deny with input as fixture.plan([lifecycle_update([rule(90, 0)], [renamed])]) with data.policy_plan.stateful_protection as lifecycle_decl
	fixture.has("[PLAN-STATE-04]", msgs)
}

test_violation_enabling_a_shorter_disabled_rule if {
	disabled := object.union(rule(1, 0), {"id": "d", "status": "Disabled"})
	enabled := object.union(disabled, {"status": "Enabled"})
	msgs := stateful_protection.deny with input as fixture.plan([lifecycle_update([rule(90, 0), disabled], [rule(90, 0), enabled])]) with data.policy_plan.stateful_protection as lifecycle_decl
	fixture.has("[PLAN-STATE-04]", msgs)
}

test_violation_shortening_by_replace_needs_its_own_allow if {
	d := object.union(lifecycle_decl, {"allow": {"p": [{"address": lifecycle, "reason": "作り直す"}]}})
	msgs := stateful_protection.deny with input as fixture.plan([lifecycle_change(["delete", "create"], [rule(90, 0)], [rule(30, 0)])]) with data.policy_plan.stateful_protection as d
	fixture.has("[PLAN-STATE-04]", msgs)
}

test_violation_unmatched_shorten_allow_entry if {
	d := object.union(lifecycle_decl, {"shorten_allow": {"admin-identity": [{"address": lifecycle, "reason": "保持日数を見直す"}]}})
	msgs := stateful_protection.deny with input as plan_at("tmp/ci-plan/admin-identity.json", [lifecycle_update([rule(90, 0)], [rule(120, 0)])]) with data.policy_plan.stateful_protection as d
	fixture.has("[PLAN-STATE-05]", msgs)
}

test_violation_shorten_allow_with_empty_reason if {
	d := object.union(lifecycle_decl, {"shorten_allow": {"p": [{"address": lifecycle, "reason": ""}]}})
	msgs := stateful_protection.deny with input as fixture.plan([]) with data.policy_plan.stateful_protection as d
	fixture.has("[PLAN-STATE-00]", msgs)
}

test_violation_shorten_allow_not_an_object if {
	d := object.union(lifecycle_decl, {"shorten_allow": []})
	msgs := stateful_protection.deny with input as fixture.plan([]) with data.policy_plan.stateful_protection as d
	fixture.has("[PLAN-STATE-00]", msgs)
}

test_pass_allowed_shortening_in_its_root if {
	d := object.union(lifecycle_decl, {"shorten_allow": {"admin-identity": [{"address": lifecycle, "reason": "保持日数を見直す"}]}})
	msgs := stateful_protection.deny with input as plan_at("tmp/ci-plan/admin-identity.json", [lifecycle_update([rule(90, 0)], [rule(30, 0)])]) with data.policy_plan.stateful_protection as d
	count(msgs) == 0
}

test_violation_shorten_allow_of_another_root_does_not_apply if {
	d := object.union(lifecycle_decl, {"shorten_allow": {"workload": [{"address": lifecycle, "reason": "保持日数を見直す"}]}})
	msgs := stateful_protection.deny with input as plan_at("tmp/ci-plan/admin-identity.json", [lifecycle_update([rule(90, 0)], [rule(30, 0)])]) with data.policy_plan.stateful_protection as d
	fixture.has("[PLAN-STATE-04] tmp/ci-plan/admin-identity.json", msgs)
}

test_pass_lengthened_or_unchanged_days if {
	rcs := [lifecycle_update([rule(90, 0)], [rule(120, 0)]), lifecycle_update([rule(90, 0)], [rule(90, 0)])]
	msgs := stateful_protection.deny with input as fixture.plan(rcs) with data.policy_plan.stateful_protection as lifecycle_decl
	count(msgs) == 0
}

test_pass_created_lifecycle_has_no_before if {
	rc := {"address": lifecycle, "type": "aws_s3_bucket_lifecycle_configuration", "change": {"actions": ["create"], "before": null, "after": {"rule": [rule(90, 0)]}}}
	msgs := stateful_protection.deny with input as fixture.plan([rc]) with data.policy_plan.stateful_protection as lifecycle_decl
	count(msgs) == 0
}

test_pass_disabling_or_removing_rules_keeps_versions if {
	disabled := object.union(rule(1, 0), {"status": "Disabled"})
	rcs := [lifecycle_update([rule(90, 0)], [disabled]), lifecycle_update([rule(90, 0)], [])]
	msgs := stateful_protection.deny with input as fixture.plan(rcs) with data.policy_plan.stateful_protection as lifecycle_decl
	count(msgs) == 0
}

test_violation_declaration_without_lifecycle_type if {
	msgs := stateful_protection.deny with input as fixture.plan([lifecycle_update([rule(90, 0)], [rule(1, 0)])]) with data.policy_plan.stateful_protection as {"protected_types": ["aws_s3_bucket"], "allow": {}}
	fixture.has("[PLAN-STATE-00]", msgs)
}

test_pass_shortening_of_another_type if {
	rc := object.union(lifecycle_update([rule(90, 0)], [rule(1, 0)]), {"type": "aws_s3_bucket"})
	msgs := stateful_protection.deny with input as fixture.plan([rc]) with data.policy_plan.stateful_protection as decl
	count(msgs) == 0
}

dated(date) := object.union(rule(90, 0), {"expiration": [{"days": 0, "date": date}]})

test_violation_current_expiration_by_date_added if {
	msgs := stateful_protection.deny with input as fixture.plan([lifecycle_update([rule(90, 0)], [dated("2026-12-01T00:00:00Z")])]) with data.policy_plan.stateful_protection as lifecycle_decl
	fixture.has("[PLAN-STATE-04]", msgs)
}

test_violation_current_expiration_date_moved_earlier if {
	msgs := stateful_protection.deny with input as fixture.plan([lifecycle_update([dated("2027-01-01T00:00:00Z")], [dated("2026-12-01T00:00:00Z")])]) with data.policy_plan.stateful_protection as lifecycle_decl
	fixture.has("[PLAN-STATE-04]", msgs)
}

test_pass_current_expiration_date_moved_later if {
	msgs := stateful_protection.deny with input as fixture.plan([lifecycle_update([dated("2026-12-01T00:00:00Z")], [dated("2027-01-01T00:00:00Z")])]) with data.policy_plan.stateful_protection as lifecycle_decl
	count(msgs) == 0
}

test_pass_removing_the_shortest_of_two_rules_lengthens if {
	shortest := object.union(rule(30, 0), {"id": "s"})
	msgs := stateful_protection.deny with input as fixture.plan([lifecycle_update([rule(90, 0), shortest], [rule(60, 0)])]) with data.policy_plan.stateful_protection as lifecycle_decl
	count(msgs) == 0
}

test_pass_rule_without_status_is_not_enabled if {
	no_status := object.remove(rule(1, 0), ["status"])
	msgs := stateful_protection.deny with input as fixture.plan([lifecycle_update([rule(90, 0)], [no_status])]) with data.policy_plan.stateful_protection as lifecycle_decl
	count(msgs) == 0
}

test_violation_unknown_after_days if {
	rc := object.union(lifecycle_update([rule(90, 0)], [{"id": "r", "status": "Enabled", "noncurrent_version_expiration": [{}], "expiration": [{"days": 0}]}]), {"change": {"after_unknown": {"rule": [{"noncurrent_version_expiration": [{"noncurrent_days": true}]}]}}})
	msgs := stateful_protection.deny with input as fixture.plan([rc]) with data.policy_plan.stateful_protection as lifecycle_decl
	fixture.has("[PLAN-STATE-06]", msgs)
}

test_violation_unknown_after_rules if {
	rc := object.union(lifecycle_update([rule(90, 0)], []), {"change": {"after_unknown": {"rule": true}}})
	msgs := stateful_protection.deny with input as fixture.plan([rc]) with data.policy_plan.stateful_protection as lifecycle_decl
	fixture.has("[PLAN-STATE-06]", msgs)
}

test_pass_unknown_values_of_a_created_lifecycle if {
	rc := {"address": lifecycle, "type": "aws_s3_bucket_lifecycle_configuration", "change": {"actions": ["create"], "before": null, "after": {"rule": [rule(90, 0)]}, "after_unknown": {"rule": [{"expiration": [{"days": true}]}]}}}
	msgs := stateful_protection.deny with input as fixture.plan([rc]) with data.policy_plan.stateful_protection as lifecycle_decl
	count(msgs) == 0
}

test_pass_unknown_values_outside_the_limits if {
	rc := object.union(lifecycle_update([rule(90, 0)], [rule(90, 0)]), {"change": {"after_unknown": {"rule": [{"filter": [{"prefix": true}]}]}}})
	msgs := stateful_protection.deny with input as fixture.plan([rc]) with data.policy_plan.stateful_protection as lifecycle_decl
	count(msgs) == 0
}

other_lifecycle := "module.state_backend.module.s3.aws_s3_bucket_lifecycle_configuration.that"

forgotten := {"address": lifecycle, "type": "aws_s3_bucket_lifecycle_configuration", "change": {"actions": ["forget"], "before": {"rule": [rule(90, 0)]}, "after": null}}

created(rules) := {"address": other_lifecycle, "type": "aws_s3_bucket_lifecycle_configuration", "change": {"actions": ["create"], "before": null, "after": {"rule": rules}}}

test_violation_forget_of_protected_type if {
	msgs := stateful_protection.deny with input as fixture.plan([forgotten]) with data.policy_plan.stateful_protection as lifecycle_decl
	some m in msgs
	contains(m, "[PLAN-STATE-01]")
	contains(m, "管理から除外")
}

test_violation_shortening_by_forget_and_create_at_another_address if {
	d := object.union(lifecycle_decl, {"allow": {"p": [{"address": lifecycle, "reason": "address を替える"}]}})
	msgs := stateful_protection.deny with input as fixture.plan([forgotten, created([rule(1, 0)])]) with data.policy_plan.stateful_protection as d
	fixture.has(sprintf("[PLAN-STATE-04] p.json: %s", [other_lifecycle]), msgs)
}

test_pass_moving_to_another_address_without_shortening if {
	d := object.union(lifecycle_decl, {"allow": {"p": [{"address": lifecycle, "reason": "address を替える"}]}})
	msgs := stateful_protection.deny with input as fixture.plan([forgotten, created([rule(90, 0)])]) with data.policy_plan.stateful_protection as d
	count(msgs) == 0
}

test_violation_shorten_allow_matched_only_in_another_root if {
	d := object.union(lifecycle_decl, {"shorten_allow": {"admin-identity": [{"address": lifecycle, "reason": "保持日数を見直す"}], "workload": [{"address": lifecycle, "reason": "保持日数を見直す"}]}})
	inputs := array.concat(plan_at("tmp/ci-plan/admin-identity.json", [lifecycle_update([rule(90, 0)], [rule(90, 0)])]), plan_at("tmp/ci-plan/workload.json", [lifecycle_update([rule(90, 0)], [rule(30, 0)])]))
	msgs := stateful_protection.deny with input as inputs with data.policy_plan.stateful_protection as d
	fixture.has("[PLAN-STATE-05] tmp/ci-plan/admin-identity.json", msgs)
	count(msgs) == 1
}

test_pass_shorten_allow_entry_of_absent_root_is_not_checked if {
	d := object.union(lifecycle_decl, {"shorten_allow": {"workload": [{"address": lifecycle, "reason": "保持日数を見直す"}]}})
	msgs := stateful_protection.deny with input as plan_at("tmp/ci-plan/admin-identity.json", [lifecycle_update([rule(90, 0)], [rule(90, 0)])]) with data.policy_plan.stateful_protection as d
	count(msgs) == 0
}

test_violation_shorten_allow_address_not_a_string if {
	d := object.union(lifecycle_decl, {"shorten_allow": {"p": [{"address": 1, "reason": "保持日数を見直す"}]}})
	msgs := stateful_protection.deny with input as fixture.plan([]) with data.policy_plan.stateful_protection as d
	fixture.has("[PLAN-STATE-00]", msgs)
}

deleted := object.union(forgotten, {"change": {"actions": ["delete"]}})

moving_allow := object.union(lifecycle_decl, {"allow": {"p": [{"address": lifecycle, "reason": "address を替える"}]}})

test_violation_shortening_by_delete_and_create_at_another_address if {
	msgs := stateful_protection.deny with input as fixture.plan([deleted, created([rule(1, 0)])]) with data.policy_plan.stateful_protection as moving_allow
	fixture.has(sprintf("[PLAN-STATE-04] p.json: %s", [other_lifecycle]), msgs)
}

test_pass_update_beside_a_forget_is_compared_with_its_own_before if {
	updated := object.union(lifecycle_update([rule(30, 0)], [rule(60, 0)]), {"address": other_lifecycle})
	replaced := object.union(lifecycle_change(["delete", "create"], [rule(30, 0)], [rule(60, 0)]), {"address": "module.x.aws_s3_bucket_lifecycle_configuration.y"})
	d := object.union(lifecycle_decl, {"allow": {"p": [{"address": lifecycle, "reason": "外す"}, {"address": "module.x.aws_s3_bucket_lifecycle_configuration.y", "reason": "作り直す"}]}})
	msgs := stateful_protection.deny with input as fixture.plan([forgotten, updated, replaced]) with data.policy_plan.stateful_protection as d
	count(msgs) == 0
}

test_violation_unknown_values_of_a_paired_create if {
	rc := object.union(created([rule(90, 0)]), {"change": {"after_unknown": {"rule": [{"noncurrent_version_expiration": [{"noncurrent_days": true}]}]}}})
	msgs := stateful_protection.deny with input as fixture.plan([forgotten, rc]) with data.policy_plan.stateful_protection as moving_allow
	fixture.has("[PLAN-STATE-06]", msgs)
}

unknown_after(au) := object.union(lifecycle_update([rule(90, 0)], [rule(90, 0)]), {"change": {"after_unknown": {"rule": au}}})

test_violation_unknown_after_rule_element if {
	msgs := stateful_protection.deny with input as fixture.plan([unknown_after([true])]) with data.policy_plan.stateful_protection as lifecycle_decl
	fixture.has("[PLAN-STATE-06]", msgs)
}

test_violation_unknown_after_status if {
	msgs := stateful_protection.deny with input as fixture.plan([unknown_after([{"status": true}])]) with data.policy_plan.stateful_protection as lifecycle_decl
	fixture.has("[PLAN-STATE-06]", msgs)
}

test_violation_unknown_after_expiration_block if {
	msgs := stateful_protection.deny with input as fixture.plan([unknown_after([{"expiration": true}])]) with data.policy_plan.stateful_protection as lifecycle_decl
	fixture.has("[PLAN-STATE-06]", msgs)
}

test_violation_unknown_after_expiration_element if {
	msgs := stateful_protection.deny with input as fixture.plan([unknown_after([{"expiration": [true]}])]) with data.policy_plan.stateful_protection as lifecycle_decl
	fixture.has("[PLAN-STATE-06]", msgs)
}

test_pass_unknown_non_limit_attribute_inside_a_limit_block if {
	au := [{"expiration": [{"expired_object_delete_marker": true}], "noncurrent_version_expiration": [{"newer_noncurrent_versions": true}]}]
	msgs := stateful_protection.deny with input as fixture.plan([unknown_after(au)]) with data.policy_plan.stateful_protection as lifecycle_decl
	count(msgs) == 0
}

test_pass_empty_or_null_date_is_not_a_limit if {
	rcs := [lifecycle_update([rule(90, 0)], [dated("")]), lifecycle_update([rule(90, 0)], [dated(null)])]
	msgs := stateful_protection.deny with input as fixture.plan(rcs) with data.policy_plan.stateful_protection as lifecycle_decl
	count(msgs) == 0
}

test_violation_earlier_date_written_with_an_offset if {
	msgs := stateful_protection.deny with input as fixture.plan([lifecycle_update([dated("2026-11-30T20:00:00Z")], [dated("2026-12-01T00:00:00+09:00")])]) with data.policy_plan.stateful_protection as lifecycle_decl
	fixture.has("[PLAN-STATE-04]", msgs)
}

test_pass_same_date_written_with_an_offset if {
	msgs := stateful_protection.deny with input as fixture.plan([lifecycle_update([dated("2026-12-01T00:00:00Z")], [dated("2026-12-01T09:00:00+09:00")])]) with data.policy_plan.stateful_protection as lifecycle_decl
	count(msgs) == 0
}

test_violation_unreadable_date if {
	msgs := stateful_protection.deny with input as fixture.plan([lifecycle_update([rule(90, 0)], [dated("2026-12-01")])]) with data.policy_plan.stateful_protection as lifecycle_decl
	fixture.has("[PLAN-STATE-06]", msgs)
}

on_bucket(rc, bucket) := object.union(rc, {"change": {"after": {"bucket": bucket}}})

test_violation_two_lifecycles_on_one_bucket if {
	rcs := [on_bucket(lifecycle_update([rule(90, 0)], [rule(90, 0)]), "b"), on_bucket(created([rule(1, 0)]), "b")]
	msgs := stateful_protection.deny with input as fixture.plan(rcs) with data.policy_plan.stateful_protection as lifecycle_decl
	fixture.has("[PLAN-STATE-07]", msgs)
}

test_pass_lifecycles_on_different_buckets if {
	rcs := [on_bucket(lifecycle_update([rule(90, 0)], [rule(90, 0)]), "b"), on_bucket(created([rule(7, 7)]), "c")]
	msgs := stateful_protection.deny with input as fixture.plan(rcs) with data.policy_plan.stateful_protection as lifecycle_decl
	count(msgs) == 0
}

test_pass_moving_a_lifecycle_of_one_bucket if {
	moved_out := object.union(deleted, {"change": {"before": {"bucket": "b"}}})
	msgs := stateful_protection.deny with input as fixture.plan([moved_out, on_bucket(created([rule(90, 0)]), "b")]) with data.policy_plan.stateful_protection as moving_allow
	count(msgs) == 0
}

bucket_update(before_rules, after_rules) := {
	"address": bucket,
	"type": "aws_s3_bucket",
	"change": {"actions": ["update"], "before": {"lifecycle_rule": before_rules}, "after": {"lifecycle_rule": after_rules}},
}

inline_rule := {"enabled": true, "noncurrent_version_expiration": [{"days": 1}]}

test_violation_inline_lifecycle_rule if {
	msgs := stateful_protection.deny with input as fixture.plan([bucket_update([], [inline_rule])]) with data.policy_plan.stateful_protection as lifecycle_decl
	fixture.has("[PLAN-STATE-08]", msgs)
}

test_violation_inline_lifecycle_rule_on_a_created_bucket if {
	rc := {"address": bucket, "type": "aws_s3_bucket", "change": {"actions": ["create"], "before": null, "after": {"lifecycle_rule": [inline_rule]}}}
	msgs := stateful_protection.deny with input as fixture.plan([rc]) with data.policy_plan.stateful_protection as lifecycle_decl
	fixture.has("[PLAN-STATE-08]", msgs)
}

test_pass_unchanged_lifecycle_rule_read_from_the_bucket if {
	msgs := stateful_protection.deny with input as fixture.plan([bucket_update([inline_rule], [inline_rule]), bucket_update([], [])]) with data.policy_plan.stateful_protection as lifecycle_decl
	count(msgs) == 0
}

test_violation_shorten_allow_entries_not_an_array if {
	d := object.union(lifecycle_decl, {"shorten_allow": {"p": {"x": {"address": lifecycle, "reason": "保持日数を見直す"}}}})
	msgs := stateful_protection.deny with input as fixture.plan([]) with data.policy_plan.stateful_protection as d
	fixture.has("[PLAN-STATE-00]", msgs)
}

test_violation_shorten_allow_reason_not_a_string if {
	d := object.union(lifecycle_decl, {"shorten_allow": {"p": [{"address": lifecycle, "reason": 1}]}})
	msgs := stateful_protection.deny with input as fixture.plan([]) with data.policy_plan.stateful_protection as d
	fixture.has("[PLAN-STATE-00]", msgs)
}

test_violation_removal_of_protected_lifecycle if {
	rc := {"address": lifecycle, "type": "aws_s3_bucket_lifecycle_configuration", "change": {"actions": ["delete"]}}
	msgs := stateful_protection.deny with input as fixture.plan([rc]) with data.policy_plan.stateful_protection as lifecycle_decl
	fixture.has("[PLAN-STATE-01]", msgs)
}

inline_decl := {"protected_types": array.concat(["aws_s3_bucket", "aws_s3_bucket_lifecycle_configuration", "aws_ecr_lifecycle_policy", "aws_kms_key"], [t | some t, _ in data.policy_plan.inline_arguments]), "allow": {}}

inline_written(empty) := [{"x": "y"}] if empty == []

inline_written(empty) := "{\"Statement\":[]}" if empty == null

inline_change(type, actions, before, after, after_unknown) := {"address": sprintf("module.x.%s.this", [type]), "type": type, "change": {"actions": actions, "before": before, "after": after, "after_unknown": after_unknown}}

test_violation_inline_argument_changed_on_update if {
	count(data.policy_plan.inline_arguments) > 0
	every type, args in data.policy_plan.inline_arguments {
		every arg, empty in args {
			before := data.policy_plan.inline_arguments[type]
			after := object.union(before, {arg: inline_written(empty)})
			msgs := stateful_protection.deny with input as fixture.plan([inline_change(type, ["update"], before, after, {})]) with data.policy_plan.stateful_protection as inline_decl
			fixture.has(sprintf("[PLAN-STATE-08] p.json: module.x.%s.this の %s を書く変更です", [type, arg]), msgs)
		}
	}
}

test_violation_inline_argument_known_on_create if {
	after := {"policy": inline_written(null)}
	msgs := stateful_protection.deny with input as fixture.plan([inline_change("aws_kms_key", ["create"], null, after, {})]) with data.policy_plan.stateful_protection as inline_decl
	fixture.has("[PLAN-STATE-08] p.json: module.x.aws_kms_key.this の policy ", msgs)
}

test_violation_inline_versioning_suspended_on_update if {
	before := {"versioning": [{"enabled": true, "mfa_delete": false}]}
	after := {"versioning": [{"enabled": false, "mfa_delete": false}]}
	msgs := stateful_protection.deny with input as fixture.plan([inline_change("aws_s3_bucket", ["update"], before, after, {})]) with data.policy_plan.stateful_protection as inline_decl
	fixture.has("[PLAN-STATE-08] p.json: module.x.aws_s3_bucket.this の versioning ", msgs)
}

test_violation_inline_argument_unknown_on_update if {
	before := {"policy": "{\"Statement\":[]}"}
	msgs := stateful_protection.deny with input as fixture.plan([inline_change("aws_s3_bucket", ["update"], before, {}, {"policy": true})]) with data.policy_plan.stateful_protection as inline_decl
	fixture.has("[PLAN-STATE-08] p.json: module.x.aws_s3_bucket.this の policy ", msgs)
}

test_violation_inline_argument_kept_on_replace if {
	v := {"policy": inline_written(null)}
	msgs := stateful_protection.deny with input as fixture.plan([inline_change("aws_kms_key", ["delete", "create"], v, v, {})]) with data.policy_plan.stateful_protection as inline_decl
	fixture.has("[PLAN-STATE-08] p.json: module.x.aws_kms_key.this の policy ", msgs)
}

test_violation_inline_message_names_the_argument if {
	after := {"policy": inline_written(null)}
	msgs := stateful_protection.deny with input as fixture.plan([inline_change("aws_kms_key", ["create"], null, after, {})]) with data.policy_plan.stateful_protection as inline_decl
	msgs == {"[PLAN-STATE-08] p.json: module.x.aws_kms_key.this の policy を書く変更です。同じ設定は、それを書く別の resource で書いてください"}
}

# 作成で書かない引数は plan で決まらない。書いた値が決まらない場合と区別できないので通す（ADR-0604 保証しないこと）。
test_pass_inline_unknown_on_create if {
	au := {"policy": true, "versioning": true}
	msgs := stateful_protection.deny with input as fixture.plan([inline_change("aws_s3_bucket", ["create"], null, {}, au)]) with data.policy_plan.stateful_protection as inline_decl
	count(msgs) == 0
}

test_pass_inline_same_as_before if {
	v := {"policy": "{\"Statement\":[]}", "versioning": [{"enabled": true, "mfa_delete": false}]}
	rcs := [inline_change("aws_s3_bucket", ["update"], v, v, {}), inline_change("aws_kms_key", ["no-op"], {"policy": "{}"}, {"policy": "{}"}, {})]
	msgs := stateful_protection.deny with input as fixture.plan(rcs) with data.policy_plan.stateful_protection as inline_decl
	count(msgs) == 0
}

test_pass_inline_outside_protected_types if {
	rcs := [
		inline_change("aws_sqs_queue", ["create"], null, {"policy": "{}"}, {}),
		{"address": "data.aws_s3_bucket.x", "mode": "data", "type": "aws_s3_bucket", "change": {"actions": ["read"], "before": null, "after": {"policy": "{}"}}},
	]
	msgs := stateful_protection.deny with input as fixture.plan(rcs) with data.policy_plan.stateful_protection as inline_decl
	count(msgs) == 0
}

test_pass_inline_on_delete if {
	msgs := stateful_protection.deny with input as fixture.plan([inline_change("aws_kms_key", ["delete"], {"policy": "{}"}, null, {})]) with data.policy_plan.stateful_protection as {"protected_types": ["aws_s3_bucket", "aws_s3_bucket_lifecycle_configuration", "aws_ecr_lifecycle_policy", "aws_kms_key"], "allow": {"p": [{"address": "module.x.aws_kms_key.this", "reason": "鍵を作り直す"}]}}
	count(msgs) == 0
}

test_violation_inline_arguments_missing_empty_or_not_object if {
	every d in [null, ["aws_s3_bucket"], {"aws_s3_bucket": {}}, {"aws_s3_bucket": ["policy"]}, {"aws_s3_bucket": "x"}, {"aws_s3_bucket": {"policy": ""}}, {"aws_kms_key_policy": {"policy": null}}] {
		msgs := stateful_protection.deny with input as fixture.plan([]) with data.policy_plan as object.union(fixture.inline_declaration(d), {"stateful_protection": decl})
		fixture.has("[PLAN-STATE-00] 宣言の policy_plan.inline_arguments", msgs)
	}
	msgs := stateful_protection.deny with input as fixture.plan([]) with data.policy_plan as {"stateful_protection": decl}
	fixture.has("[PLAN-STATE-00] 宣言の policy_plan.inline_arguments", msgs)
}

test_violation_layer_decl_missing if {
	msgs := stateful_protection.deny with input as fixture.plan([]) with data.layer_decl as null
	fixture.has("[PLAN-STATE-00] 層の宣言 data.layer_decl", msgs)
}

test_violation_inline_block_unknown_inside_on_update if {
	v := {"versioning": [{"enabled": true, "mfa_delete": false}]}
	msgs := stateful_protection.deny with input as fixture.plan([inline_change("aws_s3_bucket", ["update"], v, v, {"versioning": [{"enabled": true}]})]) with data.policy_plan.stateful_protection as inline_decl
	fixture.has("[PLAN-STATE-08] p.json: module.x.aws_s3_bucket.this の versioning ", msgs)
}

test_violation_inline_argument_cleared_on_update if {
	every after in [{"policy": null}, {}] {
		msgs := stateful_protection.deny with input as fixture.plan([inline_change("aws_kms_key", ["update"], {"policy": "{}"}, after, {})]) with data.policy_plan.stateful_protection as inline_decl
		fixture.has("[PLAN-STATE-08] p.json: module.x.aws_kms_key.this の policy ", msgs)
	}
}

# 置換の作成も、書かない引数が plan で決まらない。作成と同じく通す（ADR-0604 保証しないこと）。
test_pass_inline_unknown_on_replace if {
	msgs := stateful_protection.deny with input as fixture.plan([inline_change("aws_kms_key", ["delete", "create"], {"policy": "{}"}, {}, {"policy": true})]) with data.policy_plan.stateful_protection as {"protected_types": ["aws_s3_bucket", "aws_s3_bucket_lifecycle_configuration", "aws_ecr_lifecycle_policy", "aws_kms_key"], "allow": {"p": [{"address": "module.x.aws_kms_key.this", "reason": "鍵を作り直す"}]}}
	count(msgs) == 0
}

test_pass_inline_on_forget if {
	msgs := stateful_protection.deny with input as fixture.plan([inline_change("aws_kms_key", ["forget"], {"policy": "{}"}, null, {})]) with data.policy_plan.stateful_protection as {"protected_types": ["aws_s3_bucket", "aws_s3_bucket_lifecycle_configuration", "aws_ecr_lifecycle_policy", "aws_kms_key"], "allow": {"p": [{"address": "module.x.aws_kms_key.this", "reason": "管理から外す"}]}}
	count(msgs) == 0
}

test_pass_inline_declared_but_not_protected if {
	rcs := [
		inline_change("aws_kms_key", ["create"], null, {"policy": inline_written(null)}, {}),
		inline_change("aws_kms_key", ["update"], {"policy": "{}"}, {}, {"policy": true}),
	]
	msgs := stateful_protection.deny with input as fixture.plan(rcs) with data.policy_plan.stateful_protection as decl
	count(msgs) == 0
}

test_pass_inline_data_source_unknown if {
	rc := object.union(inline_change("aws_s3_bucket", ["read"], {"policy": "{}"}, {}, {"policy": true}), {"mode": "data"})
	msgs := stateful_protection.deny with input as fixture.plan([rc]) with data.policy_plan.stateful_protection as inline_decl
	count(msgs) == 0
}

image_decl := {"protected_types": ["aws_s3_bucket", "aws_s3_bucket_lifecycle_configuration", "aws_ecr_lifecycle_policy"], "allow": {}}

image_lifecycle := "module.image_registry.module.repository[\"api\"].aws_ecr_lifecycle_policy.this"

image_policy(n) := json.marshal({"rules": [{
	"rulePriority": 1,
	"selection": {"tagStatus": "tagged", "tagPatternList": ["*"], "countType": "imageCountMoreThan", "countNumber": n},
	"action": {"type": "expire"},
}]})

image_update(before, after) := {"address": image_lifecycle, "type": "aws_ecr_lifecycle_policy", "change": {
	"actions": ["update"],
	"before": {"repository": "tabp-dev/api", "policy": image_policy(before)},
	"after": {"repository": "tabp-dev/api", "policy": image_policy(after)},
}}

test_violation_fewer_retained_images if {
	msgs := stateful_protection.deny with input as fixture.plan([image_update(30, 10)]) with data.policy_plan.stateful_protection as image_decl
	fixture.has("[PLAN-STATE-09]", msgs)
}

test_violation_fewer_retained_images_by_renamed_address if {
	gone := {"address": "module.image_registry.module.repository[\"old\"].aws_ecr_lifecycle_policy.this", "type": "aws_ecr_lifecycle_policy", "change": {
		"actions": ["delete"],
		"before": {"repository": "tabp-dev/api", "policy": image_policy(30)},
		"after": null,
	}}
	made := {"address": image_lifecycle, "type": "aws_ecr_lifecycle_policy", "change": {
		"actions": ["create"],
		"before": null,
		"after": {"repository": "tabp-dev/api", "policy": image_policy(5)},
	}}
	d := object.union(image_decl, {"allow": {"p": [{"address": gone.address, "reason": "論理名を替える"}]}})
	msgs := stateful_protection.deny with input as fixture.plan([gone, made]) with data.policy_plan.stateful_protection as d
	fixture.has("[PLAN-STATE-09]", msgs)
}

test_pass_more_retained_images if {
	msgs := stateful_protection.deny with input as fixture.plan([image_update(10, 30)]) with data.policy_plan.stateful_protection as image_decl
	not fixture.has("[PLAN-STATE-09]", msgs)
}

test_pass_fewer_retained_images_allowed if {
	d := object.union(image_decl, {"shorten_allow": {"p": [{"address": image_lifecycle, "reason": "保持件数を見直す"}]}})
	msgs := stateful_protection.deny with input as fixture.plan([image_update(30, 10)]) with data.policy_plan.stateful_protection as d
	count(msgs) == 0
}

test_violation_declaration_without_image_lifecycle if {
	msgs := stateful_protection.deny with input as fixture.plan([]) with data.policy_plan.stateful_protection as {"protected_types": ["aws_s3_bucket", "aws_s3_bucket_lifecycle_configuration"], "allow": {}}
	fixture.has("[PLAN-STATE-00]", msgs)
}

test_violation_unreadable_retained_images if {
	unknown := {"address": image_lifecycle, "type": "aws_ecr_lifecycle_policy", "change": {
		"actions": ["update"],
		"before": {"repository": "tabp-dev/api", "policy": image_policy(30)},
		"after": {"repository": "tabp-dev/api"},
		"after_unknown": {"policy": true},
	}}
	msgs := stateful_protection.deny with input as fixture.plan([unknown]) with data.policy_plan.stateful_protection as image_decl
	fixture.has("[PLAN-STATE-10]", msgs)
}

test_pass_same_retained_images if {
	msgs := stateful_protection.deny with input as fixture.plan([image_update(30, 30)]) with data.policy_plan.stateful_protection as image_decl
	count(msgs) == 0
}

test_violation_created_lifecycle_repository_unknown if {
	made := {"address": image_lifecycle, "type": "aws_ecr_lifecycle_policy", "change": {
		"actions": ["create"],
		"before": null,
		"after": {"policy": image_policy(5)},
		"after_unknown": {"repository": true},
	}}
	msgs := stateful_protection.deny with input as fixture.plan([made]) with data.policy_plan.stateful_protection as image_decl
	fixture.has("[PLAN-STATE-10]", msgs)
}

# 宣言（decl.json）を差し替えずに読む。
test_violation_delete_replace_forget_of_topic_under_declaration if {
	topic := "module.ops_notification.module.sns.aws_sns_topic.this"
	every actions in [["delete"], ["delete", "create"], ["create", "delete"], ["forget"]] {
		msgs := stateful_protection.deny with input as plan_at("tmp/ci-plan/admin-workload.json", [change(topic, "aws_sns_topic", actions)])
		count({m | some m in msgs; contains(m, "[PLAN-STATE-01]")}) == 1
	}
}

# 組織の trail の置換と削除と forget は、宣言の protected_types により、allow が無ければ落ちる（deployment-identity/ADR-0201
# 決定18）。#51505 の回復は allow に trail を一時に載せるので、allow は空にして読む。
test_violation_delete_replace_forget_of_trail_under_declaration if {
	trail := "module.security_tooling.module.organization_trail.aws_cloudtrail.this"
	d := object.union(object.remove(data.policy_plan.stateful_protection, ["allow"]), {"allow": {}})
	every actions in [["delete"], ["delete", "create"], ["create", "delete"], ["forget"]] {
		msgs := stateful_protection.deny with input as plan_at("tmp/ci-plan/security-workload.json", [change(trail, "aws_cloudtrail", actions)]) with data.policy_plan.stateful_protection as d
		count({m | some m in msgs; contains(m, "[PLAN-STATE-01]")}) == 1
	}
}

test_pass_declared_protected_types if {
	every type in ["aws_sns_topic", "aws_kms_key", "aws_kms_key_policy"] {
		type in data.policy_plan.stateful_protection.protected_types
	}
}

# 宣言の protected_types は、証跡の保管の Object Lock の設定の削除と置換を落とす（audit-evidence/ADR-0101）。
test_violation_delete_or_replace_of_object_lock_configuration if {
	lock := "module.audit_evidence.module.archive.aws_s3_bucket_object_lock_configuration.this"
	every actions in [["delete"], ["delete", "create"]] {
		msgs := stateful_protection.deny with input as fixture.plan([change(lock, "aws_s3_bucket_object_lock_configuration", actions)])
		some m in msgs
		contains(m, "[PLAN-STATE-01]")
		contains(m, lock)
	}
}

# dns-zone の3型。zone を消すと名前が失われ、KSK を置換すると DS record が変わる（dns-zone/ADR-0201）。
dns_zone := "module.dns_zone.module.zone.aws_route53_zone.this"

dns_ksk := "module.dns_zone.module.zone.aws_route53_key_signing_key.this"

dns_dnssec := "module.dns_zone.module.zone.aws_route53_hosted_zone_dnssec.this"

dns_types := {dns_zone: "aws_route53_zone", dns_ksk: "aws_route53_key_signing_key", dns_dnssec: "aws_route53_hosted_zone_dnssec"}

dns_decl := {"protected_types": ["aws_s3_bucket", "aws_s3_bucket_lifecycle_configuration", "aws_ecr_lifecycle_policy", "aws_route53_zone", "aws_route53_key_signing_key", "aws_route53_hosted_zone_dnssec"], "allow": {}}

test_violation_dns_zone_types_delete_and_replace if {
	every address, type in dns_types {
		every actions in [["delete"], ["delete", "create"], ["create", "delete"]] {
			msgs := stateful_protection.deny with input as plan_at("tmp/tf-policy/dns-zone.json", [change(address, type, actions)]) with data.policy_plan.stateful_protection as dns_decl
			fixture.has("[PLAN-STATE-01]", msgs)
		}
	}
}

test_pass_dns_zone_types_allowed_in_their_root if {
	every address, type in dns_types {
		d := object.union(dns_decl, {"allow": {"dns-zone": [{"address": address, "reason": "作り直す"}]}})
		msgs := stateful_protection.deny with input as plan_at("tmp/tf-policy/dns-zone.json", [change(address, type, ["delete", "create"])]) with data.policy_plan.stateful_protection as d
		count(msgs) == 0
	}
}

test_pass_dns_zone_types_in_place_update if {
	every address, type in dns_types {
		msgs := stateful_protection.deny with input as plan_at("tmp/tf-policy/dns-zone.json", [change(address, type, ["update"])]) with data.policy_plan.stateful_protection as dns_decl
		count(msgs) == 0
	}
}

test_violation_dns_zone_types_under_declaration if {
	msgs := stateful_protection.deny with input as plan_at("tmp/tf-policy/dns-zone.json", [
		change(dns_zone, "aws_route53_zone", ["delete"]),
		change(dns_ksk, "aws_route53_key_signing_key", ["delete", "create"]),
		change(dns_dnssec, "aws_route53_hosted_zone_dnssec", ["delete"]),
	])
	count({m | some m in msgs; contains(m, "[PLAN-STATE-01]")}) == 3
}

test_violation_dns_zone_vpc_written if {
	rc := {"address": dns_zone, "type": "aws_route53_zone", "change": {"actions": ["update"], "before": {"vpc": []}, "after": {"vpc": [{"vpc_id": "vpc-0123456789abcdef0"}]}, "after_unknown": {}}}
	d := object.union(data.policy_plan, {"inline_arguments": {"aws_route53_zone": {"vpc": []}}})
	msgs := stateful_protection.deny with input as fixture.plan([rc]) with data.policy_plan as d with data.policy_plan.stateful_protection as dns_decl
	fixture.has("[PLAN-STATE-08]", msgs)
}

test_pass_dns_zone_vpc_unchanged if {
	rc := {"address": dns_zone, "type": "aws_route53_zone", "change": {"actions": ["update"], "before": {"vpc": []}, "after": {"vpc": []}, "after_unknown": {}}}
	d := object.union(data.policy_plan, {"inline_arguments": {"aws_route53_zone": {"vpc": []}}})
	msgs := stateful_protection.deny with input as fixture.plan([rc]) with data.policy_plan as d with data.policy_plan.stateful_protection as dns_decl
	count(msgs) == 0
}

test_violation_dns_zone_vpc_unknown if {
	rc := {"address": dns_zone, "type": "aws_route53_zone", "change": {"actions": ["update"], "before": {"vpc": []}, "after": {"vpc": []}, "after_unknown": {"vpc": true}}}
	d := object.union(data.policy_plan, {"inline_arguments": {"aws_route53_zone": {"vpc": []}}})
	msgs := stateful_protection.deny with input as fixture.plan([rc]) with data.policy_plan as d with data.policy_plan.stateful_protection as dns_decl
	fixture.has("[PLAN-STATE-08]", msgs)
}

test_violation_dns_zone_types_under_real_declaration if {
	msgs := stateful_protection.deny with input as plan_at("tmp/tf-policy/dns-zone.json", [
		change(dns_zone, "aws_route53_zone", ["delete", "create"]),
		change(dns_ksk, "aws_route53_key_signing_key", ["delete", "create"]),
		change(dns_dnssec, "aws_route53_hosted_zone_dnssec", ["delete"]),
	])
	count({m | some m in msgs; contains(m, "[PLAN-STATE-01]")}) == 3
}

# 実の宣言で、Config の aggregator が保護の型である（security-tooling/ADR-0302 決定5）。
test_real_declaration_protects_config_aggregator if {
	"aws_config_configuration_aggregator" in data.policy_plan.stateful_protection.protected_types
	a := "module.security_tooling.module.config_aggregator.aws_config_configuration_aggregator.this"
	every actions in [["delete"], ["delete", "create"], ["create", "delete"], ["forget"]] {
		msgs := stateful_protection.deny with input as fixture.plan([change(a, "aws_config_configuration_aggregator", actions)])
		some m in msgs
		startswith(m, "[PLAN-STATE-01]")
	}
	count(stateful_protection.deny) == 0 with input as fixture.plan([change(a, "aws_config_configuration_aggregator", ["create"])])
}

# 宣言（decl.json）を差し替えずに読む。security の workload root の組織の analyzer（security-tooling/ADR-0303 決定4）の削除と、
# 両方の順の置換が落ちる。root の許可の宣言に入れると、ここが落ちる。
org_analyzers := [sprintf("module.security_tooling.module.access_analyzer.aws_accessanalyzer_analyzer.this[%q]", [r]) | some r in ["ap-northeast-1", "us-east-1"]]

test_violation_delete_and_replace_of_organization_analyzer_under_declaration if {
	every actions in [["delete"], ["delete", "create"], ["create", "delete"]] {
		msgs := stateful_protection.deny with input as plan_at("tmp/tf-policy/security-workload.json", [change(a, "aws_accessanalyzer_analyzer", actions) | some a in org_analyzers])
		count({m | some m in msgs; contains(m, "[PLAN-STATE-01]")}) == count(org_analyzers)
		every a in org_analyzers {
			some m in msgs
			contains(m, "[PLAN-STATE-01]")
			contains(m, a)
		}
	}
}
