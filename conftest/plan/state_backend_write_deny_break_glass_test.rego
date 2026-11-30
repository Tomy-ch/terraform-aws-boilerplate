# break-glass の role の書き手と鍵の利用者の例外（data.policy_plan.state_backend.break_glass）。正規の instance の
# fixture を、CI と同じく root の名前のファイル1つに置く。 v1.0.0 で削除: #141
package plan.state_backend_write_deny_test

import data.plan.fixture

bg := "arn:aws:iam::123456789012:role/break-glass/tabp-break-glass"

bg_role_address := "module.organization_baseline.module.break_glass.aws_iam_role.this"

bg_cfg := {"root": "admin-identity", "role": bg_role_address, "roots": ["apply_identity_role", "apply_role"]}

bg_decl_with(cfg) := with_state_backend({"break_glass": cfg})

bg_decl := bg_decl_with(bg_cfg)

bg_keys := array.concat(identity_keys, workload_keys)

bg_role_of(arn) := change(bg_role_address, "aws_iam_role", {"arn": arn})

bg_role := bg_role_of(bg)

# 書き手の文は末尾の2つ（位置で差し替える）。
bg_statements_of(x) := array.concat(replace(valid_statements, 1, others([a, ai, u, wu, x])), [outside(x, bg_keys), actions_of(x, bg_keys, apply_denied)])

bg_statements := bg_statements_of(bg)

bg_outside_index := count(valid_statements)

bg_actions_index := count(valid_statements) + 1

bg_key_statements_of(x, objects) := array.concat(valid_key_statements, [read_write(x, objects)])

bg_key_statements := bg_key_statements_of(bg, bg_keys)

on_admin_identity(statements, key_statements, extra) := [{"path": "input/admin-identity.json", "contents": {"plan_format_version": "1.2", "resource_changes": array.concat(canonical_rcs(statements, key_statements), extra)}}]

bg_messages(statements, key_statements, extra, d) := messages_for(on_admin_identity(statements, key_statements, extra), d)

bg_with(statements) := bg_messages(statements, bg_key_statements, [bg_role], bg_decl)

bg_key_with(key_statements) := bg_messages(bg_statements, key_statements, [bg_role], bg_decl)

test_pass_break_glass if {
	count(bg_with(bg_statements)) == 0
}

test_pass_break_glass_statement_order_independent if {
	count(bg_messages(array.reverse(bg_statements), array.reverse(bg_key_statements), [bg_role], bg_decl)) == 0
}

# reference の root（state-backend・deployment-identity）の入力では、宣言の root のファイルが無いので例外を足さず、求めもしない。
test_pass_break_glass_declared_without_its_root if {
	count(messages_for(input_with(valid_statements, valid_key_statements), bg_decl)) == 0
}

test_pass_break_glass_declared_root_without_the_exception if {
	count(bg_messages(valid_statements, valid_key_statements, [], with_state_backend({}))) == 0
}

test_violation_break_glass_undeclared if {
	msgs := bg_messages(bg_statements, bg_key_statements, [bg_role], decl)
	fixture.has("[PLAN-SBW-01] input/admin-identity.json: writer 以外の書き込みを拒否する文の例外", msgs)
	fixture.has(sprintf("[PLAN-SBW-04] input/admin-identity.json: 宣言した writer でない %s を閉じ込める文があります", [bg]), msgs)
	fixture.has("[PLAN-SBW-06] state の鍵の暗号操作を許す principal", msgs)
}

test_violation_break_glass_in_another_root if {
	d := bg_decl_with(object.union(bg_cfg, {"root": "admin-workload"}))
	fixture.has("[PLAN-SBW-01] input/admin-identity.json: writer 以外の書き込みを拒否する文の例外", bg_messages(bg_statements, bg_key_statements, [bg_role], d))
}

test_violation_break_glass_role_absent if {
	msgs := bg_messages(bg_statements, bg_key_statements, [], bg_decl)
	fixture.has(sprintf("[PLAN-SBW-00] break-glass の role %q（data.policy_plan.state_backend.break_glass.role）が admin-identity の入力にありません", [bg_role_address]), msgs)
	fixture.has("[PLAN-SBW-01] input/admin-identity.json: writer 以外の書き込みを拒否する文の例外", msgs)
}

test_violation_break_glass_role_only_in_another_file if {
	inp := array.concat(on_admin_identity(bg_statements, bg_key_statements, []), [{"path": "state-backend.json", "contents": {"plan_format_version": "1.2", "resource_changes": [bg_role]}}])
	fixture.has("[PLAN-SBW-00] break-glass の role", messages_for(inp, bg_decl))
}

# role を作る plan の形。ARN は決まらず、name と path は決まる。
bg_created(name, path) := json.patch(bg_role, [
	{"op": "replace", "path": "/change/after", "value": {"name": name, "path": path}},
	{"op": "replace", "path": "/change/after_unknown", "value": {"arn": true}},
])

test_pass_break_glass_role_created if {
	count(bg_messages(bg_statements, bg_key_statements, [bg_created("tabp-break-glass", "/break-glass/")], bg_decl)) == 0
}

test_violation_break_glass_role_created_arn_differs if {
	every created in [bg_created("tabp-break-glass-x", "/break-glass/"), bg_created("tabp-break-glass", "/")] {
		msgs := bg_messages(bg_statements, bg_key_statements, [created], bg_decl)
		fixture.has("[PLAN-SBW-01]", msgs)
		fixture.has(sprintf("[PLAN-SBW-04] input/admin-identity.json: 宣言した writer でない %s を閉じ込める文があります", [bg]), msgs)
		fixture.has("[PLAN-SBW-06] state の鍵の暗号操作を許す principal", msgs)
	}
}

test_violation_break_glass_role_created_other_account if {
	other_admin := json.patch(admin, [{"op": "replace", "path": "/Principal/AWS", "value": "arn:aws:iam::111111111111:root"}])
	keys := array.concat([other_admin], array.slice(bg_key_statements, 1, count(bg_key_statements)))
	msgs := bg_messages(bg_statements, keys, [bg_created("tabp-break-glass", "/break-glass/")], bg_decl)
	fixture.has(sprintf("[PLAN-SBW-04] input/admin-identity.json: 宣言した writer でない %s を閉じ込める文があります", [bg]), msgs)
	fixture.has("[PLAN-SBW-04] arn:aws:iam::111111111111:role/break-glass/tabp-break-glass を、自分の key", msgs)
	fixture.has("[PLAN-SBW-01]", msgs)
}

test_violation_break_glass_role_arn_unbuildable if {
	unnamed := json.patch(bg_role, [
		{"op": "replace", "path": "/change/after", "value": {}},
		{"op": "replace", "path": "/change/after_unknown", "value": {"arn": true, "name": true}},
	])
	msgs := bg_messages(bg_statements, bg_key_statements, [unnamed], bg_decl)
	fixture.has(sprintf("[PLAN-SBW-00] break-glass の role %q の ARN を admin-identity の入力から読めず、role の name と path と、state の鍵の Key Policy \"module.s.module.kms.aws_kms_key_policy.this\" の委任のアカウント", [bg_role_address]), msgs)
	fixture.has("[PLAN-SBW-01]", msgs)
	no_root := array.slice(bg_key_statements, 1, count(bg_key_statements))
	fixture.has(sprintf("[PLAN-SBW-00] break-glass の role %q の ARN を", [bg_role_address]), bg_messages(bg_statements, no_root, [bg_created("tabp-break-glass", "/break-glass/")], bg_decl))
}

test_violation_break_glass_role_address_differs_from_organization_baseline if {
	d := object.union(bg_decl, {"organization_baseline": {"break_glass": {"role": "module.organization_baseline.module.break_glass.aws_iam_role.other"}}})
	msgs := bg_messages(bg_statements, bg_key_statements, [bg_role], d)
	fixture.has(sprintf("[PLAN-SBW-00] data.policy_plan.state_backend.break_glass.role %q が、data.policy_plan.organization_baseline.break_glass.role module.organization_baseline.module.break_glass.aws_iam_role.other と同じではありません", [bg_role_address]), msgs)
	absent := object.union(bg_decl, {"organization_baseline": {"break_glass": {"role": null}}})
	fixture.has("[PLAN-SBW-00] data.policy_plan.state_backend.break_glass.role", bg_messages(bg_statements, bg_key_statements, [bg_role], absent))
}

test_violation_break_glass_is_a_ci_role if {
	msgs := bg_messages(valid_statements, valid_key_statements, [bg_role_of(ai)], bg_decl)
	fixture.has(sprintf("[PLAN-SBW-00] break-glass の role の ARN %s が CI の role の ARN と同じです", [ai]), msgs)
	plan := bg_messages(valid_statements, valid_key_statements, [bg_role_of(plan_arn)], bg_decl)
	fixture.has(sprintf("[PLAN-SBW-00] break-glass の role の ARN %s が CI の role の ARN と同じです", [plan_arn]), plan)
}

test_violation_break_glass_declaration_malformed if {
	every cfg in [
		null,
		"admin-identity",
		object.remove(bg_cfg, ["root"]),
		object.remove(bg_cfg, ["role"]),
		object.remove(bg_cfg, ["roots"]),
		object.union(bg_cfg, {"root": ""}),
		object.union(bg_cfg, {"role": 5}),
		object.union(bg_cfg, {"roots": []}),
		object.union(bg_cfg, {"roots": "apply_role"}),
		object.union(bg_cfg, {"roots": ["apply_role", "apply_role"]}),
		object.union(bg_cfg, {"roots": ["apply_role", "plan_role"]}),
		object.union(bg_cfg, {"extra": true}),
	] {
		msgs := bg_messages(bg_statements, bg_key_statements, [bg_role], bg_decl_with(cfg))
		fixture.has("[PLAN-SBW-00] data.policy_plan.state_backend.break_glass", msgs)
		fixture.has("[PLAN-SBW-01]", msgs)
	}
}

test_violation_break_glass_arn_differs if {
	every x in [
		"arn:aws:iam::123456789012:role/break-glass/tabp-break-glass-x",
		"arn:aws:iam::123456789012:role/tabp-break-glass",
		"arn:aws:iam::111111111111:role/break-glass/tabp-break-glass",
	] {
		msgs := bg_messages(bg_statements_of(x), bg_key_statements_of(x, bg_keys), [bg_role], bg_decl)
		fixture.has("[PLAN-SBW-01]", msgs)
		fixture.has(sprintf("[PLAN-SBW-04] input/admin-identity.json: 宣言した writer でない %s を閉じ込める文があります", [x]), msgs)
		fixture.has(sprintf("[PLAN-SBW-04] %s を、自分の key", [bg]), msgs)
		fixture.has("[PLAN-SBW-06] state の鍵の暗号操作を許す principal", msgs)
	}
}

test_violation_break_glass_not_an_exact_role if {
	every x in [
		"arn:aws:iam::123456789012:role/break-glass/*",
		"arn:aws:iam::123456789012:role/break-glass/tabp-break-glass*",
		"arn:aws:sts::123456789012:assumed-role/tabp-break-glass/owner",
		"arn:aws:iam::123456789012:user/break-glass/break-glass-1",
	] {
		msgs := bg_messages(bg_statements_of(x), bg_key_statements, [bg_role], bg_decl)
		fixture.has(sprintf("[PLAN-SBW-02] input/admin-identity.json: aws:PrincipalArn の値 %s が role の ARN の完全一致ではありません", [x]), msgs)
	}
}

test_violation_break_glass_role_arn_differs if {
	x := "arn:aws:iam::123456789012:role/break-glass/tabp-break-glass-x"
	msgs := bg_messages(bg_statements, bg_key_statements, [bg_role_of(x)], bg_decl)
	fixture.has("[PLAN-SBW-01]", msgs)
	fixture.has(sprintf("[PLAN-SBW-04] input/admin-identity.json: 宣言した writer でない %s を閉じ込める文があります", [bg]), msgs)
}

test_violation_break_glass_confinement_missing if {
	fixture.has(sprintf("[PLAN-SBW-04] %s を、自分の key", [bg]), bg_with(remove(bg_statements, bg_outside_index)))
	fixture.has(sprintf("[PLAN-SBW-04] %s の key", [bg]), bg_with(remove(bg_statements, bg_actions_index)))
}

test_violation_break_glass_outside_more_keys if {
	extra := array.concat(bg_keys, [sprintf("%s/other/terraform.tfstate", [b])])
	fixture.has(sprintf("[PLAN-SBW-04] %s を、自分の key", [bg]), bg_with(replace(bg_statements, bg_outside_index, outside(bg, extra))))
	prefix := array.concat(bg_keys, [sprintf("%s/*", [pb])])
	fixture.has(sprintf("[PLAN-SBW-04] %s を、自分の key", [bg]), bg_with(replace(bg_statements, bg_outside_index, outside(bg, prefix))))
}

test_violation_break_glass_outside_other_keys if {
	other := array.concat(identity_keys, [workload_keys[0], sprintf("%s/workload/other.tflock", [b])])
	fixture.has(sprintf("[PLAN-SBW-04] %s を、自分の key", [bg]), bg_with(replace(bg_statements, bg_outside_index, outside(bg, other))))
	fixture.has(sprintf("[PLAN-SBW-04] %s を、自分の key", [bg]), bg_with(replace(bg_statements, bg_outside_index, outside(bg, identity_keys))))
}

test_violation_break_glass_may_delete_versions if {
	for_writes := actions_of(bg, bg_keys, ["s3:ReplicateDelete", "s3:ReplicateObject"])
	fixture.has(sprintf("[PLAN-SBW-04] %s の key", [bg]), bg_with(replace(bg_statements, bg_actions_index, for_writes)))
	unlock_like := actions_of(bg, bg_keys, unlock_denied)
	fixture.has(sprintf("[PLAN-SBW-04] %s の key", [bg]), bg_with(replace(bg_statements, bg_actions_index, unlock_like)))
}

# 宣言の roots より広く書ける例外は、key の閉じ込めの一致と、他の root の state への書き込みで落ちる。
test_violation_break_glass_writes_undeclared_root if {
	d := bg_decl_with(object.union(bg_cfg, {"roots": ["apply_identity_role"]}))
	msgs := bg_messages(bg_statements, bg_key_statements, [bg_role], d)
	fixture.has(sprintf("[PLAN-SBW-04] %s を、自分の key", [bg]), msgs)
	fixture.has(sprintf("[PLAN-SBW-05] input/admin-identity.json: %s が root の state の key %s/workload/terraform.tfstate に書けます", [bg, b]), msgs)
	fixture.has("[PLAN-SBW-10] break-glass の role", msgs)
}

test_violation_break_glass_key_grant_missing if {
	fixture.has("[PLAN-SBW-06] state の鍵の暗号操作を許す principal", bg_key_with(valid_key_statements))
}

test_violation_break_glass_key_grant_extra_object if {
	extra := array.concat(bg_keys, [sprintf("%s/apply/1/plan", [pb])])
	fixture.has(sprintf("[PLAN-SBW-10] break-glass の role %s に Key Policy が kms:decrypt を許す object", [bg]), bg_key_with(bg_key_statements_of(bg, extra)))
	fixture.has(sprintf("[PLAN-SBW-10] break-glass の role %s に Key Policy が kms:generatedatakey を許す object", [bg]), bg_key_with(bg_key_statements_of(bg, extra)))
}

test_violation_break_glass_key_grant_prefix if {
	prefixes := [sprintf("%s/identity/*", [b]), sprintf("%s/workload/*", [b])]
	fixture.has(sprintf("[PLAN-SBW-10] break-glass の role %s に Key Policy が kms:decrypt を許す object", [bg]), bg_key_with(bg_key_statements_of(bg, prefixes)))
}

test_violation_break_glass_key_grant_fewer_objects if {
	fixture.has(sprintf("[PLAN-SBW-10] break-glass の role %s に Key Policy が kms:decrypt を許す object", [bg]), bg_key_with(bg_key_statements_of(bg, identity_keys)))
}

test_violation_break_glass_key_grant_without_object if {
	s := json.patch(read_write(bg, bg_keys), [{"op": "replace", "path": "/Condition", "value": via_s3}])
	msgs := bg_key_with(array.concat(valid_key_statements, [s]))
	fixture.has(sprintf("[PLAN-SBW-10] input/admin-identity.json: module.s.module.kms.aws_kms_key_policy.this が break-glass の role %s に、暗号操作を object", [bg]), msgs)
}

test_violation_break_glass_key_grant_two_operators if {
	s := json.patch(read_write(bg, bg_keys), [{"op": "add", "path": "/Condition/StringEquals/kms:EncryptionContext:aws:s3:arn", "value": bg_keys}])
	msgs := bg_key_with(array.concat(valid_key_statements, [s]))
	fixture.has(sprintf("[PLAN-SBW-10] input/admin-identity.json: module.s.module.kms.aws_kms_key_policy.this の break-glass の role %s への文が", [bg]), msgs)
}

# メンバーの instance には足さない。正規の instance と同じファイルに在っても、メンバーの Bucket Policy と Key Policy の例外は落ちる。
test_violation_break_glass_in_member_instance if {
	member_rcs := [noop(rc) | some rc in member_with(canonical_rcs(bg_statements_of("BG_ARN"), bg_key_statements_of("BG_ARN", bg_keys)), {"BG_ARN": bg})]
	inp := on_admin_identity(bg_statements, bg_key_statements, array.concat([bg_role], array.concat(member_rcs, markers)))
	msgs := messages_for(inp, object.union(bg_decl, {"state_backend": object.union(bg_decl.state_backend, {"instances": {"admin-identity": [security]}})}))
	fixture.has("[PLAN-SBW-01] admin-identity の instance security: input/admin-identity.json: writer 以外の書き込みを拒否する文の例外", msgs)
	fixture.has(sprintf("[PLAN-SBW-04] admin-identity の instance security: input/admin-identity.json: 宣言した writer でない %s を閉じ込める文があります", [bg]), msgs)
	fixture.has("[PLAN-SBW-06] admin-identity の instance security: state の鍵の暗号操作を許す principal", msgs)
	not fixture.has("[PLAN-SBW-01] input/admin-identity.json", msgs)
	not fixture.has("[PLAN-SBW-06] state の鍵", msgs)
}

test_pass_break_glass_with_member_instance if {
	member_rcs := member_noop(valid_statements, valid_key_statements)
	inp := on_admin_identity(bg_statements, bg_key_statements, array.concat([bg_role], array.concat(member_rcs, markers)))
	count(messages_for(inp, object.union(bg_decl, {"state_backend": object.union(bg_decl.state_backend, {"instances": {"admin-identity": [security]}})}))) == 0
}
