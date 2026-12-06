# break-glass の role の書き手と鍵の利用者の例外（data.policy_plan.state_backend.break_glass）。正規の instance の
# fixture を、CI と同じく root の名前のファイル1つに置く。 v1.0.0 で削除: #141
package plan.state_backend_write_deny_test

import data.plan.fixture

bg := "arn:aws:iam::123456789012:role/break-glass/tabp-break-glass"

bg_role_address := "module.organization_baseline.module.break_glass.aws_iam_role.this"

bg_cfg := {
	"exception_roots": ["admin-identity", "security-identity", "log-archive-identity", "dev-identity", "stg-identity", "prd-identity"],
	"role_root": "admin-identity",
	"role": bg_role_address,
	"name": "tabp-break-glass",
	"path": "/break-glass/",
	"roots": ["apply_identity_role", "apply_role"],
}

# 宣言の写し。実際の decl.json と同じでなければ落とす（宣言の typo を、Policy が黙って例外を求めない形で通さない）。
test_decl_break_glass_is_the_fixture if {
	data.policy_plan.state_backend.break_glass == bg_cfg
}

bg_decl_with(cfg) := with_state_backend({"break_glass": cfg})

bg_decl := bg_decl_with(bg_cfg)

bg_keys := array.concat(identity_keys, workload_keys)

bg_role_of(arn) := change(bg_role_address, "aws_iam_role", {"arn": arn, "name": "tabp-break-glass", "path": "/break-glass/"})

bg_role := bg_role_of(bg)

# 書き手の文は末尾の2つ（位置で差し替える）。
bg_statements_of(x) := array.concat(replace(valid_statements, 1, others([a, ai, u, wu, x])), [outside(x, bg_keys), actions_of(x, bg_keys, apply_denied)])

bg_statements := bg_statements_of(bg)

bg_outside_index := count(valid_statements)

bg_actions_index := count(valid_statements) + 1

bg_key_statements_of(x, objects) := array.concat(valid_key_statements, [read_write(x, objects)])

bg_key_statements := bg_key_statements_of(bg, bg_keys)

on_root(root, statements, key_statements, extra) := [{"path": sprintf("input/%s.json", [root]), "contents": {"plan_format_version": "1.2", "resource_changes": array.concat(canonical_rcs(statements, key_statements), extra)}}]

on_admin_identity(statements, key_statements, extra) := on_root("admin-identity", statements, key_statements, extra)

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

test_pass_break_glass_undeclared_without_the_exception if {
	count(bg_messages(valid_statements, valid_key_statements, [bg_role], decl)) == 0
}

# 宣言が在って root のファイルが在るのに例外が無い（identity root が break_glass_role_arn を渡さない）。
test_violation_break_glass_declared_without_the_exception if {
	msgs := bg_messages(valid_statements, valid_key_statements, [bg_role], bg_decl)
	fixture.has(sprintf("[PLAN-SBW-00] 宣言 data.policy_plan.state_backend.break_glass が在るのに、state Bucket の Bucket Policy の書き手の例外に break-glass の role %s がありません", [bg]), msgs)
	fixture.has(sprintf("[PLAN-SBW-00] 宣言 data.policy_plan.state_backend.break_glass が在るのに、state の鍵の Key Policy の暗号操作の利用者に break-glass の role %s がありません", [bg]), msgs)
	only_bucket := bg_messages(bg_statements, valid_key_statements, [bg_role], bg_decl)
	fixture.has("[PLAN-SBW-00] 宣言 data.policy_plan.state_backend.break_glass が在るのに、state の鍵", only_bucket)
	not fixture.has("[PLAN-SBW-00] 宣言 data.policy_plan.state_backend.break_glass が在るのに、state Bucket", only_bucket)
}

test_violation_break_glass_undeclared if {
	msgs := bg_messages(bg_statements, bg_key_statements, [bg_role], decl)
	fixture.has("[PLAN-SBW-01] input/admin-identity.json: writer 以外の書き込みを拒否する文の例外", msgs)
	fixture.has(sprintf("[PLAN-SBW-04] input/admin-identity.json: 宣言した writer でない %s を閉じ込める文があります", [bg]), msgs)
	fixture.has("[PLAN-SBW-06] state の鍵の暗号操作を許す principal", msgs)
}

test_violation_break_glass_in_another_root if {
	d := bg_decl_with(object.union(bg_cfg, {"exception_roots": ["admin-workload"], "role_root": "admin-workload"}))
	fixture.has("[PLAN-SBW-01] input/admin-identity.json: writer 以外の書き込みを拒否する文の例外", bg_messages(bg_statements, bg_key_statements, [bg_role], d))
}

test_violation_break_glass_role_absent if {
	msgs := bg_messages(bg_statements, bg_key_statements, [], bg_decl)
	fixture.has(sprintf("[PLAN-SBW-00] break-glass の role %q（data.policy_plan.state_backend.break_glass.role）が admin-identity の入力にありません", [bg_role_address]), msgs)
}

test_violation_break_glass_role_only_in_another_file if {
	inp := array.concat(on_admin_identity(bg_statements, bg_key_statements, []), [{"path": "state-backend.json", "contents": {"plan_format_version": "1.2", "resource_changes": [bg_role]}}])
	fixture.has(sprintf("[PLAN-SBW-00] break-glass の role %q（data.policy_plan.state_backend.break_glass.role）が admin-identity の入力にありません", [bg_role_address]), messages_for(inp, bg_decl))
}

bg_created(name, path) := json.patch(bg_role, [
	{"op": "replace", "path": "/change/after", "value": {"name": name, "path": path}},
	{"op": "replace", "path": "/change/after_unknown", "value": {"arn": true}},
])

test_pass_break_glass_role_created if {
	count(bg_messages(bg_statements, bg_key_statements, [bg_created("tabp-break-glass", "/break-glass/")], bg_decl)) == 0
}

# 宣言の name・path と、organization-baseline の role（StackSet がメンバーへ配る role と同じ name・path）が違う。
test_violation_break_glass_role_differs_from_declaration if {
	every created in [bg_created("tabp-break-glass-x", "/break-glass/"), bg_created("tabp-break-glass", "/")] {
		msgs := bg_messages(bg_statements, bg_key_statements, [created], bg_decl)
		fixture.has(sprintf("[PLAN-SBW-00] break-glass の role %q の name", [bg_role_address]), msgs)
	}
	renamed := bg_decl_with(object.union(bg_cfg, {"name": "tabp-break-glass-x"}))
	fixture.has(sprintf("[PLAN-SBW-00] break-glass の role %q の name tabp-break-glass と path /break-glass/ が、宣言", [bg_role_address]), bg_messages(bg_statements, bg_key_statements, [bg_role], renamed))
	unnamed := json.patch(bg_role, [{"op": "replace", "path": "/change/after", "value": {"arn": bg}}])
	fixture.has(sprintf("[PLAN-SBW-00] break-glass の role %q の name", [bg_role_address]), bg_messages(bg_statements, bg_key_statements, [unnamed], bg_decl))
}

test_violation_break_glass_account_unresolved if {
	other_admin := json.patch(admin, [{"op": "replace", "path": "/Principal/AWS", "value": "arn:aws:iam::111111111111:root"}])
	keys := array.concat([other_admin], array.slice(bg_key_statements, 1, count(bg_key_statements)))
	msgs := bg_messages(bg_statements, keys, [bg_role], bg_decl)
	fixture.has("[PLAN-SBW-00] admin-identity の break-glass の role の ARN を組めません", msgs)
	fixture.has("[PLAN-SBW-01]", msgs)
	no_root := array.slice(bg_key_statements, 1, count(bg_key_statements))
	fixture.has("[PLAN-SBW-00] admin-identity の break-glass の role の ARN を組めません", bg_messages(bg_statements, no_root, [bg_role], bg_decl))
}

test_violation_break_glass_role_address_differs_from_organization_baseline if {
	d := object.union(bg_decl, {"organization_baseline": {"break_glass": {"role": "module.organization_baseline.module.break_glass.aws_iam_role.other"}}})
	msgs := bg_messages(bg_statements, bg_key_statements, [bg_role], d)
	fixture.has(sprintf("[PLAN-SBW-00] data.policy_plan.state_backend.break_glass.role %q が、data.policy_plan.organization_baseline.break_glass.role module.organization_baseline.module.break_glass.aws_iam_role.other と同じではありません", [bg_role_address]), msgs)
	absent := object.union(bg_decl, {"organization_baseline": {"break_glass": {"role": null}}})
	fixture.has("[PLAN-SBW-00] data.policy_plan.state_backend.break_glass.role", bg_messages(bg_statements, bg_key_statements, [bg_role], absent))
}

test_violation_break_glass_is_a_ci_role if {
	as_ci := bg_decl_with(object.union(bg_cfg, {"name": "tabp-admin-ci-apply-identity", "path": "/"}))
	msgs := bg_messages(valid_statements, valid_key_statements, [bg_role_of(ai)], as_ci)
	fixture.has(sprintf("[PLAN-SBW-00] break-glass の role の ARN %s が CI の role の ARN と同じです", [ai]), msgs)
	as_plan := bg_decl_with(object.union(bg_cfg, {"name": "tabp-admin-ci-plan", "path": "/"}))
	plan := bg_messages(valid_statements, valid_key_statements, [bg_role_of(plan_arn)], as_plan)
	fixture.has(sprintf("[PLAN-SBW-00] break-glass の role の ARN %s が CI の role の ARN と同じです", [plan_arn]), plan)
}

test_violation_break_glass_declaration_malformed if {
	every cfg in [
		null,
		"admin-identity",
		object.remove(bg_cfg, ["exception_roots"]),
		object.remove(bg_cfg, ["role_root"]),
		object.remove(bg_cfg, ["role"]),
		object.remove(bg_cfg, ["name"]),
		object.remove(bg_cfg, ["path"]),
		object.remove(bg_cfg, ["roots"]),
		object.union(bg_cfg, {"exception_roots": []}),
		object.union(bg_cfg, {"exception_roots": ["admin-identity", "admin-identity"]}),
		object.union(bg_cfg, {"exception_roots": "admin-identity"}),
		object.union(bg_cfg, {"role_root": "admin-workload"}),
		object.union(bg_cfg, {"role": 5}),
		object.union(bg_cfg, {"role": ""}),
		object.union(bg_cfg, {"exception_roots": [""]}),
		object.union(bg_cfg, {"exception_roots": [5]}),
	] {
		msgs := bg_messages(bg_statements, bg_key_statements, [bg_role], bg_decl_with(cfg))
		fixture.has("[PLAN-SBW-00] data.policy_plan.state_backend.break_glass", msgs)
		fixture.has("[PLAN-SBW-01]", msgs)
	}
}

test_violation_break_glass_declaration_malformed_name_path_roots if {
	every cfg in [
		object.union(bg_cfg, {"name": ""}),
		object.union(bg_cfg, {"name": "break-glass/tabp-break-glass"}),
		object.union(bg_cfg, {"path": "break-glass"}),
		object.union(bg_cfg, {"path": "/break-glass"}),
		object.union(bg_cfg, {"name": 5}),
		object.union(bg_cfg, {"name": "tabp break-glass"}),
		object.union(bg_cfg, {"path": ""}),
		object.union(bg_cfg, {"path": "//"}),
		object.union(bg_cfg, {"roots": [""]}),
		object.union(bg_cfg, {"root": "admin-identity"}),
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
	x := "arn:aws:iam::111111111111:role/break-glass/tabp-break-glass"
	msgs := bg_messages(bg_statements, bg_key_statements, [bg_role_of(x)], bg_decl)
	fixture.has(sprintf("[PLAN-SBW-00] break-glass の role %q の ARN %s が、宣言の name・path と state のアカウントから組んだ ARN %s と同じではありません", [bg_role_address, x, bg]), msgs)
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

# break-glass の role への Key Policy の文は、Action が kms:Decrypt と kms:GenerateDataKey の2つだけで、kms:ViaService が
# state の鍵の region の S3 の StringEquals だけである。
test_violation_break_glass_key_grant_extra_actions if {
	every actions in [
		["kms:Decrypt", "kms:GenerateDataKey", "kms:ReEncrypt*"],
		["kms:Decrypt", "kms:GenerateDataKey", "kms:CreateGrant"],
		["kms:Decrypt", "kms:GenerateDataKey", "kms:*"],
		"kms:*",
		["kms:Decrypt"],
	] {
		s := json.patch(read_write(bg, bg_keys), [{"op": "replace", "path": "/Action", "value": actions}])
		fixture.has(sprintf("[PLAN-SBW-10] input/admin-identity.json: module.s.module.kms.aws_kms_key_policy.this の break-glass の role %s への文の Action", [bg]), bg_key_with(array.concat(valid_key_statements, [s])))
	}
	na := json.patch(read_write(bg, bg_keys), [{"op": "add", "path": "/NotAction", "value": "kms:Encrypt"}])
	fixture.has(sprintf("[PLAN-SBW-10] input/admin-identity.json: module.s.module.kms.aws_kms_key_policy.this の break-glass の role %s への文の Action", [bg]), bg_key_with(array.concat(valid_key_statements, [na])))
}

test_pass_break_glass_key_grant_action_case_insensitive if {
	s := json.patch(read_write(bg, bg_keys), [{"op": "replace", "path": "/Action", "value": ["KMS:GENERATEDATAKEY", "kms:decrypt"]}])
	count(bg_key_with(array.concat(valid_key_statements, [s]))) == 0
}

test_violation_break_glass_key_grant_via_service if {
	via_prefix := sprintf("[PLAN-SBW-10] input/admin-identity.json: module.s.module.kms.aws_kms_key_policy.this の break-glass の role %s への文が、kms:ViaService を StringEquals の s3.ap-northeast-1.amazonaws.com だけに限っていません", [bg])
	without := json.patch(read_write(bg, bg_keys), [{"op": "remove", "path": "/Condition/StringEquals"}])
	other_service := json.patch(read_write(bg, bg_keys), [{"op": "replace", "path": "/Condition/StringEquals", "value": {"kms:ViaService": "sns.ap-northeast-1.amazonaws.com"}}])
	other_region := json.patch(read_write(bg, bg_keys), [{"op": "replace", "path": "/Condition/StringEquals", "value": {"kms:ViaService": "s3.us-east-1.amazonaws.com"}}])
	two := json.patch(read_write(bg, bg_keys), [{"op": "replace", "path": "/Condition/StringEquals", "value": {"kms:ViaService": ["s3.ap-northeast-1.amazonaws.com", "sns.ap-northeast-1.amazonaws.com"]}}])
	like := json.patch(read_write(bg, bg_keys), [{"op": "add", "path": "/Condition/StringLike/kms:ViaService", "value": "*"}])
	every s in [without, other_service, other_region, two, like] {
		fixture.has(via_prefix, bg_key_with(array.concat(valid_key_statements, [s])))
	}
}

# 出力の Bucket の Bucket Policy の書き込みの例外に break-glass の ARN を入れる形。出力の Bucket の文は、modules の
# plan-output の Deny と同じく ArnNotEquals の例外を持つ。
pb_policy_address := "module.s.module.plan_output.aws_s3_bucket_policy.this"

ab_policy_address := "module.s.module.apply_output.aws_s3_bucket_policy.this"

output_deny(bucket, exceptions) := {"Sid": "DenyObjectWriteByOthers", "Effect": "Deny", "Principal": "*", "Action": writes, "Resource": sprintf("%s/*", [bucket]), "Condition": {"ArnNotEquals": {"aws:PrincipalArn": exceptions}}}

output_policies(pb_exceptions, ab_exceptions) := [
	fixture.doc("aws_s3_bucket_policy", pb_policy_address, "policy", {"Statement": [output_deny(pb, pb_exceptions)]}),
	fixture.doc("aws_s3_bucket_policy", ab_policy_address, "policy", {"Statement": [output_deny(ab, ab_exceptions)]}),
]

test_pass_break_glass_output_buckets_without_it if {
	count(bg_messages(bg_statements, bg_key_statements, array.concat([bg_role], output_policies([plan_arn, ai], [a])), bg_decl)) == 0
}

test_violation_break_glass_in_output_bucket_policy if {
	pb_msgs := bg_messages(bg_statements, bg_key_statements, array.concat([bg_role], output_policies([plan_arn, ai, bg], [a])), bg_decl)
	fixture.has(sprintf("[PLAN-SBW-12] input/admin-identity.json: %s が break-glass の role の ARN %s に当たる値 %s を持っています", [pb_policy_address, bg, bg]), pb_msgs)
	pattern := "arn:aws:iam::123456789012:role/break-glass/*"
	ab_msgs := bg_messages(bg_statements, bg_key_statements, array.concat([bg_role], output_policies([plan_arn, ai], [a, pattern])), bg_decl)
	fixture.has(sprintf("[PLAN-SBW-12] input/admin-identity.json: %s が break-glass の role の ARN %s に当たる値 %s を持っています", [ab_policy_address, bg, pattern]), ab_msgs)
	not fixture.has(sprintf("[PLAN-SBW-12] input/admin-identity.json: %s", [pb_policy_address]), ab_msgs)
}

# 別の root のファイルの policy は見ない（宣言の root の外では例外そのものを足さず、01・04・06 が見る）。
test_pass_break_glass_output_bucket_in_another_root if {
	other := {"path": "input/other.json", "contents": {"plan_format_version": "1.2", "resource_changes": [fixture.doc("aws_s3_bucket_policy", "module.x.aws_s3_bucket_policy.this", "policy", {"Statement": [output_deny(pb, [bg])]})]}}
	inp := array.concat(on_admin_identity(bg_statements, bg_key_statements, [bg_role]), [other])
	not fixture.has("[PLAN-SBW-12]", messages_for(inp, bg_decl))
}

# 例外を置くメンバーの identity root（宣言の exception_roots から role_root を除いたもの）。
member_exception_roots := [r | some r in bg_cfg.exception_roots; r != bg_cfg.role_root]

# メンバーの identity root。role の resource は無く、ARN は宣言の name・path と state のアカウントから組む。
test_pass_break_glass_member_roots if {
	count(member_exception_roots) == 5
	every root in member_exception_roots {
		count(messages_for(on_root(root, bg_statements, bg_key_statements, []), bg_decl)) == 0
	}
}

test_violation_break_glass_in_root_without_the_exception if {
	msgs := messages_for(on_root("sandbox-identity", bg_statements, bg_key_statements, []), bg_decl)
	fixture.has("[PLAN-SBW-01] input/sandbox-identity.json: writer 以外の書き込みを拒否する文の例外", msgs)
	fixture.has(sprintf("[PLAN-SBW-04] input/sandbox-identity.json: 宣言した writer でない %s を閉じ込める文があります", [bg]), msgs)
	fixture.has("[PLAN-SBW-06] state の鍵の暗号操作を許す principal", msgs)
}

test_violation_break_glass_member_root_without_the_exception if {
	count(member_exception_roots) == 5
	every root in member_exception_roots {
		msgs := messages_for(on_root(root, valid_statements, valid_key_statements, []), bg_decl)
		fixture.has(sprintf("[PLAN-SBW-00] 宣言 data.policy_plan.state_backend.break_glass が在るのに、state Bucket の Bucket Policy の書き手の例外に break-glass の role %s がありません", [bg]), msgs)
		fixture.has(sprintf("[PLAN-SBW-00] 宣言 data.policy_plan.state_backend.break_glass が在るのに、state の鍵の Key Policy の暗号操作の利用者に break-glass の role %s がありません", [bg]), msgs)
	}
}

test_violation_break_glass_member_other_account_role if {
	x := "arn:aws:iam::111111111111:role/break-glass/tabp-break-glass"
	msgs := messages_for(on_root("security-identity", bg_statements_of(x), bg_key_statements_of(x, bg_keys), []), bg_decl)
	fixture.has("[PLAN-SBW-01]", msgs)
	fixture.has(sprintf("[PLAN-SBW-04] input/security-identity.json: 宣言した writer でない %s を閉じ込める文があります", [x]), msgs)
	fixture.has("[PLAN-SBW-06] state の鍵の暗号操作を許す principal", msgs)
}

bg_bucket_renamed(rcs, name) := [r |
	some rc in rcs
	r := bg_rename_bucket(rc, name)
]

bg_rename_bucket(rc, name) := json.patch(rc, [{"op": "replace", "path": "/change/after/arn", "value": sprintf("arn:aws:s3:::%s", [name])}]) if {
	rc.address == "module.s.module.s3.aws_s3_bucket.this"
}

bg_rename_bucket(rc, _) := rc if rc.address != "module.s.module.s3.aws_s3_bucket.this"

# Key Policy の委任・state Bucket の名前・break-glass の ARN が揃って別のアカウントを指し、CI の role だけが正しい。
test_violation_break_glass_member_account_differs_from_ci_roles if {
	other_admin := json.patch(admin, [{"op": "replace", "path": "/Principal/AWS", "value": "arn:aws:iam::111111111111:root"}])
	keys := array.concat([other_admin], array.slice(bg_key_statements, 1, count(bg_key_statements)))
	rcs := bg_bucket_renamed(canonical_rcs(bg_statements, keys), "tabp-security-tfstate-111111111111-ap-northeast-1-an")
	inp := [{"path": "input/security-identity.json", "contents": {"plan_format_version": "1.2", "resource_changes": rcs}}]
	fixture.has("[PLAN-SBW-00] break-glass の role の ARN arn:aws:iam::111111111111:role/break-glass/tabp-break-glass のアカウントが、CI の role のアカウント [\"123456789012\"] と同じではありません", messages_for(inp, bg_decl))
}

test_violation_break_glass_in_member_output_bucket_policy if {
	msgs := messages_for(on_root("log-archive-identity", bg_statements, bg_key_statements, output_policies([plan_arn, ai, bg], [a])), bg_decl)
	fixture.has(sprintf("[PLAN-SBW-12] input/log-archive-identity.json: %s が break-glass の role の ARN %s に当たる値 %s を持っています", [pb_policy_address, bg, bg]), msgs)
}

test_violation_break_glass_other_account_in_member_instance if {
	x := "arn:aws:iam::222222222222:role/break-glass/tabp-break-glass"
	member_rcs := [noop(rc) | some rc in member_with(canonical_rcs(bg_statements_of("BG_ARN"), bg_key_statements_of("BG_ARN", bg_keys)), {"BG_ARN": x})]
	inp := on_admin_identity(bg_statements, bg_key_statements, array.concat([bg_role], array.concat(member_rcs, markers)))
	msgs := messages_for(inp, object.union(bg_decl, {"state_backend": object.union(bg_decl.state_backend, {"instances": {"admin-identity": [security]}})}))
	fixture.has(sprintf("[PLAN-SBW-12] input/admin-identity.json: module.sm.module.s3.aws_s3_bucket_policy.this が break-glass の role の ARN %s に当たる値 %s を持っています", [bg, x]), msgs)
}

test_violation_break_glass_two_exception_roots_in_one_input if {
	inp := array.concat(on_root("security-identity", bg_statements, bg_key_statements, []), [{"path": "input/log-archive-identity.json", "contents": {"plan_format_version": "1.2", "resource_changes": []}}])
	fixture.has("[PLAN-SBW-00] break-glass の例外を持つ root [\"log-archive-identity\", \"security-identity\"] が1つの入力に2つ以上あります", messages_for(inp, bg_decl))
}

# 例外を持つ root が role_root だけでも通る。
test_pass_break_glass_single_exception_root if {
	d := bg_decl_with(object.union(bg_cfg, {"exception_roots": ["admin-identity"]}))
	count(bg_messages(bg_statements, bg_key_statements, [bg_role], d)) == 0
}

# role_root でない例外の root では、同じ address の role が入力に在っても読まない（ARN は宣言とアカウントから組む）。
test_pass_break_glass_member_root_ignores_role_resource if {
	x := "arn:aws:iam::123456789012:role/break-glass/tabp-break-glass-x"
	count(messages_for(on_root("security-identity", bg_statements, bg_key_statements, [bg_role_of(x)]), bg_decl)) == 0
}

# 例外を持たない root のファイルが同じ入力に在っても、例外を持つ root が1つなら通る。
test_pass_break_glass_with_another_non_exception_root if {
	inp := array.concat(on_root("security-identity", bg_statements, bg_key_statements, []), [{"path": "input/admin-workload.json", "contents": {"plan_format_version": "1.2", "resource_changes": []}}])
	not fixture.has("[PLAN-SBW-00] break-glass の例外を持つ root", messages_for(inp, bg_decl))
}

# state Bucket の ARN にアカウントが無ければ、アカウントを決めない。
test_violation_break_glass_bucket_arn_without_account if {
	rcs := [r | some rc in canonical_rcs(bg_statements, bg_key_statements); r := bg_rename_bucket_arn(rc, "arn:aws:s3:::tabp-security-tfstate")]
	inp := [{"path": "input/security-identity.json", "contents": {"plan_format_version": "1.2", "resource_changes": rcs}}]
	fixture.has("[PLAN-SBW-00] security-identity の break-glass の role の ARN を組めません", messages_for(inp, bg_decl))
}

bg_rename_bucket_arn(rc, arn) := json.patch(rc, [{"op": "replace", "path": "/change/after/arn", "value": arn}]) if {
	rc.address == "module.s.module.s3.aws_s3_bucket.this"
}

bg_rename_bucket_arn(rc, _) := rc if rc.address != "module.s.module.s3.aws_s3_bucket.this"

# CI の role の ARN を差し替える。
bg_ci_role_patched(address, arn) := [r |
	some rc in canonical_rcs(bg_statements, bg_key_statements)
	r := bg_patch_role(rc, address, arn)
]

bg_patch_role(rc, address, arn) := json.patch(rc, [{"op": "replace", "path": "/change/after/arn", "value": arn}]) if rc.address == address

bg_patch_role(rc, address, _) := rc if rc.address != address

# CI の role が2つのアカウントにまたがり、1つが break-glass のアカウントと同じ。
test_violation_break_glass_ci_roles_span_accounts if {
	rcs := bg_ci_role_patched("module.d.aws_iam_role.this[\"unlock\"]", "arn:aws:iam::111111111111:role/tabp-admin-ci-unlock")
	inp := [{"path": "input/security-identity.json", "contents": {"plan_format_version": "1.2", "resource_changes": rcs}}]
	fixture.has(sprintf("[PLAN-SBW-00] break-glass の role の ARN %s のアカウントが、CI の role のアカウント [\"111111111111\", \"123456789012\"] と同じではありません", [bg]), messages_for(inp, bg_decl))
}

# アカウントを読めない CI の role の ARN は、捨てずに落とす。
test_violation_break_glass_ci_role_account_unreadable if {
	x := "arn:aws:iam::role/tabp-admin-ci-unlock"
	rcs := bg_ci_role_patched("module.d.aws_iam_role.this[\"unlock\"]", x)
	inp := [{"path": "input/security-identity.json", "contents": {"plan_format_version": "1.2", "resource_changes": rcs}}]
	fixture.has(sprintf("[PLAN-SBW-00] CI の role の ARN %s からアカウントを読めず", [x]), messages_for(inp, bg_decl))
}

# SBW-12 は、正規の Key Policy でない aws_kms_key_policy も見る。
test_violation_break_glass_in_another_key_policy if {
	other := fixture.doc("aws_kms_key_policy", "module.s.module.other_key.aws_kms_key_policy.this", "policy", {"Statement": [read_write(bg, bg_keys)]})
	msgs := bg_messages(bg_statements, bg_key_statements, [bg_role, other], bg_decl)
	fixture.has(sprintf("[PLAN-SBW-12] input/admin-identity.json: module.s.module.other_key.aws_kms_key_policy.this が break-glass の role の ARN %s に当たる値 %s を持っています", [bg, bg]), msgs)
}

# どのアカウントでも当たる形は IAM の role の ARN に限る。STS の ARN は当たらない。
test_pass_break_glass_sts_value_in_output_bucket_policy if {
	sts := "arn:aws:sts::222222222222:role/break-glass/tabp-break-glass"
	not fixture.has("[PLAN-SBW-12]", bg_messages(bg_statements, bg_key_statements, array.concat([bg_role], output_policies([plan_arn, ai, sts], [a])), bg_decl))
}

# report の鍵の Key Policy は、宣言の Sid の管理の文の Principal にだけ break-glass の role を名指してよい（organization-baseline/ADR-0102 決定6）。
ec2r := data.policy_plan.organization_baseline.ec2_report

ec2r_admin(principal) := {
	"Sid": ec2r.key_break_glass_statement_sid,
	"Effect": "Allow",
	"Principal": {"AWS": principal},
	"Action": ec2r.key_administration_actions,
	"Resource": "*",
}

ec2r_read := {"Sid": "PlanRoleRead", "Effect": "Allow", "Principal": {"AWS": [plan_arn]}, "Action": ["kms:DescribeKey"], "Resource": "*"}

ec2r_key_policy_at(address, statements) := fixture.doc("aws_kms_key_policy", address, "policy", {"Version": "2012-10-17", "Statement": statements})

ec2r_key_policy(statements) := ec2r_key_policy_at(ec2r.key_policy, statements)

ec2r_sbw12(statements) := [m | some m in bg_messages(bg_statements, bg_key_statements, [bg_role, ec2r_key_policy(statements)], bg_decl); startswith(m, "[PLAN-SBW-12]")]

test_pass_break_glass_in_ec2_report_key_administration if {
	count(ec2r_sbw12([ec2r_admin([bg]), ec2r_read])) == 0
}

test_pass_break_glass_in_ec2_report_key_administration_as_string if {
	count(ec2r_sbw12([ec2r_admin(bg), ec2r_read])) == 0
}

# 同じ Key Policy でも、宣言の Sid の文の外に現れれば落とす。
test_violation_break_glass_in_another_ec2_report_key_statement if {
	other := json.patch(ec2r_read, [{"op": "replace", "path": "/Principal/AWS", "value": [plan_arn, bg]}])
	fixture.has(sprintf("[PLAN-SBW-12] input/admin-identity.json: %s が break-glass の role の ARN %s", [ec2r.key_policy, bg]), ec2r_sbw12([ec2r_admin([bg]), other]))
}

test_violation_break_glass_in_ec2_report_key_resource if {
	other := json.patch(ec2r_read, [{"op": "replace", "path": "/Resource", "value": bg}])
	count(ec2r_sbw12([ec2r_admin([bg]), other])) == 1
}

# 宣言の Sid の文でも、形が管理の文でなければ例外にしない。
test_violation_break_glass_ec2_report_statement_shape if {
	every patch in [
		[{"op": "add", "path": "/Condition", "value": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}}],
		[{"op": "replace", "path": "/Effect", "value": "Deny"}],
		[{"op": "replace", "path": "/Action", "value": ["kms:PutKeyPolicy"]}],
		[{"op": "replace", "path": "/Action", "value": array.concat(ec2r.key_administration_actions, ["kms:Decrypt"])}],
		[{"op": "replace", "path": "/Resource", "value": "arn:aws:kms:ap-northeast-1:123456789012:key/x"}],
		[{"op": "replace", "path": "/Principal/AWS", "value": [bg, plan_arn]}],
		[{"op": "add", "path": "/Principal/Service", "value": "s3.amazonaws.com"}],
	] {
		count(ec2r_sbw12([json.patch(ec2r_admin([bg]), patch), ec2r_read])) > 0
	}
}

# 宣言の Sid の文でも、名指すのが別のアカウントの同じ名前と path の role なら例外にしない。
test_violation_break_glass_other_account_in_ec2_report_key_administration if {
	x := "arn:aws:iam::222222222222:role/break-glass/tabp-break-glass"
	fixture.has(sprintf("[PLAN-SBW-12] input/admin-identity.json: %s が break-glass の role の ARN %s に当たる値 %s を持っています", [ec2r.key_policy, bg, x]), ec2r_sbw12([ec2r_admin([x]), ec2r_read]))
}

# Sid が宣言と違うか、宣言の Sid の文が2つ在れば例外にしない。
test_violation_break_glass_ec2_report_sid if {
	renamed := json.patch(ec2r_admin([bg]), [{"op": "replace", "path": "/Sid", "value": "Admin"}])
	count(ec2r_sbw12([renamed, ec2r_read])) > 0
	count(ec2r_sbw12([ec2r_admin([bg]), ec2r_admin([bg])])) > 0
}

# 同じ文でも、宣言した report の鍵の Key Policy の外では例外にしない。
test_violation_break_glass_ec2_report_statement_elsewhere if {
	other := ec2r_key_policy_at("module.organization_baseline.module.ec2_report.aws_kms_key_policy.other", [ec2r_admin([bg])])
	msgs := bg_messages(bg_statements, bg_key_statements, [bg_role, other], bg_decl)
	fixture.has("[PLAN-SBW-12] input/admin-identity.json: module.organization_baseline.module.ec2_report.aws_kms_key_policy.other が break-glass", msgs)
}

# 宣言の Sid が無ければ例外にしない（黙って例外を広げない）。
test_violation_break_glass_ec2_report_sid_undeclared if {
	msgs := bg_ec2r_undeclared
	fixture.has(sprintf("[PLAN-SBW-12] input/admin-identity.json: %s", [ec2r.key_policy]), msgs)
}

bg_ec2r_undeclared := messages_for(
	on_admin_identity(bg_statements, bg_key_statements, [bg_role, ec2r_key_policy([ec2r_admin([bg]), ec2r_read])]),
	object.union(bg_decl, {"organization_baseline": {"ec2_report": {"key_break_glass_statement_sid": null}}}),
)

# 宣言の Sid が null なら、文の Sid も null でも例外にしない。
test_violation_break_glass_ec2_report_null_sid if {
	msgs := messages_for(
		on_admin_identity(bg_statements, bg_key_statements, [bg_role, ec2r_key_policy([json.patch(ec2r_admin([bg]), [{"op": "replace", "path": "/Sid", "value": null}]), ec2r_read])]),
		object.union(bg_decl, {"organization_baseline": {"ec2_report": {"key_break_glass_statement_sid": null}}}),
	)
	fixture.has(sprintf("[PLAN-SBW-12] input/admin-identity.json: %s", [ec2r.key_policy]), msgs)
}

# 宣言の管理の Action が空なら、Action の空の文を例外にしない。
test_violation_break_glass_ec2_report_empty_actions if {
	msgs := messages_for(
		on_admin_identity(bg_statements, bg_key_statements, [bg_role, ec2r_key_policy([json.patch(ec2r_admin([bg]), [{"op": "replace", "path": "/Action", "value": []}]), ec2r_read])]),
		object.union(bg_decl, {"organization_baseline": {"ec2_report": {"key_administration_actions": []}}}),
	)
	fixture.has(sprintf("[PLAN-SBW-12] input/admin-identity.json: %s", [ec2r.key_policy]), msgs)
}

# Statement が配列でなければ例外にしない（1つの文の形と、名前の付いた map の形）。
test_violation_break_glass_ec2_report_statement_not_array if {
	every body in [{"Statement": ec2r_admin([bg])}, {"Statement": {"a": ec2r_admin([bg])}}] {
		doc := fixture.doc("aws_kms_key_policy", ec2r.key_policy, "policy", body)
		fixture.has(sprintf("[PLAN-SBW-12] input/admin-identity.json: %s", [ec2r.key_policy]), bg_messages(bg_statements, bg_key_statements, [bg_role, doc], bg_decl))
	}
}
