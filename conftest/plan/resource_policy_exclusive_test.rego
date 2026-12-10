package plan.resource_policy_exclusive_test

import data.plan.fixture
import data.plan.resource_policy_exclusive as gate

state_bucket := "module.state_backend.module.s3.aws_s3_bucket.this"

state_bucket_policy := "module.state_backend.module.s3.aws_s3_bucket_policy.this"

output_bucket := "module.state_backend.module.plan_output.aws_s3_bucket.this"

output_bucket_policy := "module.state_backend.module.plan_output.aws_s3_bucket_policy.this"

apply_bucket := "module.state_backend.module.apply_output.aws_s3_bucket.this"

apply_bucket_policy := "module.state_backend.module.apply_output.aws_s3_bucket_policy.this"

state_key := "module.state_backend.module.kms.aws_kms_key.this"

key_policy := "module.state_backend.module.kms.aws_kms_key_policy.this"

key_arn := "arn:aws:kms:ap-northeast-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"

output_key := "module.state_backend.module.output_kms.aws_kms_key.this"

output_key_policy := "module.state_backend.module.output_kms.aws_kms_key_policy.this"

output_key_arn := "arn:aws:kms:ap-northeast-1:123456789012:key/5678abcd-12ab-34cd-56ef-1234567890ab"

# mock の plan と同じく、id は名前や key_id と別の値になる。
rc(type, address, after) := {"address": address, "type": type, "change": {"actions": ["create"], "after": after, "after_unknown": {}}}

targets := [
	rc("aws_s3_bucket", state_bucket, {"id": "state-id", "bucket": "tabp-admin-tfstate", "arn": "arn:aws:s3:::tabp-admin-tfstate"}),
	rc("aws_s3_bucket", output_bucket, {"id": "plan-id", "bucket": "tabp-admin-tfplan", "arn": "arn:aws:s3:::tabp-admin-tfplan"}),
	rc("aws_kms_key", state_key, {"id": "key-id", "key_id": "key-key-id", "arn": key_arn}),
	rc("aws_s3_bucket", apply_bucket, {"id": "apply-id", "bucket": "tabp-admin-tfapply", "arn": "arn:aws:s3:::tabp-admin-tfapply"}),
	rc("aws_kms_key", output_key, {"id": "output-key-id", "key_id": "output-key-key-id", "arn": output_key_arn}),
]

declared := [
	rc("aws_s3_bucket_policy", state_bucket_policy, {"bucket": "state-id"}),
	rc("aws_s3_bucket_policy", output_bucket_policy, {"bucket": "plan-id", "policy": json.marshal({"Statement": statements(8)})}),
	rc("aws_kms_key_policy", key_policy, {"key_id": "key-id"}),
	rc("aws_s3_bucket_policy", apply_bucket_policy, {"bucket": "apply-id", "policy": json.marshal({"Statement": statements(6)})}),
	rc("aws_kms_key_policy", output_key_policy, {"key_id": "output-key-id"}),
]

messages(extra) := msgs if {
	msgs := gate.deny with input as fixture.plan(array.concat(array.concat(targets, declared), extra))
}

unknown(type, address, attr) := {"address": address, "type": type, "change": {"actions": ["create"], "after": {}, "after_unknown": {attr: true}}}

test_pass_declared_policies_on_their_resources if {
	count(messages([])) == 0
}

test_violation_undeclared_bucket_policy_on_a_declared_bucket if {
	every ref in ["state-id", "tabp-admin-tfstate", "arn:aws:s3:::tabp-admin-tfstate"] {
		evil := rc("aws_s3_bucket_policy", "module.evil.aws_s3_bucket_policy.x", {"bucket": ref})
		fixture.has(sprintf("[PLAN-RPE-01] p.json: module.evil.aws_s3_bucket_policy.x が %s を指します", [state_bucket]), messages([evil]))
	}
	every ref in ["plan-id", "tabp-admin-tfplan", "arn:aws:s3:::tabp-admin-tfplan"] {
		evil := rc("aws_s3_bucket_policy", "module.evil.aws_s3_bucket_policy.x", {"bucket": ref})
		fixture.has(sprintf("[PLAN-RPE-01] p.json: module.evil.aws_s3_bucket_policy.x が %s を指します", [output_bucket]), messages([evil]))
	}
	every ref in ["apply-id", "tabp-admin-tfapply", "arn:aws:s3:::tabp-admin-tfapply"] {
		evil := rc("aws_s3_bucket_policy", "module.evil.aws_s3_bucket_policy.x", {"bucket": ref})
		fixture.has(sprintf("[PLAN-RPE-01] p.json: module.evil.aws_s3_bucket_policy.x が %s を指します", [apply_bucket]), messages([evil]))
	}
}

test_violation_undeclared_key_policy_on_the_state_key if {
	every ref in ["key-id", "key-key-id", key_arn] {
		evil := rc("aws_kms_key_policy", "module.evil.aws_kms_key_policy.x", {"key_id": ref})
		fixture.has(sprintf("[PLAN-RPE-01] p.json: module.evil.aws_kms_key_policy.x が %s を指します", [state_key]), messages([evil]))
	}
}

test_violation_undeclared_key_policy_on_the_output_key if {
	every ref in ["output-key-id", "output-key-key-id", output_key_arn] {
		evil := rc("aws_kms_key_policy", "module.evil.aws_kms_key_policy.x", {"key_id": ref})
		fixture.has(sprintf("[PLAN-RPE-01] p.json: module.evil.aws_kms_key_policy.x が %s を指します", [output_key]), messages([evil]))
	}
}

test_violation_output_key_policy_absent if {
	msgs := gate.deny with input as fixture.plan(array.concat(targets, [d | some d in declared; d.address != output_key_policy]))
	fixture.has(sprintf("[PLAN-RPE-00] 宣言の policy_plan.state_backend.output_key_policy の %s が入力にありません", [output_key_policy]), msgs)
}

# bootstrap の module の下の2つ目の Key Policy は PLAN-APPLY-00 も落とす。ここでも落とす。
test_violation_second_key_policy_in_the_same_module if {
	dup := rc("aws_kms_key_policy", "module.state_backend.module.kms.aws_kms_key_policy.dup", {"key_id": "key-id"})
	fixture.has("[PLAN-RPE-01] p.json: module.state_backend.module.kms.aws_kms_key_policy.dup が ", messages([dup]))
}

test_violation_undeclared_policy_with_unknown_target if {
	every u in [unknown("aws_s3_bucket_policy", "module.evil.aws_s3_bucket_policy.x", "bucket"), unknown("aws_kms_key_policy", "module.evil.aws_kms_key_policy.x", "key_id")] {
		msgs := messages([u])
		fixture.has(sprintf("[PLAN-RPE-01] p.json: %s がどの resource を指すかを plan で読めません", [u.address]), msgs)
		count(msgs) == 1
	}
}

test_pass_undeclared_policy_on_other_resources if {
	others := [
		rc("aws_s3_bucket_policy", "module.other.aws_s3_bucket_policy.x", {"bucket": "other-id"}),
		rc("aws_kms_key_policy", "module.other.aws_kms_key_policy.x", {"key_id": "other-key"}),
	]
	count(messages(others)) == 0
}

test_pass_forget_and_data_source if {
	gone := [
		{"address": "module.evil.aws_s3_bucket_policy.x", "type": "aws_s3_bucket_policy", "change": {"actions": ["forget"], "before": {"bucket": "state-id"}, "after": null}},
		{"address": "module.evil.aws_kms_key_policy.x", "type": "aws_kms_key_policy", "change": {"actions": ["delete"], "before": {"key_id": "key-id"}, "after": null}},
		object.union(rc("aws_s3_bucket_policy", "data.aws_s3_bucket_policy.x", {"bucket": "state-id"}), {"mode": "data"}),
	]
	count(messages(gone)) == 0
}

test_violation_declared_policy_on_another_resource if {
	moved := [
		rc("aws_s3_bucket_policy", state_bucket_policy, {"bucket": "other-id"}),
		rc("aws_s3_bucket_policy", output_bucket_policy, {"bucket": "state-id"}),
		rc("aws_kms_key_policy", key_policy, {"key_id": "other-key"}),
		rc("aws_s3_bucket_policy", apply_bucket_policy, {"bucket": "plan-id"}),
	]
	msgs := gate.deny with input as fixture.plan(array.concat(targets, moved))
	fixture.has(sprintf("[PLAN-RPE-02] p.json: 宣言した %s が %s を指していません", [apply_bucket_policy, apply_bucket]), msgs)
	fixture.has(sprintf("[PLAN-RPE-02] p.json: 宣言した %s が %s を指していません", [state_bucket_policy, state_bucket]), msgs)
	fixture.has(sprintf("[PLAN-RPE-02] p.json: 宣言した %s が %s を指していません", [output_bucket_policy, output_bucket]), msgs)
	fixture.has(sprintf("[PLAN-RPE-02] p.json: 宣言した %s が %s を指していません", [key_policy, state_key]), msgs)
	not fixture.has("[PLAN-RPE-01]", msgs)
}

test_violation_declared_policy_unknown_on_a_known_target if {
	msgs := gate.deny with input as fixture.plan(array.concat(targets, [unknown("aws_kms_key_policy", key_policy, "key_id")]))
	fixture.has(sprintf("[PLAN-RPE-02] p.json: 宣言した %s が ", [key_policy]), msgs)
}

# 名前を決めて作る Bucket は、bucket は決まり、id と arn が plan で決まらない。
test_pass_declared_bucket_policy_created_with_its_bucket if {
	new_bucket := {"address": state_bucket, "type": "aws_s3_bucket", "change": {"actions": ["create"], "after": {"bucket": "tabp-admin-tfstate"}, "after_unknown": {"id": true, "arn": true}}}
	inp := fixture.plan([new_bucket, unknown("aws_s3_bucket_policy", state_bucket_policy, "bucket"), targets[1], targets[2], targets[3], targets[4], declared[1], declared[2], declared[3], declared[4]])
	count(gate.deny) == 0 with input as inp
}

test_pass_declared_policy_created_with_its_target if {
	new_key := {"address": state_key, "type": "aws_kms_key", "change": {"actions": ["create"], "after": {}, "after_unknown": {"id": true, "key_id": true, "arn": true}}}
	inp := fixture.plan([new_key, unknown("aws_kms_key_policy", key_policy, "key_id"), targets[0], targets[1], targets[3], targets[4], declared[0], declared[1], declared[3], declared[4]])
	count(gate.deny) == 0 with input as inp
}

test_violation_declaration_absent_or_not_a_string if {
	every d in [{}, {"state_backend": {"bucket": 5}}] {
		msgs := gate.deny with input as fixture.plan(array.concat(targets, declared)) with data.policy_plan as d
		fixture.has("[PLAN-RPE-00] 宣言の policy_plan.state_backend.bucket が", msgs)
		fixture.has("[PLAN-RPE-00] 宣言の policy_plan.deployment_identity.apply_identity_role.output_bucket_policy が", msgs)
		fixture.has("[PLAN-RPE-00] 宣言の policy_plan.state_backend.apply_output_bucket_policy が", msgs)
		fixture.has("[PLAN-RPE-00] 宣言の policy_plan.state_backend.apply_output_bucket_policy_statements が、1以上の整数ではありません", msgs)
		fixture.has("[PLAN-RPE-00] 宣言の policy_plan.deployment_identity.apply_identity_role.output_bucket_policy_statements が、1以上の整数ではありません", msgs)
	}
}

test_violation_declared_policy_without_its_target if {
	msgs := gate.deny with input as fixture.plan([rc("aws_s3_bucket_policy", state_bucket_policy, {"bucket": "state-id"})])
	fixture.has(sprintf("[PLAN-RPE-02] p.json: 宣言した %s が %s を指していません", [state_bucket_policy, state_bucket]), msgs)
}

test_violation_declared_resource_absent_from_the_input if {
	msgs := gate.deny with input as fixture.plan([rc("aws_sqs_queue", "module.x.aws_sqs_queue.this", {})])
	fixture.has(sprintf("[PLAN-RPE-00] 宣言の policy_plan.state_backend.key_policy の %s が入力にありません", [key_policy]), msgs)
	fixture.has(sprintf("[PLAN-RPE-00] 宣言の policy_plan.deployment_identity.apply_identity_role.output_bucket の %s が入力にありません", [output_bucket]), msgs)
	fixture.has(sprintf("[PLAN-RPE-00] 宣言の policy_plan.state_backend.apply_output_bucket_policy の %s が入力にありません", [apply_bucket_policy]), msgs)
}

test_pass_declared_policy_forgotten if {
	gone := [
		{"address": state_bucket_policy, "type": "aws_s3_bucket_policy", "change": {"actions": ["forget"], "before": {"bucket": "state-id"}, "after": null, "after_unknown": {"bucket": true}}},
		{"address": key_policy, "type": "aws_kms_key_policy", "change": {"actions": ["forget"], "before": {"key_id": "key-id"}, "after": null, "after_unknown": {"key_id": true}}},
	]
	count(gate.deny) == 0 with input as fixture.plan(array.concat(array.concat(targets, gone), [declared[1], declared[3], declared[4]]))
}

# 既存の root に apply の出力の Bucket と Bucket Policy を足す plan（CI の plan-admin-identity の形）。
ci_new_apply_bucket := {"address": apply_bucket, "type": "aws_s3_bucket", "change": {
	"actions": ["create"],
	"after": {"bucket": "tabp-admin-tfapply-123456789012-ap-northeast-1-an", "bucket_namespace": "account-regional", "force_destroy": false, "tags": null},
	"after_unknown": {"arn": true, "bucket_domain_name": true, "id": true, "policy": true, "region": true, "tags_all": true},
}}

ci_new_apply_bucket_policy := {"address": apply_bucket_policy, "type": "aws_s3_bucket_policy", "change": {
	"actions": ["create"],
	"after": {},
	"after_unknown": {"bucket": true, "id": true, "policy": true, "region": true},
}}

test_pass_apply_output_policy_created_with_its_bucket if {
	inp := fixture.plan(array.concat(array.slice(targets, 0, 3), array.concat(array.slice(declared, 0, 3), [ci_new_apply_bucket, ci_new_apply_bucket_policy, targets[4], declared[4]])))
	count(gate.deny) == 0 with input as inp
}

test_violation_undeclared_apply_output_policy_created_with_its_bucket if {
	inp := fixture.plan(array.concat(array.slice(targets, 0, 3), array.concat(array.slice(declared, 0, 3), [ci_new_apply_bucket, ci_new_apply_bucket_policy])))
	d := json.patch(data.policy_plan, [{"op": "remove", "path": "/state_backend/apply_output_bucket"}, {"op": "remove", "path": "/state_backend/apply_output_bucket_policy"}])
	msgs := gate.deny with input as inp with data.policy_plan as d
	fixture.has(sprintf("[PLAN-RPE-01] p.json: %s がどの resource を指すかを plan で読めません", [apply_bucket_policy]), msgs)
}

statements(n) := [{"Sid": sprintf("S%d", [i]), "Effect": "Deny", "Principal": "*", "Action": "s3:PutObject", "Resource": "*"} | some i in numbers.range(1, n)]

with_documents(plan_n, apply_n) := array.concat(targets, [
	declared[0],
	fixture.doc("aws_s3_bucket_policy", output_bucket_policy, "policy", {"Statement": statements(plan_n)}),
	declared[2],
	fixture.doc("aws_s3_bucket_policy", apply_bucket_policy, "policy", {"Statement": statements(apply_n)}),
])

# 文書の bucket は fixture.doc が持たないので、02 は数えない。
statement_messages(plan_n, apply_n) := {m | some m in gate.deny with input as fixture.plan(with_documents(plan_n, apply_n)); startswith(m, "[PLAN-RPE-03]")}

test_pass_output_bucket_policy_statement_counts if {
	count(statement_messages(8, 6)) == 0
}

test_violation_output_bucket_policy_statement_counts if {
	fixture.has(sprintf("[PLAN-RPE-03] p.json: %s の文が 7 件で、宣言（policy_plan.deployment_identity.apply_identity_role.output_bucket_policy_statements）の 8 件と一致しません", [output_bucket_policy]), statement_messages(7, 6))
	fixture.has(sprintf("[PLAN-RPE-03] p.json: %s の文が 7 件で、宣言（policy_plan.state_backend.apply_output_bucket_policy_statements）の 6 件と一致しません", [apply_bucket_policy]), statement_messages(8, 7))
}

# CI の plan で Bucket と同時に作るときは、文書が plan で決まらなくても落とさない。
test_pass_unknown_document_created_with_its_bucket if {
	msgs := gate.deny with input as fixture.plan(array.concat(array.slice(targets, 0, 3), array.concat(array.slice(declared, 0, 3), [ci_new_apply_bucket, ci_new_apply_bucket_policy])))
	not fixture.has("[PLAN-RPE-03]", msgs)
}

# 既存の Bucket の Bucket Policy の文書が決まらなければ、数えられないので落とす。
test_violation_unknown_document_on_existing_bucket if {
	u := {"address": apply_bucket_policy, "type": "aws_s3_bucket_policy", "change": {"actions": ["update"], "after": {"bucket": "apply-id"}, "after_unknown": {"policy": true}}}
	msgs := gate.deny with input as fixture.plan(array.concat(targets, [declared[0], declared[1], declared[2], u])) with data.policy_plan.state_backend.output_key_creating as null
	fixture.has(sprintf("[PLAN-RPE-03] p.json: %s の文書が plan で決まらないか、JSON の object として読めないので", [apply_bucket_policy]), msgs)
}

test_violation_document_not_json_object if {
	every v in ["{", "[]"] {
		x := rc("aws_s3_bucket_policy", apply_bucket_policy, {"bucket": "apply-id", "policy": v})
		msgs := gate.deny with input as fixture.plan(array.concat(targets, [declared[0], declared[1], declared[2], x]))
		fixture.has(sprintf("[PLAN-RPE-03] p.json: %s の文書が plan で決まらないか、JSON の object として読めないので", [apply_bucket_policy]), msgs)
	}
}

test_violation_document_without_statement if {
	x := rc("aws_s3_bucket_policy", apply_bucket_policy, {"bucket": "apply-id", "policy": json.marshal({"Version": "2012-10-17"})})
	msgs := gate.deny with input as fixture.plan(array.concat(targets, [declared[0], declared[1], declared[2], x]))
	fixture.has(sprintf("[PLAN-RPE-03] p.json: %s の文が 0 件で", [apply_bucket_policy]), msgs)
}

test_violation_statement_count_declaration if {
	every v in [null, 0, 1.5, "4"] {
		d := json.patch(data.policy_plan, [{"op": "add", "path": "/state_backend/apply_output_bucket_policy_statements", "value": v}])
		msgs := gate.deny with input as fixture.plan(array.concat(targets, declared)) with data.policy_plan as d
		fixture.has("[PLAN-RPE-00] 宣言の policy_plan.state_backend.apply_output_bucket_policy_statements が、1以上の整数ではありません", msgs)
	}
}

apply_doc(body) := rc("aws_s3_bucket_policy", apply_bucket_policy, {"bucket": "apply-id", "policy": json.marshal(body)})

apply_messages(x) := {m | some m in gate.deny with input as fixture.plan(array.concat(targets, [declared[0], declared[1], declared[2], x])); startswith(m, "[PLAN-RPE-03]")}

test_violation_single_statement_object_counts_one if {
	fixture.has(sprintf("[PLAN-RPE-03] p.json: %s の文が 1 件で", [apply_bucket_policy]), apply_messages(apply_doc({"Statement": {"Sid": "S1", "Effect": "Deny", "Principal": "*", "Action": "s3:PutObject", "Resource": "*"}})))
}

test_violation_empty_statement_array if {
	fixture.has(sprintf("[PLAN-RPE-03] p.json: %s の文が 0 件で", [apply_bucket_policy]), apply_messages(apply_doc({"Statement": []})))
}

test_pass_forgotten_counted_policy if {
	gone := {"address": apply_bucket_policy, "type": "aws_s3_bucket_policy", "change": {"actions": ["forget"], "before": {"bucket": "apply-id"}, "after": null, "after_unknown": {}}}
	count(apply_messages(gone)) == 0
}

test_violation_output_bucket_policy_statements_invalid if {
	every v in [null, 0, 2.5, "5"] {
		d := json.patch(data.policy_plan, [{"op": "add", "path": "/deployment_identity/apply_identity_role/output_bucket_policy_statements", "value": v}])
		msgs := gate.deny with input as fixture.plan(array.concat(targets, declared)) with data.policy_plan as d
		fixture.has("[PLAN-RPE-00] 宣言の policy_plan.deployment_identity.apply_identity_role.output_bucket_policy_statements が、1以上の整数ではありません", msgs)
	}
}

# Bucket は既に在り、policy の bucket と文書だけが決まらない。同時の作成ではないので数えられないことを落とす。
test_violation_unknown_document_and_ref_on_existing_bucket if {
	u := {"address": apply_bucket_policy, "type": "aws_s3_bucket_policy", "change": {"actions": ["update"], "after": {}, "after_unknown": {"bucket": true, "policy": true}}}
	fixture.has(sprintf("[PLAN-RPE-03] p.json: %s の文書が plan で決まらないか", [apply_bucket_policy]), apply_messages(u)) with data.policy_plan.state_backend.output_key_creating as null
}

test_violation_counted_policy_not_read_as_document if {
	msgs := gate.deny with input as fixture.plan(array.concat(targets, declared)) with data.policy_plan.documents as {}
	fixture.has(sprintf("[PLAN-RPE-03] 文の数を宣言した %s が入力に在るのに、policy の文書として読まれていません", [apply_bucket_policy]), msgs)
	fixture.has(sprintf("[PLAN-RPE-03] 文の数を宣言した %s が入力に在るのに、policy の文書として読まれていません", [output_bucket_policy]), msgs)
}

# メンバーアカウントの instance（decl.json の state_backend.instances）。宣言した root の名前のファイルでだけ数える。
# メンバーの instance の宣言。decl.json は admin-identity の宣言を持たないので、テストが持つ。
member_instances := {"admin-identity": [
	{"name": "security", "env": "security", "state_backend": "module.state_backend_security.", "deployment_identity": "module.deployment_identity_security."},
	{"name": "log-archive", "env": "log-archive", "state_backend": "module.state_backend_log_archive.", "deployment_identity": "module.deployment_identity_log_archive."},
]}

member_of(x, prefix, account, env) := json.unmarshal(strings.replace_n(
	{"module.state_backend.": prefix, "123456789012": account, "tabp-admin-": sprintf("tabp-%s-", [env]), "-id\"": sprintf("-%s-id\"", [env])},
	json.marshal(x),
))

security(x) := member_of(x, "module.state_backend_security.", "111111111111", "security")

log_archive(x) := member_of(x, "module.state_backend_log_archive.", "222222222222", "log-archive")

admin_identity(rcs) := [{"path": "input/admin-identity.json", "contents": {"plan_format_version": "1.2", "resource_changes": rcs}}]

members := array.concat(security(array.concat(targets, declared)), log_archive(array.concat(targets, declared)))

member_messages(extra) := msgs if {
	msgs := gate.deny with data.policy_plan.state_backend.instances as member_instances with input as admin_identity(array.concat(array.concat(array.concat(targets, declared), members), extra))
}

test_pass_member_policies_on_their_resources if {
	count(member_messages([])) == 0
}

test_violation_undeclared_policy_on_a_member_bucket if {
	evil := rc("aws_s3_bucket_policy", "module.evil.aws_s3_bucket_policy.x", {"bucket": "state-security-id"})
	fixture.has(sprintf("[PLAN-RPE-01] input/admin-identity.json: module.evil.aws_s3_bucket_policy.x が %s を指します", [security(state_bucket)]), member_messages([evil]))
}

test_violation_canonical_policy_on_a_member_bucket if {
	moved := rc("aws_s3_bucket_policy", state_bucket_policy, {"bucket": "state-security-id"})
	rcs := array.concat(array.concat(targets, [moved, declared[1], declared[2], declared[3]]), members)
	msgs := gate.deny with data.policy_plan.state_backend.instances as member_instances with input as admin_identity(rcs)
	fixture.has(sprintf("[PLAN-RPE-02] input/admin-identity.json: 宣言した %s が %s を指していません", [state_bucket_policy, state_bucket]), msgs)
}

test_violation_member_declaration_absent_from_its_root if {
	msgs := gate.deny with data.policy_plan.state_backend.instances as member_instances with input as admin_identity(array.concat(array.concat(targets, declared), security(array.concat(targets, declared))))
	fixture.has(sprintf("[PLAN-RPE-00] admin-identity の instance log-archive: 宣言の policy_plan.state_backend.key_policy の %s が入力にありません", [log_archive(key_policy)]), msgs)
	not fixture.has("[PLAN-RPE-00] admin-identity の instance security:", msgs)
}

test_violation_member_declaration_only_in_another_file if {
	inp := array.concat(admin_identity(array.concat(array.concat(targets, declared), security(array.concat(targets, declared)))), fixture.plan(log_archive(array.concat(targets, declared))))
	fixture.has("[PLAN-RPE-00] admin-identity の instance log-archive: ", gate.deny) with data.policy_plan.state_backend.instances as member_instances with input as inp
}

test_violation_undeclared_instance if {
	other := member_of(array.concat(targets, declared), "module.state_backend_other.", "111111111111", "other")
	msgs := member_messages(other)
	fixture.has("[PLAN-RPE-00] input/admin-identity.json: state-backend の instance（prefix \"module.state_backend_other.\"）が宣言にありません。data.policy_plan.state_backend.instances[\"admin-identity\"] に足してください", msgs)
}

test_violation_instances_malformed if {
	every instances in [[], {}, {"admin-identity": []}, {"admin-identity": [{"name": "security"}]}] {
		d := json.patch(data.policy_plan, [{"op": "replace", "path": "/state_backend/instances", "value": instances}])
		msgs := gate.deny with input as admin_identity(array.concat(array.concat(targets, declared), members)) with data.policy_plan as d
		fixture.has("[PLAN-RPE-00] data.policy_plan.state_backend.instances", msgs)
	}
}

test_violation_declared_address_outside_the_module if {
	d := json.patch(data.policy_plan, [{"op": "replace", "path": "/state_backend/bucket", "value": "module.other.aws_s3_bucket.this"}])
	fixture.has("[PLAN-RPE-00] 宣言の policy_plan.state_backend.bucket が state_backend.module か deployment_identity.module で始まりません", gate.deny) with input as fixture.plan(array.concat(targets, declared)) with data.policy_plan as d
}

# メンバーの立ち上げの作成の plan。Bucket と鍵の id と arn、policy の参照先と文書が決まらない。
created(x, after, unknown) := json.patch(x, [
	{"op": "replace", "path": "/change/after", "value": after},
	{"op": "replace", "path": "/change/after_unknown", "value": {a: true | some a in unknown}},
])

creating(x) := created(x, {"bucket": x.change.after.bucket}, ["id", "arn"]) if x.type == "aws_s3_bucket"

creating(x) := created(x, {}, ["id", "key_id", "arn"]) if x.type == "aws_kms_key"

creating(x) := created(x, {}, ["bucket", "policy"]) if x.type == "aws_s3_bucket_policy"

creating(x) := created(x, {}, ["key_id", "policy"]) if x.type == "aws_kms_key_policy"

test_pass_member_policies_created_with_their_resources if {
	count(gate.deny) == 0 with data.policy_plan.state_backend.instances as member_instances with input as admin_identity(array.concat(array.concat(targets, declared), [creating(x) | some x in members]))
}

# 作成の plan でも、宣言の外の policy が作る Bucket を指すかを読めなければ落とす。
test_violation_undeclared_policy_with_unknown_target_while_creating if {
	u := unknown("aws_s3_bucket_policy", "module.evil.aws_s3_bucket_policy.x", "bucket")
	msgs := gate.deny with data.policy_plan.state_backend.instances as member_instances with input as admin_identity(array.concat(array.concat(array.concat(targets, declared), [creating(x) | some x in members]), [u]))
	fixture.has("[PLAN-RPE-01] input/admin-identity.json: module.evil.aws_s3_bucket_policy.x がどの resource を指すかを plan で読めません", msgs)
}

member_statement_messages(plan_n, apply_n) := {m |
	some m in gate.deny with data.policy_plan.state_backend.instances as member_instances with input as admin_identity(array.concat(array.concat(targets, declared), array.concat(security(with_documents(plan_n, apply_n)), log_archive(array.concat(targets, declared)))))
	startswith(m, "[PLAN-RPE-03]")
}

test_pass_member_statement_counts if {
	count(member_statement_messages(8, 6)) == 0
}

test_violation_member_statement_counts if {
	fixture.has(sprintf("[PLAN-RPE-03] input/admin-identity.json: %s の文が 7 件で、宣言（policy_plan.deployment_identity.apply_identity_role.output_bucket_policy_statements）の 8 件と一致しません", [security(output_bucket_policy)]), member_statement_messages(7, 6))
	fixture.has(sprintf("[PLAN-RPE-03] input/admin-identity.json: %s の文が 7 件で、宣言（policy_plan.state_backend.apply_output_bucket_policy_statements）の 6 件と一致しません", [security(apply_bucket_policy)]), member_statement_messages(8, 7))
}

test_violation_member_counted_policy_not_read_as_document if {
	msgs := gate.deny with data.policy_plan.state_backend.instances as member_instances with input as admin_identity(array.concat(array.concat(targets, declared), members)) with data.policy_plan.documents as {}
	fixture.has(sprintf("[PLAN-RPE-03] 文の数を宣言した %s が入力に在るのに、policy の文書として読まれていません", [security(apply_bucket_policy)]), msgs)
	fixture.has(sprintf("[PLAN-RPE-03] 文の数を宣言した %s が入力に在るのに、policy の文書として読まれていません", [log_archive(output_bucket_policy)]), msgs)
}

# 宣言を外したメンバーの forget は数えない（lib/instances.rego の instances が持つ前提）。
test_pass_removed_members_forgotten if {
	gone := [json.patch(x, [
		{"op": "replace", "path": "/change/actions", "value": ["forget"]},
		{"op": "add", "path": "/change/before", "value": x.change.after},
		{"op": "replace", "path": "/change/after", "value": null},
	]) |
		some x in members
	]
	d := json.patch(data.policy_plan, [{"op": "remove", "path": "/state_backend/instances"}])
	count(gate.deny) == 0 with data.policy_plan.state_backend.instances as member_instances with input as admin_identity(array.concat(array.concat(targets, declared), gone)) with data.policy_plan as d
}

test_violation_removed_member_still_written if {
	d := json.patch(data.policy_plan, [{"op": "remove", "path": "/state_backend/instances"}])
	msgs := gate.deny with input as admin_identity(array.concat(array.concat(targets, declared), members)) with data.policy_plan as d
	fixture.has("[PLAN-RPE-00] input/admin-identity.json: state-backend の instance（prefix \"module.state_backend_security.\"）が宣言にありません", msgs)
}

test_violation_marker_without_change if {
	broken := {"address": "module.state_backend_other.module.plan_output.aws_s3_bucket.this", "type": "aws_s3_bucket"}
	fixture.has("[PLAN-RPE-00] input/admin-identity.json: module.state_backend_other.module.plan_output.aws_s3_bucket.this は宣言に無い instance を見つける印の address なのに、change を object で持っていません", member_messages([broken]))
}

# workload root（data.policy_plan.workload_roots）の作成の plan の形。鍵の id・key_id・arn と Bucket の id・arn が決まらず、
# Key Policy の key_id と Bucket Policy の bucket も決まらない。
workload_pairs := [
	["module.ops_notification.module.kms.aws_kms_key.this", "module.ops_notification.module.kms.aws_kms_key_policy.this"],
	["module.ops_notification.module.us_east_1_topic.aws_kms_key.this", "module.ops_notification.module.us_east_1_topic.aws_kms_key_policy.this"],
	["module.audit_evidence.module.archive_key.aws_kms_key.this", "module.audit_evidence.module.archive_key.aws_kms_key_policy.this"],
	["module.audit_evidence.module.access_log_key.aws_kms_key.this", "module.audit_evidence.module.access_log_key.aws_kms_key_policy.this"],
]

archive_bucket := "module.audit_evidence.module.archive.aws_s3_bucket.this"

archive_bucket_policy := "module.audit_evidence.module.archive.aws_s3_bucket_policy.this"

landing_bucket := "module.audit_evidence.module.config_landing[0].aws_s3_bucket.this"

landing_bucket_policy := "module.audit_evidence.module.config_landing[0].aws_s3_bucket_policy.this"

guardduty_bucket := "module.audit_evidence.module.guardduty_landing[0].aws_s3_bucket.this"

guardduty_bucket_policy := "module.audit_evidence.module.guardduty_landing[0].aws_s3_bucket_policy.this"

wcreated(type, address, after, unknown_attrs) := {"address": address, "type": type, "change": {"actions": ["create"], "after": after, "after_unknown": {a: true | some a in unknown_attrs}}}

workload_created := array.concat(
	[x |
		some pair in workload_pairs
		some x in [wcreated("aws_kms_key", pair[0], {}, ["id", "key_id", "arn"]), wcreated("aws_kms_key_policy", pair[1], {}, ["id", "key_id"])]
	],
	[
		wcreated("aws_s3_bucket", archive_bucket, {"bucket": "tabp-log-archive-audit-111111111111-ap-northeast-1-an"}, ["id", "arn"]),
		wcreated("aws_s3_bucket_policy", archive_bucket_policy, {}, ["id", "bucket"]),
		wcreated("aws_s3_bucket", landing_bucket, {"bucket": "tabp-log-archive-audit-cfg-111111111111-ap-northeast-1-an"}, ["id", "arn"]),
		wcreated("aws_s3_bucket_policy", landing_bucket_policy, {}, ["id", "bucket"]),
		wcreated("aws_s3_bucket", guardduty_bucket, {"bucket": "tabp-log-archive-audit-gd-111111111111-ap-northeast-1-an"}, ["id", "arn"]),
		wcreated("aws_s3_bucket_policy", guardduty_bucket_policy, {}, ["id", "bucket"]),
	],
)

wfile(path, rcs) := {"path": path, "contents": {"plan_format_version": "1.2", "resource_changes": rcs}}

workload_messages(rcs) := found if {
	found := gate.deny with input as [wfile("log-archive-workload.json", rcs)]
}

# 宣言した ops-notification と image-registry の鍵だけの workload root（dev・stg・prd・sandbox）を、宣言そのものから組んだ作成の plan で回す。
test_pass_every_ops_notification_root_create_plan if {
	every e in ["dev", "stg", "prd", "sandbox"] {
		r := sprintf("%s-workload", [e])
		pairs := data.policy_plan.workload_roots[r].resource_policies
		count(pairs) == 3
		rcs := [x | some pr in pairs; some x in [wcreated("aws_kms_key", pr.target, {}, ["id", "key_id", "arn"]), wcreated("aws_kms_key_policy", pr.policy, {}, ["id", "key_id"])]]
		count(gate.deny) == 0 with input as [wfile(sprintf("%s.json", [r]), rcs)]
		every pr in pairs {
			msgs := gate.deny with input as [wfile(sprintf("%s.json", [r]), [x | some x in rcs; x.address != pr.policy])]
			fixture.has(sprintf("[PLAN-RPE-00] %s: 宣言の policy_plan.workload_roots[%q] の %s が入力にありません", [r, r, pr.policy]), msgs)
		}
	}
}

test_pass_workload_root_create_plan if {
	count(workload_messages(workload_created)) == 0
}

test_violation_workload_root_undeclared_policy_on_create if {
	every u in [
		wcreated("aws_kms_key_policy", "module.audit_evidence.module.archive_key.aws_kms_key_policy.dup", {}, ["key_id"]),
		wcreated("aws_s3_bucket_policy", "module.evil.aws_s3_bucket_policy.x", {}, ["bucket"]),
	] {
		msgs := workload_messages(array.concat(workload_created, [u]))
		msgs == {sprintf("[PLAN-RPE-01] log-archive-workload.json: %s がどの resource を指すかを plan で読めません。宣言した resource の policy は宣言した1つだけに置いてください", [u.address])}
	}
}

# 既に在る root（id と bucket が決まる）で、宣言の外の policy が宣言した resource を指す。
known_workload := array.concat(
	[x |
		some i, pair in workload_pairs
		some x in [
			rc("aws_kms_key", pair[0], {"id": sprintf("key-%d", [i]), "key_id": sprintf("key-%d", [i]), "arn": sprintf("arn:aws:kms:ap-northeast-1:111111111111:key/key-%d", [i])}),
			rc("aws_kms_key_policy", pair[1], {"key_id": sprintf("key-%d", [i])}),
		]
	],
	[
		rc("aws_s3_bucket", archive_bucket, {"id": "audit", "bucket": "audit", "arn": "arn:aws:s3:::audit"}),
		rc("aws_s3_bucket_policy", archive_bucket_policy, {"bucket": "audit"}),
		rc("aws_s3_bucket", landing_bucket, {"id": "landing", "bucket": "landing", "arn": "arn:aws:s3:::landing"}),
		rc("aws_s3_bucket_policy", landing_bucket_policy, {"bucket": "landing"}),
		rc("aws_s3_bucket", guardduty_bucket, {"id": "guardduty", "bucket": "guardduty", "arn": "arn:aws:s3:::guardduty"}),
		rc("aws_s3_bucket_policy", guardduty_bucket_policy, {"bucket": "guardduty"}),
	],
)

test_pass_workload_root_known if {
	count(workload_messages(known_workload)) == 0
}

test_violation_workload_root_undeclared_policy_on_a_declared_target if {
	every pair in [
		["aws_s3_bucket_policy", {"bucket": "arn:aws:s3:::audit"}, archive_bucket],
		["aws_s3_bucket_policy", {"bucket": "landing"}, landing_bucket],
		["aws_s3_bucket_policy", {"bucket": "guardduty"}, guardduty_bucket],
		["aws_kms_key_policy", {"key_id": "arn:aws:kms:ap-northeast-1:111111111111:key/key-2"}, workload_pairs[2][0]],
	] {
		evil := rc(pair[0], sprintf("module.evil.%s.x", [pair[0]]), pair[1])
		fixture.has(sprintf("[PLAN-RPE-01] log-archive-workload.json: module.evil.%s.x が %s を指します", [pair[0], pair[2]]), workload_messages(array.concat(known_workload, [evil])))
	}
}

test_violation_workload_root_declared_policy_on_another_target if {
	moved := rc("aws_kms_key_policy", workload_pairs[0][1], {"key_id": "key-1"})
	rcs := array.concat([x | some x in known_workload; x.address != moved.address], [moved])
	fixture.has(sprintf("[PLAN-RPE-02] log-archive-workload.json: 宣言した %s が %s を指していません", [workload_pairs[0][1], workload_pairs[0][0]]), workload_messages(rcs))
}

# 宣言した root の宣言した address が1つも無い入力を黙って通さない。
test_violation_workload_root_declared_address_absent if {
	msgs := workload_messages([])
	every pair in workload_pairs {
		fixture.has(sprintf("[PLAN-RPE-00] log-archive-workload: 宣言の policy_plan.workload_roots[\"log-archive-workload\"] の %s が入力にありません", [pair[1]]), msgs)
	}
	every policy in [archive_bucket_policy, landing_bucket_policy, guardduty_bucket_policy] {
		fixture.has(sprintf("[PLAN-RPE-00] log-archive-workload: 宣言の policy_plan.workload_roots[\"log-archive-workload\"] の %s が入力にありません", [policy]), msgs)
	}
	not fixture.has("[PLAN-RPE-00] 宣言の policy_plan.state_backend", msgs)
}

# 宣言の名前と CI のファイルの名前がずれれば、宣言の無い root として state-backend の組を求め、宣言の外の policy として読む。
test_violation_workload_root_name_mismatch if {
	msgs := gate.deny with input as [wfile("log-archive-identity.json", workload_created)]
	fixture.has(sprintf("[PLAN-RPE-00] 宣言の policy_plan.state_backend.key_policy の %s が入力にありません", [key_policy]), msgs)
	fixture.has(sprintf("[PLAN-RPE-01] log-archive-identity.json: %s がどの resource を指すかを plan で読めません", [workload_pairs[0][1]]), msgs)
}

# 宣言は、その root のファイルの中でだけ効く。
test_violation_workload_declaration_outside_its_root if {
	other := wfile("admin-workload.json", [wcreated("aws_kms_key_policy", workload_pairs[0][1], {}, ["key_id"])])
	msgs := gate.deny with input as array.concat(fixture.plan(array.concat(targets, declared)), [other])
	msgs == {sprintf("[PLAN-RPE-01] admin-workload.json: %s がどの resource を指すかを plan で読めません。宣言した resource の policy は宣言した1つだけに置いてください", [workload_pairs[0][1]])}
}

test_violation_workload_roots_malformed if {
	every d in [
		"x",
		{"log-archive-workload": {"resource_policies": [{"target": archive_bucket, "policy": workload_pairs[0][1]}]}},
		{"log-archive-workload": {"resource_policies": [{"target": "aws_kms_key.this", "policy": "aws_kms_key_policy.this"}]}},
	] {
		decl := object.union(object.remove(data.policy_plan, ["workload_roots"]), {"workload_roots": d})
		msgs := gate.deny with input as [wfile("log-archive-workload.json", workload_created)] with data.policy_plan as decl
		fixture.has("[PLAN-RPE-00] data.policy_plan.workload_roots", msgs)
	}
}

# 管理アカウントの identity root にだけ在る組（organization-baseline の account status report の Bucket と鍵）。
ec2_bucket := "module.organization_baseline.module.ec2_report.aws_s3_bucket.this"

ec2_bucket_policy := "module.organization_baseline.module.ec2_report.aws_s3_bucket_policy.this"

ec2_key := "module.organization_baseline.module.ec2_report.aws_kms_key.this"

ec2_key_policy := "module.organization_baseline.module.ec2_report.aws_kms_key_policy.this"

created_rc(type, address, after, unknown_attrs) := {"address": address, "type": type, "change": {"actions": ["create"], "after": after, "after_unknown": {a: true | some a in unknown_attrs}}}

# 作成の plan では鍵の ID も Key Policy の key_id も決まらない。宣言した組なので、宣言の外として落とさない。
ec2_created := [
	created_rc("aws_s3_bucket", ec2_bucket, {"bucket": "tabp-ec2-report"}, ["id", "arn"]),
	created_rc("aws_s3_bucket_policy", ec2_bucket_policy, {"bucket": "tabp-ec2-report", "policy": json.marshal({"Statement": statements(6)})}, []),
	created_rc("aws_kms_key", ec2_key, {}, ["id", "key_id", "arn"]),
	created_rc("aws_kms_key_policy", ec2_key_policy, {}, ["key_id"]),
]

test_pass_ec2_report_policies_created_with_their_resources if {
	count(messages(ec2_created)) == 0
}

# 宣言の module が入力に無い root（メンバーの identity root）では、宣言の address を求めない。
test_pass_ec2_report_module_absent if {
	msgs := messages([])
	not fixture.has("[PLAN-RPE-00] 宣言の policy_plan.organization_baseline.ec2_report", msgs)
}

test_violation_second_policy_on_the_ec2_report_bucket if {
	evil := rc("aws_s3_bucket_policy", "module.evil.aws_s3_bucket_policy.x", {"bucket": "tabp-ec2-report"})
	fixture.has(sprintf("[PLAN-RPE-01] p.json: module.evil.aws_s3_bucket_policy.x が %s を指します", [ec2_bucket]), messages(array.concat(ec2_created, [evil])))
}

test_violation_ec2_report_bucket_policy_statement_count if {
	more := array.concat([rc | some rc in ec2_created; rc.address != ec2_bucket_policy], [created_rc("aws_s3_bucket_policy", ec2_bucket_policy, {"bucket": "tabp-ec2-report", "policy": json.marshal({"Statement": statements(7)})}, [])])
	fixture.has(sprintf("[PLAN-RPE-03] p.json: %s の文が 7 件で、宣言（policy_plan.organization_baseline.ec2_report.bucket_policy_statements）の 6 件と一致しません", [ec2_bucket_policy]), messages(more))
}

# module が入力に在るのに宣言の address が無ければ、address が変わったとみなして落とす。
test_violation_ec2_report_declared_address_absent if {
	partial := [rc | some rc in ec2_created; rc.address != ec2_key_policy]
	fixture.has(sprintf("[PLAN-RPE-00] 宣言の policy_plan.organization_baseline.ec2_report.key_policy の %s が入力にありません", [ec2_key_policy]), messages(partial))
}

test_violation_ec2_report_declaration_outside_its_module if {
	decl := json.patch(data.policy_plan, [{"op": "replace", "path": "/organization_baseline/ec2_report/key_policy", "value": "module.other.aws_kms_key_policy.this"}])
	msgs := gate.deny with input as fixture.plan(array.concat(array.concat(targets, declared), ec2_created)) with data.policy_plan as decl
	fixture.has("[PLAN-RPE-00] 宣言の policy_plan.organization_baseline.ec2_report.key_policy が policy_plan.organization_baseline.ec2_report.module で始まりません", msgs)
}

test_violation_ec2_report_declaration_missing if {
	decl := json.patch(data.policy_plan, [{"op": "remove", "path": "/organization_baseline/ec2_report/bucket"}])
	msgs := gate.deny with input as fixture.plan(array.concat(targets, declared)) with data.policy_plan as decl
	fixture.has("[PLAN-RPE-00] 宣言の policy_plan.organization_baseline.ec2_report.bucket が、空でない文字列ではありません", msgs)
}

ec2_decl(ops) := json.patch(data.policy_plan, ops)

test_violation_ec2_report_module_declaration_malformed if {
	every v in ["", 1] {
		decl := ec2_decl([{"op": "replace", "path": "/organization_baseline/ec2_report/module", "value": v}])
		msgs := gate.deny with input as fixture.plan(array.concat(targets, declared)) with data.policy_plan as decl
		fixture.has("[PLAN-RPE-00] 宣言の policy_plan.organization_baseline.ec2_report.module が、空でない文字列ではありません", msgs)
	}
}

test_violation_ec2_report_statement_count_declaration_malformed if {
	every ops in [
		[{"op": "remove", "path": "/organization_baseline/ec2_report/bucket_policy_statements"}],
		[{"op": "replace", "path": "/organization_baseline/ec2_report/bucket_policy_statements", "value": 0}],
		[{"op": "replace", "path": "/organization_baseline/ec2_report/bucket_policy_statements", "value": "3"}],
	] {
		msgs := gate.deny with input as fixture.plan(array.concat(array.concat(targets, declared), ec2_created)) with data.policy_plan as ec2_decl(ops)
		fixture.has("[PLAN-RPE-00] 宣言の policy_plan.organization_baseline.ec2_report.bucket_policy_statements が、1以上の整数ではありません", msgs)
	}
}

# 作り終えた Bucket の Bucket Policy の文書が読めなければ、文の数を数えられない。
test_violation_ec2_report_bucket_policy_unreadable if {
	existing := [
		rc("aws_s3_bucket", ec2_bucket, {"id": "ec2-id", "bucket": "tabp-ec2-report", "arn": "arn:aws:s3:::tabp-ec2-report"}),
		rc("aws_s3_bucket_policy", ec2_bucket_policy, {"bucket": "tabp-ec2-report", "policy": "{"}),
		rc("aws_kms_key", ec2_key, {"id": "ec2-key", "key_id": "ec2-key", "arn": "arn:aws:kms:ap-northeast-1:123456789012:key/ec2-key"}),
		rc("aws_kms_key_policy", ec2_key_policy, {"key_id": "ec2-key"}),
	]
	fixture.has(sprintf("[PLAN-RPE-03] p.json: %s の文書が plan で決まらないか", [ec2_bucket_policy]), messages(existing))
}

test_violation_second_policy_on_the_ec2_report_key if {
	existing := [
		rc("aws_s3_bucket", ec2_bucket, {"id": "ec2-id", "bucket": "tabp-ec2-report", "arn": "arn:aws:s3:::tabp-ec2-report"}),
		rc("aws_s3_bucket_policy", ec2_bucket_policy, {"bucket": "tabp-ec2-report", "policy": json.marshal({"Statement": statements(6)})}),
		rc("aws_kms_key", ec2_key, {"id": "ec2-key", "key_id": "ec2-key", "arn": "arn:aws:kms:ap-northeast-1:123456789012:key/ec2-key"}),
		rc("aws_kms_key_policy", ec2_key_policy, {"key_id": "ec2-key"}),
	]
	evil := rc("aws_kms_key_policy", "module.evil.aws_kms_key_policy.x", {"key_id": "ec2-key"})
	fixture.has(sprintf("[PLAN-RPE-01] p.json: module.evil.aws_kms_key_policy.x が %s を指します", [ec2_key]), messages(array.concat(existing, [evil])))
}

test_violation_ec2_report_bucket_and_key_absent if {
	every address in [ec2_bucket, ec2_key] {
		partial := [r | some r in ec2_created; r.address != address]
		fixture.has("[PLAN-RPE-00] 宣言の policy_plan.organization_baseline.ec2_report.", messages(partial))
		some m in messages(partial)
		contains(m, sprintf("の %s が入力にありません", [address]))
	}
}

# 鍵の ARN を名指す Bucket Policy は、鍵と Bucket を作る plan で文書が決まらない。Bucket を id で指すので、Bucket と同じ
# plan で作る組（created_together）として数えない。
test_pass_ec2_report_bucket_policy_unknown_while_created_together if {
	created := [
		created_rc("aws_s3_bucket", ec2_bucket, {"bucket": "tabp-ec2-report"}, ["id", "arn"]),
		created_rc("aws_s3_bucket_policy", ec2_bucket_policy, {}, ["bucket", "policy"]),
		created_rc("aws_kms_key", ec2_key, {}, ["id", "key_id", "arn"]),
		created_rc("aws_kms_key_policy", ec2_key_policy, {}, ["key_id"]),
	]
	count(messages(created)) == 0
}

# 作り終えた Bucket の Bucket Policy の文書が plan で決まらなければ、数えられないので落とす。
test_violation_ec2_report_bucket_policy_unknown_on_existing_bucket if {
	existing := [
		rc("aws_s3_bucket", ec2_bucket, {"id": "tabp-ec2-report", "bucket": "tabp-ec2-report", "arn": "arn:aws:s3:::tabp-ec2-report"}),
		created_rc("aws_s3_bucket_policy", ec2_bucket_policy, {"bucket": "tabp-ec2-report"}, ["policy"]),
		rc("aws_kms_key", ec2_key, {"id": "ec2-key", "key_id": "ec2-key", "arn": "arn:aws:kms:ap-northeast-1:123456789012:key/ec2-key"}),
		rc("aws_kms_key_policy", ec2_key_policy, {"key_id": "ec2-key"}),
	]
	fixture.has(sprintf("[PLAN-RPE-03] p.json: %s の文書が plan で決まらないか", [ec2_bucket_policy]), messages(existing))
}

# 出力の鍵とその Key Policy の宣言の片方が欠ければ、その組を見ずに通さず 00 で落とす。
test_violation_output_key_declaration_half_missing if {
	every name in ["output_key", "output_key_policy"] {
		d := json.patch(data.policy_plan, [{"op": "remove", "path": sprintf("/state_backend/%s", [name])}])
		msgs := gate.deny with input as fixture.plan(array.concat(targets, declared)) with data.policy_plan as d
		fixture.has(sprintf("[PLAN-RPE-00] 宣言の policy_plan.state_backend.%s が", [name]), msgs)
	}
}

# --- 出力の鍵を足す plan の宣言（lib/output_key.rego） ---

# 宣言の期限は 2026-12-31 の終わりまで。テストの今日は 2026-12-10 の正午。
creating_today := time.parse_ns("2006-01-02", "2026-12-10") + (((12 * 60) * 60) * 1000000000)

creating_decl := {"reason": "既に state の鍵を持つアカウントへ出力の鍵を足す plan", "expires": "2026-12-31"}

# 出力の鍵を作る plan では、出力の鍵の ARN を持つ2つの出力の Bucket Policy の文書が決まらない。
unknown_output_policy(address, bucket) := {"address": address, "type": "aws_s3_bucket_policy", "change": {"actions": ["update"], "after": {"bucket": bucket}, "after_unknown": {"policy": true}}}

output_key_with(actions) := {"address": output_key, "type": "aws_kms_key", "change": {"actions": actions, "after": {"id": "output-key-id", "key_id": "output-key-key-id", "arn": output_key_arn}, "after_unknown": {}}}

creating_input(actions) := fixture.plan(array.concat(
	[targets[0], targets[1], targets[2], targets[3], output_key_with(actions)],
	[declared[0], unknown_output_policy(output_bucket_policy, "plan-id"), declared[2], unknown_output_policy(apply_bucket_policy, "apply-id"), declared[4]],
))

creating_input_with(apply_policy) := fixture.plan(array.concat(
	[targets[0], targets[1], targets[2], targets[3], output_key_with(["create"])],
	[declared[0], unknown_output_policy(output_bucket_policy, "plan-id"), declared[2], apply_policy, declared[4]],
))

creating_messages(inp, d, now) := {m |
	some m in gate.deny with input as inp with data.policy_plan.state_backend.output_key_creating as d with time.now_ns as now
	startswith(m, "[PLAN-RPE-03]")
}

test_pass_output_key_creating_unknown_output_policies if {
	count(creating_messages(creating_input(["create"]), creating_decl, creating_today)) == 0
}

# 宣言が無いか、期限を過ぎたか、出力の鍵を作らない plan なら、決まらない文書を 03 で落とす。
test_violation_output_key_creating_unknown_output_policies_not_opened if {
	every c in [
		{"actions": ["create"], "decl": null, "now": creating_today},
		{"actions": ["create"], "decl": creating_decl, "now": time.parse_ns("2006-01-02", "2027-01-01")},
		{"actions": ["create"], "decl": {"reason": "a", "expires": "2027-03-11"}, "now": creating_today},
		{"actions": ["no-op"], "decl": creating_decl, "now": creating_today},
		{"actions": ["delete", "create"], "decl": creating_decl, "now": creating_today},
	] {
		msgs := creating_messages(creating_input(c.actions), c.decl, c.now)
		fixture.has(sprintf("[PLAN-RPE-03] p.json: %s の文書が plan で決まらないか", [output_bucket_policy]), msgs)
		fixture.has(sprintf("[PLAN-RPE-03] p.json: %s の文書が plan で決まらないか", [apply_bucket_policy]), msgs)
	}
}

# 宣言の下でも、決まって JSON の object として読めない文書と、決まる文書の文の数の違いは落とす。
test_violation_output_key_creating_readable_output_policy if {
	broken := rc("aws_s3_bucket_policy", apply_bucket_policy, {"bucket": "apply-id", "policy": "{"})
	short := rc("aws_s3_bucket_policy", apply_bucket_policy, {"bucket": "apply-id", "policy": json.marshal({"Statement": statements(5)})})
	fixture.has(sprintf("[PLAN-RPE-03] p.json: %s の文書が plan で決まらないか、JSON の object として読めないので", [apply_bucket_policy]), creating_messages(creating_input_with(broken), creating_decl, creating_today))
	fixture.has(sprintf("[PLAN-RPE-03] p.json: %s の文が 5 件で", [apply_bucket_policy]), creating_messages(creating_input_with(short), creating_decl, creating_today))
}
