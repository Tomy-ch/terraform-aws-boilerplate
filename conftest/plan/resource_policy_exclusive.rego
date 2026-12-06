# 宣言した Bucket と鍵の resource-based policy が、宣言した1つだけであること（state-backend/ADR-0101・ADR-0104）。
# 宣言の外の resource が同じ resource を指すと、宣言した文書を読む Policy が読まない文書が実体になりうる。
package plan.resource_policy_exclusive

import data.plan.lib

# 宣言した resource と、それを指す policy の組。宣言の位置は data.policy_plan の下の key の並びで持ち、
# PLAN-RPE-00 も同じ表から宣言の欠けを見る。PutKeyPolicy は鍵の ID と ARN のどちらも受ける。mock の plan では
# key_id が鍵の id を指す。statements は policy の文の数の宣言の位置。
specs := [
	{"type": "aws_s3_bucket_policy", "attr": "bucket", "target": ["state_backend", "bucket"], "policy": ["state_backend", "bucket_policy"], "refs": ["id", "bucket", "arn"]},
	{"type": "aws_s3_bucket_policy", "attr": "bucket", "target": ["deployment_identity", "apply_identity_role", "output_bucket"], "policy": ["deployment_identity", "apply_identity_role", "output_bucket_policy"], "refs": ["id", "bucket", "arn"], "statements": ["deployment_identity", "apply_identity_role", "output_bucket_policy_statements"]},
	{"type": "aws_s3_bucket_policy", "attr": "bucket", "target": ["state_backend", "apply_output_bucket"], "policy": ["state_backend", "apply_output_bucket_policy"], "refs": ["id", "bucket", "arn"], "statements": ["state_backend", "apply_output_bucket_policy_statements"]},
	{"type": "aws_kms_key_policy", "attr": "key_id", "target": ["state_backend", "state_key"], "policy": ["state_backend", "key_policy"], "refs": ["id", "key_id", "arn"]},
	{"type": "aws_kms_key_policy", "attr": "key_id", "target": ["state_backend", "output_key"], "policy": ["state_backend", "output_key_policy"], "refs": ["id", "key_id", "arn"]},
]

# 管理アカウントの identity root にだけ在る組（organization-baseline/ADR-0102 の account status report の Bucket と鍵）。
# instance に付け替えず、宣言の module が入力に在るときだけ、宣言の address が在ることを求める。
ec2_report := ["organization_baseline", "ec2_report"]

fixed_specs := [
	{"type": "aws_s3_bucket_policy", "attr": "bucket", "module": array.concat(ec2_report, ["module"]), "target": array.concat(ec2_report, ["bucket"]), "policy": array.concat(ec2_report, ["bucket_policy"]), "refs": ["id", "bucket", "arn"], "statements": array.concat(ec2_report, ["bucket_policy_statements"])},
	{"type": "aws_kms_key_policy", "attr": "key_id", "module": array.concat(ec2_report, ["module"]), "target": array.concat(ec2_report, ["key"]), "policy": array.concat(ec2_report, ["key_policy"]), "refs": ["id", "key_id", "arn"]},
]

fixed_instance := {"name": "fixed", "root": null}

pairs contains {"type": spec.type, "attr": spec.attr, "target": target, "policy": policy, "refs": spec.refs, "statements": object.get(spec, "statements", []), "instance": fixed_instance} if {
	some spec in fixed_specs
	target := object.get(data.policy_plan, spec.target, null)
	policy := object.get(data.policy_plan, spec.policy, null)
	is_string(target)
	is_string(policy)
}

# 宣言が欠けた組は作らず、PLAN-RPE-00 で落とす。CI の実 plan は宣言の欠けを見るほかの package を掛けない。
# 組は instance ごとに作る（lib/instances.rego）。宣言の address を instance の prefix へ付け替える。
pairs contains {"type": spec.type, "attr": spec.attr, "target": lib.rebase(target, i), "policy": lib.rebase(policy, i), "refs": spec.refs, "statements": object.get(spec, "statements", []), "instance": i} if {
	some spec in specs
	target := object.get(data.policy_plan, spec.target, null)
	policy := object.get(data.policy_plan, spec.policy, null)
	is_string(target)
	is_string(policy)
	some i in lib.state_instances
}

# workload root（data.policy_plan.workload_roots）の組。その root の Bucket Policy と Key Policy をすべて宣言し、作成の plan で
# 指す先が決まらない policy を宣言の外として落とさない。
workload_specs := {
	"aws_s3_bucket_policy": {"attr": "bucket", "refs": ["id", "bucket", "arn"]},
	"aws_kms_key_policy": {"attr": "key_id", "refs": ["id", "key_id", "arn"]},
}

pairs contains {"type": w.type, "attr": spec.attr, "target": w.target, "policy": w.policy, "refs": spec.refs, "statements": [], "instance": workload_instance(w.root)} if {
	some w in lib.workload_pairs
	spec := workload_specs[w.type]
}

workload_instance(root) := {"name": "workload", "root": root, "deployment_identity_root": root}

target_after(p) := c.rc.change.after if {
	some c in lib.changes
	c.rc.address == p.target
	lib.in_root(c.path, p.instance)
	is_object(c.rc.change.after)
}

refs(p) := {v | some a in p.refs; v := object.get(target_after(p), a, null); is_string(v)}

on(c, p) if object.get(c.rc.change.after, p.attr, null) in refs(p)

unknown_ref(c, p) if object.get(object.get(c.rc.change, "after_unknown", {}), p.attr, false) == true

# 宣言は、その組の root のファイルの中でだけ効く。
declared(c) if {
	some p in pairs
	p.type == c.rc.type
	p.policy == c.rc.address
	lib.in_root(c.path, p.instance)
}

# 管理からの除外（forget）と削除は after を持たず、書かない。
writes(c) if is_object(c.rc.change.after)

deny contains msg if {
	some p in pairs
	some c in lib.changes
	c.rc.type == p.type
	writes(c)
	not declared(c)
	on(c, p)
	msg := sprintf("[PLAN-RPE-01] %s: %s が %s を指します。その policy は %s だけに置いてください", [c.path, c.rc.address, p.target, p.policy])
}

# 指す先が plan で決まらなければ、宣言した resource を指すかを読めない。
deny contains msg if {
	some type in {p.type | some p in pairs}
	some c in lib.changes
	c.rc.type == type
	writes(c)
	not declared(c)
	some p in pairs
	p.type == type
	unknown_ref(c, p)
	msg := sprintf("[PLAN-RPE-01] %s: %s がどの resource を指すかを plan で読めません。宣言した resource の policy は宣言した1つだけに置いてください", [c.path, c.rc.address])
}

# 宣言した policy と参照先を同じ plan で作ると、どちらの値も plan で決まらない。そのときは比べられないので通す。
deny contains msg if {
	some p in pairs
	some c in lib.changes
	c.rc.address == p.policy
	writes(c)
	not on(c, p)
	not created_together(c, p)
	msg := sprintf("[PLAN-RPE-02] %s: 宣言した %s が %s を指していません", [c.path, c.rc.address, p.target])
}

created_together(c, p) if {
	unknown_ref(c, p)
	some t in lib.changes
	t.rc.address == p.target
	lib.in_root(t.path, p.instance)
	some a in p.refs
	object.get(object.get(t.rc.change, "after_unknown", {}), a, false) == true
}

declared_keys := {path | some spec in specs; some path in [spec.target, spec.policy]}

declared_string(path) if {
	v := object.get(data.policy_plan, path, null)
	is_string(v)
	v != ""
}

deny contains msg if {
	some path in declared_keys
	not declared_string(path)
	msg := sprintf("[PLAN-RPE-00] 宣言の policy_plan.%s が、空でない文字列ではありません", [concat(".", path)])
}

deny contains msg if {
	some e in lib.instance_shape_errors
	msg := sprintf("[PLAN-RPE-00] %s", [e])
}

deny contains msg if {
	some path in declared_keys
	declared_string(path)
	not lib.rebasable(object.get(data.policy_plan, path, null))
	msg := sprintf("[PLAN-RPE-00] 宣言の policy_plan.%s が state_backend.module か deployment_identity.module で始まりません", [concat(".", path)])
}

deny contains msg if {
	some path in declared_keys
	declared_string(path)
	some i in lib.state_instances
	address := lib.rebase(object.get(data.policy_plan, path, null), i)
	not lib.present(address, i)
	msg := sprintf("[PLAN-RPE-00] %s宣言の policy_plan.%s の %s が入力にありません。address が変わったなら宣言を直してください", [lib.instance_tag(i), concat(".", path), address])
}

deny contains msg if {
	some e in lib.workload_root_errors
	msg := sprintf("[PLAN-RPE-00] %s", [e])
}

deny contains msg if {
	some w in lib.workload_pairs
	some address in [w.target, w.policy]
	not lib.present(address, workload_instance(w.root))
	msg := sprintf("[PLAN-RPE-00] %s: 宣言の policy_plan.workload_roots[%q] の %s が入力にありません。address が変わったなら宣言を直してください", [w.root, w.root, address])
}

fixed_declared_keys := {path | some spec in fixed_specs; some path in [spec.module, spec.target, spec.policy]}

deny contains msg if {
	some path in fixed_declared_keys
	not declared_string(path)
	msg := sprintf("[PLAN-RPE-00] 宣言の policy_plan.%s が、空でない文字列ではありません", [concat(".", path)])
}

deny contains msg if {
	some spec in fixed_specs
	declared_string(spec.module)
	module := object.get(data.policy_plan, spec.module, null)
	some path in [spec.target, spec.policy]
	declared_string(path)
	not startswith(object.get(data.policy_plan, path, null), module)
	msg := sprintf("[PLAN-RPE-00] 宣言の policy_plan.%s が policy_plan.%s で始まりません", [concat(".", path), concat(".", spec.module)])
}

module_in_input(module) if {
	some f in input
	some rc in f.contents.resource_changes
	startswith(rc.address, module)
}

deny contains msg if {
	some spec in fixed_specs
	declared_string(spec.module)
	module_in_input(object.get(data.policy_plan, spec.module, null))
	some path in [spec.target, spec.policy]
	declared_string(path)
	address := object.get(data.policy_plan, path, null)
	not lib.present(address, fixed_instance)
	msg := sprintf("[PLAN-RPE-00] 宣言の policy_plan.%s の %s が入力にありません。address が変わったなら宣言を直してください", [concat(".", path), address])
}

kind_name := {"state_backend": "state-backend", "deployment_identity": "deployment-identity"}

# 宣言に無い instance の policy は、宣言した resource の唯一の policy として読まれない。
deny contains msg if {
	some e in lib.malformed_marker_entries
	msg := sprintf("[PLAN-RPE-00] %s: %s は宣言に無い instance を見つける印の address なのに、change を object で持っていません", [e.path, e.address])
}

deny contains msg if {
	some u in lib.undeclared_instances
	msg := sprintf("[PLAN-RPE-00] %s: %s の instance（prefix %q）が宣言にありません。data.policy_plan.state_backend.instances[%q] に足してください", [u.path, kind_name[u.kind], u.prefix, lib.root_name(u.path)])
}

statement_count(path) := n if {
	n := object.get(data.policy_plan, path, null)
	is_number(n)
	n >= 1
	n == round(n)
}

deny contains msg if {
	some spec in array.concat(specs, fixed_specs)
	path := object.get(spec, "statements", [])
	count(path) > 0
	not statement_count(path)
	msg := sprintf("[PLAN-RPE-00] 宣言の policy_plan.%s が、1以上の整数ではありません", [concat(".", path)])
}

counted_documents(p) := {d |
	some d in lib.documents
	d.address == p.policy
	lib.in_root(d.path, p.instance)
	is_object(d.change.after)
}

# 文書の型の宣言（data.policy_plan.documents）から外れると、文書が1つも読まれず数えずに通る。
deny contains msg if {
	some p in pairs
	count(p.statements) > 0
	lib.present(p.policy, p.instance)
	count({d | some d in lib.documents; d.address == p.policy; lib.in_root(d.path, p.instance)}) == 0
	msg := sprintf("[PLAN-RPE-03] 文の数を宣言した %s が入力に在るのに、policy の文書として読まれていません（data.policy_plan.documents の %s）", [p.policy, p.type])
}

# Statement の無い文書は 0 件と数える。
document_statements(d) := lib.as_array(object.get(lib.parsed(d), "Statement", [])) if is_object(lib.parsed(d))

# 文書が読めなくても、宣言した Bucket を同じ plan で作るときは数えない（RPE-02 と同じ条件）。
deny contains msg if {
	some p in pairs
	count(p.statements) > 0
	statement_count(p.statements)
	some d in counted_documents(p)
	not document_statements(d)
	not created_together({"rc": {"address": d.address, "change": d.change}}, p)
	not output_key_unknown(p, d)
	msg := sprintf("[PLAN-RPE-03] %s: %s の文書が plan で決まらないか、JSON の object として読めないので、文の数を数えられません", [d.path, p.policy])
}

# 文の数を宣言した出力の2つの Bucket Policy は、暗号化の Deny に出力の鍵の ARN を持つ。出力の鍵を足す plan の宣言
# （lib/output_key.rego）があり、その plan が出力の鍵を作るときだけ、plan で決まらない文書を数えない。決まって JSON の object
# として読めない文書は落とす。
output_key_unknown(p, d) if {
	lib.output_key_creating(p.instance)
	lib.unknown(d)
}

deny contains msg if {
	some p in pairs
	count(p.statements) > 0
	n := statement_count(p.statements)
	some d in counted_documents(p)
	xs := document_statements(d)
	count(xs) != n
	msg := sprintf("[PLAN-RPE-03] %s: %s の文が %d 件で、宣言（policy_plan.%s）の %d 件と一致しません", [d.path, p.policy, count(xs), concat(".", p.statements), n])
}
