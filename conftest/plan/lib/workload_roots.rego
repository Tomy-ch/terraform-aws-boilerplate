# workload root の宣言（decl.json の workload_roots。key は root の名前）。state-backend の正規の instance を持たない root を
# 入力の中身ではなく名前で決める。中身で決めると、identity root から module が消えた入力と workload root を見分けられない。
# deny を持たず、形の誤りは使う package が 00 で報告する。
package plan.lib

raw_workload_roots := object.get(data.policy_plan, "workload_roots", {})

workload_policy_types := {"aws_s3_bucket_policy": "aws_s3_bucket", "aws_kms_key_policy": "aws_kms_key"}

address_type(address) := m[1] if {
	is_string(address)
	some m in regex.find_all_string_submatch_n(`(?:^|\.)(aws_[a-z0-9_]+)\.[A-Za-z0-9_-]+$`, address, 1)
}

well_formed_workload_pair(e) if {
	is_object(e)
	object.keys(e) == {"target", "policy"}
	is_string(e.target)
	is_string(e.policy)
	startswith(e.target, "module.")
	startswith(e.policy, "module.")
	workload_policy_types[address_type(e.policy)] == address_type(e.target)
}

well_formed_workload_root(v) if {
	is_object(v)
	object.keys(v) == {"resource_policies"}
	non_empty_array(v.resource_policies)
	every e in v.resource_policies { well_formed_workload_pair(e) }
}

workload_root_errors contains "data.policy_plan.workload_roots が object ではありません" if not is_object(raw_workload_roots)

workload_root_errors contains "data.policy_plan.workload_roots が空の object です。workload root が無いなら、キーごと外してください" if {
	is_object(raw_workload_roots)
	count(raw_workload_roots) == 0
	"workload_roots" in object.keys(data.policy_plan)
}

workload_root_errors contains msg if {
	is_object(raw_workload_roots)
	some root, v in raw_workload_roots
	not well_formed_workload_root(v)
	msg := sprintf("data.policy_plan.workload_roots[%q] が、resource_policies（target と policy の address だけを持つ object の空でない配列。policy は aws_s3_bucket_policy か aws_kms_key_policy で、target はそれが指す aws_s3_bucket か aws_kms_key）だけを持つ object ではありません", [root])
}

workload_root_errors contains msg if {
	is_object(raw_workload_roots)
	some root, v in raw_workload_roots
	well_formed_workload_root(v)
	some kind in ["target", "policy"]
	xs := [e[kind] | some e in v.resource_policies]
	count({x | some x in xs}) != count(xs)
	msg := sprintf("data.policy_plan.workload_roots[%q].resource_policies の %s が重なっています", [root, kind])
}

workload_root_errors contains msg if {
	is_object(raw_workload_roots)
	is_object(raw_instances)
	some root, _ in raw_workload_roots
	root in object.keys(raw_instances)
	msg := sprintf("data.policy_plan.workload_roots[%q] が state_backend.instances にも在ります", [root])
}

workload_root_names := {root |
	is_object(raw_workload_roots)
	some root, _ in raw_workload_roots
}

# 宣言した root の組は、その root のファイルが入力に在るときだけ作る（state_backend.instances と同じ）。
workload_pairs contains {"root": root, "type": address_type(e.policy), "target": e.target, "policy": e.policy} if {
	is_object(raw_workload_roots)
	some root, v in raw_workload_roots
	root in input_roots
	well_formed_workload_root(v)
	some e in v.resource_policies
}

# 入力のすべてのファイルが宣言した workload root のときだけ、state-backend の instance を求めない。宣言の名前と CI の
# ファイルの名前（<env>-<root>）がずれれば、宣言の無い root として正規の instance を求めて 00 で落ちる。
workload_input if {
	count(input) > 0
	every f in input { root_name(f.path) in workload_root_names }
}

state_instances contains i if {
	not workload_input
	some i in instances
}
