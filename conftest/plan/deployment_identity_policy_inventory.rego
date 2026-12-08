# customer managed policy の集合が、宣言 deployment_identity.customer_managed_policies と一致すること（deployment-identity/ADR-0201 決定21）。
# terraform test は同じ型の resource を列挙できないので、列挙はここが持つ（conftest/plan/README.md）。
package plan.deployment_identity_policy_inventory

import data.plan.lib

raw := object.get(object.get(data.policy_plan, "deployment_identity", {}), "customer_managed_policies", null)

address_pattern := `^module\.[a-z0-9_]+(\.module\.[a-z0-9_]+)*\.aws_iam_policy\.[a-z0-9_]+$`

well_formed if {
	is_array(raw)
	count(raw) > 0
	count(raw) == count({a | some a in raw})
	every a in raw {
		is_string(a)
		regex.match(address_pattern, a)
	}
}

declared := {a | some a in raw} if well_formed

declared := set() if not well_formed

module_of(address) := regex.replace(address, `\.aws_iam_policy\.[a-z0-9_]+$`, "")

modules := {module_of(a) | some a in declared}

# 名前を address_pattern で絞らない。宣言の形を外れた名前の policy も、宣言にないものとして数える。
present contains {"path": c.path, "address": address} if {
	some c in lib.changes
	c.rc.type == "aws_iam_policy"
	address := lib.strip_index(c.rc.address)
	some m in modules
	startswith(address, concat("", [m, ".aws_iam_policy."]))
}

present_addresses := {p.address | some p in present}

di_decl := object.get(data.policy_plan, "deployment_identity", {})

workload_decl := object.get(di_decl, "workload", {})

# env を限ってよい address（deployment-identity/ADR-0201 決定13・15・17・23）。
env_limitable := ({a |
	some k in ["security_tooling", "security_tooling_read", "audit_evidence", "image_registry", "image_registry_read"]
	a := object.get(workload_decl, k, null)
	is_string(a)
} | {a | some _, a in object.get(workload_decl, "boundaries", {}); is_string(a)}) | {a |
	a := object.get(di_decl, ["integration_role", "boundary"], null)
	is_string(a)
} | replica_pages

# 検証の role の usecase ごとの customer managed policy（deployment_identity.replica_usecases の integration_policies）。
replica_pages := {a |
	some _, c in object.get(di_decl, "replica_usecases", {})
	is_object(c)
	some a in object.get(c, "integration_policies", [])
	is_string(a)
}

# 評価している instance に無くてよい型。その型の宣言した address（env_limitable）がすべて lib.env_excluded のときだけ免じ、
# env を限らない instance が残る型（boundary）は要求し続ける。在ってはならないことと、在るべき instance に在ることは
# PLAN-CMP-02 が index key 付きの address で見る。
env_limited := {t |
	some a in lib.env_excluded
	t := lib.strip_index(a)
	not kept_type(t)
}

kept_type(t) if {
	some b in env_limitable
	lib.strip_index(b) == t
	not b in lib.env_excluded
}

# --- 宣言 deployment_identity.env_only_policies の形 ---

raw_env_only := object.get(di_decl, "env_only_policies", null)

management_only := {a | some a in object.get(di_decl, "management_only_policies", []); is_string(a)}

env_only_address(a) if {
	is_string(a)
	startswith(a, lib.di_module)
	regex.match(`\.aws_iam_policy\.[a-z0-9_]+(\[[^\]]+\])?$`, a)
	not a in management_only
	a in env_limitable
}

well_formed_env_only if {
	is_object(raw_env_only)
	count(raw_env_only) > 0
	every env, list in raw_env_only {
		regex.match(`^[a-z][a-z0-9-]*$`, env)
		is_array(list)
		count(list) > 0
		count(list) == count({a | some a in list})
		every a in list {
			env_only_address(a)
		}
	}
}

deny contains msg if {
	not well_formed
	msg := "[PLAN-CMP-00] data.policy_plan.deployment_identity.customer_managed_policies が、index key を除いた aws_iam_policy の address の、重複のない空でない配列ではありません"
}

deny contains msg if {
	"env_only_policies" in object.keys(object.get(data.policy_plan, "deployment_identity", {}))
	not well_formed_env_only
	msg := "[PLAN-CMP-00] data.policy_plan.deployment_identity.env_only_policies が、小文字の env の token を key にした、deployment_identity.module の下の aws_iam_policy の address（workload の security_tooling・security_tooling_read・audit_evidence・image_registry・image_registry_read・boundaries の値か、integration_role の boundary か、replica_usecases の integration_policies のどれかで、management_only_policies に無い）の重複のない空でない配列の、空でない object ではありません。env を限った policy が無いなら、キーごと外してください"
}

# 頁は、検証の role を置く env にだけ載せる。ほかの env にも載せると、その env の instance が頁を求める。
page_envs(a) := {env | is_object(raw_env_only); some env, list in raw_env_only; is_array(list); a in list}

# env_only_policies を丸ごと省いた宣言では、載せている env が空になる。
deny contains msg if {
	some a in replica_pages
	page_envs(a) != {object.get(di_decl, ["integration_role", "env"], null)}
	msg := sprintf("[PLAN-CMP-00] data.policy_plan.deployment_identity.env_only_policies が、検証の role の頁 %s を、検証の role の env（integration_role.env）にだけ載せていません（載せている env は %v）", [a, sort([e | some e in page_envs(a)])])
}

deny contains msg if {
	some p in present
	not p.address in declared
	msg := sprintf("[PLAN-CMP-01] %s: %s が deployment_identity.customer_managed_policies の宣言にありません。宣言に足し、permissions.tftest.hcl の長さの run が測る集合にも足してください", [p.path, p.address])
}

deny contains msg if {
	some a in declared
	not a in present_addresses
	not a in env_limited
	msg := sprintf("[PLAN-CMP-01] deployment_identity.customer_managed_policies の %s が、aws_iam_policy として入力にありません。address が変わったなら宣言を直してください", [a])
}

# --- PLAN-CMP-02: env を限った policy（deployment-identity/ADR-0201 決定13・17） ---

instance_policies contains {"path": c.path, "address": c.rc.address} if {
	some c in lib.changes
	c.rc.type == "aws_iam_policy"
	some m in modules
	startswith(c.rc.address, concat("", [m, ".aws_iam_policy."]))
}

deny contains msg if {
	some p in instance_policies
	p.address in lib.env_excluded
	msg := sprintf("[PLAN-CMP-02] %s: %s は env %v に限った policy です（deployment_identity.env_only_policies）。%sには置かないでください", [p.path, p.address, sort([env | some env, list in lib.env_only_policies; p.address in list]), instance_label])
}

# customer_managed_policies は index key を除いた address で照らすので、宣言の頁と同じ resource の、宣言に無い index key の
# policy を見ない。
page_types := {lib.strip_index(a) | some a in replica_pages}

deny contains msg if {
	some p in instance_policies
	lib.strip_index(p.address) in page_types
	not p.address in replica_pages
	msg := sprintf("[PLAN-CMP-02] %s: %s は、deployment_identity.replica_usecases の integration_policies の宣言に無い頁です", [p.path, p.address])
}

instance_label := "正規の instance（管理アカウントの形）" if lib.instance_env == null

else := sprintf("env %s の instance", [lib.instance_env])

deny contains msg if {
	some a in lib.env_required
	not a in {p.address | some p in instance_policies}
	msg := sprintf("[PLAN-CMP-02] env %s に限った policy %s（deployment_identity.env_only_policies）が、この instance の入力にありません", [lib.instance_env, a])
}
