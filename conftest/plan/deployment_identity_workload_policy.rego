# deployment-identity の apply の role の workload の policy と、apply の role が作る role の permissions boundary の形
# （deployment-identity/ADR-0201 決定5・13-17）。IAM の書き込みは小文字の usecase の接頭辞に限り、ある usecase の接頭辞の
# role の書き込みはその usecase の boundary を条件に持ち、PassRole はその usecase の渡し先に限り、boundary の Deny は
# apply の role の Deny と同じ文であることを見る。env を限った policy と boundary（lib.env_excluded）は、評価している
# instance の env でなければ求めず、その usecase の接頭辞への書き込みも許さない。
package plan.deployment_identity_workload_policy

import data.plan.lib

di := object.get(data.policy_plan, "deployment_identity", {})

wl := object.get(di, "workload", null)

apply_policy := object.get(object.get(di, "apply_role", {}), "policy", "")

nonempty_string(x) if {
	is_string(x)
	x != ""
}

nonempty_strings(xs) if {
	is_array(xs)
	every x in xs {
		nonempty_string(x)
	}
}

# 接頭辞は小文字で "-" で終わり、CI の構成物（<name_prefix>-ci-）と重ならないよう ci- で始まらない。
well_formed_prefix(x) if {
	is_string(x)
	regex.match(`^[a-z0-9][a-z0-9-]*-$`, x)
	not startswith(x, "ci-")
}

# apply の role に付ける policy の key と、名前の <name_prefix> の後ろ。<name_prefix> は policy の名前から導く。
policy_suffixes := {
	"policy": "-ci-apply-workload",
	"read_policy": "-ci-apply-workload-read",
	"read_policy_2": "-ci-apply-workload-read-2",
	"policy_2": "-ci-apply-workload-2",
	"policy_3": "-ci-apply-workload-3",
	"security_tooling": "-ci-apply-security-tooling",
	"security_tooling_read": "-ci-apply-security-tooling-read",
	"audit_evidence": "-ci-apply-audit-evidence",
	"image_registry": "-ci-apply-image-registry",
	"image_registry_read": "-ci-apply-image-registry-read",
}

# usecase ごとの組: IAM の名前の接頭辞と、その role を渡してよいサービス。boundary は boundaries の同じ key が持つ。
# どのサービスにも role を渡さない usecase は passed_to_services を空にする。その接頭辞の role の PassRole は、渡し先が
# その usecase の一覧に無いので PLAN-AWP-03 が落とす。passed_roles（省ける）は、渡し先のサービスごとに、渡してよい role を
# 接頭辞の後ろの名前で名指す。名指したサービスへは、その role だけを、wildcard の無い ARN で渡せる。
well_formed_usecase(u) if {
	is_object(u)
	object.keys(u) - {"passed_roles"} == {"prefix", "passed_to_services"}
	well_formed_prefix(u.prefix)
	nonempty_strings(u.passed_to_services)
	well_formed_passed_roles(u)
}

well_formed_passed_roles(u) if not "passed_roles" in object.keys(u)

well_formed_passed_roles(u) if {
	is_object(u.passed_roles)
	count(u.passed_roles) > 0
	every svc, names in u.passed_roles {
		svc in u.passed_to_services
		is_array(names)
		count(names) > 0
		every n in names {
			is_string(n)
			regex.match(`^[a-z0-9][a-z0-9-]*$`, n)
		}
	}
}

# 接頭辞が重なると、名前から usecase を1つに決められない。
overlapping_prefixes if {
	some k1, u1 in wl.usecases
	some k2, u2 in wl.usecases
	k1 != k2
	startswith(u1.prefix, u2.prefix)
}

well_formed if {
	is_object(wl)
	object.keys(wl) == object.keys(policy_suffixes) | {"boundaries", "usecases", "service_linked_roles", "account_iam_writes", "sandbox_account_iam_writes", "apply_only_denies", "env_only_apply_denies", "regional_denies"}
	every k, _ in policy_suffixes {
		nonempty_string(wl[k])
	}
	count({wl[k] | some k, _ in policy_suffixes}) == count(policy_suffixes)
	is_object(wl.boundaries)
	count(wl.boundaries) > 0
	every _, a in wl.boundaries {
		nonempty_string(a)
	}
	is_object(wl.usecases)
	object.keys(wl.usecases) == object.keys(wl.boundaries)
	every _, u in wl.usecases {
		well_formed_usecase(u)
	}
	not overlapping_prefixes
	nonempty_strings(wl.service_linked_roles)
	count(wl.service_linked_roles) > 0
	nonempty_strings(wl.apply_only_denies)
	is_object(wl.env_only_apply_denies)
	every env, sids in wl.env_only_apply_denies {
		nonempty_string(env)
		nonempty_strings(sids)
		count(sids) > 0
		every sid in sids {
			not sid in wl.apply_only_denies
		}
	}
	nonempty_strings(wl.regional_denies)
	every sid in wl.regional_denies {
		sid in ({x | some x in wl.apply_only_denies} | {x | some _, sids in wl.env_only_apply_denies; some x in sids})
	}
	is_array(wl.account_iam_writes)
	every x in wl.account_iam_writes {
		is_string(x)
		regex.match(`^iam:(Create|Delete|Update)AccountPasswordPolicy$`, x)
	}
	is_array(wl.sandbox_account_iam_writes)
	every x in wl.sandbox_account_iam_writes {
		is_string(x)
		regex.match(`^iam:(Create|Delete)AccountAlias$`, x)
	}
	nonempty_string(apply_policy)
}

after(address) := c.rc.change.after if {
	some c in lib.changes
	c.rc.address == address
}

doc(address) := r if {
	some r in lib.readable
	r.document.address == address
}

# 評価している instance に在るべき policy と boundary（env を限ったもののうち、ほかの env の分を除く）。
expected_policies[k] := wl[k] if {
	well_formed
	some k, _ in policy_suffixes
	not wl[k] in lib.env_excluded
}

expected_boundaries[k] := a if {
	well_formed
	some k, a in wl.boundaries
	not a in lib.env_excluded
}

name_prefix := trim_suffix(after(wl.policy).name, policy_suffixes.policy) if {
	well_formed
	endswith(after(wl.policy).name, policy_suffixes.policy)
}

account := parts[0][1] if {
	well_formed
	parts := regex.find_all_string_submatch_n(`^arn:aws[a-z-]*:iam::([0-9]{12}):policy/`, object.get(after(wl.policy), "arn", ""), 1)
	count(parts) == 1
}

partition := parts[0][1] if {
	well_formed
	parts := regex.find_all_string_submatch_n(`^arn:(aws[a-z-]*):iam::[0-9]{12}:policy/`, object.get(after(wl.policy), "arn", ""), 1)
	count(parts) == 1
}

# boundary が在るべき usecase だけが、IAM の書き込みの接頭辞を持つ。
usecases[k] := {"prefix": sprintf("%s-%s", [name_prefix, u.prefix]), "boundary": after(a).arn, "passed_to_services": u.passed_to_services, "passed_roles": object.get(u, "passed_roles", {})} if {
	some k, a in expected_boundaries
	u := wl.usecases[k]
}

usecase_prefixes := {u.prefix | some _, u in usecases}

boundary_arns := {u.boundary | some _, u in usecases}

passed_to_services := {s | some _, u in usecases; some s in u.passed_to_services}

boundary_instances := {c.rc.address |
	some c in lib.changes
	c.rc.type == "aws_iam_policy"
	some _, a in wl.boundaries
	lib.strip_index(c.rc.address) == lib.strip_index(a)
}

# --- PLAN-AWP-00 ---

deny contains msg if {
	not well_formed
	msg := "[PLAN-AWP-00] data.policy_plan.deployment_identity.workload が無いか、互いに異なる policy・read_policy・read_policy_2・policy_2・policy_3・security_tooling・security_tooling_read・audit_evidence・image_registry・image_registry_read・boundaries（usecase を key にした address の空でない object）・usecases（boundaries と同じ key の、prefix（小文字で - で終わり、ci- で始まらず、互いに重ならない接頭辞）と passed_to_services（空でない文字列の配列。role を渡さない usecase は空）と、省ける passed_roles（passed_to_services のサービスを key にした、接頭辞の後ろの role の名前の空でない配列の、空でない object）だけを持つ object）・service_linked_roles（空でない）・account_iam_writes（アカウントの password policy の作成・更新・削除の iam: の Action の配列）・sandbox_account_iam_writes（account alias の作成・削除の iam: の Action の配列。env が sandbox の instance にだけ許す）・apply_only_denies（空でない文字列の配列）・env_only_apply_denies（env を key にした、apply_only_denies と重ならない空でない文字列の空でない配列の object）・regional_denies（apply_only_denies か env_only_apply_denies に在る Sid の配列）だけを持つ形を満たしていないか、deployment_identity.apply_role.policy がありません"
}

deny contains msg if {
	well_formed
	some address in array.concat(array.concat([a | some _, a in expected_policies], [apply_policy]), [a | some _, a in expected_boundaries])
	not doc(address)
	msg := sprintf("[PLAN-AWP-00] %s が入力にありません。address が変わったなら data.policy_plan.deployment_identity を直してください", [address])
}

deny contains msg if {
	well_formed
	doc(wl.policy)
	not name_prefix
	msg := sprintf("[PLAN-AWP-00] %s の名前 %v が <name_prefix>%s の形ではありません", [wl.policy, object.get(after(wl.policy), "name", null), policy_suffixes.policy])
}

deny contains msg if {
	some k, address in expected_policies
	k != "policy"
	doc(address)
	name_prefix
	want := concat("", [name_prefix, policy_suffixes[k]])
	object.get(after(address), "name", null) != want
	msg := sprintf("[PLAN-AWP-00] %s の名前 %v が %s ではありません", [address, object.get(after(address), "name", null), want])
}

deny contains msg if {
	some k, address in expected_policies
	k != "policy"
	doc(address)
	not is_string(object.get(after(address), "arn", null))
	msg := sprintf("[PLAN-AWP-00] %s の ARN が plan で決まっていません。tests/policy-input.tftest.hcl の override_resource で与えてください", [address])
}

deny contains msg if {
	well_formed
	doc(wl.policy)
	not account
	msg := sprintf("[PLAN-AWP-00] %s の ARN が plan で決まっていないか、IAM の policy の ARN ではありません。tests/policy-input.tftest.hcl の override_resource で与えてください", [wl.policy])
}

deny contains msg if {
	some _, a in expected_boundaries
	doc(a)
	not is_string(object.get(after(a), "arn", null))
	msg := sprintf("[PLAN-AWP-00] %s の ARN が plan で決まっていません。tests/policy-input.tftest.hcl の override_resource で与えてください", [a])
}

deny contains msg if {
	well_formed
	count(boundary_instances) != count(expected_boundaries)
	msg := sprintf("[PLAN-AWP-00] plan の boundary の instance %v の数が、宣言した boundaries のうちこの instance に在るべき数 %d と一致しません", [sort(boundary_instances), count(expected_boundaries)])
}

# --- 文 ---

workload_allows contains {"path": r.document.path, "address": address, "s": s} if {
	well_formed
	some k, _ in policy_suffixes
	address := wl[k]
	r := doc(address)
	some s in lib.statements(r.body)
	s.Effect == "Allow"
}

actions(s) := lib.lower_all(object.get(s, "Action", []))

resources(s) := lib.as_array(object.get(s, "Resource", []))

iam_write(a) if {
	startswith(a, "iam:")
	not regex.match(`^iam:(get|list|generate|simulate)[a-z0-9]*$`, a)
}

iam_write(a) if {
	service := split(a, ":")[0]
	regex.match(`[*?]`, service)
	glob.match(service, null, "iam")
}

matches(a, name) if glob.match(a, null, name)

# iam:PermissionsBoundary を受ける role の書き込み（Service Authorization Reference。deployment-identity/ADR-0201 決定14）。
role_writes := {
	"iam:attachrolepolicy", "iam:createrole", "iam:deleterole", "iam:deleterolepolicy", "iam:detachrolepolicy",
	"iam:putrolepermissionsboundary", "iam:putrolepolicy", "iam:updateassumerolepolicy", "iam:updaterole",
	"iam:updateroledescription",
}

# 同じアカウントの、ある usecase の接頭辞で始まる role か policy の ARN の、その usecase の key。
usecase_of(r) := k if {
	is_string(r)
	r == lower(r)
	parts := regex.find_all_string_submatch_n(`^arn:aws[a-z-]*:iam::([0-9]{12}):(role|policy)/(.+)$`, r, 1)
	count(parts) == 1
	parts[0][1] == account
	name := parts[0][3]
	some k, u in usecases
	startswith(name, u.prefix)
	rest := substring(name, count(u.prefix), -1)
	rest != ""
	not contains(rest, "/")
}

usecase_iam_arn(r) if usecase_of(r)

# service-linked role の名前は AWS が決めるので、宣言したサービスの SLR を、そのサービスの名前の条件つきで作ることと、
# そのサービスだけへ渡すことを許す。
slr_condition_keys := {"iam:createservicelinkedrole": "iam:AWSServiceName", "iam:passrole": "iam:PassedToService"}

service_linked(s, a, r) if {
	key := slr_condition_keys[a]
	parts := regex.find_all_string_submatch_n(`^arn:aws[a-z-]*:iam::([0-9]{12}):role/aws-service-role/([^/*?]+)/[^/*?]+$`, r, 1)
	count(parts) == 1
	parts[0][1] == account
	service := parts[0][2]
	service in wl.service_linked_roles
	lib.as_array(object.get(object.get(object.get(s, "Condition", {}), "StringEquals", {}), key, [])) == [service]
}

# resource-level 権限を持たない、アカウントに1つの IAM の設定（password policy）の書き込み（deployment-identity/ADR-0201 決定5・13）。
account_iam_write(a, r) if {
	r == "*"
	a in {lower(x) | some x in wl.account_iam_writes}
}

# account alias の書き込みは、env が sandbox の instance にだけ許す（account-baseline/ADR-0104、deployment-identity/ADR-0201 決定13）。
account_iam_write(a, r) if {
	r == "*"

	# instance_env の既定は null で、型の検査が文字列との比較を拒むので、表記で比べる。
	sprintf("%v", [lib.instance_env]) == "sandbox"
	a in {lower(x) | some x in wl.sandbox_account_iam_writes}
}

condition_values(s, op, key) := lib.as_array(object.get(object.get(object.get(s, "Condition", {}), op, {}), key, []))

# --- PLAN-AWP-01: IAM の書き込みの Resource ---

deny contains msg if {
	some x in workload_allows
	some a in actions(x.s)
	iam_write(a)
	some r in resources(x.s)
	not usecase_iam_arn(r)
	not service_linked(x.s, a, r)
	not account_iam_write(a, r)
	msg := sprintf("[PLAN-AWP-01] %s: %s の Allow が %s を %s に許しています。IAM の書き込みは、同じアカウントの、小文字の宣言した usecase の接頭辞（%v）の role と policy に限ってください（deployment-identity/ADR-0201 決定13）", [x.path, x.address, a, r, sort(usecase_prefixes)])
}

# --- PLAN-AWP-02: role の書き込みの boundary の条件 ---

role_write(a) if {
	some w in role_writes
	matches(a, w)
}

deny contains msg if {
	some x in workload_allows
	some a in actions(x.s)
	role_write(a)
	not boundary_bound(x.s)
	msg := sprintf("[PLAN-AWP-02] %s: %s の Allow が %s を、条件 StringEquals の iam:PermissionsBoundary を宣言した boundary %v に限らずに許しています（deployment-identity/ADR-0201 決定14）", [x.path, x.address, a, sort(boundary_arns)])
}

boundary_bound(s) if {
	values := condition_values(s, "StringEquals", "iam:PermissionsBoundary")
	count(values) > 0
	every v in values {
		v in boundary_arns
	}
}

deny contains msg if {
	some x in workload_allows
	some a in actions(x.s)
	role_write(a)
	some r in resources(x.s)
	k := usecase_of(r)
	some v in condition_values(x.s, "StringEquals", "iam:PermissionsBoundary")
	v != usecases[k].boundary
	msg := sprintf("[PLAN-AWP-02] %s: %s の Allow が usecase %s の role %s への %s を、その usecase の boundary %s でない %v を条件に許しています（deployment-identity/ADR-0201 決定14）", [x.path, x.address, k, r, a, usecases[k].boundary, v])
}

# --- PLAN-AWP-03: PassRole の渡し先 ---

deny contains msg if {
	some x in workload_allows
	some a in actions(x.s)
	matches(a, "iam:passrole")
	not passed_to_declared(x.s)
	not service_linked_pass_only(x.s, a)
	msg := sprintf("[PLAN-AWP-03] %s: %s の Allow が iam:PassRole を、条件 StringEquals の iam:PassedToService を宣言したサービス %v に限らずに許しています（deployment-identity/ADR-0201 決定14）", [x.path, x.address, sort(passed_to_services)])
}

# service-linked role だけを渡す文は、渡し先を PLAN-AWP-01 の service_linked がその role のサービスに結び付けて見る。
# usecase の role と混ぜた文は免じない。
service_linked_pass_only(s, a) if {
	rs := resources(s)
	count(rs) > 0
	every r in rs {
		service_linked(s, a, r)
	}
}

passed_to_declared(s) if {
	values := condition_values(s, "StringEquals", "iam:PassedToService")
	count(values) > 0
	every v in values {
		v in passed_to_services
	}
}

deny contains msg if {
	some x in workload_allows
	some a in actions(x.s)
	matches(a, "iam:passrole")
	some r in resources(x.s)
	k := usecase_of(r)
	some v in condition_values(x.s, "StringEquals", "iam:PassedToService")
	not v in usecases[k].passed_to_services
	msg := sprintf("[PLAN-AWP-03] %s: %s の Allow が usecase %s の role %s を、その usecase の渡し先 %v でない %v へ渡すことを許しています（deployment-identity/ADR-0201 決定14）", [x.path, x.address, k, r, usecases[k].passed_to_services, v])
}

# Resource を持たない PassRole の Allow は、どの role を渡すのかを見られない。
deny contains msg if {
	some x in workload_allows
	some a in actions(x.s)
	matches(a, "iam:passrole")
	count(resources(x.s)) == 0
	msg := sprintf("[PLAN-AWP-03] %s: %s の iam:PassRole の Allow が Resource を持ちません（deployment-identity/ADR-0201 決定14）", [x.path, x.address])
}

# 渡してよい role を名指したサービスへは、その role の ARN だけを渡せる。
deny contains msg if {
	some x in workload_allows
	some a in actions(x.s)
	matches(a, "iam:passrole")
	some r in resources(x.s)
	k := usecase_of(r)
	some v in condition_values(x.s, "StringEquals", "iam:PassedToService")
	names := usecases[k].passed_roles[v]
	not r in {named_role_arn(k, n) | some n in names}
	msg := sprintf("[PLAN-AWP-03] %s: %s の Allow が usecase %s の role %s を %s へ渡すことを許しています。%s へ渡してよい role は、名指した %v だけです（deployment-identity/ADR-0201 決定14）", [x.path, x.address, k, r, v, v, sort(names)])
}

# 名指した role の ARN。partition とアカウントは workload の policy の ARN から取る。
named_role_arn(k, n) := sprintf("arn:%s:iam::%s:role/%s%s", [partition, account, usecases[k].prefix, n])

# 名指した role と渡し先の組は、どれかの Allow が実際に使っていなければならない。使わなくなった名指しは、宣言から外す。
deny contains msg if {
	some k, u in usecases
	some v, names in u.passed_roles
	some n in names
	not named_pass_used(named_role_arn(k, n), v)
	msg := sprintf("[PLAN-AWP-03] 宣言 deployment_identity.workload.usecases.%s.passed_roles の %s を %s へ渡す iam:PassRole の Allow が、入力にありません。使わなくなったなら宣言から外してください（deployment-identity/ADR-0201 決定14）", [k, named_role_arn(k, n), v])
}

named_pass_used(arn, v) if {
	some x in workload_allows
	some a in actions(x.s)
	a == "iam:passrole"
	arn in resources(x.s)
	v in condition_values(x.s, "StringEquals", "iam:PassedToService")
}

# --- PLAN-AWP-04: 作る role に付ける policy ---

deny contains msg if {
	some x in workload_allows
	some a in actions(x.s)
	matches(a, "iam:attachrolepolicy")
	not policy_arn_bound(x.s)
	msg := sprintf("[PLAN-AWP-04] %s: %s の Allow が iam:AttachRolePolicy を、条件 ArnLike か ArnEquals の iam:PolicyARN を宣言した usecase の接頭辞の policy に限らずに許しています（deployment-identity/ADR-0201 決定14）", [x.path, x.address])
}

policy_arn_values(s) := array.concat(condition_values(s, "ArnLike", "iam:PolicyARN"), condition_values(s, "ArnEquals", "iam:PolicyARN"))

policy_arn_bound(s) if {
	values := policy_arn_values(s)
	count(values) > 0
	every v in values {
		usecase_iam_arn(v)
		contains(v, ":policy/")
	}
}

deny contains msg if {
	some x in workload_allows
	some a in actions(x.s)
	matches(a, "iam:attachrolepolicy")
	some r in resources(x.s)
	k := usecase_of(r)
	some v in policy_arn_values(x.s)
	usecase_of(v) != k
	msg := sprintf("[PLAN-AWP-04] %s: %s の Allow が usecase %s の role %s に、ほかの usecase の policy %s を付けることを許しています（deployment-identity/ADR-0201 決定14）", [x.path, x.address, k, r, v])
}

# --- PLAN-AWP-05: boundary の Deny と apply の role の Deny ---

denies(address) := {s | some s in lib.statements(doc(address).body); s.Effect == "Deny"}

# env を限った apply の role だけの Deny（宣言 env_only_apply_denies。key は instance の env）。env_only_policies と同じく、評価している
# instance の env の分は在ることを、ほかの env の分は無いことを求める。env を持たない正規の instance では、どの env の分も
# ほかの env の分である（lib.env_excluded と同じ読み方）。
env_apply_denies(env) := {sid | some sid in wl.env_only_apply_denies[env]}

all_env_apply_denies := {sid | some env, _ in wl.env_only_apply_denies; some sid in env_apply_denies(env)}

required_env_apply_denies := env_apply_denies(lib.instance_env) if {
	is_string(lib.instance_env)
	lib.instance_env in object.keys(wl.env_only_apply_denies)
} else := set()

# リージョンの集合（repository-wide/ADR-0209。宣言 default_regions）を持たない partition では、Terraform はリージョンを限る
# Deny（宣言 regional_denies）を、それが覆う Allow ごと置かない。partition は apply の role の policy の ARN から1つに決める。
# 決まらなければ、置くものとして求める。
apply_partitions := {split(r, ":")[1] |
	some s in lib.statements(doc(apply_policy).body)
	some k in ["Resource", "NotResource"]
	some r in lib.as_array(object.get(s, k, []))
	is_string(r)
	startswith(r, "arn:")
}

without_region_set if {
	count(apply_partitions) == 1
	some partition in apply_partitions
	region_sets := object.get(data.policy_plan, "default_regions", null)
	is_object(region_sets)
	not partition in object.keys(region_sets)
}

omitted_regional_denies := {sid | some sid in wl.regional_denies} if without_region_set

else := set()

# boundary と比べる集合からは、どの env の分も除く。
apply_only_sids := {sid | some sid in wl.apply_only_denies} | all_env_apply_denies

apply_bootstrap_denies := {s | some s in denies(apply_policy); not object.get(s, "Sid", "") in apply_only_sids}

deny contains msg if {
	well_formed
	doc(apply_policy)
	count(apply_bootstrap_denies) == 0
	msg := sprintf("[PLAN-AWP-05] apply の role の %s に、boundary と共有する Deny（%v を除く Deny）がありません（deployment-identity/ADR-0201 決定5・15）", [apply_policy, sort(apply_only_sids)])
}

deny contains msg if {
	well_formed
	doc(apply_policy)
	some _, b in wl.boundaries
	doc(b)
	denies(b) != apply_bootstrap_denies
	msg := sprintf("[PLAN-AWP-05] %s: %s の Deny が、apply の role %s の Deny（%v を除く）と同じ文ではありません（deployment-identity/ADR-0201 決定5・15）", [doc(b).document.path, b, apply_policy, sort(apply_only_sids)])
}

deny contains msg if {
	well_formed
	doc(apply_policy)
	some sid in (({x | some x in wl.apply_only_denies} | required_env_apply_denies) - omitted_regional_denies)
	count({s | some s in denies(apply_policy); object.get(s, "Sid", "") == sid}) == 0
	msg := sprintf("[PLAN-AWP-05] apply の role の %s に、宣言した apply の role だけの Deny %s がありません（deployment-identity/ADR-0201 決定5）", [apply_policy, sid])
}

deny contains msg if {
	well_formed
	doc(apply_policy)
	some sid in (all_env_apply_denies - required_env_apply_denies)
	count({s | some s in denies(apply_policy); object.get(s, "Sid", "") == sid}) > 0
	msg := sprintf("[PLAN-AWP-05] apply の role の %s に、env %v に限った Deny %s が在ります（deployment_identity.workload.env_only_apply_denies）", [apply_policy, sort([env | some env, _ in wl.env_only_apply_denies; sid in env_apply_denies(env)]), sid])
}

boundary_removal_denied if {
	some s in denies(apply_policy)
	count(object.get(s, "Condition", {})) == 0
	not "NotResource" in object.keys(s)
	not "NotAction" in object.keys(s)
	lib.lower_all(s.Action) == ["iam:deleterolepermissionsboundary"]
	lib.as_array(object.get(s, "Resource", [])) == ["*"]
}

deny contains msg if {
	well_formed
	doc(apply_policy)
	not boundary_removal_denied
	msg := sprintf("[PLAN-AWP-05] apply の role の %s が、iam:DeleteRolePermissionsBoundary を Resource \"*\" の条件なしの Deny で拒んでいません（deployment-identity/ADR-0201 決定14）", [apply_policy])
}
