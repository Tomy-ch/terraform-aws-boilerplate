# image-registry の repository・lifecycle・repository policy の形（image-registry/ADR-0202・0203）。
# 不変タグ・repository 単位の scan on push・CMK・public の policy は Security の道具が見るので、ここで重ねない（ADR-0402 決定3）。
package plan.image_registry

import data.plan.lib

default cfg := null

cfg := data.policy_plan.image_registry

write_actions := {"ecr:completelayerupload", "ecr:initiatelayerupload", "ecr:putimage", "ecr:uploadlayerpart"}

declared_keys := ["repository", "lifecycle_policy", "repository_policy", "key_policy"]

declared := [a | some k in declared_keys; a := cfg[k]]

instance(address) := regex.replace(address, `\.[a-z0-9_]+\.[a-z0-9_]+$`, "")

managed contains {"path": f.path, "rc": rc} if {
	some f in input
	some rc in f.contents.resource_changes
	object.get(rc, "mode", "managed") == "managed"
	is_object(rc.change.after)
}

repositories contains {"path": m.path, "address": m.rc.address, "name": m.rc.change.after.name, "after": m.rc.change.after} if {
	some m in managed
	m.rc.type == "aws_ecr_repository"
	is_string(m.rc.change.after.name)
}

declared_repositories contains r if {
	some r in repositories
	lib.strip_index(r.address) == cfg.repository
}

# 宣言が欠けると、それを読む規則が未定義になって黙る。
deny contains msg if {
	some k in declared_keys
	not is_string(object.get(object.get(data.policy_plan, "image_registry", {}), k, null))
	msg := sprintf("[PLAN-ECR-00] 宣言 data.policy_plan.image_registry.%s が無いか、文字列ではありません", [k])
}

# 名前が plan で決まらない repository は下の規則のどれにも入らない。
deny contains msg if {
	some m in managed
	m.rc.type == "aws_ecr_repository"
	lib.strip_index(m.rc.address) == cfg.repository
	not is_string(object.get(m.rc.change.after, "name", null))
	msg := sprintf("[PLAN-ECR-00] %s: %s の name が plan で決まっていません。名前を入力から組んでください", [m.path, m.rc.address])
}

deny contains msg if {
	some address in declared
	count({c | some c in lib.changes; lib.strip_index(c.rc.address) == address}) == 0
	msg := sprintf("[PLAN-ECR-00] %s が入力にありません。address が変わったなら data.policy_plan.image_registry を直してください", [address])
}

deny contains msg if {
	not is_string(object.get(object.get(object.get(data.policy_plan, "image_registry", {}), "publisher", {}), "role", null))
	msg := "[PLAN-ECR-00] 宣言 data.policy_plan.image_registry.publisher.role が無いか、文字列ではありません"
}

deny contains msg if {
	count({c | some c in lib.changes; lib.strip_index(c.rc.address) == cfg.publisher.role}) == 0
	msg := sprintf("[PLAN-ECR-00] %s が入力にありません。address が変わったなら data.policy_plan.image_registry を直してください", [cfg.publisher.role])
}

deny contains msg if {
	some r in declared_repositories
	n := count([m | some m in managed; m.path == r.path; m.rc.type == "aws_ecr_lifecycle_policy"; m.rc.change.after.repository == r.name])
	n != 1
	msg := sprintf("[PLAN-ECR-04] %s: repository %s の lifecycle policy が %d 件です（1件を期待）", [r.path, r.name, n])
}

deny contains msg if {
	some m in managed
	m.rc.type == "aws_ecr_lifecycle_policy"
	lib.strip_index(m.rc.address) == cfg.lifecycle_policy
	not count_based(object.get(m.rc.change.after, "policy", null))
	msg := sprintf("[PLAN-ECR-05] %s: %s の規則が、タグ付きのイメージを2件以上残す imageCountMoreThan の expire の1つではありません", [m.path, m.rc.address])
}

deny contains msg if {
	some r in declared_repositories
	object.get(r.after, "force_delete", null) != false
	msg := sprintf("[PLAN-ECR-06] %s: %s の force_delete が false ではありません", [r.path, r.address])
}

deny contains msg if {
	some p in repository_policies
	some s in lib.statements(p.body)
	s.Effect != "Deny"
	msg := sprintf("[PLAN-ECR-07] %s: %s が Deny 以外の文を持ちます", [p.document.path, p.document.address])
}

deny contains msg if {
	some p in repository_policies
	not denies_foreign_writes(p)
	msg := sprintf("[PLAN-ECR-08] %s: %s が、同じ instance の push の role 以外による書き込みを、push の role と同じアカウントの root を Principal に、Resource も NotResource も持たずに、条件の形を崩さずに拒否していません", [p.document.path, p.document.address])
}

deny contains msg if {
	some p in repository_policies
	not denies_image_deletion(p)
	msg := sprintf("[PLAN-ECR-09] %s: %s が ecr:BatchDeleteImage を、push の role と同じアカウントの root を Principal に、Resource も NotResource も持たずに、条件なしで拒否していません", [p.document.path, p.document.address])
}

# 決定2 の2文のほかの文も、Resource と NotResource を持たない。Resource を持つ文書は、"*" でも ECR が文書ごと受けない
# （image-registry/ADR-0202 の「公式推奨から外れる点」）。NotResource も同じに扱う。
deny contains msg if {
	some p in repository_policies
	some s in lib.statements(p.body)
	count({"Resource", "NotResource"} & object.keys(s)) > 0
	msg := sprintf("[PLAN-ECR-11] %s: %s が Resource か NotResource を持つ文を持ちます", [p.document.path, p.document.address])
}

# repository policy は repository に1つで、後から書いた方が先を置き換える。
deny contains msg if {
	some r in declared_repositories
	n := count([m | some m in managed; m.path == r.path; m.rc.type == "aws_ecr_repository_policy"; m.rc.change.after.repository == r.name])
	n != 1
	msg := sprintf("[PLAN-ECR-10] %s: repository %s の repository policy が %d 件です（1件を期待）", [r.path, r.name, n])
}

repository_policies contains r if {
	some r in lib.readable
	r.document.type == "aws_ecr_repository_policy"
	lib.strip_index(r.document.address) == cfg.repository_policy
}

count_based(doc) if {
	is_string(doc)
	body := json.unmarshal(doc)
	count(body.rules) == 1
	rule := body.rules[0]
	rule.selection.tagStatus == "tagged"
	rule.selection.countType == "imageCountMoreThan"
	is_number(rule.selection.countNumber)
	rule.selection.countNumber >= 2
	rule.action.type == "expire"
}

# own は、repository policy p と同じ instance の repository と、push の role の名前と、その permissions boundary の partition と
# アカウント（usecase の precondition が、module と同じ partition とアカウントに限る）を返します。
own(p) := {"repository": r, "role": role, "account": [m2[1], m2[2]]} if {
	inst := instance(p.document.address)
	some r in declared_repositories
	r.path == p.document.path
	instance(r.address) == inst
	some m in managed
	m.path == p.document.path
	m.rc.type == "aws_iam_role"
	instance(m.rc.address) == inst
	is_string(m.rc.change.after.name)
	role := m.rc.change.after.name
	is_string(m.rc.change.after.permissions_boundary)
	m2 := regex.find_all_string_submatch_n(`^arn:(aws[a-z-]*):iam::([0-9]{12}):policy/.+$`, m.rc.change.after.permissions_boundary, 1)[0]
}

# 文は repository に付く。Resource も NotResource も持たない（持つと、"*" でも ECR が受けない。image-registry/ADR-0202 決定4）。
repository_scoped(s) if {
	count({"Resource", "NotResource"} & object.keys(s)) == 0
}

# account_root は、文の Principal がアカウントの root ちょうどなら、その partition とアカウントを返します。
account_root(s) := [m[1], m[2]] if {
	object.keys(s.Principal) == {"AWS"}
	is_string(s.Principal.AWS)
	m := regex.find_all_string_submatch_n(`^arn:(aws[a-z-]*):iam::([0-9]{12}):root$`, s.Principal.AWS, 1)[0]
}

denies_foreign_writes(p) if {
	o := own(p)
	some s in lib.statements(p.body)
	s.Effect == "Deny"
	repository_scoped(s)
	[partition, account] := account_root(s)
	[partition, account] == o.account
	{a | some a in lib.lower_all(s.Action)} == write_actions
	not s.NotAction
	s.Condition == {"ArnNotEquals": {"aws:PrincipalArn": sprintf("arn:%s:iam::%s:role/%s", [partition, account, o.role])}}
}

denies_image_deletion(p) if {
	o := own(p)
	some s in lib.statements(p.body)
	s.Effect == "Deny"
	repository_scoped(s)
	account_root(s) == o.account
	"ecr:batchdeleteimage" in lib.lower_all(s.Action)
	not s.NotAction
	not s.Condition
}

# 主体としてだけ使う2つの識別子（apply の role と GitHub Actions の OIDC provider の ARN）は、env が名前の規則から組んで渡す。
# IAM の条件はそれを同じ値に限らないので、plan が独立に読むアカウントと partition と固定の名前から組んだ値と照らす（ADR-0102 決定16）。
# 照らす元は、同じ instance の鍵の Key Policy の AccountKeyAdministration の文である。modules/kms が自身の data から組み、
# env が渡す ARN を通らない。
deny contains msg if {
	some i in registry_instances
	not source(i.path, i.instance)
	msg := sprintf("[PLAN-ECR-12] %s: %s の主体の ARN と照らすアカウントと partition を、鍵の Key Policy（%s）の AccountKeyAdministration の文から読めません。文がちょうど1つで、Principal の AWS が arn:<partition>:iam::<account>:root の1つであることを求めます", [i.path, i.instance, cfg.key_policy])
}

deny contains msg if {
	some c in principal_changes(cfg.key_policy)
	not names_only_manager(c)
	msg := sprintf("[PLAN-ECR-13] %s: %s の RolesViaEcrGrant と RolesViaEcr の文がちょうど1つずつ在り、kms:ViaService が ECR の文のどれもが Principal の AWS に arn:<partition>:iam::<account>:role/<name_prefix>-ci-apply だけを名指す形になっていません（<partition> と <account> は AccountKeyAdministration の値、<name_prefix> は同じ instance の repository の名前の / の前で、<env>-workload の root ではその env で終わる）", [c.path, c.rc.address])
}

deny contains msg if {
	some c in principal_changes(cfg.publisher.role)
	not trusts_own_provider(c)
	msg := sprintf("[PLAN-ECR-14] %s: %s の信頼条件の文が、Principal の Federated に arn:<partition>:iam::<account>:oidc-provider/token.actions.githubusercontent.com だけを名指していません（<partition> と <account> は鍵の AccountKeyAdministration の値）", [c.path, c.rc.address])
}

# 文書は名前から組んだ ARN だけを参照し、作成でも plan で決まる（internal/repository）。読めないまま通さない。
deny contains msg if {
	some address in [cfg.repository_policy, cfg.publisher.policy]
	some c in lib.changes
	lib.strip_index(c.rc.address) == address
	not c.rc.change.actions in [["forget"], ["delete"]]
	not readable(c)
	msg := sprintf("[PLAN-ECR-15] %s: %s の policy が plan で決まらないか、JSON の文書として読めません", [c.path, c.rc.address])
}

registry_instances contains {"path": c.path, "instance": usecase_instance(c.rc.address)} if {
	some c in lib.changes
	c.rc.change.actions != ["forget"]
	lib.strip_index(c.rc.address) in ({a | some a in declared} | {cfg.publisher.role})
}

# 同じ instance の鍵の Key Policy は1つに限る。2つの文書が同じ値を持っても、どちらかに決めない。
key_policy_addresses(path, instance) := {c.rc.address |
	some c in principal_changes(cfg.key_policy)
	c.path == path
	usecase_instance(c.rc.address) == instance
}

sources(path, instance) := {[m[1], m[2]] |
	count(key_policy_addresses(path, instance)) == 1
	some r in lib.readable
	r.document.path == path
	r.document.address in key_policy_addresses(path, instance)
	admins := [x | some x in lib.statements(r.body); is_object(x); object.get(x, "Sid", null) == "AccountKeyAdministration"]
	count(admins) == 1
	is_object(admins[0].Principal)
	object.keys(admins[0].Principal) == {"AWS"}
	aws := lib.as_array(admins[0].Principal.AWS)
	count(aws) == 1
	is_string(aws[0])
	m := regex.find_all_string_submatch_n(`^arn:(aws[a-z-]*):iam::([0-9]{12}):root$`, aws[0], 1)[0]
}

source(path, instance) := {"partition": s[0], "account": s[1]} if {
	ss := sources(path, instance)
	count(ss) == 1
	some s in ss
}

principal_changes(address) := {c |
	some c in lib.changes
	lib.strip_index(c.rc.address) == address
	c.rc.change.actions != ["forget"]
}

# 鍵は usecase の instance に1つで、repository はその下の module の instance ごとに在る。
usecase_instance(address) := regex.replace(address, `\.module\.[a-z0-9_]+(\[[^\]]*\])?\.[a-z0-9_]+\.[a-z0-9_]+$`, "")

name_prefix(c) := prefix if {
	prefixes := {split(r.name, "/")[0] |
		some r in declared_repositories
		r.path == c.path
		usecase_instance(r.address) == usecase_instance(c.rc.address)
	}
	count(prefixes) == 1
	some prefix in prefixes
	prefix != ""
}

# CI の実 plan は <env>-workload.json の名前で渡る。その root では、名前の接頭辞がその env で終わる。
workload_env(path) := m[1] if {
	m := regex.find_all_string_submatch_n(`^(dev|stg|prd|sandbox)-workload$`, lib.root_name(path), 1)[0]
}

env_consistent(path, _) if not workload_env(path)

env_consistent(path, prefix) if endswith(prefix, sprintf("-%s", [workload_env(path)]))

readable(c) if {
	some r in lib.readable
	r.document.path == c.path
	r.document.address == c.rc.address
}

document_of(c) := r.body if {
	some r in lib.readable
	r.document.path == c.path
	r.document.address == c.rc.address
}

# 条件の kms:ViaService が ECR を名指すか、wildcard で ECR に当たりうる文。
via_ecr(x) if {
	is_object(x)
	some kv in object.get(x, "Condition", {})
	is_object(kv)
	some k, v in kv
	lower(k) == "kms:viaservice"
	some service in lib.as_array(v)
	is_string(service)
	ecr_service(service)
}

ecr_service(service) if startswith(service, "ecr.")

ecr_service(service) if contains(service, "*")

ecr_service(service) if contains(service, "?")

only_principal(x, role) if {
	is_object(x.Principal)
	object.keys(x.Principal) == {"AWS"}
	lib.as_array(x.Principal.AWS) == [role]
}

manager_or_other_service(x, _) if not via_ecr(x)

manager_or_other_service(x, role) if only_principal(x, role)

names_only_manager(c) if {
	s := source(c.path, usecase_instance(c.rc.address))
	prefix := name_prefix(c)
	env_consistent(c.path, prefix)
	role := sprintf("arn:%s:iam::%s:role/%s-ci-apply", [s.partition, s.account, prefix])
	body := document_of(c)
	every sid in ["RolesViaEcrGrant", "RolesViaEcr"] {
		named := [x | some x in lib.statements(body); is_object(x); object.get(x, "Sid", null) == sid]
		count(named) == 1
		only_principal(named[0], role)
	}
	every x in lib.statements(body) {
		manager_or_other_service(x, role)
	}
}

trusts_own_provider(c) if {
	s := source(c.path, usecase_instance(c.rc.address))
	provider := sprintf("arn:%s:iam::%s:oidc-provider/token.actions.githubusercontent.com", [s.partition, s.account])
	statements := lib.statements(document_of(c))
	count(statements) > 0
	every x in statements {
		is_object(x)
		is_object(x.Principal)
		object.keys(x.Principal) == {"Federated"}
		x.Principal.Federated == provider
	}
}
