# deployment-identity の apply の role が、bootstrap の構成物を変更できないこと（ADR-0602 決定13、ADR-0604 決定10、
# deployment-identity/ADR-0201 決定5）。service-linked role のほかでは Allow を評価しない。明示の Deny はほかのどの
# policy の Allow にも勝つので、構成物の ARN ごとに、読み取り以外のすべてを拒む条件なしの Deny が在ることを見る。
# 構成物（state-backend）と apply の role（deployment-identity）は別の root の plan に在るので、結合した入力で突き合わせる。
# 対象の ARN は検査する policy からではなく、構成物の resource の値と宣言から組む。
# service-linked role は apply の role の作成の権限が残るので Deny で守らず、role へ向く IAM の書き込みの Allow を前提の
# サービスの条件つきの作成に限り、前提のサービスの role が bootstrap.prerequisite_module の下にだけ在ることを見る
# （deployment-identity/ADR-0002 決定6）。
package plan.deployment_identity_apply_role

import data.plan.lib

di := object.get(data.policy_plan, "deployment_identity", {})

cfg := object.get(di, "apply_role", {})

sb := object.get(data.policy_plan, "state_backend", {})

bootstrap := object.get(cfg, "bootstrap", {})

default target := ""

target := object.get(cfg, "policy", "")

default role := ""

role := object.get(cfg, "role", "")

after(address) := c.rc.change.after if {
	some c in lib.changes
	c.rc.address == address
}

arn_shaped(x) if {
	is_string(x)
	regex.match(`^arn:aws[a-z-]*:[a-z0-9-]+:[a-z0-9-]*:([0-9]{12})?:.+$`, x)
}

# --- 宣言 ---

modules := object.get(bootstrap, "modules", [])

types := object.get(bootstrap, "types", {})

children := object.get(bootstrap, "children", {})

prerequisite_module := object.get(bootstrap, "prerequisite_module", null)

prerequisite_services := object.get(bootstrap, "prerequisite_services", null)

nonempty_string(x) if {
	is_string(x)
	x != ""
}

# 宣言のキーは閉じた集合にする。綴りを誤ったキーは既定値として読まれ、要求が黙って消える。
well_formed_type(t) if {
	is_object(t)
	t.class == "target"
	object.keys(t) - {"class", "children"} == set()
	is_boolean(object.get(t, "children", false))
}

well_formed_type(t) if {
	is_object(t)
	t.class == "key"
	object.keys(t) == {"class"}
}

well_formed_type(t) if {
	is_object(t)
	t.class == "service_linked"
	object.keys(t) == {"class"}
}

well_formed_type(t) if {
	is_object(t)
	t.class == "covered_by"
	object.keys(t) == {"class", "parent", "ref", "parent_ref"}
	nonempty_string(t.parent)
	nonempty_string(t.ref)
	nonempty_string(t.parent_ref)
}

well_formed_child(c) if {
	is_object(c)
	object.keys(c) - {"suffixes", "roots", "version_deletion", "writes"} == set()
	is_array(object.get(c, "suffixes", []))
	every s in object.get(c, "suffixes", []) {
		nonempty_string(s)
	}
	is_boolean(object.get(c, "roots", false))
	is_boolean(object.get(c, "version_deletion", false))
	well_formed_writes(c)
	yields_child(c)
}

well_formed_writes(c) if not "writes" in object.keys(c)

# 読み取りの名前を書き込みとして宣言すると、NotAction がその読み取りを除くことを認めてしまう。wildcard は
# 宣言した名前の外まで除くことを認めるので、1つの Action の名前に限る。
well_formed_writes(c) if {
	count(object.get(c, "suffixes", [])) > 0
	is_array(c.writes)
	count(c.writes) > 0
	every w in c.writes {
		is_string(w)
		regex.match(`^[a-z0-9-]+:[A-Za-z0-9]+$`, w)
		not read_name(lower(w))
	}
}

yields_child(c) if count(object.get(c, "suffixes", [])) > 0

yields_child(c) if c.roots == true

well_formed_bootstrap if {
	is_array(modules)
	count(modules) > 0
	every m in modules {
		nonempty_string(m)
	}
	is_object(types)
	count(types) > 0
	every _, t in types {
		well_formed_type(t)
	}
	is_object(children)
	every _, c in children {
		well_formed_child(c)
	}
	nonempty_string(prerequisite_module)
	some m in modules
	startswith(prerequisite_module, m)
	well_formed_prerequisite_services
}

well_formed_prerequisite_services if {
	is_array(prerequisite_services)
	count(prerequisite_services) > 0
	every x in prerequisite_services {
		nonempty_string(x)
	}
}

# --- 構成物 ---

in_scope(address) if {
	some m in modules
	startswith(address, m)
}

resources contains c.rc if {
	well_formed_bootstrap
	some c in lib.changes
	in_scope(c.rc.address)
}

class_of(type) := types[type].class

instances(type) := {r | some r in resources; r.type == type}

# 型の名前の前までが module の path（module.a.module.b.）。
module_of(r) := substring(r.address, 0, indexof(r.address, sprintf("%s.", [r.type])))

writer_roots := [root |
	some root in object.get(sb, "roots", [])
	is_object(root)
	object.get(root, "writer", "") != "apply_role"
	is_string(root.state)
]

suffix_arns(address, arn) := {sprintf("%s%s", [arn, s]) | some s in object.get(children[address], "suffixes", [])}

# 書き手が apply の role でない root の state と lock file。apply の role は読み取りも要らないので、* だけを認める。
root_arns(address, arn) := {sprintf("%s/%s", [arn, k]) |
	object.get(children[address], "roots", false) == true
	some root in writer_roots
	some k in [root.state, sprintf("%s.tflock", [root.state])]
}

targets contains arn if {
	some r in resources
	class_of(r.type) == "target"
	arn := r.change.after.arn
	arn_shaped(arn)
}

targets contains arn if {
	some r in resources
	class_of(r.type) == "target"
	arn_shaped(r.change.after.arn)
	r.address in object.keys(children)
	not "writes" in object.keys(children[r.address])
	some arn in suffix_arns(r.address, r.change.after.arn)
}

write_targets[arn] := {lower(w) | some w in children[r.address].writes} if {
	some r in resources
	class_of(r.type) == "target"
	arn_shaped(r.change.after.arn)
	r.address in object.keys(children)
	"writes" in object.keys(children[r.address])
	some arn in suffix_arns(r.address, r.change.after.arn)
}

strict_targets contains arn if {
	some r in resources
	class_of(r.type) == "target"
	arn_shaped(r.change.after.arn)
	r.address in object.keys(children)
	some arn in root_arns(r.address, r.change.after.arn)
}

version_deletion_targets contains sprintf("%s/*", [r.change.after.arn]) if {
	some r in resources
	object.get(object.get(children, r.address, {}), "version_deletion", false) == true
	arn_shaped(r.change.after.arn)
}

# --- apply の role の policy ---

statements contains s if {
	some r in lib.readable
	r.document.type == "aws_iam_role_policy"
	r.document.address == target
	some s in lib.statements(r.body)
}

# Action と NotAction を両方持つ文は IAM が受け付けないので、どちらの形としても数えない。
unconditional_deny(s) if {
	s.Effect == "Deny"
	count(object.get(s, "Condition", {})) == 0
	not "NotResource" in object.keys(s)
	count({"Action", "NotAction"} & object.keys(s)) == 1
}

on(s, arn) if arn in lib.as_array(object.get(s, "Resource", []))

# 構成物の ARN への Deny（covered）だけは、Resource の pattern を IAM がその ARN に当てる限りで数える。CI の role と
# policy の Deny を名前の pattern で書くため（deployment-identity/ADR-0201 決定5）。子の ARN が literal の * か ? を持つ
# （object のすべてを表す）ときは、pattern がその文字列に当たっても子のすべては覆わないので、完全一致だけを数える。
# 鍵・書き込み先の子・identity root の key と lock file・版の削除も完全一致のままにする。
on_or_pattern(s, arn) if on(s, arn)

on_or_pattern(s, arn) if {
	not regex.match(`[*?]`, arn)
	some r in lib.as_array(object.get(s, "Resource", []))
	regex.match(`[*?]`, r)
	scoped_pattern(r)
	lib.iam_match(r, arn)
}

# "*"・"**"・"arn:*"・"arn:aws:*" のように、すべての ARN（か partition・service のすべて）に当たる pattern は、Deny の
# 形として "*" と変わらないので数えない。最初の * か ? の前に、partition・service・region・account の欄を literal で
# 書き切ったもの（5つ目の ":" までを含むもの）だけを数える。
scoped_pattern(r) if {
	prefix := regex.find_n(`^[^*?]*`, r, 1)[0]
	count(indexof_n(prefix, ":")) >= 5
}

read_name(a) if regex.match(`^[a-z0-9-]+:(get|list|describe|head)[a-z0-9]*$`, a)

denies_all(s) if {
	"*" in lib.as_array(object.get(s, "Action", []))
	not "NotAction" in object.keys(s)
}

denies_all_but_reads(s) if denies_all(s)

denies_all_but_reads(s) if {
	not "Action" in object.keys(s)
	"NotAction" in object.keys(s)
	every a in lib.lower_all(s.NotAction) {
		read_name(a)
	}
}

covered(arn) if {
	some s in statements
	unconditional_deny(s)
	on_or_pattern(s, arn)
	denies_all_but_reads(s)
}

covered_except(arn, writes) if {
	some s in statements
	unconditional_deny(s)
	on(s, arn)
	not "Action" in object.keys(s)
	{a | some a in lib.lower_all(s.NotAction)} == writes
}

covered_strictly(arn) if {
	some s in statements
	unconditional_deny(s)
	on(s, arn)
	denies_all(s)
}

version_deletion_denied(arn) if {
	some s in statements
	unconditional_deny(s)
	on(s, arn)
	some a in lib.lower_all(object.get(s, "Action", []))
	a in {"s3:deleteobjectversion", "*"}
}

account_root(arn) if regex.match(`^arn:aws[a-z-]*:iam::[0-9]{12}:root$`, arn)

keys contains r if {
	some r in resources
	class_of(r.type) == "key"
}

key_policies contains r if {
	some r in lib.readable
	r.document.type == "aws_kms_key_policy"
	in_scope(r.document.address)
}

policy_module(r) := substring(r.document.address, 0, indexof(r.document.address, "aws_kms_key_policy."))

pairs contains {"key": k, "policy": r} if {
	some k in keys
	some r in key_policies
	policy_module(r) == module_of(k)
}

delegated(body) := {a |
	some s in lib.statements(body)
	s.Effect == "Allow"
	is_object(s.Principal)
	some p in lib.as_array(object.get(s.Principal, "AWS", []))
	account_root(p)
	some a in lib.lower_all(s.Action)
}

denied_on(arn) := {a |
	some s in statements
	unconditional_deny(s)
	on(s, arn)
	some a in lib.lower_all(object.get(s, "Action", []))
}

key_covered(_, denied) if "kms:*" in denied

key_covered(_, denied) if "*" in denied

key_covered(a, denied) if a in denied

# --- 統制の構成物の変更の拒否（deployment-identity/ADR-0201 決定5）---

# 統制の構成物は組織の ID が作る前に決まらず、Resource "*" の Action も持つので、ARN ではなく Action で拒む。
governance_actions := object.get(object.get(cfg, "governance", {}), "actions", null)

# 管理アカウントでだけ拒む Action。メンバーの password policy は account-baseline が apply の role で持つ（決定5）。
management_actions := object.get(object.get(cfg, "governance", {}), "management_actions", null)

# 管理アカウントでだけ作る統制の policy の address（決定3・7）。管理アカウントかどうかは、その有無で見る。
management_policy := object.get(object.get(cfg, "governance", {}), "management_policy", null)

well_formed_governance if {
	is_array(governance_actions)
	count(governance_actions) > 0
	every a in governance_actions {
		nonempty_string(a)
	}
	is_array(management_actions)
	count(management_actions) > 0
	every a in management_actions {
		nonempty_string(a)
	}
	nonempty_string(management_policy)
}

management_role if {
	some c in lib.changes
	c.rc.address == management_policy
}

# 正規の instance は管理アカウントの形である（conftest/plan/README.md）。address がずれて management_actions の
# 検査が黙って外れないよう、宣言の address が入力に無ければ落とす。
deny contains msg if {
	not lib.member_form
	well_formed_governance
	not management_role
	msg := sprintf("[PLAN-APPLY-00] data.policy_plan.deployment_identity.apply_role.governance.management_policy（%s）が入力にありません。address が変わったなら宣言を直してください", [management_policy])
}

# メンバーの形（lib.member_form）は管理アカウントの統制の印を持たないので、management_actions を求めない。
required_governance_actions := array.concat(governance_actions, management_actions) if {
	not lib.member_form
	management_role
}

else := governance_actions

# 宣言した名前を、Deny の Action のどれかが覆うことを求める。覆いは、同じ名前か、同じサービスの wildcard が IAM の
# `*` と `?` でその名前に当たるもの（Identity Center の接尾辞の wildcard。deployment-identity/ADR-0201 決定5）。
# 決定5 は読み取りを拒まないので、`*` や `organizations:*` のようなサービスの全体に当たる広い Deny を覆いと数えない
# （鍵の Deny の `kms:*` とは違う）。宣言の `organizations:Create*` のように名前が * か ? を持つときは、pattern がその
# 文字列に当たっても宣言の名前すべては覆わないので、完全一致だけを数える（on_or_pattern と同じ）。
governance_denied(a) if {
	some s in statements
	unconditional_deny(s)
	"Action" in object.keys(s)
	on(s, "*")
	some p in lib.lower_all(s.Action)
	covers(p, lower(a))
}

covers(p, a) if p == a

covers(p, a) if {
	not regex.match(`[*?]`, a)
	not regex.match(`^[^:]*:[*?]*$`, p)
	not regex.match(`[*?]`, split(p, ":")[0])
	split(p, ":")[0] == split(a, ":")[0]
	lib.iam_match(p, a)
}

# --- apply の role に付く policy ---

role_name := after(role).name

role_known if is_string(role_name)

attached contains {"path": c.path, "address": c.rc.address, "type": c.rc.type, "after": c.rc.change.after, "unknown": c.rc.change.after_unknown} if {
	some c in lib.changes
	c.rc.type in {"aws_iam_role_policy", "aws_iam_role_policy_attachment", "aws_iam_role_policies_exclusive", "aws_iam_role_policy_attachments_exclusive"}
}

role_key(a) := "role_name" if endswith(a.type, "_exclusive")

role_key(a) := "role" if not endswith(a.type, "_exclusive")

on_apply_role(a) if object.get(a.after, role_key(a), null) == role_name

exclusive(type) := {a | some a in attached; a.type == type; on_apply_role(a)}

# --- PLAN-APPLY-00: 入力と宣言の欠落 ---

deny contains msg if {
	count({d | some d in lib.documents; d.type == "aws_iam_role_policy"; d.address == target}) == 0
	msg := sprintf("[PLAN-APPLY-00] apply の role の policy %q が入力にありません。address が変わったなら data.policy_plan.deployment_identity.apply_role を直してください", [target])
}

deny contains msg if {
	not role_known
	msg := sprintf("[PLAN-APPLY-00] apply の role %q の名前が入力にありません。address が変わったなら data.policy_plan.deployment_identity.apply_role.role を直してください", [role])
}

deny contains msg if {
	role_known
	object.get(after(target), "role", null) != role_name
	msg := sprintf("[PLAN-APPLY-00] apply の role の policy %q が、apply の role %q に付いていません", [target, role_name])
}

# 検査は ARN を文字列で突き合わせる。role の ARN を名前から組む policy と、plan の ARN の形が食い違うと、Deny の Resource が対象と一致しない。
deny contains msg if {
	role_known
	some r in instances("aws_iam_role")
	not role_shape(r.change.after)
	msg := sprintf("[PLAN-APPLY-00] role %s の path が / でないか、ARN %v が :role/%v で終わりません", [r.address, object.get(r.change.after, "arn", null), object.get(r.change.after, "name", null)])
}

role_shape(a) if {
	object.get(a, "path", null) in {null, "/"}
	endswith(a.arn, sprintf(":role/%s", [a.name]))
}

deny contains msg if {
	some k in keys
	count({p | some p in pairs; p.key == k}) != 1
	msg := sprintf("[PLAN-APPLY-00] 鍵 %s と同じ module の下の Key Policy（aws_kms_key_policy）が %d 件です（1件を期待）", [k.address, count({p | some p in pairs; p.key == k})])
}

deny contains msg if {
	some r in key_policies
	count({p | some p in pairs; p.policy == r}) != 1
	msg := sprintf("[PLAN-APPLY-00] %s: Key Policy %s と同じ module の下の鍵が %d 件です（1件を期待）", [r.document.path, r.document.address, count({p | some p in pairs; p.policy == r})])
}

deny contains msg if {
	some k in keys
	not arn_shaped(object.get(k.change.after, "arn", null))
	msg := sprintf("[PLAN-APPLY-00] 鍵 %s の ARN が plan で決まっていないか、ARN の形ではありません。tests/policy-input.tftest.hcl の override_resource で与えてください", [k.address])
}

# 委任の Principal を読めない Key Policy では、突き合わせる Action が0件になり、PLAN-APPLY-01 が黙る。
deny contains msg if {
	some r in key_policies
	count(delegated(r.body)) == 0
	msg := sprintf("[PLAN-APPLY-00] %s: %s に、アカウントへの委任の Allow（Principal の AWS が :root の ARN）がありません", [r.document.path, r.document.address])
}

deny contains msg if {
	not well_formed_bootstrap
	msg := "[PLAN-APPLY-00] data.policy_plan.deployment_identity.apply_role.bootstrap が、modules（空でない文字列の配列）/ types（class が target（children は真偽値）・key・service_linked・covered_by（parent・ref・parent_ref が必須）。ほかのキーを持たない）/ children（suffixes・roots・version_deletion・writes だけを持ち、子の ARN を1つ以上生む。writes は suffixes と共に置き、読み取りの名前でない1つの Action の名前（wildcard を含まない）の空でない配列）/ prerequisite_module（modules のどれかで始まる空でない文字列）/ prerequisite_services（空でない文字列の空でない配列）の形を満たしていません"
}

deny contains msg if {
	well_formed_bootstrap
	some m in modules
	count({c | some c in lib.changes; startswith(c.rc.address, m)}) == 0
	msg := sprintf("[PLAN-APPLY-00] bootstrap の module %q の下に resource が入力にありません。address が変わったなら data.policy_plan.deployment_identity.apply_role.bootstrap.modules を直してください", [m])
}

deny contains msg if {
	well_formed_bootstrap
	some type, t in types
	t.class in {"target", "key"}
	count(instances(type)) == 0
	msg := sprintf("[PLAN-APPLY-00] bootstrap の構成物の型 %s の resource が入力にありません", [type])
}

deny contains msg if {
	some r in resources
	class_of(r.type) in {"target", "service_linked"}
	not arn_shaped(object.get(r.change.after, "arn", null))
	msg := sprintf("[PLAN-APPLY-00] bootstrap の構成物 %s の ARN が plan で決まっていないか、ARN の形ではありません。tests/policy-input.tftest.hcl の override_resource で与えてください", [r.address])
}

deny contains msg if {
	well_formed_bootstrap
	some address, _ in children
	count({r | some r in resources; r.address == address}) == 0
	msg := sprintf("[PLAN-APPLY-00] data.policy_plan.deployment_identity.apply_role.bootstrap.children の %s が入力にありません", [address])
}

# 子を持つと宣言した型の target でない resource に書いた children は、どの ARN も生まず黙って捨てられる。
deny contains msg if {
	some r in resources
	r.address in object.keys(children)
	not child_holder(r)
	msg := sprintf("[PLAN-APPLY-00] data.policy_plan.deployment_identity.apply_role.bootstrap.children の %s は、children が true の target の型の resource ではありません", [r.address])
}

child_holder(r) if {
	class_of(r.type) == "target"
	object.get(types[r.type], "children", false) == true
}

well_formed_root(root) if {
	is_object(root)
	object.keys(root) == {"writer", "state", "unlocker"}
	nonempty_string(root.writer)
	nonempty_string(root.state)
	nonempty_string(root.unlocker)
}

deny contains msg if {
	some root in object.get(sb, "roots", [])
	not well_formed_root(root)
	msg := sprintf("[PLAN-APPLY-00] data.policy_plan.state_backend.roots の要素 %v が、writer と state と unlocker の空でない文字列だけを持っていません", [root])
}

# identity root の state と lock file と版の削除の要求は、state Bucket の children だけが生む。宣言が外れると対象が0件のまま通る。
deny contains msg if {
	well_formed_bootstrap
	bucket := object.get(sb, "bucket", "")
	c := object.get(children, bucket, {})
	not state_bucket_children(c)
	msg := sprintf("[PLAN-APPLY-00] data.policy_plan.deployment_identity.apply_role.bootstrap.children の state Bucket %q（data.policy_plan.state_backend.bucket）が、roots と version_deletion を true にしていません", [bucket])
}

state_bucket_children(c) if {
	c.roots == true
	c.version_deletion == true
}

deny contains msg if {
	count(writer_roots) == 0
	msg := "[PLAN-APPLY-00] data.policy_plan.state_backend.roots に、apply の role のほかの書き手の root がありません（identity root の state と lock file を組めない）"
}

deny contains msg if {
	not well_formed_governance
	msg := "[PLAN-APPLY-00] data.policy_plan.deployment_identity.apply_role.governance の actions と management_actions が空でない文字列の空でない配列ではないか、management_policy が空でない文字列ではありません"
}

# --- PLAN-APPLY-01: 鍵 ---

deny contains msg if {
	some p in pairs
	arn := p.key.change.after.arn
	denied := denied_on(arn)
	missing := {a | some a in delegated(p.policy.body); not key_covered(a, denied)}
	count(missing) > 0
	msg := sprintf("[PLAN-APPLY-01] %s: %s がアカウントへ委任する %v を、apply の role %q が鍵の ARN %v への Deny で拒んでいません", [p.policy.document.path, p.policy.document.address, sort(missing), target, arn])
}

# --- PLAN-APPLY-02: 分類の網羅 ---

deny contains msg if {
	some r in resources
	not r.type in object.keys(types)
	msg := sprintf("[PLAN-APPLY-02] bootstrap の構成物 %s の型 %s が、data.policy_plan.deployment_identity.apply_role.bootstrap.types で分類されていません", [r.address, r.type])
}

# 外の resource を指す子は、その親の ARN の Deny に守られない。
deny contains msg if {
	some r in resources
	class_of(r.type) == "covered_by"
	t := types[r.type]
	not points_to_guarded_parent(r, t)
	msg := sprintf("[PLAN-APPLY-02] %s の %s（%v）が、bootstrap の %s（target か key）の %s のどれとも一致しません", [r.address, t.ref, object.get(r.change.after, t.ref, null), t.parent, t.parent_ref])
}

points_to_guarded_parent(r, t) if {
	v := r.change.after[t.ref]
	nonempty_string(v)
	some p in resources
	p.type == t.parent
	class_of(p.type) in {"target", "key"}
	p.change.after[t.parent_ref] == v
}

deny contains msg if {
	some r in resources
	class_of(r.type) == "target"
	object.get(types[r.type], "children", false) == true
	not r.address in object.keys(children)
	msg := sprintf("[PLAN-APPLY-02] %s の子の ARN（object・log stream など）が data.policy_plan.deployment_identity.apply_role.bootstrap.children に宣言されていません", [r.address])
}

deny contains msg if {
	some p in pairs
	object.get(p.policy.document.change.after, "key_id", null) != object.get(p.key.change.after, "id", null)
	msg := sprintf("[PLAN-APPLY-02] %s: %s の key_id が、同じ module の鍵 %s を指していません", [p.policy.document.path, p.policy.document.address, p.key.address])
}

# --- PLAN-APPLY-02: service-linked role への Allow ---

wl_decl := object.get(di, "workload", {})

prerequisite_set := {x | well_formed_bootstrap; some x in prerequisite_services}

# 同じ ARN に異なるサービスが在っても評価が衝突しないよう、ARN とサービスの組の集合にする。
service_linked_roles contains [arn, service] if {
	some r in resources
	class_of(r.type) == "service_linked"
	arn := r.change.after.arn
	arn_shaped(arn)
	service := object.get(r.change.after, "aws_service_name", null)
}

# apply の role が使う Allow の全体: inline policy、workload の policy（deployment-identity/ADR-0201 決定17）、作る role の boundary。
allow_sources contains a if {
	some a in array.concat([target], [object.get(wl_decl, k, "") | some k in workload_keys])
	a != ""
}

allow_sources contains a if {
	boundaries := object.get(wl_decl, "boundaries", {})
	is_object(boundaries)
	some _, a in boundaries
}

allows contains {"path": r.document.path, "address": r.document.address, "s": s} if {
	some r in lib.readable
	r.document.address in allow_sources
	some s in lib.statements(r.body)
	s.Effect == "Allow"
}

# Service Authorization Reference（IAM、v1.5）が resource type role を挙げる Action のうち、読み取りと List でないもの。
# アカウントの設定の書き込み（iam:UpdateAccountPasswordPolicy など）は role に向かないので数えない。wildcard の Action は、
# この一覧のどれかに当たれば数える。iam:PassRole も数える。前提の service-linked role は渡す先を持たない。
role_write_actions := {
	"iam:attachrolepolicy",
	"iam:createrole",
	"iam:createservicelinkedrole",
	"iam:deleterole",
	"iam:deleterolepermissionsboundary",
	"iam:deleterolepolicy",
	"iam:deleteservicelinkedrole",
	"iam:detachrolepolicy",
	"iam:passrole",
	"iam:putrolepermissionsboundary",
	"iam:putrolepolicy",
	"iam:tagrole",
	"iam:untagrole",
	"iam:updateassumerolepolicy",
	"iam:updaterole",
	"iam:updateroledescription",
}

iam_write_action(a) if {
	some w in role_write_actions
	lib.iam_match(a, w)
}

service_linked_create(s, a, service) if {
	a == "iam:createservicelinkedrole"
	service in prerequisite_set
	lib.as_array(object.get(object.get(object.get(s, "Condition", {}), "StringEquals", {}), "iam:AWSServiceName", [])) == [service]
	service_linked_resources(s, service)
}

# Resource は、そのサービスの service-linked role の ARN（plan の値）と完全一致する要素だけを持つ。
service_linked_resources(s, service) if {
	not "NotResource" in object.keys(s)
	resources := lib.as_array(object.get(s, "Resource", []))
	count(resources) > 0
	every r in resources {
		[r, service] in service_linked_roles
	}
}

deny contains msg if {
	some [arn, service] in service_linked_roles
	some x in allows
	applies_to(x.s, arn)
	some a in lib.lower_all(object.get(x.s, "Action", []))
	iam_write_action(a)
	not service_linked_create(x.s, a, service)
	msg := sprintf("[PLAN-APPLY-02] %s: %s の Allow が、service-linked role %s に %s を許しています。許してよい role への IAM の書き込みは、iam:AWSServiceName を StringEquals で前提のサービス（%v）に限った iam:CreateServiceLinkedRole だけです（deployment-identity/ADR-0002 決定6）", [x.path, x.address, arn, a, sort(prerequisite_set)])
}

deny contains msg if {
	some [arn, _] in service_linked_roles
	some x in allows
	"NotAction" in object.keys(x.s)
	applies_to(x.s, arn)
	not iam_excluded(x.s.NotAction)
	msg := sprintf("[PLAN-APPLY-02] %s: %s の Allow の NotAction が、service-linked role %s への IAM の書き込みを許しています", [x.path, x.address, arn])
}

iam_excluded(not_actions) if {
	some a in lib.lower_all(not_actions)
	a in {"*", "iam:*"}
}

# --- PLAN-APPLY-03: 構成物の ARN ごとの Deny の形 ---

deny contains msg if {
	some arn in targets
	not covered(arn)
	msg := sprintf("[PLAN-APPLY-03] apply の role %q が、%s へのすべての Action（* か、読み取りの名前だけを除く NotAction）を条件なしの Deny で拒んでいません", [target, arn])
}

deny contains msg if {
	some arn in strict_targets
	not covered_strictly(arn)
	msg := sprintf("[PLAN-APPLY-03] apply の role %q が、%s へのすべての Action（*）を条件なしの Deny で拒んでいません", [target, arn])
}

deny contains msg if {
	some arn, writes in write_targets
	not covered_except(arn, writes)
	msg := sprintf("[PLAN-APPLY-03] apply の role %q が、%s への %v のほかのすべての Action を、条件なしの Deny（NotAction）で拒んでいません", [target, arn, sort(writes)])
}

# 宣言した書き込みを Action で拒む Deny は、その書き込みを塞ぐ。宣言と実物の食い違いとして落とす。Resource は
# 完全一致ではなく、IAM がその ARN に当てるか（Resource の pattern、NotResource の外）で読む。
deny contains msg if {
	some arn, writes in write_targets
	some s in statements
	s.Effect == "Deny"
	count(object.get(s, "Condition", {})) == 0
	applies_to(s, arn)
	some a in lib.lower_all(object.get(s, "Action", []))
	some w in writes
	lib.iam_match(a, w)
	msg := sprintf("[PLAN-APPLY-03] apply の role %q が、書き込み先として宣言した %s の %s を、Deny の Action %q で拒んでいます", [target, arn, w, a])
}

applies_to(s, arn) if {
	some r in lib.as_array(object.get(s, "Resource", []))
	lib.iam_match(r, arn)
}

applies_to(s, arn) if {
	"NotResource" in object.keys(s)
	not resource_listed(s.NotResource, arn)
}

resource_listed(rs, arn) if {
	some r in lib.as_array(rs)
	lib.iam_match(r, arn)
}

# --- PLAN-APPLY-04: state の版の削除 ---

deny contains msg if {
	some arn in version_deletion_targets
	not version_deletion_denied(arn)
	msg := sprintf("[PLAN-APPLY-04] apply の role %q が、%s への s3:DeleteObjectVersion を条件なしの Deny で拒んでいません", [target, arn])
}

# --- PLAN-APPLY-05: apply の role に付く policy の排他 ---

deny contains msg if {
	some a in attached
	a.type == "aws_iam_role_policy"
	on_apply_role(a)
	a.address != target
	msg := sprintf("[PLAN-APPLY-05] %s: %s が apply の role に policy を付けています。apply の role の policy は %s だけに置いてください", [a.path, a.address, target])
}

deny contains msg if {
	some a in attached
	a.type == "aws_iam_role_policy_attachment"
	on_apply_role(a)
	object.get(a.unknown, "policy_arn", false) != true
	not declared_attachment(a)
	msg := sprintf("[PLAN-APPLY-05] %s: %s が apply の role に付ける policy が %v のどれでもありません", [a.path, a.address, expected_managed])
}

# workload の policy の ARN が plan で決まらないとき、expected_managed は [null] になる。null を一致と数えない。
declared_attachment(a) if {
	p := object.get(a.after, "policy_arn", null)
	is_string(p)
	p in expected_managed
}

deny contains msg if {
	some a in attached
	a.type == "aws_iam_role_policy_attachment"
	on_apply_role(a)
	object.get(a.unknown, "policy_arn", false) == true
	msg := sprintf("[PLAN-APPLY-05] %s: %s の policy_arn を plan で読めません", [a.path, a.address])
}

deny contains msg if {
	some a in attached
	object.get(a.unknown, role_key(a), false) == true
	msg := sprintf("[PLAN-APPLY-05] %s: %s がどの role に付くかを plan で読めません", [a.path, a.address])
}

deny contains msg if {
	role_known
	some type in ["aws_iam_role_policies_exclusive", "aws_iam_role_policy_attachments_exclusive"]
	count(exclusive(type)) != 1
	msg := sprintf("[PLAN-APPLY-05] apply の role %s の %s が %d 件です（1件を期待）", [role_name, type, count(exclusive(type))])
}

deny contains msg if {
	some a in exclusive("aws_iam_role_policies_exclusive")
	object.get(a.after, "policy_names", null) != [object.get(after(target), "name", null)]
	msg := sprintf("[PLAN-APPLY-05] %s: %s の policy_names が %v ではありません", [a.path, a.address, [object.get(after(target), "name", null)]])
}

# apply の role に付いてよい managed policy は、宣言した workload の policy だけ（deployment-identity/ADR-0201 決定17・21）。
# 評価している instance の env でない env に限った policy（lib.env_excluded）は除く。
workload_keys := ["policy", "read_policy", "read_policy_2", "policy_2", "policy_3", "security_tooling", "security_tooling_read", "audit_evidence", "image_registry", "image_registry_read"]

workload_policies := [p |
	some key in workload_keys
	p := object.get(object.get(di, "workload", {}), key, "")
	p != ""
	not p in lib.env_excluded
]

expected_managed := [object.get(after(p), "arn", null) | some p in workload_policies]

# workload を宣言したら、workload_keys の policy の address を持ち、どれも入力に在る。欠けると期待が黙って縮む。
deny contains msg if {
	is_object(object.get(di, "workload", null))
	some key in workload_keys
	address := object.get(di.workload, key, "")
	not address in lib.env_excluded
	not after_defined(address)
	msg := sprintf("[PLAN-APPLY-05] data.policy_plan.deployment_identity.workload.%s（%v）が無いか、入力にありません", [key, address])
}

after_defined(address) if {
	address != ""
	after(address)
}

# policy_arns は set なので、順序を問わずに比べる。
deny contains msg if {
	some a in exclusive("aws_iam_role_policy_attachments_exclusive")
	not same_arns(object.get(a.after, "policy_arns", null))
	msg := sprintf("[PLAN-APPLY-05] %s: %s の policy_arns が %v ではありません", [a.path, a.address, expected_managed])
}

same_arns(arns) if {
	is_array(arns)
	sort(arns) == sort(expected_managed)
}

# role の引数で付ける policy は、上の型を通らない。
deny contains msg if {
	some c in lib.changes
	c.rc.address == role
	some attr in ["inline_policy", "managed_policy_arns"]
	not empty_known(c.rc.change, attr)
	msg := sprintf("[PLAN-APPLY-05] %s: apply の role %s の %s が空ではないか、plan で決まっていません", [c.path, role, attr])
}

empty_known(change, attr) if {
	not unknown_any(object.get(change.after_unknown, attr, false))
	object.get(change.after, attr, []) in {[], null}
}

# after_unknown は、値の一部だけが決まらないとき配列の要素に true を持つ。
unknown_any(x) if {
	walk(x, [_, v])
	v == true
}

deny contains msg if {
	role_known
	some c in lib.changes
	c.rc.type == "aws_iam_policy_attachment"
	role_name in lib.as_array(object.get(c.rc.change.after, "roles", []))
	msg := sprintf("[PLAN-APPLY-05] %s: %s が apply の role %s に managed policy を付けています", [c.path, c.rc.address, role_name])
}

deny contains msg if {
	some c in lib.changes
	c.rc.type == "aws_iam_policy_attachment"
	unknown_any(object.get(c.rc.change.after_unknown, "roles", false))
	msg := sprintf("[PLAN-APPLY-05] %s: %s がどの role に付くかを plan で読めません", [c.path, c.rc.address])
}

# --- PLAN-APPLY-06: 統制の構成物の変更の拒否 ---

deny contains msg if {
	well_formed_governance
	some a in required_governance_actions
	not governance_denied(a)
	msg := sprintf("[PLAN-APPLY-06] apply の role %q が、%s を Resource \"*\" の条件なしの Deny で拒んでいません（deployment-identity/ADR-0201 決定5）", [target, a])
}

# --- PLAN-APPLY-07: アカウントの前提の service-linked role の置き場（deployment-identity/ADR-0002 決定6）---

service_linked_changes contains {"path": c.path, "address": c.rc.address, "service": object.get(c.rc.change.after, "aws_service_name", null)} if {
	some c in lib.changes
	c.rc.type == "aws_iam_service_linked_role"
	is_object(c.rc.change.after)
}

prerequisites contains p if {
	some p in service_linked_changes
	p.service in prerequisite_set
}

# instance ごとの deployment-identity の module の下に置く（lib/instances.rego）。件数は正規の接頭辞で数える。ほかの
# instance の件数は、付け替えた入力で評価し直す plan.deployment_identity_instances が見る。
in_prerequisite_module(address) if {
	some m in prerequisite_prefixes
	startswith(address, m)
}

prerequisite_prefixes := {prerequisite_module} | {lib.rebase(prerequisite_module, i) | some i in lib.instances}

deny contains msg if {
	well_formed_bootstrap
	some p in service_linked_changes
	not is_string(p.service)
	msg := sprintf("[PLAN-APPLY-07] %s: %s の aws_service_name が plan で決まっていません。前提の service-linked role かを判定できません", [p.path, p.address])
}

deny contains msg if {
	well_formed_bootstrap
	some p in prerequisites
	not in_prerequisite_module(p.address)
	msg := sprintf("[PLAN-APPLY-07] %s: %s が、宣言した前提の service-linked role（%s）を %s の外で作っています。identity root の %s だけが持ちます", [p.path, p.address, p.service, prerequisite_module, prerequisite_module])
}

deny contains msg if {
	well_formed_bootstrap
	some p in service_linked_changes
	in_prerequisite_module(p.address)
	is_string(p.service)
	not p.service in prerequisite_set
	msg := sprintf("[PLAN-APPLY-07] %s: %s の service-linked role（%s）が、宣言した前提のサービス（%v）にありません。data.policy_plan.deployment_identity.apply_role.bootstrap.prerequisite_services に足してください", [p.path, p.address, p.service, sort(prerequisite_set)])
}

deny contains msg if {
	well_formed_bootstrap
	some service in prerequisite_set
	n := count({p | some p in prerequisites; p.service == service; startswith(p.address, prerequisite_module)})
	n != 1
	msg := sprintf("[PLAN-APPLY-07] 宣言した前提の service-linked role（%s）が、%s の下に %d 件です（1件を期待）", [service, prerequisite_module, n])
}
