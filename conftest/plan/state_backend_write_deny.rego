# state Bucket の object の書き込みを、Bucket Policy で CI の role と key と操作の組に限ること（ADR-0602 決定11、
# ADR-0604 決定9、state-backend/ADR-0104）。role の ARN（deployment-identity）と Bucket Policy・Key Policy（state-backend）は
# 別の root の plan に在るので、結合した入力で突き合わせる。役割は宣言した address から引き、role の名前で判定しない（ADR-0402 決定13）。
# 宣言の形は1回、入力の突き合わせは instance ごとに見る（lib/instances.rego）。
package plan.state_backend_write_deny

import data.plan.lib

di := object.get(data.policy_plan, "deployment_identity", {})

cfg := object.get(data.policy_plan, "state_backend", {})

declared_raw(name) := object.get(cfg, name, "")

# 宣言の address を instance の prefix へ付け替える。付け替えられない address はそのまま引き、00 で落とす。
at(raw, i) := lib.rebase(raw, i) if lib.rebasable(raw)

at(raw, _) := raw if not lib.rebasable(raw)

declared(i, name) := at(declared_raw(name), i)

role_address_raw(name) := object.get(object.get(di, name, {}), "role", "")

role_address(i, name) := at(role_address_raw(name), i)

after(i, address) := c.rc.change.after if {
	some c in lib.changes
	c.rc.address == address
	lib.in_root(c.path, i)
}

# 関数は評価の結果を持ち越さないので、instance ごとの値は instance の key で引く規則に置く。
ikey(i) := sprintf("%v/%s", [i.root, i.name])

creating_keys contains ikey(i) if {
	some i in lib.instances
	lib.creating(i)
}

creating(i) if ikey(i) in creating_keys

referenced_roles := role_names | {name | some name in key_object_names}

role_arns[[ikey(i), name]] := after(i, role_address(i, name)).arn if {
	some i in lib.instances
	some name in referenced_roles
}

role_arn(i, name) := role_arns[[ikey(i), name]]

bucket_arns[ikey(i)] := after(i, declared(i, "bucket")).arn if some i in lib.instances

# 作成の plan では Bucket の ARN は決まらないが、名前は決まる。ARN を名前と委任の partition から組む。
bucket_arns[ikey(i)] := sprintf("arn:%s:s3:::%s", [instance_account(i)[0], after(i, declared(i, "bucket")).bucket]) if {
	some i in lib.instances
	creating(i)
	not planned_bucket_arn(i)
	is_string(after(i, declared(i, "bucket")).bucket)
}

planned_bucket_arn(i) if is_string(after(i, declared(i, "bucket")).arn)

bucket_arn(i) := bucket_arns[ikey(i)]

state_key_arns[ikey(i)] := after(i, declared(i, "state_key")).arn if some i in lib.instances

state_key_arn(i) := state_key_arns[ikey(i)]

object_arn(i, key) := sprintf("%s/%s", [bucket_arn(i), key])

lock_key(name) := object.get(object.get(di, name, {}), "lock_key", "")

state_keys_of(root) := {root.state, sprintf("%s.tflock", [root.state])}

root_keys(i, root) := {object_arn(i, k) | some k in state_keys_of(root)}

object_write_actions := {"s3:deleteobject", "s3:deleteobjectversion", "s3:putobject", "s3:replicatedelete", "s3:replicateobject"}

writer_names := array.concat([root.writer | some root in object.get(cfg, "roots", [])], [object.get(root, "unlocker", "") | some root in object.get(cfg, "roots", [])])

# 同じ role を2つの役割に宣言すると writers の key が重なり、評価そのものが落ちる。先に SBW-00 で止める。
distinct_writers if count({n | some n in writer_names}) == count(writer_names)

root_writer_denied := {"s3:deleteobjectversion", "s3:replicatedelete", "s3:replicateobject"}

# break-glass の書き手（ファイル末尾）を CI の書き手に足す。 v1.0.0 で削除: #141
writer_entries(i) := array.concat(ci_writer_entries(i), [{"arn": arn, "keys": break_glass_keys(i), "denied": root_writer_denied} | arn := break_glass_writer(i)])

ci_writer_entries(i) := array.concat(
	[{"arn": arn, "keys": root_keys(i, root), "denied": root_writer_denied} |
		distinct_writers
		some root in object.get(cfg, "roots", [])
		arn := writer_arn(i, root.writer)
	],
	[{"arn": arn, "keys": {object_arn(i, lock_key(root.unlocker))}, "denied": {"s3:deleteobjectversion", "s3:putobject", "s3:replicatedelete", "s3:replicateobject"}} |
		distinct_writers
		some root in object.get(cfg, "roots", [])
		arn := writer_arn(i, root.unlocker)
	],
)

writers(i) := {e.arn: {"keys": e.keys, "denied": e.denied} | some e in writer_entries(i)}

well_formed_root(root) if {
	is_string(root.writer)
	is_string(root.state)
	is_string(root.unlocker)
	root.unlocker != ""
}

deny contains msg if {
	not is_array(object.get(cfg, "roots", []))
	msg := "[PLAN-SBW-00] data.policy_plan.state_backend.roots が配列ではありません"
}

deny contains msg if {
	some root in object.get(cfg, "roots", [])
	not well_formed_root(root)
	msg := sprintf("[PLAN-SBW-00] data.policy_plan.state_backend.roots の要素 %v が writer と state と unlocker の文字列を持っていません", [root])
}

deny contains msg if {
	not is_array(object.get(cfg, "key_user_roles", []))
	msg := "[PLAN-SBW-00] data.policy_plan.state_backend.key_user_roles が配列ではありません"
}

# lock file の復号を Key Policy が許さなければ、lock を外す role は lock file を読めない。
deny contains msg if {
	some root in object.get(cfg, "roots", [])
	well_formed_root(root)
	is_array(object.get(cfg, "key_user_roles", []))
	not root.unlocker in object.get(cfg, "key_user_roles", [])
	msg := sprintf("[PLAN-SBW-00] root の lock を外す role %s が data.policy_plan.state_backend.key_user_roles にありません", [root.unlocker])
}

deny contains msg if {
	not distinct_writers
	msg := sprintf("[PLAN-SBW-00] root の writer と lock を外す role（data.policy_plan.state_backend.roots の writer・unlocker）に同じ role %v が重なっています", [writer_names])
}

deny contains msg if {
	some e in lib.instance_shape_errors
	msg := sprintf("[PLAN-SBW-00] %s", [e])
}

# 作成の plan（creating）でも、読める Bucket Policy は読む。Bucket・鍵・role の ARN を要る判定だけを、それが決まるときに見る。
bucket_policies(i) := bucket_policies_of[ikey(i)]

bucket_policies_of[ikey(i)] := {r |
	some r in lib.readable
	r.document.address == declared(i, "bucket_policy")
	lib.in_root(r.document.path, i)
} if some i in lib.instances

key_policies(i) := key_policies_of[ikey(i)]

# 出力の鍵の Key Policy（state-backend/ADR-0201 決定10）。CI の書き手の暗号操作は、state の鍵（state と lock file）と出力の鍵
# （出力の2つの Bucket の object）に分かれる。
output_key_policies(i) := output_key_policies_of[ikey(i)]

output_key_policies_of[ikey(i)] := {r |
	some r in lib.readable
	r.document.address == declared(i, "output_key_policy")
	lib.in_root(r.document.path, i)
} if some i in lib.instances

key_policies_of[ikey(i)] := {r |
	some r in lib.readable
	r.document.address == declared(i, "key_policy")
	lib.in_root(r.document.path, i)
} if some i in lib.instances

statements(i) := {{"path": r.document.path, "statement": s} |
	some r in bucket_policies(i)
	some s in lib.statements(r.body)
}

actions(s) := {a | some a in lib.lower_all(object.get(s, "Action", []))}

resources(s) := {x | some x in lib.as_array(object.get(s, "Resource", []))}

not_resources(s) := {x | some x in lib.as_array(object.get(s, "NotResource", []))}

# IAM は条件の演算子と条件キーの大文字小文字を区別しない。
conditions(s) := {lower(op): {lower(k): v | some k, v in kv} | some op, kv in object.get(s, "Condition", {})}

principal_arn_values(s, op) := {v | some v in lib.as_array(conditions(s)[op]["aws:principalarn"])}

tls(s) if conditions(s) == {"bool": {"aws:securetransport": "false"}}

denies(i) := {a |
	some a in statements(i)
	a.statement.Effect == "Deny"
}

others(i, a) if {
	conditions(a.statement) == {"arnnotequals": object.get(conditions(a.statement), "arnnotequals", {})}
	object.keys(conditions(a.statement).arnnotequals) == {"aws:principalarn"}
	a.statement.Principal == "*"
	resources(a.statement) == {sprintf("%s/*", [bucket_arn(i)])}
	actions(a.statement) == object_write_actions
}

confining(a, arn) if {
	a.statement.Principal == "*"
	object.keys(conditions(a.statement)) == {"arnequals"}
	object.keys(conditions(a.statement).arnequals) == {"aws:principalarn"}
	principal_arn_values(a.statement, "arnequals") == {arn}
}

sse := "s3:x-amz-server-side-encryption"

sse_key := "s3:x-amz-server-side-encryption-aws-kms-key-id"

encryption(i, a) if {
	a.statement.Principal == "*"
	actions(a.statement) == {"s3:putobject"}
	resources(a.statement) == {sprintf("%s/*", [bucket_arn(i)])}
}

other_than_kms(i, a) if {
	encryption(i, a)
	c := conditions(a.statement)
	object.keys(c) == {"null", "stringnotequals"}
	c.null == {sse: "false"}
	c.stringnotequals == {sse: "aws:kms"}
}

other_key(i, a) if {
	encryption(i, a)
	c := conditions(a.statement)
	object.keys(c) == {"null", "stringnotequals"}
	c.null == {sse_key: "false"}
	object.keys(c.stringnotequals) == {sse_key}
}

managed_key(i, a) if {
	encryption(i, a)
	c := conditions(a.statement)
	object.keys(c) == {"null", "stringequals"}
	c.stringequals == {sse: "aws:kms"}
	c.null == {sse_key: "true"}
}

deny contains msg if {
	some name in ["bucket", "bucket_policy", "key_policy", "state_key"]
	declared_raw(name) == ""
	msg := sprintf("[PLAN-SBW-00] data.policy_plan.state_backend.%s が宣言にありません", [name])
}

deny contains msg if {
	some name in ["bucket", "bucket_policy", "key_policy", "state_key"]
	declared_raw(name) != ""
	not lib.rebasable(declared_raw(name))
	msg := sprintf("[PLAN-SBW-00] data.policy_plan.state_backend.%s %q が state_backend.module か deployment_identity.module で始まりません", [name, declared_raw(name)])
}

deny contains msg if {
	some name in role_names
	role_address_raw(name) != ""
	not lib.rebasable(role_address_raw(name))
	msg := sprintf("[PLAN-SBW-00] data.policy_plan.deployment_identity.%s.role %q が state_backend.module か deployment_identity.module で始まりません", [name, role_address_raw(name)])
}

# 読めない値の案内。正規の instance は reference の mock の plan で、ほかの instance は作成の扱いで読む。
unreadable_hint(i) := "tests/policy-input.tftest.hcl の override_resource で与えてください" if i.root == null

unreadable_hint(i) := sprintf("その instance の state の鍵を作る plan なら、data.policy_plan.state_backend.instances[%q] の %s に creating を宣言してください", [i.root, i.name]) if is_string(i.root)

deny contains msg if {
	some i in lib.instances
	not creating(i)
	declared_raw("bucket_policy") != ""
	count(bucket_policies(i)) == 0
	msg := sprintf("[PLAN-SBW-00] %sstate Bucket の Bucket Policy %q が入力にありません。address が変わったなら data.policy_plan.state_backend を直してください", [lib.instance_tag(i), declared(i, "bucket_policy")])
}

deny contains msg if {
	some i in lib.instances
	creating(i)
	declared_raw("bucket_policy") != ""
	not lib.present(declared(i, "bucket_policy"), i)
	msg := sprintf("[PLAN-SBW-00] %sstate Bucket の Bucket Policy %q が入力にありません。address が変わったなら data.policy_plan.state_backend を直してください", [lib.instance_tag(i), declared(i, "bucket_policy")])
}

deny contains msg if {
	some i in lib.instances
	declared_raw("key_policy") != ""
	count(key_policies(i)) == 0
	msg := sprintf("[PLAN-SBW-00] %sstate の鍵の Key Policy %q が入力にありません。address が変わったなら data.policy_plan.state_backend を直してください", [lib.instance_tag(i), declared(i, "key_policy")])
}

deny contains msg if {
	some i in lib.instances
	not creating(i)
	not bucket_known(i)
	msg := sprintf("[PLAN-SBW-00] %sstate Bucket %q の ARN を入力から読めません。%s", [lib.instance_tag(i), declared(i, "bucket"), unreadable_hint(i)])
}

deny contains msg if {
	some i in lib.instances
	not creating(i)
	not state_key_known(i)
	msg := sprintf("[PLAN-SBW-00] %sstate の鍵 %q の ARN を入力から読めません。%s", [lib.instance_tag(i), declared(i, "state_key"), unreadable_hint(i)])
}

# 宣言に無い instance の state Bucket と role は、どの規則も読まない。
kind_name := {"state_backend": "state-backend", "deployment_identity": "deployment-identity"}

deny contains msg if {
	some e in lib.malformed_marker_entries
	msg := sprintf("[PLAN-SBW-00] %s: %s は宣言に無い instance を見つける印の address なのに、change を object で持っていません", [e.path, e.address])
}

deny contains msg if {
	some u in lib.undeclared_instances
	msg := sprintf("[PLAN-SBW-00] %s: %s の instance（prefix %q）が宣言にありません。data.policy_plan.state_backend.instances[%q] に足してください", [u.path, kind_name[u.kind], u.prefix, lib.root_name(u.path)])
}

deny contains msg if {
	some i in lib.instances
	lib.creating_unused(i)
	msg := sprintf("[PLAN-SBW-11] %screating を宣言したのに、state の鍵 %q を作る plan ではありません。作成を apply した後なら、data.policy_plan.state_backend.instances[%q] の %s から creating を外してください", [lib.instance_tag(i), declared(i, "state_key"), i.root, i.name])
}

# 出力の鍵を足す plan の宣言（lib/output_key.rego）。昇格の PR は、すべてのアカウントの identity root を plan するので、
# 鍵を作り終えたアカウントの plan も宣言の下で通る必要がある。宣言したのに作らない plan は落とさずに開けず、宣言の残りは
# 期限で落とす。
deny contains msg if {
	"output_key_creating" in object.keys(cfg)
	not lib.well_formed_output_key_creating
	msg := sprintf("[PLAN-SBW-00] data.policy_plan.state_backend.output_key_creating %v が、空でない reason の文字列と、expires（YYYY-MM-DD）だけを持つ object ではありません", [lib.output_key_creating_decl])
}

deny contains msg if {
	lib.well_formed_output_key_creating
	not lib.rebasable(lib.output_key_address)
	msg := sprintf("[PLAN-SBW-00] output_key_creating を宣言したのに、data.policy_plan.state_backend.output_key %v が state_backend.module か deployment_identity.module で始まる address ではありません", [lib.output_key_address])
}

deny contains msg if {
	lib.well_formed_output_key_creating
	lib.output_key_creating_expired
	msg := sprintf("[PLAN-SBW-11] data.policy_plan.state_backend.output_key_creating の期限 %s が過ぎています。すべてのアカウントに出力の鍵ができたなら宣言を外し、まだなら期限を延ばしてください", [lib.output_key_creating_decl.expires])
}

deny contains msg if {
	lib.well_formed_output_key_creating
	lib.output_key_creating_too_far
	msg := sprintf("[PLAN-SBW-11] data.policy_plan.state_backend.output_key_creating の期限 %s が、今日から %d 日より先です", [lib.output_key_creating_decl.expires, lib.output_key_creating_max_days])
}

role_names contains name if {
	some root in object.get(cfg, "roots", [])
	name := root.writer
}

role_names contains name if {
	some root in object.get(cfg, "roots", [])
	name := object.get(root, "unlocker", "")
	is_string(name)
	name != ""
}

role_names contains name if {
	some name in object.get(cfg, "key_user_roles", [])
}

deny contains msg if {
	some i in lib.instances
	not creating(i)
	some name in role_names
	not role_known(i, name)
	msg := sprintf("[PLAN-SBW-00] %srole %q（data.policy_plan.deployment_identity.%s.role）の ARN を入力から読めません。address を直すか、%s", [lib.instance_tag(i), role_address(i, name), name, unreadable_hint(i)])
}

deny contains msg if {
	some i in lib.instances
	creating(i)
	some name in role_names
	not role_name_known(i, name)
	msg := sprintf("[PLAN-SBW-00] %srole %q（data.policy_plan.deployment_identity.%s.role）の名前を入力から読めません。address を直してください", [lib.instance_tag(i), role_address(i, name), name])
}

deny contains msg if {
	some i in lib.instances
	creating(i)
	count(key_policies(i)) > 0
	not key_policy_account(i)
	msg := sprintf("[PLAN-SBW-00] %s作成の plan の role の ARN を組むアカウントを、state の鍵の Key Policy %q のアカウントへの委任（arn:<partition>:iam::<account>:root）から1つに決められません", [lib.instance_tag(i), declared(i, "key_policy")])
}

deny contains msg if {
	some i in lib.instances
	creating(i)
	not bucket_name_account(i)
	msg := sprintf("[PLAN-SBW-00] %s作成の plan の state Bucket %q の名前から、account regional namespace のアカウント（<名前>-<account>-<region>-an）を読めません", [lib.instance_tag(i), declared(i, "bucket")])
}

deny contains msg if {
	some i in lib.instances
	creating(i)
	key_policy_account(i)[1] != bucket_name_account(i)
	msg := sprintf("[PLAN-SBW-00] %s作成の plan の state の鍵の Key Policy %q の委任のアカウント %s が、state Bucket %q の名前のアカウント %s と違います", [lib.instance_tag(i), declared(i, "key_policy"), key_policy_account(i)[1], declared(i, "bucket"), bucket_name_account(i)])
}

# 未定義になりうる値を not の中に直接書くと、未定義が not の外へ出て規則ごと黙る。
role_known(i, name) if is_string(role_arn(i, name))

bucket_known(i) if is_string(bucket_arn(i))

# Bucket Policy の書き手の ARN。作成の plan で決まらない ARN は、role の名前と委任のアカウントから組む。組めない書き手は
# writers に入らず、01 の例外の集合が一致しないことと、00（名前かアカウントが決まらない）で落ちる。
writer_arn(i, name) := role_arn(i, name) if role_known(i, name)

writer_arn(i, name) := built_role_arn(i, name) if {
	not role_known(i, name)
	creating(i)
}

state_key_known(i) if is_string(state_key_arn(i))

# 作成の plan では role の ARN が決まらない。role の `name`・`path` と instance_account から ARN を組む。
role_name_known(i, name) if is_string(after(i, role_address(i, name)).name)

role_path(a) := object.get(a, "path", "/") if is_string(object.get(a, "path", "/"))

role_path(a) := "/" if not is_string(object.get(a, "path", "/"))

key_policy_roots(i) := key_policy_roots_of[ikey(i)]

key_policy_roots_of[ikey(i)] := {[m[1], m[2]] |
	some r in key_policies(i)
	some s in lib.statements(r.body)
	s.Effect == "Allow"
	is_object(s.Principal)
	some p in lib.as_array(object.get(s.Principal, "AWS", []))
	is_string(p)
	some m in regex.find_all_string_submatch_n(`^arn:(aws[a-z-]*):iam::([0-9]{12}):root$`, p, 1)
} if some i in lib.instances

# 委任のアカウントがちょうど1つで、state Bucket の名前のアカウントと同じときだけ決まる。Bucket の名前は account regional
# namespace の形（<名前>-<account>-<region>-an）で、そのアカウントにしか作れない（PLAN-KMS-12 と同じ読み方）ので、Key Policy の
# 文言から独立に、作る先のアカウントを示す。決まらなければ、作成の plan の role は突き合わせず 00 で落とす。
key_policy_account(i) := x if {
	count(key_policy_roots(i)) == 1
	some x in key_policy_roots(i)
}

bucket_name_account(i) := m[0][1] if {
	name := after(i, declared(i, "bucket")).bucket
	is_string(name)
	m := regex.find_all_string_submatch_n(`^[a-z0-9][a-z0-9.-]*-([0-9]{12})-[a-z0-9-]+-an$`, name, 1)
	count(m) == 1
}

instance_account(i) := key_policy_account(i) if key_policy_account(i)[1] == bucket_name_account(i)

built_role_arn(i, name) := sprintf("arn:%s:iam::%s:role%s%s", [instance_account(i)[0], instance_account(i)[1], role_path(a), a.name]) if {
	a := after(i, role_address(i, name))
	is_string(a.name)
}

# Key Policy の principal と比べる宣言の role の ARN。作成の plan では組んだ ARN で、アカウントも比べる。
role_key(i, name) := role_arn(i, name) if not creating(i)

role_key(i, name) := built_role_arn(i, name) if creating(i)

role_identified(i, name) if role_key(i, name)

role_label(i, name) := role_arn(i, name) if role_known(i, name)

role_label(i, name) := role_address(i, name) if not role_known(i, name)

deny contains msg if {
	count(object.get(cfg, "key_user_roles", [])) == 0
	msg := "[PLAN-SBW-00] state の鍵の暗号操作を許す role（data.policy_plan.state_backend.key_user_roles）が宣言にありません"
}

deny contains msg if {
	count(object.get(cfg, "roots", [])) == 0
	msg := "[PLAN-SBW-00] root ごとの writer と state の key（data.policy_plan.state_backend.roots）が宣言にありません"
}

deny contains msg if {
	some root in object.get(cfg, "roots", [])
	well_formed_root(root)
	lock_key(root.unlocker) == ""
	msg := sprintf("[PLAN-SBW-00] lock を外す role が消せる lock file の key（data.policy_plan.deployment_identity.%s.lock_key）が宣言にありません", [root.unlocker])
}

deny contains msg if {
	some i in lib.instances
	is_string(bucket_arn(i))
	count(bucket_policies(i)) > 0
	count({a | some a in denies(i); others(i, a)}) != 1
	msg := sprintf("[PLAN-SBW-01] %sstate Bucket の Bucket Policy に、%s/* への object の書き込みを aws:PrincipalArn の ArnNotEquals だけを条件に Principal \"*\" に拒否する文が1つではありません", [lib.instance_tag(i), bucket_arn(i)])
}

deny contains msg if {
	some i in lib.instances
	some a in denies(i)
	others(i, a)
	principal_arn_values(a.statement, "arnnotequals") != object.keys(writers(i))
	msg := sprintf("[PLAN-SBW-01] %s%s: writer 以外の書き込みを拒否する文の例外 %v が、apply の role と lock を外す role の ARN %v と一致しません", [lib.instance_tag(i), a.path, sort(principal_arn_values(a.statement, "arnnotequals")), sort(object.keys(writers(i)))])
}

exact_role_arn(v) if regex.match(`^arn:aws[a-z-]*:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+$`, v)

deny contains msg if {
	some i in lib.instances
	some a in statements(i)
	some op, kv in conditions(a.statement)
	kv["aws:principalarn"]
	not op in {"arnequals", "arnnotequals"}
	msg := sprintf("[PLAN-SBW-02] %s%s: aws:PrincipalArn を %s で比べています。ArnEquals か ArnNotEquals で role の ARN と完全一致で比べてください", [lib.instance_tag(i), a.path, op])
}

deny contains msg if {
	some i in lib.instances
	some a in statements(i)
	some op, kv in conditions(a.statement)
	some v in lib.as_array(kv["aws:principalarn"])
	not exact_role_arn(v)
	msg := sprintf("[PLAN-SBW-02] %s%s: aws:PrincipalArn の値 %v が role の ARN の完全一致ではありません（user・assumed-role・root・ワイルドカードは受けません）", [lib.instance_tag(i), a.path, v])
}

# 書き込みの拒否を object に限る理由は state-backend/ADR-0104 決定3。
deny contains msg if {
	some i in lib.instances
	bucket_known(i)
	some a in denies(i)
	not tls(a.statement)
	xs := resources(a.statement) | not_resources(a.statement)
	some x in xs
	not object_resource(i, x)
	msg := sprintf("[PLAN-SBW-03] %s%s: TLS 以外の Deny の Resource・NotResource に、state Bucket の object でない %v があります", [lib.instance_tag(i), a.path, x])
}

object_resource(i, x) if startswith(x, sprintf("%s/", [bucket_arn(i)]))

deny contains msg if {
	some i in lib.instances
	some a in denies(i)
	not tls(a.statement)
	count(actions(a.statement) - object_write_actions) > 0
	msg := sprintf("[PLAN-SBW-03] %s%s: TLS 以外の Deny の Action %v が、object の書き込みの5つ（s3:PutObject・s3:DeleteObject・s3:DeleteObjectVersion・s3:ReplicateObject・s3:ReplicateDelete）の部分集合ではありません", [lib.instance_tag(i), a.path, sort(actions(a.statement))])
}

deny contains msg if {
	some i in lib.instances
	some a in denies(i)
	not tls(a.statement)
	a.statement.NotAction
	msg := sprintf("[PLAN-SBW-03] %s%s: TLS 以外の Deny が NotAction を使っています。Action を列挙してください", [lib.instance_tag(i), a.path])
}

deny contains msg if {
	some i in lib.instances
	some arn, w in writers(i)
	is_string(bucket_arn(i))
	count(bucket_policies(i)) > 0
	count({a |
		some a in denies(i)
		confining(a, arn)
		not_resources(a.statement) == w.keys
		count(resources(a.statement)) == 0
		actions(a.statement) == object_write_actions
	}) != 1
	msg := sprintf("[PLAN-SBW-04] %s%s を、自分の key %v の外への書き込みを Principal \"*\" と aws:PrincipalArn の ArnEquals だけの条件で拒否する文で閉じ込めていません", [lib.instance_tag(i), arn, sort(w.keys)])
}

deny contains msg if {
	some i in lib.instances
	some arn, w in writers(i)
	is_string(bucket_arn(i))
	count(bucket_policies(i)) > 0
	count({a |
		some a in denies(i)
		confining(a, arn)
		resources(a.statement) == w.keys
		count(not_resources(a.statement)) == 0
		actions(a.statement) == w.denied
	}) != 1
	msg := sprintf("[PLAN-SBW-04] %s%s の key %v への操作を、Principal \"*\" と aws:PrincipalArn の ArnEquals だけの条件の %v の拒否で閉じ込めていません", [lib.instance_tag(i), arn, sort(w.keys), sort(w.denied)])
}

deny contains msg if {
	some i in lib.instances
	some a in denies(i)
	some arn in principal_arn_values(a.statement, "arnequals")
	not writers(i)[arn]
	msg := sprintf("[PLAN-SBW-04] %s%s: 宣言した writer でない %s を閉じ込める文があります", [lib.instance_tag(i), a.path, arn])
}

# key の重なりは宣言だけで決まるので、instance に依らず1回見る。
deny contains msg if {
	some i, r1 in object.get(cfg, "roots", [])
	some j, r2 in object.get(cfg, "roots", [])
	i < j
	count(state_keys_of(r1) & state_keys_of(r2)) > 0
	msg := sprintf("[PLAN-SBW-05] root %q と %q の key が重なっています", [r1.writer, r2.writer])
}

deny contains msg if {
	some i in lib.instances
	some root in object.get(cfg, "roots", [])
	some a in denies(i)
	some arn in principal_arn_values(a.statement, "arnequals")
	arn != role_arn(i, root.writer)
	not break_glass_root(i, root, arn) # v1.0.0 で削除: #141
	object_arn(i, root.state) in not_resources(a.statement)
	msg := sprintf("[PLAN-SBW-05] %s%s: %s が root の state の key %s に書けます", [lib.instance_tag(i), a.path, arn, object_arn(i, root.state)])
}

deny contains msg if {
	some root in object.get(cfg, "roots", [])
	well_formed_root(root)
	lock_key(root.unlocker) != ""
	lock_key(root.unlocker) != sprintf("%s.tflock", [root.state])
	msg := sprintf("[PLAN-SBW-05] lock を外す role %s が消せる key %q が、その root の lock file %q ではありません", [root.unlocker, lock_key(root.unlocker), sprintf("%s.tflock", [root.state])])
}

crypto(a) if a in lib.crypto_actions

# IAM の Action の wildcard は `*` と `?` の2つである。
crypto(a) if {
	regex.match(`[*?]`, a)
	some c in lib.crypto_actions
	glob.match(a, [], c)
}

# NotAction の Allow は列挙の外をすべて許すので、暗号操作を許すと読む。
grants_crypto(s) if {
	some act in lib.lower_all(object.get(s, "Action", []))
	crypto(act)
}

grants_crypto(s) if s.NotAction

key_grants(i) := {{"document": r.document, "statement": s} |
	some r in key_policies(i)
	some s in lib.statements(r.body)
	s.Effect == "Allow"
	grants_crypto(s)
}

key_users(i) := {p |
	some g in key_grants(i)
	is_object(g.statement.Principal)
	some p in lib.as_array(object.get(g.statement.Principal, "AWS", []))
}

deny contains msg if {
	some i in lib.instances
	some g in key_grants(i)
	not aws_only(g.statement.Principal)
	msg := sprintf("[PLAN-SBW-06] %s%s: %s が AWS の role でない principal %v に暗号操作を許しています", [lib.instance_tag(i), g.document.path, g.document.address, g.statement.Principal])
}

aws_only(p) if {
	is_object(p)
	object.keys(p) == {"AWS"}
}

ci_key_users(i) := {role_key(i, name) | some name in object.get(cfg, "key_user_roles", [])}

# break-glass の鍵の利用者（ファイル末尾）を足す。 v1.0.0 で削除: #141
declared_key_users(i) := ci_key_users(i) | {arn | arn := break_glass_writer(i)}

deny contains msg if {
	some i in lib.instances
	count(key_policies(i)) > 0
	users := key_users(i)
	users != declared_key_users(i)
	msg := sprintf("[PLAN-SBW-06] %sstate の鍵の暗号操作を許す principal %v が、宣言（data.policy_plan.state_backend.key_user_roles）の role %v と一致しません", [lib.instance_tag(i), sort(users), sort(declared_key_users(i))])
}

# 出力の鍵の暗号操作を名指す role は、出力の Bucket の書き手（出力の鍵の ARN を IAM の policy に持つ3つの role）だけである。
# permission set の読み手の文（Principal "*"）の形は plan.kms_key_policy の 01・15 が見る。
output_key_grants(i) := {{"document": r.document, "statement": s} |
	some r in output_key_policies(i)
	some s in lib.statements(r.body)
	s.Effect == "Allow"
	grants_crypto(s)
}

output_key_users(i) := {p |
	some g in output_key_grants(i)
	is_object(g.statement.Principal)
	some p in lib.as_array(object.get(g.statement.Principal, "AWS", []))
	p != "*"
}

declared_output_key_users(i) := {role_key(i, name) | some name in output_key_roles}

deny contains msg if {
	some i in lib.instances
	some g in output_key_grants(i)
	not aws_only(g.statement.Principal)
	msg := sprintf("[PLAN-SBW-06] %s%s: %s が AWS の role でない principal %v に暗号操作を許しています", [lib.instance_tag(i), g.document.path, g.document.address, g.statement.Principal])
}

deny contains msg if {
	some i in lib.instances
	count(output_key_policies(i)) > 0
	users := output_key_users(i)
	users != declared_output_key_users(i)
	msg := sprintf("[PLAN-SBW-06] %s出力の鍵の暗号操作を許す role %v が、出力の Bucket の書き手の role %v と一致しません", [lib.instance_tag(i), sort(users), sort(declared_output_key_users(i))])
}

deny contains msg if {
	some i in lib.instances
	some r in key_policies(i) | output_key_policies(i)
	some s in lib.statements(r.body)
	s.Effect == "Deny"
	msg := sprintf("[PLAN-SBW-06] %s%s: %s が Deny の文を持っています。拒否は Bucket Policy に置き、Key Policy には置きません", [lib.instance_tag(i), r.document.path, r.document.address])
}

deny contains msg if {
	some i in lib.instances
	is_string(bucket_arn(i))
	count(bucket_policies(i)) > 0
	count({a | some a in denies(i); other_than_kms(i, a)}) != 1
	msg := sprintf("[PLAN-SBW-07] %sstate Bucket の Bucket Policy に、方式の header が在って aws:kms でない s3:PutObject を Principal \"*\" に拒否する文が1つではありません", [lib.instance_tag(i)])
}

deny contains msg if {
	some i in lib.instances
	is_string(bucket_arn(i))
	count(bucket_policies(i)) > 0
	count({a | some a in denies(i); managed_key(i, a)}) != 1
	msg := sprintf("[PLAN-SBW-07] %sstate Bucket の Bucket Policy に、方式の header が aws:kms で鍵 ID の header が無い s3:PutObject を Principal \"*\" に拒否する文が1つではありません", [lib.instance_tag(i)])
}

deny contains msg if {
	some i in lib.instances
	is_string(bucket_arn(i))
	count(bucket_policies(i)) > 0
	count({a | some a in denies(i); other_key(i, a)}) != 1
	msg := sprintf("[PLAN-SBW-07] %sstate Bucket の Bucket Policy に、別の鍵 ID の s3:PutObject を Principal \"*\" に拒否する文が1つではありません", [lib.instance_tag(i)])
}

deny contains msg if {
	some i in lib.instances
	state_key_known(i)
	some a in denies(i)
	other_key(i, a)
	{v | some v in lib.as_array(conditions(a.statement).stringnotequals[sse_key])} != {state_key_arn(i)}
	msg := sprintf("[PLAN-SBW-07] %s%s: 別の鍵 ID を拒否する文の値が、state の鍵の ARN %v ではありません", [lib.instance_tag(i), a.path, state_key_arn(i)])
}

deny contains msg if {
	some i in lib.instances
	some a in statements(i)
	some k, v in object.get(conditions(a.statement), "null", {})
	not v in {"true", "false"}
	msg := sprintf("[PLAN-SBW-07] %s%s: Null の %s の値 %v が文字列の \"true\" か \"false\" ではありません", [lib.instance_tag(i), a.path, k, v])
}

tls_deny(i, a) if {
	tls(a.statement)
	a.statement.Principal == "*"
	actions(a.statement) == {"s3:*"}
	resources(a.statement) == {bucket_arn(i), sprintf("%s/*", [bucket_arn(i)])}
}

deny contains msg if {
	some i in lib.instances
	is_string(bucket_arn(i))
	count(bucket_policies(i)) > 0
	count({a | some a in denies(i); tls_deny(i, a)}) != 1
	msg := sprintf("[PLAN-SBW-08] %sstate Bucket の Bucket Policy に、%s と %s/* への s3:* を aws:SecureTransport が false の要求について Principal \"*\" に拒否する文が1つではありません", [lib.instance_tag(i), bucket_arn(i), bucket_arn(i)])
}

# Allow は IAM の側に置く。ここで持つ理由は conftest/plan/README.md の plan.state_backend_write_deny の行にある。
deny contains msg if {
	some i in lib.instances
	some a in statements(i)
	a.statement.Effect != "Deny"
	msg := sprintf("[PLAN-SBW-09] %s%s: state Bucket の Bucket Policy が Deny でない文（Effect %v）を持っています", [lib.instance_tag(i), a.path, a.statement.Effect])
}

# CI の role の Key Policy の object を、その role の IAM の S3 の object と突き合わせる（state-backend/ADR-0201 決定9）。
key_object_roles := object.get(cfg, "key_object_roles", null)

key_object_names := key_object_roles if is_array(key_object_roles)

default key_object_names := []

iam_policy_raw(name) := object.get(object.get(di, name, {}), "policy", "")

iam_policy(i, name) := at(iam_policy_raw(name), i)

deny contains msg if {
	not is_array(key_object_roles)
	msg := "[PLAN-SBW-00] data.policy_plan.state_backend.key_object_roles が配列でないか、宣言にありません"
}

deny contains msg if {
	is_array(key_object_roles)
	count(key_object_roles) == 0
	msg := "[PLAN-SBW-00] data.policy_plan.state_backend.key_object_roles が空です"
}

# 鍵の暗号操作を許す role は、どれも S3 経由で object を限るので、すべてを突き合わせる。
deny contains msg if {
	is_array(key_object_roles)
	some name in object.get(cfg, "key_user_roles", [])
	not name in key_object_names
	msg := sprintf("[PLAN-SBW-00] data.policy_plan.state_backend.key_user_roles の %s が key_object_roles にありません", [name])
}

deny contains msg if {
	some name in key_object_names
	not name in object.get(cfg, "key_user_roles", [])
	msg := sprintf("[PLAN-SBW-00] data.policy_plan.state_backend.key_object_roles の %s が key_user_roles にありません", [name])
}

deny contains msg if {
	some name in key_object_names
	iam_policy_raw(name) == ""
	msg := sprintf("[PLAN-SBW-00] data.policy_plan.deployment_identity.%s.policy が宣言にありません", [name])
}

deny contains msg if {
	some name in key_object_names
	iam_policy_raw(name) != ""
	not lib.rebasable(iam_policy_raw(name))
	msg := sprintf("[PLAN-SBW-00] data.policy_plan.deployment_identity.%s.policy %q が state_backend.module か deployment_identity.module で始まりません", [name, iam_policy_raw(name)])
}

iam_documents(i, name) := {d |
	some d in lib.documents
	d.type == "aws_iam_role_policy"
	d.address == iam_policy(i, name)
	lib.in_root(d.path, i)
}

deny contains msg if {
	some i in lib.instances
	some name in key_object_names
	iam_policy_raw(name) != ""
	count(iam_documents(i, name)) == 0
	msg := sprintf("[PLAN-SBW-00] %s%s の IAM の policy %q が入力にありません。address が変わったなら data.policy_plan.deployment_identity.%s.policy を直してください", [lib.instance_tag(i), name, iam_policy(i, name), name])
}

# 作成の plan（creating・output_key_creating）では、鍵の ARN を Resource に持つ IAM の policy は決まらない。決まらない policy の
# 突き合わせは止め、決まる policy は見る。
deny contains msg if {
	some i in lib.instances
	not creating(i)
	some name in key_object_names
	some d in iam_documents(i, name)
	not lib.parsed(d)
	not output_key_unknown(i, name, d)
	msg := sprintf("[PLAN-SBW-10] %s%s: %s の IAM の policy %s が plan で決まらないか、JSON の文書として読めません", [lib.instance_tag(i), d.path, name, d.address])
}

# 出力の鍵の ARN を IAM の policy に持つ role（deployment-identity/ADR-0201 決定3・5）。plan は決まらない理由を持たないので、
# 出力の鍵を作る plan で見ないのは、この role の、plan で決まらない文書だけにする。決まって JSON として読めない文書は落とす。
# 同じ role の集合を scripts/bootstrap-check/plansim.go の planDocuments が持つ。
output_key_roles := {"plan_role", "apply_identity_role", "apply_role"}

output_key_unknown(i, name, d) if {
	lib.output_key_creating(i)
	name in output_key_roles
	lib.unknown(d)
}

iam_readable(i, name) if {
	some d in iam_documents(i, name)
	lib.parsed(d)
}

iam_compared(i, _) if {
	not creating(i)
	not lib.output_key_creating(i)
}

iam_compared(i, name) if iam_readable(i, name)

iam_allows(i, name) := {{"path": r.document.path, "statement": s} |
	some r in lib.readable
	r.document.type == "aws_iam_role_policy"
	r.document.address == iam_policy(i, name)
	lib.in_root(r.document.path, i)
	some s in lib.statements(r.body)
	s.Effect == "Allow"
}

# Action と NotAction の wildcard は IAM の照合で読む。NotAction の Allow は列挙の外をすべて許す。
allows_action(s, action) if {
	some x in lib.lower_all(object.get(s, "Action", []))
	lib.iam_match(x, action)
}

allows_action(s, action) if {
	s.NotAction
	not excludes_action(s, action)
}

excludes_action(s, action) if {
	some x in lib.lower_all(s.NotAction)
	lib.iam_match(x, action)
}

iam_objects(i, name, actions) := {x |
	some a in iam_allows(i, name)
	some action in actions
	allows_action(a.statement, action)
	some x in lib.as_array(object.get(a.statement, "Resource", []))
}

deny contains msg if {
	some i in lib.instances
	some name in key_object_names
	some a in iam_allows(i, name)
	a.statement.NotResource
	some action in ["s3:getobject", "s3:putobject"]
	allows_action(a.statement, action)
	msg := sprintf("[PLAN-SBW-10] %s%s: %s の IAM の policy %s の S3 の object の Allow が NotResource を使っています。Resource を列挙してください", [lib.instance_tag(i), a.path, name, iam_policy(i, name)])
}

key_role_grants(i, name) := key_arn_grants(i, role_key(i, name))

# role の暗号操作の object は、state の鍵と出力の鍵の和で IAM の S3 の object と突き合わせる。
key_arn_grants(i, arn) := {{"document": r.document, "statement": s} |
	some r in key_policies(i) | output_key_policies(i)
	some s in lib.statements(r.body)
	s.Effect == "Allow"
	is_object(s.Principal)
	some p in lib.as_array(object.get(s.Principal, "AWS", []))
	p == arn
}

key_objects(i, name, action) := key_arn_objects(i, role_key(i, name), action)

key_arn_objects(i, arn, action) := {v |
	some g in key_arn_grants(i, arn)
	allows_action(g.statement, action)
	some v in lib.limiting_values(g.statement, "kms:encryptioncontext:aws:s3:arn")
}

# 文が kms:EncryptionContext:aws:s3:arn を置く演算子とキーの組の数。IAM は2つ以上を AND で読む。
s3_arn_entries(s) := count([k |
	some _, kv in object.get(s, "Condition", {})
	some k, _ in kv
	lower(k) == "kms:encryptioncontext:aws:s3:arn"
])

deny contains msg if {
	some i in lib.instances
	some name in key_object_names
	role_identified(i, name)
	some g in key_role_grants(i, name)
	some action in ["kms:decrypt", "kms:generatedatakey"]
	allows_action(g.statement, action)
	count(lib.limiting_values(g.statement, "kms:encryptioncontext:aws:s3:arn")) == 0
	msg := sprintf("[PLAN-SBW-10] %s%s: %s が %s の role に、暗号操作を object（kms:EncryptionContext:aws:s3:arn）で限らずに許しています", [lib.instance_tag(i), g.document.path, g.document.address, name])
}

# IAM は同じ条件キーの2つの演算子を AND で読むので、値の和で比べると、どちらも満たせない文を一致と見誤る。
deny contains msg if {
	some i in lib.instances
	some name in key_object_names
	role_identified(i, name)
	some g in key_role_grants(i, name)
	s3_arn_entries(g.statement) > 1
	msg := sprintf("[PLAN-SBW-10] %s%s: %s の %s の role への文が kms:EncryptionContext:aws:s3:arn を2つ以上の演算子（かキー）に置いています", [lib.instance_tag(i), g.document.path, g.document.address, name])
}

# 突き合わせる object が両側とも無いときは、一致ではなく何も見ていない。
deny contains msg if {
	some i in lib.instances
	some name in key_object_names
	role_identified(i, name)
	count(key_objects(i, name, "kms:decrypt")) == 0
	count(iam_objects(i, name, ["s3:getobject", "s3:putobject"])) == 0
	msg := sprintf("[PLAN-SBW-10] %s%s の role %s に、Key Policy も IAM も S3 の object を1つも許していません。宣言 key_object_roles か policy の address を確かめてください", [lib.instance_tag(i), name, role_label(i, name)])
}

# 文字列の完全一致で比べる。pattern 同士も文字列として比べ、当たる範囲の包含は読まない。
deny contains msg if {
	some i in lib.instances
	some name in key_object_names
	role_identified(i, name)
	iam_compared(i, name)
	count(key_policies(i)) > 0
	keys := key_objects(i, name, "kms:decrypt")
	iam := iam_objects(i, name, ["s3:getobject", "s3:putobject"])
	keys != iam
	msg := sprintf("[PLAN-SBW-10] %s%s の role %s に Key Policy が kms:Decrypt を許す object %v が、IAM の s3:GetObject・s3:PutObject の Resource %v と一致しません", [lib.instance_tag(i), name, role_label(i, name), sort(keys), sort(iam)])
}

deny contains msg if {
	some i in lib.instances
	some name in key_object_names
	role_identified(i, name)
	iam_compared(i, name)
	count(key_policies(i)) > 0
	keys := key_objects(i, name, "kms:generatedatakey")
	iam := iam_objects(i, name, ["s3:putobject"])
	keys != iam
	msg := sprintf("[PLAN-SBW-10] %s%s の role %s に Key Policy が kms:GenerateDataKey を許す object %v が、IAM の s3:PutObject の Resource %v と一致しません", [lib.instance_tag(i), name, role_label(i, name), sort(keys), sort(iam)])
}

# 所有者が手元から apply するための、break-glass の role の書き手と鍵の利用者の例外。契約は conftest/plan/README.md の
# plan.state_backend_write_deny の行。 v1.0.0 で削除: #141
break_glass := object.get(cfg, "break_glass", null)

writer_role_names := {root.writer | some root in object.get(cfg, "roots", [])}

# v1.0.0 で削除: #141
well_formed_break_glass if {
	is_object(break_glass)
	object.keys(break_glass) == {"exception_roots", "name", "path", "role", "role_root", "roots"}
	nonempty_unique_strings(break_glass.exception_roots)
	is_string(break_glass.role_root)
	break_glass.role_root in break_glass.exception_roots
	is_string(break_glass.role)
	break_glass.role != ""
	is_string(break_glass.name)
	regex.match(`^[A-Za-z0-9+=,.@_-]+$`, break_glass.name)
	is_string(break_glass.path)
	regex.match(`^/([A-Za-z0-9+=,.@_-]+/)*$`, break_glass.path)
	nonempty_unique_strings(break_glass.roots)
	every r in break_glass.roots {
		r in writer_role_names
	}
}

# v1.0.0 で削除: #141
nonempty_unique_strings(xs) if {
	is_array(xs)
	count(xs) > 0
	count({x | some x in xs}) == count(xs)
	every x in xs {
		is_string(x)
		x != ""
	}
}

# v1.0.0 で削除: #141
deny contains msg if {
	"break_glass" in object.keys(cfg)
	not well_formed_break_glass
	msg := sprintf("[PLAN-SBW-00] data.policy_plan.state_backend.break_glass %v が、exception_roots（root の名前の重ならない空でない配列）、role_root（exception_roots の1つ）、role（address）、name と path（IAM の role の名前と path）、roots（roots の writer の名前の重ならない空でない配列）だけを持っていません", [break_glass])
}

# 例外を持つ入力の root。CI と手元の Policy は root ごとに1つの入力で走る。 v1.0.0 で削除: #141
break_glass_input_roots := {r |
	well_formed_break_glass
	some r in lib.input_roots
	r in break_glass.exception_roots
}

break_glass_root_present if count(break_glass_input_roots) == 1

break_glass_input_root := r if {
	break_glass_root_present
	some r in break_glass_input_roots
}

# v1.0.0 で削除: #141
deny contains msg if {
	count(break_glass_input_roots) > 1
	msg := sprintf("[PLAN-SBW-00] break-glass の例外を持つ root %v が1つの入力に2つ以上あります。root ごとに分けて評価してください", [sort(break_glass_input_roots)])
}

# ARN は宣言の name・path と、Key Policy の委任と state Bucket の名前が一致するアカウント（break_glass_account）から組む。plan
# の resource からは読まない。メンバーの root の plan には role の resource が無く、Bucket Policy から読むと確かめる対象から
# 期待値を作ることになる。 v1.0.0 で削除: #141
break_glass_arns[ikey(i)] := sprintf("arn:%s:iam::%s:role%s%s", [break_glass_account(i)[0], break_glass_account(i)[1], break_glass.path, break_glass.name]) if {
	some i in lib.instances
	i.root == null
	break_glass_root_present
}

# instance_account と同じ読み方。作成でない plan の Bucket は name を after に持たないことがあるので、ARN の名前からも読む。
break_glass_account(i) := key_policy_account(i) if key_policy_account(i)[1] == break_glass_bucket_account(i)

break_glass_bucket_account(i) := bucket_name_account(i)

break_glass_bucket_account(i) := m[0][1] if {
	not bucket_name_account(i)
	arn := after(i, declared(i, "bucket")).arn
	is_string(arn)
	m := regex.find_all_string_submatch_n(`^arn:aws[a-z-]*:s3:::[a-z0-9][a-z0-9.-]*-([0-9]{12})-[a-z0-9-]+-an$`, arn, 1)
	count(m) == 1
}

break_glass_arn(i) := break_glass_arns[ikey(i)]

# v1.0.0 で削除: #141
deny contains msg if {
	some i in lib.instances
	i.root == null
	break_glass_root_present
	not break_glass_arn(i)
	msg := sprintf("[PLAN-SBW-00] %s の break-glass の role の ARN を組めません。state の鍵の Key Policy %q の委任のアカウント（arn:<partition>:iam::<account>:root がちょうど1つ）が、state Bucket %q の名前のアカウントと同じではありません", [break_glass_input_root, declared(i, "key_policy"), declared(i, "bucket")])
}

# Key Policy の委任と Bucket の名前が揃って別のアカウントを指していても、CI の role の ARN は別の宣言（deployment-identity）
# から来る。アカウントが違えば、例外を別のアカウントの role に向けている。 v1.0.0 で削除: #141
ci_accounts(i) := {a |
	some arn in ci_arns(i)
	a := ci_account_of(arn)
}

ci_account_of(arn) := m[0][1] if {
	m := regex.find_all_string_submatch_n(`^arn:aws[a-z-]*:iam::([0-9]{12}):`, arn, 1)
	count(m) == 1
}

deny contains msg if {
	some i in lib.instances
	arn := break_glass_arn(i)
	count(ci_arns(i)) > 0
	ci_accounts(i) != {break_glass_account(i)[1]}
	msg := sprintf("[PLAN-SBW-00] break-glass の role の ARN %s のアカウントが、CI の role のアカウント %v と同じではありません", [arn, sort(ci_accounts(i))])
}

# アカウントを読めない CI の role の ARN を捨てると、残りだけで突き合わせて別のアカウントを見逃す。 v1.0.0 で削除: #141
deny contains msg if {
	some i in lib.instances
	break_glass_arn(i)
	some ci in ci_arns(i)
	not ci_account_of(ci)
	msg := sprintf("[PLAN-SBW-00] CI の role の ARN %v からアカウントを読めず、break-glass の role のアカウントと突き合わせられません", [ci])
}

# role は宣言の role_root のファイルからだけ引く。正規の instance は入力のどのファイルの resource も読むので、root で限らないと
# 別の root の同じ address の role を拾う。 v1.0.0 で削除: #141
break_glass_afters := [c.rc.change.after |
	break_glass_input_root == break_glass.role_root
	some c in lib.changes
	lib.root_name(c.path) == break_glass.role_root
	c.rc.address == break_glass.role
]

# v1.0.0 で削除: #141
deny contains msg if {
	break_glass_input_root == break_glass.role_root
	count(break_glass_afters) == 0
	msg := sprintf("[PLAN-SBW-00] break-glass の role %q（data.policy_plan.state_backend.break_glass.role）が %s の入力にありません。address が変わったなら宣言を直してください", [break_glass.role, break_glass.role_root])
}

# メンバーのアカウントの role は StackSet が同じ name・path で配る。宣言と role が違えば、メンバーの例外が配られない role を指す。
# v1.0.0 で削除: #141
deny contains msg if {
	some a in break_glass_afters
	[object.get(a, "name", null), role_path(a)] != [break_glass.name, break_glass.path]
	msg := sprintf("[PLAN-SBW-00] break-glass の role %q の name %v と path %v が、宣言（data.policy_plan.state_backend.break_glass）の name %q と path %q と同じではありません", [break_glass.role, object.get(a, "name", null), role_path(a), break_glass.name, break_glass.path])
}

# v1.0.0 で削除: #141
deny contains msg if {
	some i in lib.instances
	arn := break_glass_arn(i)
	some a in break_glass_afters
	is_string(object.get(a, "arn", null))
	a.arn != arn
	msg := sprintf("[PLAN-SBW-00] break-glass の role %q の ARN %s が、宣言の name・path と state のアカウントから組んだ ARN %s と同じではありません", [break_glass.role, a.arn, arn])
}

# 宣言の role は organization-baseline の break-glass の role と同じ address である。片方だけ変わると、別の role を例外に
# 受けるか、例外を受けずに 00 で落ちるかが、宣言の読み手から見えなくなる。 v1.0.0 で削除: #141
deny contains msg if {
	well_formed_break_glass
	ob_role := object.get(data.policy_plan, ["organization_baseline", "break_glass", "role"], null)
	ob_role != break_glass.role
	msg := sprintf("[PLAN-SBW-00] data.policy_plan.state_backend.break_glass.role %q が、data.policy_plan.organization_baseline.break_glass.role %v と同じではありません", [break_glass.role, ob_role])
}

# CI の role と同じ ARN なら、writers の key と鍵の利用者が重なって区別できない。 v1.0.0 で削除: #141
ci_arns(i) := {e.arn | some e in ci_writer_entries(i)} | ci_key_users(i)

deny contains msg if {
	some i in lib.instances
	arn := break_glass_arn(i)
	arn in ci_arns(i)
	msg := sprintf("[PLAN-SBW-00] break-glass の role の ARN %s が CI の role の ARN と同じです", [arn])
}

break_glass_writer(i) := break_glass_arn(i) if {
	not break_glass_arn(i) in ci_arns(i)
}

break_glass_keys(i) := {k |
	some root in object.get(cfg, "roots", [])
	root.writer in break_glass.roots
	some k in root_keys(i, root)
}

break_glass_root(i, root, arn) if {
	arn == break_glass_writer(i)
	root.writer in break_glass.roots
}

# IAM の側に突き合わせる S3 の object が無いので、宣言から組んだ object（break_glass_keys）と比べる。 v1.0.0 で削除: #141
deny contains msg if {
	some i in lib.instances
	arn := break_glass_writer(i)
	some g in key_arn_grants(i, arn)
	some action in ["kms:decrypt", "kms:generatedatakey"]
	allows_action(g.statement, action)
	count(lib.limiting_values(g.statement, "kms:encryptioncontext:aws:s3:arn")) == 0
	msg := sprintf("[PLAN-SBW-10] %s: %s が break-glass の role %s に、暗号操作を object（kms:EncryptionContext:aws:s3:arn）で限らずに許しています", [g.document.path, g.document.address, arn])
}

deny contains msg if {
	some i in lib.instances
	arn := break_glass_writer(i)
	some g in key_arn_grants(i, arn)
	s3_arn_entries(g.statement) > 1
	msg := sprintf("[PLAN-SBW-10] %s: %s の break-glass の role %s への文が kms:EncryptionContext:aws:s3:arn を2つ以上の演算子（かキー）に置いています", [g.document.path, g.document.address, arn])
}

deny contains msg if {
	some i in lib.instances
	arn := break_glass_writer(i)
	count(key_policies(i)) > 0
	some action in ["kms:decrypt", "kms:generatedatakey"]
	objects := key_arn_objects(i, arn, action)
	objects != break_glass_keys(i)
	msg := sprintf("[PLAN-SBW-10] break-glass の role %s に Key Policy が %s を許す object %v が、宣言（data.policy_plan.state_backend.break_glass.roots）の state と lock file %v と一致しません", [arn, action, sort(objects), sort(break_glass_keys(i))])
}

# break-glass の role への文は、modules/kms の S3 経由の読み書きの文の形に限る。Action は2つだけで、経由は state の鍵の
# region の S3 だけにする。object の一致（上の規則）だけでは、同じ文が ReEncrypt や CreateGrant を許すことを見ない。
# v1.0.0 で削除: #141
break_glass_crypto_actions := {"kms:decrypt", "kms:generatedatakey"}

deny contains msg if {
	some i in lib.instances
	arn := break_glass_writer(i)
	some g in key_arn_grants(i, arn)
	not break_glass_actions_exact(g.statement)
	msg := sprintf("[PLAN-SBW-10] %s: %s の break-glass の role %s への文の Action %v が、kms:Decrypt と kms:GenerateDataKey の2つではありません（NotAction は受けません）", [g.document.path, g.document.address, arn, object.get(g.statement, "Action", null)])
}

break_glass_actions_exact(s) if {
	not s.NotAction
	{a | some a in lib.lower_all(object.get(s, "Action", []))} == break_glass_crypto_actions
}

deny contains msg if {
	some i in lib.instances
	arn := break_glass_writer(i)
	state_key_known(i)
	via := sprintf("s3.%s.amazonaws.com", [split(state_key_arn(i), ":")[3]])
	some g in key_arn_grants(i, arn)
	not break_glass_via_exact(g.statement, via)
	msg := sprintf("[PLAN-SBW-10] %s: %s の break-glass の role %s への文が、kms:ViaService を StringEquals の %s だけに限っていません", [g.document.path, g.document.address, arn, via])
}

break_glass_via_exact(s, via) if {
	ops := {op | some op, kv in conditions(s); kv["kms:viaservice"]}
	ops == {"stringequals"}
	{v | some v in lib.as_array(conditions(s).stringequals["kms:viaservice"])} == {via}
}

# break-glass の例外は、正規の instance の state Bucket の Bucket Policy と state の鍵の Key Policy と、report の鍵の Key Policy の
# 管理の文（下の ec2_report_break_glass_principal）にだけ置く。出力の Bucket と
# reference の root のメンバーの instance の policy に、その ARN か、どのアカウントでも同じ name・path の role に当たる値が
# 現れれば落とす。出力の Bucket の Bucket Policy の Deny の例外は、ほかの規則が文の数（PLAN-RPE-03）と Effect（PLAN-AIO-06）
# しか見ない。 v1.0.0 で削除: #141
deny contains msg if {
	some i in lib.instances
	arn := break_glass_writer(i)
	some r in lib.readable
	r.document.type in {"aws_s3_bucket_policy", "aws_kms_key_policy"}
	lib.root_name(r.document.path) == break_glass_input_root
	not r.document.address in {declared(i, "bucket_policy"), declared(i, "key_policy")}
	walk(r.body, [loc, v])
	names_break_glass(v, arn)
	not ec2_report_break_glass_principal(r, loc, v, arn)
	msg := sprintf("[PLAN-SBW-12] %s: %s が break-glass の role の ARN %s に当たる値 %s を持っています。break-glass の例外は state Bucket の Bucket Policy と state の鍵の Key Policy と、report の鍵の Key Policy の宣言の Sid の管理の文の Principal にだけ置きます", [r.document.path, r.document.address, arn, v])
}

# report の鍵は委任を持たず、break-glass の role を管理者に名指す（organization-baseline/ADR-0102 決定6）。例外は宣言した Key Policy
# の、宣言の Sid の1つの文の Principal に限る。その文は、宣言の管理の Action のすべてを Resource "*" で条件なしに許す Allow で、
# 名指す principal はその instance の break-glass の role の ARN の1つだけとする。ほかの文や値に break-glass が現れれば、今までどおり落とす。 v1.0.0 で削除: #141
ec2_report_decl := object.get(object.get(data.policy_plan, "organization_baseline", {}), "ec2_report", {})

ec2_report_break_glass_principal(r, loc, v, arn) if {
	lib.iam_match(v, arn)
	r.document.address == ec2_report_decl.key_policy
	is_array(r.body.Statement)
	count(loc) in {4, 5}
	loc[0] == "Statement"
	array.slice(loc, 2, 4) == ["Principal", "AWS"]
	s := r.body.Statement[loc[1]]
	is_string(ec2_report_decl.key_break_glass_statement_sid)
	s.Sid == ec2_report_decl.key_break_glass_statement_sid
	ec2_report_break_glass_statement(s)
	count([x | some x in r.body.Statement; x.Sid == s.Sid]) == 1
}

ec2_report_break_glass_statement(s) if {
	s.Effect == "Allow"
	object.keys(s) == {"Sid", "Effect", "Principal", "Action", "Resource"}
	object.keys(s.Principal) == {"AWS"}
	count(lib.as_array(s.Principal.AWS)) == 1
	s.Resource == "*"
	is_array(ec2_report_decl.key_administration_actions)
	count(ec2_report_decl.key_administration_actions) > 0
	{a | some a in lib.lower_all(s.Action)} == {lower(a) | some a in ec2_report_decl.key_administration_actions}
}

names_break_glass(v, arn) if {
	is_string(v)
	startswith(v, "arn:")
	lib.iam_match(v, arn)
}

names_break_glass(v, _) if {
	is_string(v)
	startswith(v, "arn:")
	contains(v, ":iam::")
	endswith(v, sprintf(":role%s%s", [break_glass.path, break_glass.name]))
}

# 宣言 break_glass は例外と一緒に消すので、宣言が在る間は、例外を持つ root の正規の instance に例外が在ることを求める。identity
# root が state-backend へ break_glass_role_arn を渡す配線が消えると、01・04・06 の集合の不一致だけでは原因が読めない。
# v1.0.0 で削除: #141
deny contains msg if {
	some i in lib.instances
	arn := break_glass_writer(i)
	count(bucket_policies(i)) > 0
	not arn in {v | some a in denies(i); others(i, a); some v in principal_arn_values(a.statement, "arnnotequals")}
	msg := sprintf("[PLAN-SBW-00] 宣言 data.policy_plan.state_backend.break_glass が在るのに、state Bucket の Bucket Policy の書き手の例外に break-glass の role %s がありません。%s の root が state-backend に break_glass_role_arn を渡しているかを確かめてください", [arn, break_glass_input_root])
}

deny contains msg if {
	some i in lib.instances
	arn := break_glass_writer(i)
	count(key_policies(i)) > 0
	not arn in key_users(i)
	msg := sprintf("[PLAN-SBW-00] 宣言 data.policy_plan.state_backend.break_glass が在るのに、state の鍵の Key Policy の暗号操作の利用者に break-glass の role %s がありません。%s の root が state-backend に break_glass_role_arn を渡しているかを確かめてください", [arn, break_glass_input_root])
}
