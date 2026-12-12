# deployment-identity の CI の role で、ARN の region を `*` にした Allow が、同じ role の inline policy か、同じ role に付く
# customer managed policy の aws:RequestedRegion の Deny で宣言のリージョンに限られていること（repository-wide/ADR-0209 決定4、ADR-0301 決定11 の但し書き）。
# 費用の掛かる検知と記録の service の Action は使うリージョンに、ほかは既定で有効な集合に限る（ADR-0209 決定1・8）。
# region を名指す Allow の ARN は、使うリージョンのものに限ること（ADR-0208 決定4、ADR-0209 決定4）。security の組織の
# analyzer の作成と読み取りの Allow は、使うリージョンのその名前の ARN のちょうどの集合であること（security-tooling/ADR-0303 決定3）。
package plan.deployment_identity_region_deny

import data.plan.lib

di := object.get(data.policy_plan, "deployment_identity", {})

wl := object.get(di, "workload", {})

default region_list := null

region_list := object.get(dr, "aws", null) if {
	dr := object.get(data.policy_plan, "default_regions", null)
	is_object(dr)
}

well_formed_regions if {
	is_array(region_list)
	count(region_list) > 0
	every r in region_list {
		is_string(r)
		regex.match(`^[a-z]{2}(-[a-z]+)+-[0-9]+$`, r)
	}
}

declared_regions := {r | some r in region_list} if well_formed_regions

# 使うリージョンの写しは SCP と同じもの（repository-wide/ADR-0209 決定6）を読み、新しく増やさない。
default used_region_list := null

used_region_list := object.get(ur, "used_regions", null) if {
	ob := object.get(data.policy_plan, "organization_baseline", null)
	is_object(ob)
	ur := object.get(ob, "unused_regions", null)
	is_object(ur)
}

well_formed_used_regions if {
	well_formed_regions
	is_array(used_region_list)
	count(used_region_list) > 0
	count({r | some r in used_region_list}) == count(used_region_list)
	every r in used_region_list {
		is_string(r)
		r in declared_regions
	}
}

declared_used_regions := {r | some r in used_region_list} if well_formed_used_regions

default used_service_list := null

used_service_list := object.get(di, "used_region_services", null)

well_formed_used_services if {
	is_array(used_service_list)
	count(used_service_list) > 0
	count({s | some s in used_service_list}) == count(used_service_list)
	every s in used_service_list {
		is_string(s)
		regex.match(`^[a-z0-9-]+$`, s)
	}
}

used_services := {s | some s in used_service_list} if well_formed_used_services

used_action(a) if split(a, ":")[0] in used_services

# Action が限られるべきリージョン。
expected_regions(a) := declared_used_regions if used_action(a)

expected_regions(a) := declared_regions if not used_action(a)

# role ごとの inline policy の address と、付けてよい customer managed policy の address。評価している instance の env でない
# env に限った policy（lib.env_excluded）は除く。
roles := {
	"plan": {
		"inline": object.get(object.get(di, "plan_role", {}), "policy", ""),
		"managed": [p | some p in lib.as_array(object.get(object.get(di, "plan_role", {}), "managed_policies", [])); not p in lib.env_excluded],
	},
	"apply": {
		"inline": object.get(object.get(di, "apply_role", {}), "policy", ""),
		"managed": [p | some k in ["policy", "read_policy", "read_policy_2", "policy_2", "policy_3", "security_tooling", "security_tooling_read", "audit_evidence", "image_registry", "image_registry_read"]; p := object.get(wl, k, ""); p != ""; not p in lib.env_excluded],
	},
	"apply_identity": {
		"inline": object.get(object.get(di, "apply_identity_role", {}), "policy", ""),
		"managed": [p | some p in lib.as_array(object.get(object.get(di, "apply_identity_role", {}), "managed_policies", [])); not p in lib.env_excluded],
	},
}

# region の部分に * か ? を含む ARN（partition と service の形を問わない）。
region_wildcard(arn) if {
	is_string(arn)
	regex.match(`^arn:[^:]*:[^:]*:[^:]*[*?][^:]*:`, arn)
}

wildcard_allows contains {"role": role, "path": r.document.path, "address": r.document.address, "action": a} if {
	some role, cfg in roles
	some r in lib.readable
	r.document.attr == "policy"
	r.document.address in array.concat([cfg.inline], cfg.managed)
	some s in lib.statements(r.body)
	s.Effect == "Allow"
	some res in lib.as_array(object.get(s, "Resource", []))
	region_wildcard(res)
	some a in lib.lower_all(object.get(s, "Action", []))
	checked_action(role, a)
}

# apply-identity は、使うリージョンに置く resource（委任管理者の指定）の Action だけを見る。ほかの region が `*` の Allow
# （StackSet の type の ARN）は、cloudformation:TargetRegion の条件で provider の region に限る（deployment-identity/ADR-0201
# 決定4）もので、repository-wide/ADR-0209 の集合に置く resource ではない。
checked_action(role, _) if role != "apply_identity"

checked_action("apply_identity", a) if used_action(a)

# region の部分が空でなく、* も ? も含まない ARN の、その region。
named_region(arn) := region if {
	is_string(arn)
	parts := split(arn, ":")
	count(parts) > 3
	parts[0] == "arn"
	region := parts[3]
	region != ""
	not regex.match(`[*?]`, region)
}

named_region_allows contains {"role": role, "path": r.document.path, "address": r.document.address, "resource": res, "region": region} if {
	some role, cfg in roles
	some r in lib.readable
	r.document.attr == "policy"
	r.document.address in array.concat([cfg.inline], cfg.managed)
	some s in lib.statements(r.body)
	s.Effect == "Allow"
	some res in lib.as_array(object.get(s, "Resource", []))
	region := named_region(res)
}

# リージョンを限る Deny: Resource が "*" だけで、条件が StringNotEquals の aws:RequestedRegion だけのもの。plan と apply の role
# は inline policy からだけ（deployment-identity/ADR-0201 決定13）、apply-identity は inline policy と、その role に付く customer
# managed policy から拾う（repository-wide/ADR-0209 決定4、委任管理者の Deny は ADR-0201 決定7 の -governance-2 に在る）。
region_denies contains {"role": role, "path": r.document.path, "actions": lib.lower_all(s.Action), "regions": {v | some v in lib.as_array(s.Condition.StringNotEquals["aws:RequestedRegion"])}} if {
	some role, cfg in roles
	some r in lib.readable
	r.document.attr == "policy"
	r.document.address in region_deny_sources(role, cfg)
	some s in lib.statements(r.body)
	s.Effect == "Deny"
	"Action" in object.keys(s)
	lib.as_array(object.get(s, "Resource", [])) == ["*"]
	object.keys(object.get(s, "Condition", {})) == {"StringNotEquals"}
	object.keys(s.Condition.StringNotEquals) == {"aws:RequestedRegion"}
}

region_deny_sources("apply_identity", cfg) := array.concat([cfg.inline], cfg.managed)

region_deny_sources(role, cfg) := [cfg.inline] if role != "apply_identity"

covered(role, action) if {
	some d in region_denies
	d.role == role
	d.regions == expected_regions(action)
	action in d.actions
}

# 使うリージョンの service の Action と、ほかの Action を1つの Deny に混ぜない（どちらの集合とも照らせない）。
mixed(d) if {
	some a in d.actions
	used_action(a)
	some b in d.actions
	not used_action(b)
}

wanted_regions(d) := declared_used_regions if {
	some a in d.actions
	used_action(a)
}

wanted_regions(d) := declared_regions if {
	not mixed(d)
	every a in d.actions {
		not used_action(a)
	}
}

deny contains msg if {
	not well_formed_regions
	msg := sprintf("[PLAN-REGION-00] data.policy_plan.default_regions.aws が、region の形の文字列の空でない配列ではありません: %v", [region_list])
}

deny contains msg if {
	some x in wildcard_allows
	not covered(x.role, x.action)
	msg := sprintf("[PLAN-REGION-01] %s: %s の Allow が、ARN の region を * にして %s を許していますが、%s の role の Deny の置き場（plan と apply は inline policy、apply-identity は inline policy とその role に付く customer managed policy）に、それを aws:RequestedRegion が宣言のリージョンの外のとき拒む Deny がありません（使うリージョンに限る service の Action は使うリージョンの外。repository-wide/ADR-0209 決定4）", [x.path, x.address, x.action, x.role])
}

deny contains msg if {
	well_formed_used_regions
	well_formed_used_services
	some d in region_denies
	not mixed(d)
	want := wanted_regions(d)
	d.regions != want
	msg := sprintf("[PLAN-REGION-02] %s: %s の role の aws:RequestedRegion の Deny %v のリージョンが、宣言のリージョンと違います（足りない %v、余る %v）", [d.path, d.role, sort(d.actions), sort(want - d.regions), sort(d.regions - want)])
}

deny contains msg if {
	well_formed_used_services
	some d in region_denies
	mixed(d)
	msg := sprintf("[PLAN-REGION-04] %s: %s の role の aws:RequestedRegion の Deny %v が、使うリージョンに限る service（%v）の Action とほかの Action を混ぜています。集合ごとに Deny を分けてください（repository-wide/ADR-0209 決定4）", [d.path, d.role, sort(d.actions), sort(used_services)])
}

# Action を拒む Deny を置かずに Resource で使うリージョンに限る Allow（IAM Access Analyzer の analyzer の作成）は、region を
# 名指す ARN でだけ限られる。名指す region が使うリージョンの外なら、その外へ届く。
deny contains msg if {
	well_formed_used_regions
	some x in named_region_allows
	not x.region in declared_used_regions
	msg := sprintf("[PLAN-REGION-08] %s: %s の role の %s の Allow の Resource %s が、使うリージョン %v の外のリージョン %s を名指しています（CI の role の Allow が名指すリージョンは使うリージョンに限る。repository-wide/ADR-0208 決定4、ADR-0209 決定4）", [x.path, x.role, x.address, x.resource, sort(declared_used_regions), x.region])
}

# security の組織の analyzer（security-tooling/ADR-0303 決定3）の作成と読み取りは、Action を拒む Deny を持たず、Resource の
# ARN だけで使うリージョンに限られる（ADR-0209 決定4）。region が `?` を含む ARN と Resource "*" は 08 が見ないので、
# 作成の文と読み取りの文がそれぞれ1つ在り、Resource が使うリージョンのこの名前の ARN の集合にちょうど一致することと、
# この名前の analyzer に当たるほかの Allow が、使うリージョンの、この名前の ARN だけを名指すことを見る。
oa := object.get(di, "organization_analyzer", null)

well_formed_oa if {
	is_object(oa)
	object.keys(oa) == {"name_suffix", "policy_suffix", "statements"}
	is_string(oa.name_suffix)
	regex.match(`^-[a-z0-9-]+$`, oa.name_suffix)
	is_string(oa.policy_suffix)
	regex.match(`^-[a-z0-9-]+$`, oa.policy_suffix)
	is_object(oa.statements)
	object.keys(oa.statements) == {"security_tooling", "security_tooling_read"}
	every _, x in oa.statements {
		is_object(x)
		object.keys(x) == {"sid", "action"}
		is_string(x.sid)
		is_string(x.action)
	}
}

oa_actions := {"access-analyzer:createanalyzer", "access-analyzer:getanalyzer"}

# 評価している instance に在る、組織の analyzer の文を持つべき policy（env を限った policy のうち、ほかの env の分を除く）。
oa_policy_changes[key] := c if {
	well_formed_oa
	some key, _ in oa.statements
	address := object.get(wl, key, "")
	address != ""
	not address in lib.env_excluded
	some c in lib.changes
	c.rc.type == "aws_iam_policy"
	c.rc.address == address
	is_object(c.rc.change.after)
}

# project は管理の policy の名前（<project>-<env>-ci-apply-security-tooling）から、末尾の宣言の接尾辞を外して読む。
oa_name := concat("", [project, oa.name_suffix]) if {
	name := object.get(oa_policy_changes.security_tooling.rc.change.after, "name", null)
	is_string(name)
	endswith(name, oa.policy_suffix)
	project := trim_suffix(name, oa.policy_suffix)
	project != ""
}

# partition とアカウントは、その instance の workload の policy の ARN から読む（plan.deployment_identity_workload_policy と同じ）。
oa_workload_parts := m[0] if {
	some c in lib.changes
	c.rc.address == object.get(wl, "policy", "")
	arn := object.get(object.get(c.rc.change, "after", {}), "arn", null)
	is_string(arn)
	m := regex.find_all_string_submatch_n(`^arn:(aws[a-z-]*):iam::([0-9]{12}):policy/`, arn, 1)
	count(m) == 1
}

oa_partition := oa_workload_parts[1]

oa_account := oa_workload_parts[2]

oa_target if oa_policy_changes.security_tooling

oa_readable if {
	oa_name
	oa_account
}

# 使うリージョンの集合（宣言 default_regions）を持つ partition だけで、Terraform は2つの文を置く。
oa_supported if {
	region_sets := object.get(data.policy_plan, "default_regions", null)
	is_object(region_sets)
	oa_partition in object.keys(region_sets)
}

oa_arn_parts(arn) := {"partition": m[0][1], "region": m[0][2], "account": m[0][3], "name": m[0][4]} if {
	is_string(arn)
	m := regex.find_all_string_submatch_n(`^arn:(aws[a-z-]*):access-analyzer:([a-z]{2}(?:-[a-z]+)+-[0-9]+):([0-9]{12}):analyzer/(.+)$`, arn, 1)
	count(m) == 1
}

# 使うリージョンの、この instance の partition とアカウントの、この名前の ARN だけ。
oa_resources_ok(resources) if {
	count(resources) > 0
	every res in resources {
		p := oa_arn_parts(res)
		p.name == oa_name
		p.region in declared_used_regions
		p.partition == oa_partition
		p.account == oa_account
	}
}

# 文が、この名前の analyzer の作成か読み取りを許しうる（Action と Resource の wildcard と、policy 変数を含めて）。リージョンは、
# 既定で有効な集合のそれぞれと、Resource が名指すリージョンと、どれにも当たらない名前で試す（region が wildcard の Resource を拾う）。
oa_candidate_regions(pattern) := (declared_regions | {"zz-none-0"}) | {parts[3] |
	parts := split(pattern, ":")
	count(parts) > 3
	parts[3] != ""
}

oa_grants(s) if {
	s.Effect == "Allow"
	some a in lib.lower_all(object.get(s, "Action", []))
	some want in oa_actions
	lib.iam_match(lib.policy_variable_as_wildcard(a), want)
	some res in lib.as_array(object.get(s, "Resource", []))
	oa_resource_matches(res)
}

# 候補は service と analyzer の名前で拾う。partition とアカウントは、ここで限らず oa_resources_ok が見る（別のアカウントの同名
# analyzer を名指す Allow も拾う）。
oa_resource_matches(res) if {
	is_string(res)
	pattern := lib.policy_variable_as_wildcard(res)
	parts := split(pattern, ":")
	some region in oa_candidate_regions(pattern)
	some partition in oa_candidate_fields(parts, 1, oa_partition)
	some account in oa_candidate_accounts(parts)
	lib.iam_match(pattern, sprintf("arn:%s:access-analyzer:%s:%s:analyzer/%s", [partition, region, account, oa_name]))
}

# ARN の欄 i の候補: この instance の値と、Resource がその欄に書いた値。
oa_candidate_fields(parts, i, own) := {own} | {parts[i] |
	count(parts) > i
	parts[i] != ""
}

# アカウントの欄の候補: この instance のアカウントと、Resource の欄が当たりうる12桁の数字の1つ。12桁の数字に当たりえない欄
# （? 1文字など）は候補にしない。
oa_candidate_accounts(parts) := {oa_account} | {c |
	count(parts) > 4
	c := oa_account_example(parts[4])
	lib.iam_match(parts[4], c)
}

oa_account_example(f) := c if {
	not contains(f, "*")
	c := replace(f, "?", "0")
	regex.match(`^[0-9]{12}$`, c)
}

# * を含む欄は、最初の * を足りない桁の 0 に、残りの * を空にした値で試す。
oa_account_example(f) := c if {
	contains(f, "*")
	pieces := split(replace(f, "?", "0"), "*")
	n := 12 - count(concat("", pieces))
	n >= 0
	c := concat("", array.concat([pieces[0], substring("000000000000", 0, n)], array.slice(pieces, 1, count(pieces))))
	regex.match(`^[0-9]{12}$`, c)
}

# 同じ文が2つ在っても数え分けるよう、文の位置を持つ。
oa_target_statements contains {"path": c.path, "address": c.rc.address, "key": key, "index": i, "statement": st} if {
	some key, _ in oa.statements
	c := oa_policy_changes[key]
	some r in lib.readable
	r.document.attr == "policy"
	r.document.address == c.rc.address
	some i, st in lib.statements(r.body)
}

oa_role_statements contains {"role": role, "path": r.document.path, "address": r.document.address, "statement": st} if {
	some role, cfg in roles
	some r in lib.readable
	r.document.attr == "policy"
	r.document.address in array.concat([cfg.inline], cfg.managed)
	some st in lib.statements(r.body)
}

deny contains msg if {
	well_formed_oa
	oa_target
	not oa_readable
	c := oa_policy_changes.security_tooling
	msg := sprintf("[PLAN-REGION-09] %s: %s の名前（接尾辞 %s）か、%s の ARN から、組織の analyzer の project・partition・アカウントを読めません（security-tooling/ADR-0303 決定3）", [c.path, c.rc.address, oa.policy_suffix, object.get(wl, "policy", "")])
}

deny contains msg if {
	well_formed_used_regions
	well_formed_oa
	oa_readable
	oa_supported
	some key, x in oa.statements
	c := oa_policy_changes[key]
	found := [t.statement |
		some t in oa_target_statements
		t.key == key
		t.statement.Effect == "Allow"
		object.get(t.statement, "Sid", null) == x.sid
	]
	not oa_statement_ok(found, x.action)
	msg := sprintf("[PLAN-REGION-09] %s: %s に、Sid %s の Allow がちょうど1つ在り、Condition を持たず、Action が %s だけで、Resource が使うリージョン %v の analyzer %s の ARN のちょうどの集合である形になっていません（security-tooling/ADR-0303 決定3、repository-wide/ADR-0209 決定4）", [c.path, c.rc.address, x.sid, x.action, sort(declared_used_regions), oa_name])
}

# Condition は、使うリージョンのどれかを外しうるので持たない。
oa_statement_ok(found, action) if {
	count(found) == 1
	s := found[0]
	not "Condition" in object.keys(s)
	lib.lower_all(object.get(s, "Action", [])) == [lower(action)]
	resources := lib.as_array(object.get(s, "Resource", []))
	count(resources) == count(declared_used_regions)
	oa_resources_ok(resources)
	{oa_arn_parts(res).region | some res in resources} == declared_used_regions
}

deny contains msg if {
	well_formed_used_regions
	well_formed_oa
	oa_readable
	oa_supported
	some t in oa_role_statements
	oa_grants(t.statement)
	not oa_resources_ok(lib.as_array(object.get(t.statement, "Resource", [])))
	msg := sprintf("[PLAN-REGION-09] %s: %s の role の %s の Allow %v が、組織の analyzer %s の作成か読み取りを、使うリージョン %v の、この名前の ARN の外まで許しています（security-tooling/ADR-0303 決定3、repository-wide/ADR-0209 決定4）", [t.path, t.role, t.address, object.get(t.statement, "Sid", null), oa_name, sort(declared_used_regions)])
}

# 使うリージョンの集合を持たない partition では、Terraform は2つの文を置かない。宣言の Sid の文と、この名前の analyzer に
# 当たりうる Allow のどちらも無いことを求める。
oa_declared_sid_hit(t) if {
	some x in oa.statements
	object.get(t.statement, "Sid", null) == x.sid
	some p in oa_policy_changes
	p.rc.address == t.address
}

deny contains msg if {
	well_formed_oa
	oa_readable
	not oa_supported
	some t in oa_role_statements
	oa_declared_sid_hit(t)
	msg := sprintf("[PLAN-REGION-09] %s: %s の role の %s で、使うリージョンの集合を持たない partition %s に、組織の analyzer %s の宣言した Sid の文 %v が残っています（Terraform はこの partition で文を置かない。security-tooling/ADR-0303 決定2・3）", [t.path, t.role, t.address, oa_partition, oa_name, object.get(t.statement, "Sid", null)])
}

deny contains msg if {
	well_formed_oa
	oa_readable
	not oa_supported
	some t in oa_role_statements
	not oa_declared_sid_hit(t)
	t.statement.Effect == "Allow"
	oa_grants(t.statement)
	msg := sprintf("[PLAN-REGION-09] %s: %s の role の %s の Allow %v が、使うリージョンの集合を持たない partition %s で、組織の analyzer %s の作成か読み取りを許しています（Terraform はこの partition で文を置かない。security-tooling/ADR-0303 決定2・3）", [t.path, t.role, t.address, object.get(t.statement, "Sid", null), oa_partition, oa_name])
}

deny contains msg if {
	not well_formed_oa
	msg := sprintf("[PLAN-REGION-10] data.policy_plan.deployment_identity.organization_analyzer が、name_suffix・policy_suffix（- で始まる英小文字・数字・ハイフン）と、statements（security_tooling と security_tooling_read を key にした、sid と action の object）だけを持つ形ではありません: %v", [oa])
}

# service の部分に wildcard を持つ Action（"*" など）は、どちらの集合に属すかを決められない。
deny contains msg if {
	some d in region_denies
	some a in d.actions
	regex.match(`[*?]`, split(a, ":")[0])
	msg := sprintf("[PLAN-REGION-07] %s: %s の role の aws:RequestedRegion の Deny の Action %s が、service の部分に wildcard を持ちます。使うリージョンに限る service とほかの service のどちらの集合で限るかを決められないので、service を名指してください（repository-wide/ADR-0209 決定4）", [d.path, d.role, a])
}

deny contains msg if {
	well_formed_regions
	not well_formed_used_regions
	msg := sprintf("[PLAN-REGION-05] data.policy_plan.organization_baseline.unused_regions.used_regions が、default_regions.aws の内の、重複の無い、空でない文字列の配列ではありません: %v", [used_region_list])
}

deny contains msg if {
	not well_formed_used_services
	msg := sprintf("[PLAN-REGION-06] data.policy_plan.deployment_identity.used_region_services が、重複の無い、空でない service の接頭辞（英小文字・数字・ハイフン）の配列ではありません: %v", [used_service_list])
}

# 対象の policy が入力に無いと、01・02 は何も見ずに通る。
deny contains msg if {
	some role, cfg in roles
	some address in array.concat([cfg.inline], cfg.managed)
	count({r | some r in lib.readable; r.document.attr == "policy"; r.document.address == address}) == 0
	msg := sprintf("[PLAN-REGION-03] %s の role の policy %q が入力に無いか、読めません。address が変わったなら data.policy_plan.deployment_identity を直してください", [role, address])
}
