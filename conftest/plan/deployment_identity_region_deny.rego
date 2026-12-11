# deployment-identity の CI の role で、ARN の region を `*` にした Allow が、同じ role の inline policy か、同じ role に付く
# customer managed policy の aws:RequestedRegion の Deny で宣言のリージョンに限られていること（repository-wide/ADR-0209 決定4、ADR-0301 決定11 の但し書き）。
# 費用の掛かる検知と記録の service の Action は使うリージョンに、ほかは既定で有効な集合に限る（ADR-0209 決定1・8）。
# region を名指す Allow の ARN は、使うリージョンのものに限ること（ADR-0208 決定4、ADR-0209 決定4）。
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
