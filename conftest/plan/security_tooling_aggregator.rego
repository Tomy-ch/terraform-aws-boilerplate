# security-tooling の Config の組織の aggregator と、Config が引き受ける role の不変条件（security-tooling/ADR-0302 決定1-4）。
# CI の実 plan の規則の数は名前空間の rego ファイルで数えるので、package を分ける。
package plan.security_tooling_aggregator

import data.plan.lib

decl := object.get(object.get(data.policy_plan, "security_tooling", {}), "aggregator", null)

declared_keys := {"aggregator", "role", "role_policy", "policies_exclusive", "attachments_exclusive"}

well_formed if {
	is_object(decl)
	object.keys(decl) == declared_keys
	every _, a in decl {
		is_string(a)
		a != ""
	}
	count({a | some _, a in decl}) == count(declared_keys)
}

deny contains msg if {
	not well_formed
	msg := sprintf("[PLAN-SECTOOL-15] 宣言 security_tooling.aggregator が、互いに異なる空でない文字列の %v だけを持つ object ではありません", [sort(declared_keys)])
}

address(key) := decl[key] if well_formed

change(key) := c.rc.change if {
	some c in lib.changes
	c.rc.address == address(key)
	is_object(c.rc.change.after)
}

after(key) := change(key).after

deny contains msg if {
	some key in declared_keys
	address(key)
	not after(key)
	msg := sprintf("[PLAN-SECTOOL-15] 宣言した %s が入力にありません", [address(key)])
}

# 宣言の外の aggregator は、この usecase の検査を受けない。
deny contains msg if {
	well_formed
	some c in lib.changes
	c.rc.type == "aws_config_configuration_aggregator"
	c.rc.address != address("aggregator")
	msg := sprintf("[PLAN-SECTOOL-15] %s: %s は、宣言した aggregator %s ではありません", [c.path, c.rc.address, address("aggregator")])
}

known_string(key, attr) := v if {
	v := object.get(after(key), attr, null)
	is_string(v)
	v != ""
}

# 「持たない」の読み。書かない引数は、mock の plan では null、在る資源を読み戻した plan では、型によって空の list・空の map・
# 空文字列になる（Provider 6.73.0 の Read: aggregator の flatten は、source が無ければ nil を、regions は API の値をそのまま
# 置く。排他の一覧は、0件を空の set にする）。どの形も「無い」と読む。
empty(x) if x == null

empty("")

empty(x) if {
	is_array(x)
	count(x) == 0
}

empty(x) if {
	is_object(x)
	count(x) == 0
}

# --- aggregator ---

source := s if {
	ss := object.get(after("aggregator"), "organization_aggregation_source", null)
	is_array(ss)
	count(ss) == 1
	s := ss[0]
	is_object(s)
}

deny contains msg if {
	after("aggregator")
	not source
	msg := sprintf("[PLAN-SECTOOL-15] %s が organization_aggregation_source をちょうど1つ持ちません", [address("aggregator")])
}

deny contains msg if {
	a := after("aggregator")
	not empty(object.get(a, "account_aggregation_source", null))
	msg := sprintf("[PLAN-SECTOOL-15] %s が account_aggregation_source を書いています", [address("aggregator")])
}

deny contains msg if {
	source
	not object.get(source, "all_regions", null) == true
	msg := sprintf("[PLAN-SECTOOL-15] %s の organization_aggregation_source の all_regions が true ではありません", [address("aggregator")])
}

deny contains msg if {
	source
	not empty(object.get(source, "regions", null))
	msg := sprintf("[PLAN-SECTOOL-15] %s の organization_aggregation_source が regions を書いています", [address("aggregator")])
}

deny contains msg if {
	a := after("aggregator")
	not empty(object.get(a, "tags", null))
	msg := sprintf("[PLAN-SECTOOL-15] %s が tags を書いています", [address("aggregator")])
}

deny contains msg if {
	after("aggregator")
	not known_string("aggregator", "name")
	msg := sprintf("[PLAN-SECTOOL-15] %s の name が plan で決まりません", [address("aggregator")])
}

deny contains msg if {
	after("aggregator")
	some attr in ["account_aggregation_source", "organization_aggregation_source", "tags"]
	lib.unknown_value(object.get(object.get(change("aggregator"), "after_unknown", {}), attr, false))
	not partially_known(attr)
	msg := sprintf("[PLAN-SECTOOL-15] %s の %s が plan で決まりません", [address("aggregator"), attr])
}

# 作成の plan では、source の中の role_arn だけが決まらない。
partially_known("organization_aggregation_source") if {
	u := object.get(change("aggregator").after_unknown, "organization_aggregation_source", null)
	is_array(u)
	count(u) == 1
	is_object(u[0])
	every k, v in u[0] {
		unknown_field_ok(k, v)
	}
}

unknown_field_ok("role_arn", _)

unknown_field_ok(k, v) if {
	k != "role_arn"
	not lib.unknown_value(v)
}

source_role_unknown if {
	u := object.get(change("aggregator").after_unknown, "organization_aggregation_source", null)
	is_array(u)
	object.get(u[0], "role_arn", false) == true
}

role_name := known_string("role", "name")

# 作成の plan では role の ARN が決まらない。aggregator の role_arn が決まらないことを通すのは、宣言した role の ARN も
# 決まらない plan に限る。role の ARN が決まっているのに role_arn が決まらない plan は、別の role を指しうる。
deny contains msg if {
	source
	source_role_unknown
	not role_arn_unknown
	msg := sprintf("[PLAN-SECTOOL-15] %s の organization_aggregation_source の role_arn が plan で決まりません（宣言した role %s の ARN が、作成で決まらない plan ではありません）", [address("aggregator"), address("role")])
}

# role の ARN が、この plan で決まらないと印されている（role を作る plan）。印が無いことと、ARN が無いことは区別する。
role_arn_unknown if {
	not known_string("role", "arn")
	object.get(object.get(change("role"), "after_unknown", {}), "arn", false) == true
	change("role").actions == ["create"]
	change("aggregator").actions == ["create"]
}

deny contains msg if {
	source
	not source_role_unknown
	not source_role_ok(object.get(source, "role_arn", null))
	msg := sprintf("[PLAN-SECTOOL-15] %s の organization_aggregation_source の role_arn %v が、宣言した role %s の ARN ではありません", [address("aggregator"), object.get(source, "role_arn", null), address("role")])
}

# role の ARN が決まらないときは、名前と、boundary の ARN のアカウントで照らす。
source_role_ok(v) if {
	is_string(v)
	suffix := concat("", [":role/", role_name])
	endswith(v, suffix)
	trim_suffix(v, suffix) == sprintf("arn:%s:iam::%s", [boundary_partition, boundary_account])
	matches_role_arn(v)
}

matches_role_arn(v) if v == known_string("role", "arn")

matches_role_arn(_) if role_arn_unknown

# --- role ---

deny contains msg if {
	after("role")
	not role_name
	msg := sprintf("[PLAN-SECTOOL-15] %s の name が plan で決まりません", [address("role")])
}

# 期待の partition とアカウントは、role の外の値（boundary の ARN）から取る。
boundary_parts := parts[0] if {
	parts := regex.find_all_string_submatch_n(`^arn:(aws(?:-[a-z]+)*):iam::([0-9]{12}):policy/(?:[A-Za-z0-9+=,.@_-]+/)*[A-Za-z0-9+=,.@_-]+$`, known_string("role", "permissions_boundary"), 1)
	count(parts) == 1
}

boundary_partition := boundary_parts[1]

boundary_account := boundary_parts[2]

deny contains msg if {
	after("role")
	not boundary_account
	msg := sprintf("[PLAN-SECTOOL-15] %s の permissions_boundary が、plan で決まった customer managed policy の ARN ではありません", [address("role")])
}

trust := json.unmarshal(after("role").assume_role_policy) if {
	is_string(object.get(after("role"), "assume_role_policy", null))
	json.is_valid(after("role").assume_role_policy)
}

deny contains msg if {
	after("role")
	not trust
	msg := sprintf("[PLAN-SECTOOL-15] %s の assume_role_policy が plan で決まらないか、JSON として読めません", [address("role")])
}

# 読み戻した文書は、値が1つの欄を、文字列でも1つの要素の配列でも持ちうる。どちらも同じに読む。
trust_ok if {
	ss := lib.statements(trust)
	count(ss) == 1
	s := ss[0]
	object.keys(s) - {"Sid"} == {"Effect", "Principal", "Action", "Condition"}
	s.Effect == "Allow"
	object.keys(s.Principal) == {"Service"}
	lib.as_array(s.Principal.Service) == ["config.amazonaws.com"]
	single_action(s) == "sts:assumerole"
	object.keys(s.Condition) == {"StringEquals"}
	object.keys(s.Condition.StringEquals) == {"aws:SourceAccount"}
	lib.as_array(s.Condition.StringEquals["aws:SourceAccount"]) == [boundary_account]
}

deny contains msg if {
	trust
	boundary_account
	not trust_ok
	msg := sprintf("[PLAN-SECTOOL-15] %s の信頼が、config.amazonaws.com だけを、条件 StringEquals の aws:SourceAccount をこのアカウント %s に限って許す文1つではありません", [address("role"), boundary_account])
}

# --- inline policy ---

role_policy := json.unmarshal(after("role_policy").policy) if {
	is_string(object.get(after("role_policy"), "policy", null))
	json.is_valid(after("role_policy").policy)
}

deny contains msg if {
	after("role_policy")
	not role_policy
	msg := sprintf("[PLAN-SECTOOL-15] %s の policy が plan で決まらないか、JSON として読めません", [address("role_policy")])
}

deny contains msg if {
	after("role_policy")
	not after("role_policy").role == role_name
	msg := sprintf("[PLAN-SECTOOL-15] %s が role %s に付いていないか、role の名前が plan で決まりません", [address("role_policy"), address("role")])
}

deny contains msg if {
	role_policy
	count(lib.statements(role_policy)) == 0
	msg := sprintf("[PLAN-SECTOOL-15] %s が文を持ちません", [address("role_policy")])
}

read_actions := {"organizations:describeorganization", "organizations:listawsserviceaccessfororganization", "organizations:listaccounts", "organizations:listdelegatedadministrators"}

# Resource "*" の Allow は、Action ごとの文にする（repository-wide/ADR-0301 決定9）。
read_statement(s) if {
	s.Effect == "Allow"
	count({"NotAction", "NotResource", "Condition"} & {k | some k, _ in s}) == 0
	single_action(s) in read_actions
	lib.as_array(object.get(s, "Resource", [])) == ["*"]
}

# 文の Action が、文字列1つか、文字列1つの配列のときの、小文字の Action。文字列でない要素を捨てて数えない。
single_action(s) := lower(a) if {
	xs := lib.as_array(object.get(s, "Action", []))
	count(xs) == 1
	a := xs[0]
	is_string(a)
}

deny contains msg if {
	some s in lib.statements(role_policy)
	not read_statement(s)
	msg := sprintf("[PLAN-SECTOOL-15] %s の文 %v が、組織の4つの読み取り %v のうちの1つの Action だけの Allow ではありません（NotAction・NotResource・Condition を持たない）", [address("role_policy"), object.get(s, "Sid", "(Sid なし)"), sort(read_actions)])
}

granted_actions := {a |
	some s in lib.statements(role_policy)
	read_statement(s)
	a := single_action(s)
}

deny contains msg if {
	role_policy
	missing := read_actions - granted_actions
	count(missing) > 0
	msg := sprintf("[PLAN-SECTOOL-15] %s が、組織の4つの読み取りのうち %v を持ちません", [address("role_policy"), sort(missing)])
}

deny contains msg if {
	role_policy
	count(lib.statements(role_policy)) != count(read_actions)
	msg := sprintf("[PLAN-SECTOOL-15] %s の文の数 %d が、組織の4つの読み取りの Action ごとの %d ではありません", [address("role_policy"), count(lib.statements(role_policy)), count(read_actions)])
}

# --- 宣言の外の付与 ---

# 排他の一覧が no-op の plan でも、同じ role に別の inline policy や managed policy を付ける resource は、その apply で付く。
# IAM の role の名前は大文字と小文字を区別しない。
same_role(x) if {
	is_string(x)
	lower(x) == lower(role_name)
}

attribute(rc, k) := object.get(object.get(rc.change, "after", {}), k, null)

grant_types := {
	"aws_iam_role_policy": "role",
	"aws_iam_role_policies_exclusive": "role_name",
	"aws_iam_role_policy_attachment": "role",
	"aws_iam_role_policy_attachments_exclusive": "role_name",
}

# 複数の role に1つの managed policy を付ける型。付け先は role の名前の配列で持つ。
deny contains msg if {
	role_name
	some c in lib.changes
	c.rc.type == "aws_iam_policy_attachment"
	some r in lib.as_array(attribute(c.rc, "roles"))
	same_role(r)
	msg := sprintf("[PLAN-SECTOOL-15] %s: %s が、宣言した role %s に、宣言のほかの inline policy か managed policy を付けています", [c.path, c.rc.address, address("role")])
}

declared_grants := {address(k) | some k in ["role_policy", "policies_exclusive", "attachments_exclusive"]}

deny contains msg if {
	role_name
	some c in lib.changes
	attr := grant_types[c.rc.type]
	not c.rc.address in declared_grants
	same_role(attribute(c.rc, attr))
	msg := sprintf("[PLAN-SECTOOL-15] %s: %s が、宣言した role %s に、宣言のほかの inline policy か managed policy を付けています", [c.path, c.rc.address, address("role")])
}

# role の名前が plan で決まらない付与は、宣言した role に付くかを見られない。宣言した module の下に在れば落とす。
deny contains msg if {
	well_formed
	some c in lib.changes
	attr := grant_types[c.rc.type]
	not c.rc.address in declared_grants
	startswith(c.rc.address, module_prefix)
	not is_string(attribute(c.rc, attr))
	msg := sprintf("[PLAN-SECTOOL-15] %s: %s の role の名前が plan で決まらないので、宣言した role への付与かを確かめられません", [c.path, c.rc.address])
}

deny contains msg if {
	well_formed
	some c in lib.changes
	c.rc.type == "aws_iam_policy_attachment"
	startswith(c.rc.address, module_prefix)
	lib.unknown_value(object.get(object.get(c.rc.change, "after_unknown", {}), "roles", false))
	msg := sprintf("[PLAN-SECTOOL-15] %s: %s の role の名前が plan で決まらないので、宣言した role への付与かを確かめられません", [c.path, c.rc.address])
}

# 宣言した role の address の、resource の型より前（module の接頭辞）。
module_prefix := concat("", [trim_suffix(address("role"), "aws_iam_role.this"), ""]) if endswith(address("role"), "aws_iam_role.this")

# --- 排他の一覧 ---

deny contains msg if {
	a := after("policies_exclusive")
	not policies_exclusive_ok(a)
	msg := sprintf("[PLAN-SECTOOL-15] %s が、role %s の inline policy を %s の1つに固定していません", [address("policies_exclusive"), address("role"), address("role_policy")])
}

policies_exclusive_ok(a) if {
	a.role_name == role_name
	a.policy_names == [known_string("role_policy", "name")]
}

deny contains msg if {
	a := after("attachments_exclusive")
	not attachments_exclusive_ok(a)
	msg := sprintf("[PLAN-SECTOOL-15] %s が、role %s の managed policy を無しに固定していません", [address("attachments_exclusive"), address("role")])
}

attachments_exclusive_ok(a) if {
	a.role_name == role_name
	empty(object.get(a, "policy_arns", null))
	not lib.unknown_value(object.get(object.get(change("attachments_exclusive"), "after_unknown", {}), "policy_arns", false))
}
