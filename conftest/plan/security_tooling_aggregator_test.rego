package plan.security_tooling_aggregator_test

import data.plan.fixture
import data.plan.security_tooling_aggregator as p

d := data.policy_plan.security_tooling.aggregator

role_arn := "arn:aws:iam::123456789012:role/tabp-security-sec-config-org"

boundary := "arn:aws:iam::123456789012:policy/tabp-security-ci-boundary-security-tooling"

rc(address, type, after) := {"address": address, "type": type, "change": {"actions": ["create"], "after": after, "after_unknown": {}}}

trust_statement := {"Effect": "Allow", "Principal": {"Service": "config.amazonaws.com"}, "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"aws:SourceAccount": "123456789012"}}}

role_with(statements) := rc(d.role, "aws_iam_role", {
	"arn": role_arn,
	"name": "tabp-security-sec-config-org",
	"permissions_boundary": boundary,
	"assume_role_policy": json.marshal({"Version": "2012-10-17", "Statement": statements}),
})

role := role_with([trust_statement])

read_action_names := ["organizations:DescribeOrganization", "organizations:ListAWSServiceAccessForOrganization", "organizations:ListAccounts", "organizations:ListDelegatedAdministrators"]

reads := [{"Sid": split(a, ":")[1], "Effect": "Allow", "Action": a, "Resource": "*"} | some a in read_action_names]

read := reads[0]

role_policy_with(statements) := rc(d.role_policy, "aws_iam_role_policy", {
	"name": "read-organization",
	"role": "tabp-security-sec-config-org",
	"policy": json.marshal({"Version": "2012-10-17", "Statement": statements}),
})

role_policy := role_policy_with(reads)

policies_exclusive := rc(d.policies_exclusive, "aws_iam_role_policies_exclusive", {"role_name": "tabp-security-sec-config-org", "policy_names": ["read-organization"]})

attachments_exclusive := rc(d.attachments_exclusive, "aws_iam_role_policy_attachments_exclusive", {"role_name": "tabp-security-sec-config-org", "policy_arns": []})

# apply の後の plan と同じ値。
aggregator := rc(d.aggregator, "aws_config_configuration_aggregator", {
	"name": "tabp-organization",
	"account_aggregation_source": [],
	"organization_aggregation_source": [{"all_regions": true, "regions": null, "role_arn": role_arn}],
	"tags": null,
})

valid := [aggregator, role, role_policy, policies_exclusive, attachments_exclusive]

patch(x, ops) := json.patch(x, ops)

with_after(x, k, v) := patch(x, [{"op": "add", "path": sprintf("/change/after/%s", [k]), "value": v}])

without_after(x, k) := patch(x, [{"op": "remove", "path": sprintf("/change/after/%s", [k])}])

with_source(k, v) := patch(aggregator, [{"op": "add", "path": sprintf("/change/after/organization_aggregation_source/0/%s", [k]), "value": v}])

replace(rcs, i, x) := array.concat(array.concat(array.slice(rcs, 0, i), [x]), array.slice(rcs, i + 1, count(rcs)))

moved(statements) := patch(role_with(statements), [
	{"op": "replace", "path": "/change/after/permissions_boundary", "value": "arn:aws-cn:iam::999999999999:policy/b"},
	{"op": "replace", "path": "/change/after/arn", "value": "arn:aws-cn:iam::999999999999:role/tabp-security-sec-config-org"},
])

updated(x) := patch(x, [{"op": "replace", "path": "/change/actions", "value": ["update"]}])

marked(v) := patch(with_source("role_arn", v), [{"op": "add", "path": "/change/after_unknown/organization_aggregation_source", "value": [{"role_arn": false}]}])

msgs(rcs) := got if {
	got := p.deny with input as fixture.plan(rcs)
}

only(prefix, got) if {
	count(got) == 1
	fixture.has(prefix, got)
}

declaration(x) := object.union(object.remove(data.policy_plan, ["security_tooling"]), {"security_tooling": object.union(object.remove(data.policy_plan.security_tooling, ["aggregator"]), x)})

test_pass_applied_shape if {
	count(msgs(valid)) == 0
}

# 作成の plan では、role の ARN と、aggregator が渡す role_arn が決まらない。
created_aggregator := patch(aggregator, [
	{"op": "remove", "path": "/change/after/organization_aggregation_source/0/role_arn"},
	{"op": "add", "path": "/change/after_unknown/organization_aggregation_source", "value": [{"all_regions": false, "regions": false, "role_arn": true}]},
	{"op": "add", "path": "/change/after_unknown/arn", "value": true},
])

created_role := patch(without_after(role, "arn"), [{"op": "add", "path": "/change/after_unknown/arn", "value": true}])

test_pass_create_plan_shape if {
	count(msgs([created_aggregator, created_role, role_policy, policies_exclusive, attachments_exclusive])) == 0
}

# 入力の形は3つ在る。mock の plan（書かない引数が null）、作成の実の plan（ARN が決まらない）、在る資源の plan（state から
# 読み戻した形。書かない引数が、空の list・空の map になる）。「持たない」を見る欄は、どの形でも「無い」と読む。
mock_aggregator := rc(d.aggregator, "aws_config_configuration_aggregator", {
	"name": "tabp-organization",
	"account_aggregation_source": null,
	"organization_aggregation_source": [{"all_regions": true, "regions": null, "role_arn": role_arn}],
	"tags": null,
	"tags_all": null,
})

readback_aggregator := rc(d.aggregator, "aws_config_configuration_aggregator", {
	"arn": "arn:aws:config:ap-northeast-1:123456789012:config-aggregator/config-aggregator-abcd1234",
	"id": "tabp-organization",
	"name": "tabp-organization",
	"account_aggregation_source": [],
	"organization_aggregation_source": [{"all_regions": true, "regions": [], "role_arn": role_arn}],
	"region": "ap-northeast-1",
	"tags": {},
	"tags_all": {},
})

readback_trust := {"Sid": "", "Effect": "Allow", "Principal": {"Service": ["config.amazonaws.com"]}, "Action": ["sts:AssumeRole"], "Condition": {"StringEquals": {"aws:SourceAccount": ["123456789012"]}}}

no_op(x) := patch(x, [{"op": "replace", "path": "/change/actions", "value": ["no-op"]}])

readback_valid := [no_op(x) | some x in [readback_aggregator, role_with([readback_trust]), role_policy, policies_exclusive, attachments_exclusive]]

test_pass_mock_plan_shape if {
	count(msgs(replace(valid, 0, mock_aggregator))) == 0
	count(msgs(replace(replace(valid, 0, mock_aggregator), 4, with_after(attachments_exclusive, "policy_arns", null)))) == 0
}

test_pass_readback_shape if {
	count(msgs(readback_valid)) == 0
	every v in [null, [], ""] {
		count(msgs(replace(readback_valid, 0, patch(no_op(readback_aggregator), [{"op": "replace", "path": "/change/after/organization_aggregation_source/0/regions", "value": v}])))) == 0
		count(msgs(replace(readback_valid, 0, with_after(no_op(readback_aggregator), "account_aggregation_source", v)))) == 0
	}
	every v in [null, {}] {
		count(msgs(replace(readback_valid, 0, with_after(no_op(readback_aggregator), "tags", v)))) == 0
	}
	every v in [null, []] {
		count(msgs(replace(readback_valid, 4, with_after(no_op(attachments_exclusive), "policy_arns", v)))) == 0
	}
}

# 作成の実の plan の after_unknown は、決まらない欄だけを持つ形でも来る。
test_pass_create_plan_shape_with_sparse_unknown if {
	x := patch(aggregator, [
		{"op": "remove", "path": "/change/after/organization_aggregation_source/0/role_arn"},
		{"op": "add", "path": "/change/after_unknown/organization_aggregation_source", "value": [{"role_arn": true}]},
		{"op": "add", "path": "/change/after_unknown/account_aggregation_source", "value": []},
		{"op": "add", "path": "/change/after_unknown/tags_all", "value": true},
	])
	count(msgs([x, created_role, role_policy, policies_exclusive, attachments_exclusive])) == 0
}

# 読み替えの後も、値を期待する欄は期待と比べる。読み戻しの形でも、違反は落ちる。
test_violation_readback_shape if {
	fixture.has(sprintf("[PLAN-SECTOOL-15] %s の organization_aggregation_source の all_regions が true ではありません", [d.aggregator]), msgs(replace(readback_valid, 0, patch(no_op(readback_aggregator), [{"op": "replace", "path": "/change/after/organization_aggregation_source/0/all_regions", "value": false}]))))
	fixture.has(sprintf("[PLAN-SECTOOL-15] %s の organization_aggregation_source が regions を書いています", [d.aggregator]), msgs(replace(readback_valid, 0, patch(no_op(readback_aggregator), [{"op": "replace", "path": "/change/after/organization_aggregation_source/0/regions", "value": ["us-east-1"]}]))))
	fixture.has(sprintf("[PLAN-SECTOOL-15] %s が tags を書いています", [d.aggregator]), msgs(replace(readback_valid, 0, with_after(no_op(readback_aggregator), "tags", {"k": "v"}))))
	fixture.has(sprintf("[PLAN-SECTOOL-15] %s が、role %s の managed policy を無しに", [d.attachments_exclusive, d.role]), msgs(replace(readback_valid, 4, with_after(no_op(attachments_exclusive), "policy_arns", ["arn:aws:iam::aws:policy/ReadOnlyAccess"]))))
	fixture.has(trust_msg, msgs(replace(readback_valid, 1, no_op(role_with([object.union(readback_trust, {"Condition": {"StringEquals": {"aws:SourceAccount": ["123456789012", "999999999999"]}}})])))))
	fixture.has(trust_msg, msgs(replace(readback_valid, 1, no_op(role_with([object.union(readback_trust, {"Principal": {"Service": ["config.amazonaws.com", "cloudtrail.amazonaws.com"]}})])))))
}

test_real_declaration if {
	object.keys(d) == {"aggregator", "role", "role_policy", "policies_exclusive", "attachments_exclusive"}
	every _, a in d {
		startswith(a, "module.security_tooling.module.config_aggregator.")
	}
}

test_violation_declaration_malformed if {
	every x in [
		{},
		{"aggregator": ""},
		{"aggregator": []},
		{"aggregator": object.remove(d, ["role"])},
		{"aggregator": object.union(d, {"role": ""})},
		{"aggregator": object.union(d, {"role": 1})},
		{"aggregator": object.union(d, {"role": d.aggregator})},
		{"aggregator": object.union(d, {"other": "module.x.aws_iam_role.this"})},
	] {
		got := p.deny with input as fixture.plan(valid) with data.policy_plan as declaration(x)
		only("[PLAN-SECTOOL-15] 宣言 security_tooling.aggregator が、", got)
	}
}

test_violation_declared_resource_absent if {
	every i, _ in valid {
		rest := array.concat(array.slice(valid, 0, i), array.slice(valid, i + 1, count(valid)))
		fixture.has(sprintf("[PLAN-SECTOOL-15] 宣言した %s が入力にありません", [valid[i].address]), msgs(rest))
	}
	count(msgs([])) == 5
	count(msgs([fixture.role_policy([fixture.allow("s3:GetObject")])])) == 5
}

# 削除の plan（after が null）は、宣言した resource が入力に無いことと同じに落とす。
test_violation_declared_resource_deleted if {
	deleted := patch(aggregator, [{"op": "replace", "path": "/change/after", "value": null}, {"op": "replace", "path": "/change/actions", "value": ["delete"]}])
	fixture.has(sprintf("[PLAN-SECTOOL-15] 宣言した %s が入力にありません", [d.aggregator]), msgs(replace(valid, 0, deleted)))
}

test_violation_undeclared_aggregator if {
	other := rc("module.other.aws_config_configuration_aggregator.this", "aws_config_configuration_aggregator", aggregator.change.after)
	only(sprintf("[PLAN-SECTOOL-15] p.json: module.other.aws_config_configuration_aggregator.this は、宣言した aggregator %s ではありません", [d.aggregator]), msgs(array.concat(valid, [other])))
}

test_violation_source_count if {
	every v in [[], null, [aggregator.change.after.organization_aggregation_source[0], aggregator.change.after.organization_aggregation_source[0]], "x"] {
		only(sprintf("[PLAN-SECTOOL-15] %s が organization_aggregation_source をちょうど1つ持ちません", [d.aggregator]), msgs(replace(valid, 0, with_after(aggregator, "organization_aggregation_source", v))))
	}
	only(sprintf("[PLAN-SECTOOL-15] %s が organization_aggregation_source をちょうど1つ持ちません", [d.aggregator]), msgs(replace(valid, 0, without_after(aggregator, "organization_aggregation_source"))))
}

test_violation_account_source if {
	only(sprintf("[PLAN-SECTOOL-15] %s が account_aggregation_source を書いています", [d.aggregator]), msgs(replace(valid, 0, with_after(aggregator, "account_aggregation_source", [{"account_ids": ["111111111111"], "all_regions": true}]))))
}

test_violation_all_regions if {
	every v in [false, null, "true", 1] {
		only(sprintf("[PLAN-SECTOOL-15] %s の organization_aggregation_source の all_regions が true ではありません", [d.aggregator]), msgs(replace(valid, 0, with_source("all_regions", v))))
	}
}

test_violation_regions_listed if {
	only(sprintf("[PLAN-SECTOOL-15] %s の organization_aggregation_source が regions を書いています", [d.aggregator]), msgs(replace(valid, 0, with_source("regions", ["ap-northeast-1"]))))
}

test_violation_tags if {
	only(sprintf("[PLAN-SECTOOL-15] %s が tags を書いています", [d.aggregator]), msgs(replace(valid, 0, with_after(aggregator, "tags", {"k": "v"}))))
}

test_violation_name_unknown if {
	only(sprintf("[PLAN-SECTOOL-15] %s の name が plan で決まりません", [d.aggregator]), msgs(replace(valid, 0, without_after(aggregator, "name"))))
}

test_violation_unknown_arguments if {
	every attr in ["account_aggregation_source", "organization_aggregation_source", "tags"] {
		x := patch(aggregator, [{"op": "add", "path": sprintf("/change/after_unknown/%s", [attr]), "value": true}])
		fixture.has(sprintf("[PLAN-SECTOOL-15] %s の %s が plan で決まりません", [d.aggregator, attr]), msgs(replace(valid, 0, x)))
	}
	every u in [
		[{"all_regions": true, "role_arn": true}],
		[{"regions": true}],
		[{"regions": [true]}],
		[{"role_arn": true}, {"role_arn": true}],
	] {
		x := patch(aggregator, [{"op": "add", "path": "/change/after_unknown/organization_aggregation_source", "value": u}])
		fixture.has(sprintf("[PLAN-SECTOOL-15] %s の organization_aggregation_source が plan で決まりません", [d.aggregator]), msgs(replace(valid, 0, x)))
	}
}

test_violation_source_role if {
	every v in [
		"arn:aws:iam::123456789012:role/tabp-security-sec-cloudtrail-logs",
		"arn:aws:iam::999999999999:role/tabp-security-sec-config-org",
		"arn:aws-cn:iam::999999999999:role/tabp-security-sec-config-org",
		"arn:aws:iam::123456789012:role/x/tabp-security-sec-config-org",
		"arn:aws:iam::123456789012:role/tabp-security-sec-config-org-2",
		"tabp-security-sec-config-org",
		"",
		null,
		1,
	] {
		msgs(replace(valid, 0, with_source("role_arn", v))) == {sprintf("[PLAN-SECTOOL-15] %s の organization_aggregation_source の role_arn %v が、宣言した role %s の ARN ではありません", [d.aggregator, v, d.role])}
	}
}

# role の ARN が決まらない plan でも、aggregator の側が決まった値で別の role か、別のアカウントの同じ名前の role を指していれば落とす。
test_violation_source_role_with_unknown_role_arn if {
	every v in ["arn:aws:iam::123456789012:role/tabp-security-sec-cloudtrail-logs", "arn:aws:iam::999999999999:role/tabp-security-sec-config-org"] {
		rcs := [with_source("role_arn", v), created_role, role_policy, policies_exclusive, attachments_exclusive]
		msgs(rcs) == {sprintf("[PLAN-SECTOOL-15] %s の organization_aggregation_source の role_arn %s が、宣言した role %s の ARN ではありません", [d.aggregator, v, d.role])}
	}
	count(msgs([aggregator, created_role, role_policy, policies_exclusive, attachments_exclusive])) == 0
}

# role の ARN が決まっている plan で、aggregator の role_arn だけが決まらない形（別の、作成中の role を指す更新）を落とす。
test_violation_source_role_unknown_with_known_role_arn if {
	only(sprintf("[PLAN-SECTOOL-15] %s の organization_aggregation_source の role_arn が plan で決まりません", [d.aggregator]), msgs(replace(valid, 0, created_aggregator)))
}

other_grant(type, attr, name) := rc(sprintf("module.other.%s.extra", [type]), type, {attr: name, "name": "extra", "policy": "{}", "policy_arn": "arn:aws:iam::aws:policy/ReadOnlyAccess", "policy_names": ["extra"], "policy_arns": []})

# 排他の一覧が正しくても、同じ role に付く宣言の外の inline policy と managed policy を落とす。
test_violation_undeclared_grant_on_role if {
	every g in [["aws_iam_role_policy", "role"], ["aws_iam_role_policies_exclusive", "role_name"], ["aws_iam_role_policy_attachment", "role"], ["aws_iam_role_policy_attachments_exclusive", "role_name"]] {
		every name in ["tabp-security-sec-config-org", "TABP-Security-Sec-Config-Org"] {
			x := other_grant(g[0], g[1], name)
			only(sprintf("[PLAN-SECTOOL-15] p.json: %s が、宣言した role %s に、宣言のほかの", [x.address, d.role]), msgs(array.concat(valid, [x])))
		}
		count(msgs(array.concat(valid, [other_grant(g[0], g[1], "tabp-security-sec-cloudtrail-logs")]))) == 0
	}
}

# role の名前が plan で決まらない付与は、宣言した module の下に在れば落とす。ほかの module の下のものは、この規則の外である。
test_violation_grant_with_unknown_role_in_module if {
	inside := rc("module.security_tooling.module.config_aggregator.aws_iam_role_policy.extra", "aws_iam_role_policy", {"name": "extra", "policy": "{}"})
	only(sprintf("[PLAN-SECTOOL-15] p.json: %s の role の名前が plan で決まらないので、", [inside.address]), msgs(array.concat(valid, [inside])))
	outside := rc("module.other.aws_iam_role_policy.extra", "aws_iam_role_policy", {"name": "extra", "policy": "{}"})
	count(msgs(array.concat(valid, [outside]))) == 0
}

test_violation_role_name_unknown if {
	fixture.has(sprintf("[PLAN-SECTOOL-15] %s の name が plan で決まりません", [d.role]), msgs(replace(valid, 1, without_after(role, "name"))))
}

test_violation_boundary if {
	every v in [null, "", "arn:aws:iam::aws:policy/ReadOnlyAccess", "tabp-security-ci-boundary-security-tooling", "arn:aws:iam::12345678901:policy/b", "arn:aws:iam::1234567890123:policy/b", "arn:aws:iam::123456789012:role/b", "arn:aws:iam::123456789012:policy/", "arn:aws:iam::123456789012:policy/ ", "arn:aws-:iam::123456789012:policy/b", "arn:aws:iam::123456789012:policy/team/"] {
		fixture.has(sprintf("[PLAN-SECTOOL-15] %s の permissions_boundary が、", [d.role]), msgs(replace(valid, 1, with_after(role, "permissions_boundary", v))))
	}
	fixture.has(sprintf("[PLAN-SECTOOL-15] %s の permissions_boundary が、", [d.role]), msgs(replace(valid, 1, without_after(role, "permissions_boundary"))))
}

test_violation_trust_unreadable if {
	every v in [null, "{", 1] {
		only(sprintf("[PLAN-SECTOOL-15] %s の assume_role_policy が plan で決まらないか、JSON として読めません", [d.role]), msgs(replace(valid, 1, with_after(role, "assume_role_policy", v))))
	}
}

trust_msg := sprintf("[PLAN-SECTOOL-15] %s の信頼が、config.amazonaws.com だけを、", [d.role])

test_violation_trust if {
	every statements in [
		[],
		[trust_statement, trust_statement],
		[object.remove(trust_statement, ["Condition"])],
		[object.union(trust_statement, {"Effect": "Deny"})],
		[object.union(trust_statement, {"Principal": {"Service": "cloudtrail.amazonaws.com"}})],
		[object.union(trust_statement, {"Principal": {"Service": ["config.amazonaws.com", "cloudtrail.amazonaws.com"]}})],
		[object.union(trust_statement, {"Principal": {"Service": "config.amazonaws.com", "AWS": "arn:aws:iam::123456789012:root"}})],
		[object.union(trust_statement, {"Principal": "*"})],
		[object.union(trust_statement, {"Action": ["sts:AssumeRole", "sts:TagSession"]})],
		[object.union(trust_statement, {"Action": "sts:*"})],
		[object.union(trust_statement, {"Condition": {"StringEquals": {"aws:SourceAccount": "999999999999"}}})],
		[object.union(trust_statement, {"Condition": {"StringEquals": {"aws:SourceAccount": ["123456789012", "999999999999"]}}})],
		[object.union(trust_statement, {"Condition": {"StringLike": {"aws:SourceAccount": "*"}}})],
		[object.union(trust_statement, {"Condition": {"StringEquals": {"aws:SourceAccount": "123456789012"}, "Bool": {"aws:SecureTransport": "false"}}})],
		[object.union(object.remove(trust_statement, ["Principal"]), {"NotPrincipal": {"Service": "ec2.amazonaws.com"}})],
		[object.union(object.remove(trust_statement, ["Action"]), {"NotAction": "sts:AssumeRoleWithSAML"})],
	] {
		only(trust_msg, msgs(replace(valid, 1, role_with(statements))))
	}
}

# 信頼の条件のアカウントと、aggregator が渡す role の ARN は、boundary の ARN の partition とアカウントと比べる。すべてを別の
# partition とアカウントに揃えた入力は通り、そこから信頼の条件だけを戻すと、信頼の違反の1件になる。
test_pass_trust_account_follows_boundary if {
	other_arn := "arn:aws-cn:iam::999999999999:role/tabp-security-sec-config-org"
	other_trust := object.union(trust_statement, {"Condition": {"StringEquals": {"aws:SourceAccount": "999999999999"}}})
	rcs := replace(replace(valid, 0, with_source("role_arn", other_arn)), 1, moved([other_trust]))
	count(msgs(rcs)) == 0
	only(trust_msg, msgs(replace(rcs, 1, moved([trust_statement]))))
}

# role の ARN が決まらない plan で、partition だけが違う、同じアカウントの同じ名前の role を落とす。
test_violation_source_role_partition if {
	rcs := [with_source("role_arn", "arn:aws-cn:iam::123456789012:role/tabp-security-sec-config-org"), created_role, role_policy, policies_exclusive, attachments_exclusive]
	msgs(rcs) == {sprintf("[PLAN-SECTOOL-15] %s の organization_aggregation_source の role_arn arn:aws-cn:iam::123456789012:role/tabp-security-sec-config-org が、宣言した role %s の ARN ではありません", [d.aggregator, d.role])}
}

# role_arn が決まらないことを通すのは、role の ARN に「決まらない」の印が在る plan だけである。印が無い・false・ARN の欄が無い
# だけの入力と、role の ARN が決まっている入力は落とす。
test_violation_source_role_unknown_without_role_mark if {
	unknown := sprintf("[PLAN-SECTOOL-15] %s の organization_aggregation_source の role_arn が plan で決まりません", [d.aggregator])
	rest := [role_policy, policies_exclusive, attachments_exclusive]
	every r in [
		without_after(role, "arn"),
		patch(without_after(role, "arn"), [{"op": "add", "path": "/change/after_unknown/arn", "value": false}]),
		role,
	] {
		only(unknown, msgs(array.concat([created_aggregator, r], rest)))
	}
	only(unknown, msgs(array.concat([updated(created_aggregator), updated(without_after(role, "arn"))], rest)))

	# 印が在っても、作成でない plan（更新）では通さない。片方だけが作成でも通さない。
	only(unknown, msgs(array.concat([updated(created_aggregator), updated(created_role)], rest)))
	only(unknown, msgs(array.concat([created_aggregator, updated(created_role)], rest)))
	only(unknown, msgs(array.concat([updated(created_aggregator), created_role], rest)))
}

# aggregator の role_arn が決まっていて、role の ARN が、印も無く欠けている入力は、名前とアカウントが合っていても落とす。
test_violation_known_source_role_without_role_arn if {
	rcs := replace(valid, 1, without_after(role, "arn"))
	msgs(rcs) == {sprintf("[PLAN-SECTOOL-15] %s の organization_aggregation_source の role_arn %s が、宣言した role %s の ARN ではありません", [d.aggregator, role_arn, d.role])}
}

# 排他の一覧の policy_arns が plan で決まらない形は、空と読まない。
test_violation_attachments_exclusive_unknown if {
	x := patch(with_after(attachments_exclusive, "policy_arns", null), [{"op": "add", "path": "/change/after_unknown/policy_arns", "value": true}])
	only(sprintf("[PLAN-SECTOOL-15] %s が、role %s の managed policy を無しに", [d.attachments_exclusive, d.role]), msgs(replace(valid, 4, x)))
}

# 宣言した module の下の aws_iam_policy_attachment は、roles が決まらない形（全体と、要素）を落とす。印の無い null は通す。
test_violation_policy_attachment_with_unknown_roles_in_module if {
	base := rc("module.security_tooling.module.config_aggregator.aws_iam_policy_attachment.extra", "aws_iam_policy_attachment", {"name": "extra", "roles": null, "policy_arn": "arn:aws:iam::aws:policy/ReadOnlyAccess"})
	every u in [true, [true], [false, true]] {
		x := patch(base, [{"op": "add", "path": "/change/after_unknown/roles", "value": u}])
		only(sprintf("[PLAN-SECTOOL-15] p.json: %s の role の名前が plan で決まらないので、", [x.address]), msgs(array.concat(valid, [x])))
	}
	count(msgs(array.concat(valid, [base]))) == 0
	count(msgs(array.concat(valid, [patch(base, [{"op": "add", "path": "/change/after_unknown/roles", "value": [false]}])]))) == 0
}

# Action の配列に、文字列でない要素が混ざった文書は、文字列だけを数えて通さない。
test_violation_action_with_non_string_element if {
	fixture.has(sprintf("[PLAN-SECTOOL-15] %s の文 %s が、", [d.role_policy, read.Sid]), msgs(replace(valid, 2, role_policy_with(replace(reads, 0, object.union(read, {"Action": [read_action_names[0], 1]}))))))
	fixture.has(trust_msg, msgs(replace(valid, 1, role_with([object.union(trust_statement, {"Action": ["sts:AssumeRole", 1]})]))))
}

# after_unknown の role_arn が false の入力は、決まった値として、宣言した role の ARN と比べる。
test_source_role_unknown_false_is_known if {
	count(msgs(replace(valid, 0, marked(role_arn)))) == 0
	other := "arn:aws:iam::123456789012:role/tabp-security-sec-cloudtrail-logs"
	msgs(replace(valid, 0, marked(other))) == {sprintf("[PLAN-SECTOOL-15] %s の organization_aggregation_source の role_arn %s が、宣言した role %s の ARN ではありません", [d.aggregator, other, d.role])}
}

# 1つの managed policy を複数の role に付ける型も、付け先に宣言した role が在れば落とす。
test_violation_policy_attachment_with_roles if {
	x := rc("module.other.aws_iam_policy_attachment.extra", "aws_iam_policy_attachment", {"name": "extra", "roles": ["tabp-security-sec-cloudtrail-logs", "tabp-security-sec-config-org"], "policy_arn": "arn:aws:iam::aws:policy/ReadOnlyAccess"})
	only(sprintf("[PLAN-SECTOOL-15] p.json: %s が、宣言した role %s に、宣言のほかの", [x.address, d.role]), msgs(array.concat(valid, [x])))
	count(msgs(array.concat(valid, [with_after(x, "roles", ["tabp-security-sec-cloudtrail-logs"])]))) == 0
	count(msgs(array.concat(valid, [with_after(x, "roles", null)]))) == 0
}

# 宣言した role の名前が大文字と小文字の混ざった形でも、小文字で書いた付与を同じ role への付与と読む。
test_violation_undeclared_grant_on_mixed_case_role if {
	mixed := "Tabp-Security-Sec-Config-Org"
	rcs := [
		with_source("role_arn", sprintf("arn:aws:iam::123456789012:role/%s", [mixed])),
		patch(role, [{"op": "replace", "path": "/change/after/name", "value": mixed}, {"op": "replace", "path": "/change/after/arn", "value": sprintf("arn:aws:iam::123456789012:role/%s", [mixed])}]),
		with_after(role_policy, "role", mixed),
		with_after(policies_exclusive, "role_name", mixed),
		with_after(attachments_exclusive, "role_name", mixed),
	]
	count(msgs(rcs)) == 0
	x := other_grant("aws_iam_role_policy", "role", "tabp-security-sec-config-org")
	only(sprintf("[PLAN-SECTOOL-15] p.json: %s が、宣言した role %s に、宣言のほかの", [x.address, d.role]), msgs(array.concat(rcs, [x])))
}

# 信頼の Action は、1つの要素の配列でも、Sid を持つ文でもよい。
# boundary の ARN は、path を持つ形と、ほかの partition の形も受ける。
test_pass_boundary_with_path_and_partitions if {
	count(msgs(replace(valid, 1, with_after(role, "permissions_boundary", "arn:aws:iam::123456789012:policy/team/tabp-security-ci-boundary-security-tooling")))) == 0
	every part in ["aws-cn", "aws-us-gov"] {
		arn := sprintf("arn:%s:iam::123456789012:role/tabp-security-sec-config-org", [part])
		r := patch(role, [
			{"op": "replace", "path": "/change/after/permissions_boundary", "value": sprintf("arn:%s:iam::123456789012:policy/b", [part])},
			{"op": "replace", "path": "/change/after/arn", "value": arn},
		])
		count(msgs(replace(replace(valid, 0, with_source("role_arn", arn)), 1, r))) == 0
	}
}

test_pass_trust_action_array_and_sid if {
	count(msgs(replace(valid, 1, role_with([object.union(trust_statement, {"Action": ["sts:AssumeRole"]})])))) == 0
	count(msgs(replace(valid, 1, role_with([object.union(trust_statement, {"Sid": "Config"})])))) == 0
}

# 更新の plan でも、規則は after の値を見る。
test_violation_update_plan if {
	x := patch(with_source("all_regions", false), [{"op": "replace", "path": "/change/actions", "value": ["update"]}])
	only(sprintf("[PLAN-SECTOOL-15] %s の organization_aggregation_source の all_regions が true ではありません", [d.aggregator]), msgs(replace(valid, 0, x)))
}

test_violation_role_policy_unreadable if {
	every v in [null, "{", 1] {
		fixture.has(sprintf("[PLAN-SECTOOL-15] %s の policy が plan で決まらないか、JSON として読めません", [d.role_policy]), msgs(replace(valid, 2, with_after(role_policy, "policy", v))))
	}
}

test_violation_role_policy_on_other_role if {
	only(sprintf("[PLAN-SECTOOL-15] %s が role %s に付いていないか、", [d.role_policy, d.role]), msgs(replace(valid, 2, with_after(role_policy, "role", "tabp-security-sec-cloudtrail-logs"))))
}

test_violation_role_policy_empty if {
	fixture.has(sprintf("[PLAN-SECTOOL-15] %s が文を持ちません", [d.role_policy]), msgs(replace(valid, 2, role_policy_with([]))))
}

test_violation_role_policy_statement if {
	every s in [
		object.union(read, {"Action": ["organizations:ListAccounts", "organizations:ListRoots"]}),
		object.union(read, {"Action": "organizations:*"}),
		object.union(read, {"Action": "organizations:List*"}),
		object.union(read, {"Action": []}),
		object.union(read, {"Action": "config:PutConfigurationAggregator"}),
		object.union(read, {"Effect": "Deny"}),
		object.union(read, {"Resource": ["*", "arn:aws:s3:::b"]}),
		object.union(read, {"Resource": "arn:aws:organizations::123456789012:organization/o-x"}),
		object.union(read, {"Condition": {"StringEquals": {"aws:RequestedRegion": "us-east-1"}}}),
		object.union(object.remove(read, ["Action"]), {"NotAction": "iam:*"}),
		object.union(object.remove(read, ["Resource"]), {"NotResource": "arn:aws:s3:::b"}),
	] {
		fixture.has(sprintf("[PLAN-SECTOOL-15] %s の文 %s が、", [d.role_policy, read.Sid]), msgs(replace(valid, 2, role_policy_with(replace(reads, 0, s)))))
	}
}

# 4つの Action を1つの文にまとめた形と、一部だけの形と、余る文を落とす。
test_violation_role_policy_action_set if {
	merged := {"Effect": "Allow", "Action": read_action_names, "Resource": "*"}
	fixture.has(sprintf("[PLAN-SECTOOL-15] %s の文 (Sid なし) が、", [d.role_policy]), msgs(replace(valid, 2, role_policy_with([merged]))))
	every n in [1, 2, 3] {
		got := msgs(replace(valid, 2, role_policy_with(array.slice(reads, 0, n))))
		fixture.has(sprintf("[PLAN-SECTOOL-15] %s が、組織の4つの読み取りのうち ", [d.role_policy]), got)
		fixture.has(sprintf("[PLAN-SECTOOL-15] %s の文の数 %d が、", [d.role_policy, n]), got)
	}
	only(sprintf("[PLAN-SECTOOL-15] %s の文の数 5 が、", [d.role_policy]), msgs(replace(valid, 2, role_policy_with(array.concat(reads, [reads[0]])))))
	same := [object.union(r, {"Action": read_action_names[0]}) | some r in reads]
	fixture.has(sprintf("[PLAN-SECTOOL-15] %s が、組織の4つの読み取りのうち ", [d.role_policy]), msgs(replace(valid, 2, role_policy_with(same))))
}

# IAM は Action の大文字と小文字を区別しない。Action は、文字列でも、1つの要素の配列でもよい。
test_pass_role_policy_action_case_and_array if {
	count(msgs(replace(valid, 2, role_policy_with(replace(reads, 0, object.union(read, {"Action": "ORGANIZATIONS:describeorganization"})))))) == 0
	count(msgs(replace(valid, 2, role_policy_with(replace(reads, 0, object.union(read, {"Action": [read_action_names[0]]})))))) == 0
}

test_violation_policies_exclusive if {
	every x in [
		with_after(policies_exclusive, "role_name", "tabp-security-sec-cloudtrail-logs"),
		with_after(policies_exclusive, "policy_names", []),
		with_after(policies_exclusive, "policy_names", ["read-organization", "other"]),
		with_after(policies_exclusive, "policy_names", ["other"]),
		without_after(policies_exclusive, "policy_names"),
	] {
		only(sprintf("[PLAN-SECTOOL-15] %s が、role %s の inline policy を", [d.policies_exclusive, d.role]), msgs(replace(valid, 3, x)))
	}
}

test_violation_attachments_exclusive if {
	every x in [
		with_after(attachments_exclusive, "role_name", "tabp-security-sec-cloudtrail-logs"),
		with_after(attachments_exclusive, "policy_arns", ["arn:aws:iam::aws:policy/service-role/AWSConfigRoleForOrganizations"]),
		with_after(attachments_exclusive, "policy_arns", ["arn:aws:iam::aws:policy/ReadOnlyAccess", "arn:aws:iam::aws:policy/SecurityAudit"]),
		with_after(attachments_exclusive, "policy_arns", "arn:aws:iam::aws:policy/ReadOnlyAccess"),
	] {
		only(sprintf("[PLAN-SECTOOL-15] %s が、role %s の managed policy を無しに", [d.attachments_exclusive, d.role]), msgs(replace(valid, 4, x)))
	}
}
