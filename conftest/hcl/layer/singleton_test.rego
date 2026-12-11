package layer

# LY401（ADR-0102 決定16）と、その宣言 singletons の形（LY001）。

ly401(name) := with_id(denies(fx(name)), "LY401")

ly401_msg(path) := sprintf("LY401 [単一の型の持ち主] %s の aws_s3_account_public_access_block.this は、アカウントかリージョンに1つしか置けない型で、持ち主のユースケース（account-baseline）の外で宣言されています", [path])

test_LY401_deny_env_root if {
	only_with(ly401("LY401_deny_env_root"), ly401_msg("env/dev/main.tf"))
}

test_LY401_deny_general_module if {
	only_with(ly401("LY401_deny_general_module"), ly401_msg("modules/m/main.tf"))
}

test_LY401_deny_other_usecase if {
	only_with(ly401("LY401_deny_other_usecase"), ly401_msg("usecases/finops/internal/x/main.tf"))
}

test_LY401_deny_usecase_name_prefix if {
	only_with(ly401("LY401_deny_usecase_name_prefix"), ly401_msg("usecases/account-baseline-extra/internal/x/main.tf"))
}

test_LY401_allow_owner_internal if {
	count(ly401("LY401_allow_owner_internal")) == 0
}

test_LY401_allow_owner_reference if {
	count(ly401("LY401_allow_owner_reference")) == 0
}

# Macie の2つの型（conftest/hcl/layer/decl.json の singletons と not_attachments の項目を写したもの。layer-verify は decl.json を
# 読まないので写す。写しと宣言の一致は conftest/plan/stateful_protection_test.rego が見る）。
macie_types := ["aws_macie2_account", "aws_macie2_organization_configuration"]

macie_decl := object.union(fixture_decl, {
	"singletons": object.union(fixture_decl.singletons, {t: ["security-tooling"] | some t in macie_types}),
	"not_attachments": object.union(fixture_decl.not_attachments, {t: "アカウントかリージョンの単位で設定する" | some t in macie_types}),
})

macie_schema := object.union(fixture_schema, {t: {"arguments": ["region", "auto_enable", "for_each"], "deprecated": [], "blocks": []} | some t in macie_types})

macie_ly401(name) := with_id(msgs, "LY401") if {
	doc := fx(name)
	msgs := deny with input as doc
		with data.layer_decl as macie_decl
		with data.layer_files as listed_of(doc)
		with data.hcl_parsed_files as parsed_of(doc)
		with data.hcl_block_counts as counts_of(doc)
		with data.layer_schema as macie_schema
}

test_LY401_allow_macie_owner if {
	count(macie_ly401("LY401_allow_macie_owner")) == 0
}

test_LY401_deny_macie_env_root if {
	msgs := macie_ly401("LY401_deny_macie_env_root")
	count(msgs) == 2
	every t in macie_types {
		some m in msgs
		contains(m, sprintf("env/security/main.tf の %s.this", [t]))
		contains(m, "持ち主のユースケース（security-tooling）の外")
	}
}

test_LY401_deny_macie_other_usecase if {
	msgs := macie_ly401("LY401_deny_macie_other_usecase")
	count(msgs) == 2
	every t in macie_types {
		some m in msgs
		contains(m, sprintf("usecases/account-baseline/internal/x/main.tf の %s.this", [t]))
	}
}

two_owners := object.union(fixture_decl, {"singletons": {"aws_s3_account_public_access_block": ["account-baseline", "organization-baseline"]}})

test_LY401_allow_second_owner if {
	doc := fx("LY401_allow_second_owner")
	count(with_id(denies_with(doc, listed_of(doc), two_owners), "LY401")) == 0
}

test_LY401_deny_without_second_owner if {
	msgs := ly401("LY401_allow_second_owner")
	only_with(msgs, "usecases/organization-baseline/internal/y/main.tf")
}

# 読むだけの data source は、設定を書き換えない。
test_LY401_allow_data_source_outside_owner if {
	count(ly401("LY401_allow_data_source_outside_owner")) == 0
}

ly001_with(d) := with_id(denies_with(fx("ok_module"), listed_of(fx("ok_module")), d), "LY001")

test_LY001_deny_singletons_missing if {
	only_with(ly001_with(object.remove(fixture_decl, ["singletons"])), "data.layer_decl.singletons がオブジェクトではありません")
}

test_LY001_deny_singletons_empty if {
	only_with(ly001_with(json.patch(fixture_decl, [{"op": "replace", "path": "/singletons", "value": {}}])), "data.layer_decl.singletons が空です")
}

test_LY001_deny_singletons_array if {
	only_with(ly001_with(object.union(fixture_decl, {"singletons": ["aws_s3_account_public_access_block"]})), "data.layer_decl.singletons がオブジェクトではありません")
}

test_LY001_deny_malformed_owners if {
	every owners in [[], "account-baseline", [1], [""], ["account-baseline", "account-baseline"], ["usecases/account-baseline"], ["Account-Baseline"]] {
		d := json.patch(fixture_decl, [{"op": "replace", "path": "/singletons/aws_s3_account_public_access_block", "value": owners}])
		only_with(ly001_with(d), "singletons.aws_s3_account_public_access_block が、持ち主のユースケースの名前")
	}
}

# 形の崩れた持ち主は LY001 だけで落とし、LY401 はその型を評価しない。
test_LY001_deny_malformed_owners_without_LY401 if {
	doc := fx("LY401_deny_env_root")
	d := json.patch(fixture_decl, [{"op": "replace", "path": "/singletons/aws_s3_account_public_access_block", "value": "account-baseline"}])
	msgs := denies_with(doc, listed_of(doc), d)
	only_with(with_id(msgs, "LY001"), "singletons.aws_s3_account_public_access_block が、持ち主のユースケースの名前")
	count(with_id(msgs, "LY401")) == 0
}

test_LY001_deny_singleton_not_in_schema if {
	d := json.patch(fixture_decl, [
		{"op": "add", "path": "/not_attachments/aws_zz_account_setting", "value": "アカウントの単位で設定する"},
		{"op": "add", "path": "/singletons/aws_zz_account_setting", "value": ["account-baseline"]},
	])
	with_id(ly001_with(d), "LY001") == {"LY001 [宣言の形] singletons.aws_zz_account_setting が Provider の schema にありません → 型名を直す"}
}

test_LY001_deny_singleton_not_classified_as_not_attachment if {
	d := object.union(fixture_decl, {"singletons": {"aws_s3_account_public_access_block": ["account-baseline"], "aws_ebs_encryption_by_default": ["account-baseline"]}})
	sch := object.union(fixture_schema, {"aws_ebs_encryption_by_default": {"arguments": ["enabled"], "deprecated": [], "blocks": []}})
	only_with(ly001_with_schema(d, sch), "singletons.aws_ebs_encryption_by_default は not_attachments にありません")
}

ly001_with_schema(d, sch) := with_id(msgs, "LY001") if {
	doc := fx("ok_module")
	msgs := deny with input as doc
		with data.layer_decl as d
		with data.layer_files as listed_of(doc)
		with data.hcl_parsed_files as parsed_of(doc)
		with data.hcl_block_counts as counts_of(doc)
		with data.layer_schema as sch
}

test_LY001_allow_singletons if {
	count(ly001_with(fixture_decl)) == 0
}

# fixture_internals（ADR-0102 決定12 のただし書き）の宣言の形。
ly001_fixture_internals(d) := with_id(denies_with(fx("LY206_allow_chain"), listed_of(fx("LY206_allow_chain")), d), "LY001")

u_owner_decl := object.union(fixture_decl, {"singletons": {"aws_s3_account_public_access_block": ["account-baseline", "u"]}})

test_LY001_allow_fixture_internals_of_owner if {
	count(ly001_fixture_internals(object.union(u_owner_decl, {"fixture_internals": {"u": ["i"]}}))) == 0
}

test_LY001_allow_fixture_internals_empty if {
	count(ly001_fixture_internals(fixture_decl)) == 0
}

test_LY001_deny_fixture_internals_not_object if {
	every bad in [null, [], "u", ["i"]] {
		only_with(ly001_fixture_internals(object.union(object.remove(u_owner_decl, ["fixture_internals"]), {"fixture_internals": bad})), "fixture_internals がオブジェクトではありません")
	}
}

test_LY001_deny_fixture_internals_missing if {
	only_with(ly001_fixture_internals(object.remove(u_owner_decl, ["fixture_internals"])), "fixture_internals がオブジェクトではありません")
}

test_LY001_deny_fixture_internals_names_malformed if {
	every bad in ["i", [], ["i", "i"], [1], [""], {"k": "i"}, ["a/b"], ["../x"], ["."], [".."], ["a\\b"], ["a\nb"], ["a${b}"], ["a b"]] {
		msgs := ly001_fixture_internals(object.union(u_owner_decl, {"fixture_internals": {"u": bad}}))
		count({m | some m in msgs; contains(m, "fixture_internals.u が、internal の module の名前の")}) == 1
	}
}

test_LY001_deny_fixture_internals_of_non_owner if {
	only_with(ly001_fixture_internals(object.union(fixture_decl, {"fixture_internals": {"u": ["i"]}})), "fixture_internals.u は singletons の持ち主ではありません")
}

test_LY001_deny_fixture_internals_orphan_module if {
	only_with(ly001_fixture_internals(object.union(u_owner_decl, {"fixture_internals": {"u": ["i", "gone"]}})), "usecases/u/internal/gone に .tf がありません")
}

# 入力を読めないときは、実在を判定できないので、module が無いとは言わない（LY004 が落とす）。
test_LY001_allow_fixture_internals_orphan_check_skipped_on_broken_input if {
	doc := fx("LY206_allow_chain")
	d := object.union(u_owner_decl, {"fixture_internals": {"u": ["i", "j"]}})
	msgs := denies_raw(doc, listed_of(doc), d, parsed_of(doc), {"modules/a/main.tf": 99})
	count(with_id(msgs, "LY004")) > 0
	count(with_id(msgs, "LY001")) == 0
}

# 名前は英数字と . _ - の1段である。形を通った名前が在るかどうかは、実在の検査が見る。
test_LY001_allow_fixture_internals_name_shapes if {
	msgs := ly001_fixture_internals(object.union(u_owner_decl, {"fixture_internals": {"u": ["i", "j", "a_b", "A.b", ".hidden"]}}))
	count(msgs) == 3
	every n in ["a_b", "A.b", ".hidden"] {
		some m in msgs
		contains(m, sprintf("usecases/u/internal/%s に .tf がありません", [n]))
	}
}
