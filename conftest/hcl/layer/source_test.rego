package layer

call(name, source) := sprintf("module %q {\n  source = %q\n}\n", [name, source])

# LY206_allow_chain は、ADR-0102 決定17 の許可をすべて使う最小の木である。
test_LY201_allow_relative_paths if {
	count(with_id(denies(fx("LY206_allow_chain")), "LY201")) == 0
}

test_LY201_deny_variable_source if {
	msgs := denies(fx("LY201_deny_variable_source"))
	count(with_id(msgs, "LY201")) == 1
}

test_LY201_deny_registry_source if {
	count(with_id(denies(fx("LY201_deny_registry_source")), "LY201")) == 1
}

test_LY201_deny_git_source if {
	count(with_id(denies(fx("LY201_deny_git_source")), "LY201")) == 1
}

test_LY201_deny_url_source if {
	count(with_id(denies(fx("LY201_deny_url_source")), "LY201")) == 1
}

test_LY201_deny_s3_source if {
	count(with_id(denies(fx("LY201_deny_s3_source")), "LY201")) == 1
}

test_LY201_deny_github_shorthand if {
	count(with_id(denies(fx("LY201_deny_github_shorthand")), "LY201")) == 1
}

test_LY201_deny_missing_source if {
	count(with_id(denies(fx("LY201_deny_missing_source")), "LY201")) == 1
}

test_LY202_allow_parent_reference if {
	count(with_id(denies(fx("LY206_allow_chain")), "LY202")) == 0
}

test_LY202_deny_outside_root if {
	msgs := denies(fx("LY202_deny_outside_root"))
	some m in with_id(msgs, "LY202")
	contains(m, "../../../outside")
}

test_LY203_allow_every_permitted_direction if {
	count(with_id(denies(fx("LY206_allow_chain")), "LY203")) == 0
}

test_LY203_deny_env_to_module if {
	some m in with_id(denies(fx("LY203_deny_env_to_module")), "LY203")
	contains(m, "modules/a")
}

test_LY203_deny_env_to_internal if {
	count(with_id(denies(fx("LY203_deny_env_to_internal")), "LY203")) == 1
}

test_LY203_deny_usecase_to_other_usecase if {
	count(with_id(denies(fx("LY203_deny_usecase_to_other_usecase")), "LY203")) == 1
}

test_LY203_deny_usecase_to_other_internal if {
	count(with_id(denies(fx("LY203_deny_usecase_to_other_internal")), "LY203")) == 1
}

test_LY203_deny_usecase_to_env if {
	count(with_id(denies(fx("LY203_deny_usecase_to_env")), "LY203")) == 1
}

test_LY203_deny_internal_to_other_usecase_internal if {
	count(with_id(denies(fx("LY203_deny_internal_to_other_usecase_internal")), "LY203")) == 1
}

test_LY203_deny_module_to_usecase if {
	count(with_id(denies(fx("LY203_deny_module_to_usecase")), "LY203")) == 1
}

test_LY203_deny_module_to_internal if {
	count(with_id(denies(fx("LY203_deny_module_to_internal")), "LY203")) == 1
}

test_LY203_deny_reference_to_other_usecase if {
	count(with_id(denies(fx("LY203_deny_reference_to_other_usecase")), "LY203")) == 1
}

test_LY203_deny_reference_to_module if {
	count(with_id(denies(fx("LY203_deny_reference_to_module")), "LY203")) == 1
}

test_LY204_allow_existing_target if {
	count(with_id(denies(fx("LY206_allow_chain")), "LY204")) == 0
}

test_LY204_deny_missing_target if {
	some m in with_id(denies(fx("LY204_deny_missing_target")), "LY204")
	contains(m, "modules/zzz")
}

test_LY205_allow_resource_only_in_unplaced_dir if {
	count(with_id(denies(fx("LY205_allow_resource_only_in_unplaced_dir")), "LY205")) == 0
}

test_LY205_deny_call_from_nested_module_dir if {
	some m in with_id(denies(fx("LY205_deny_call_from_nested_module_dir")), "LY205")
	contains(m, "modules/a/sub/main.tf")
}

test_LY205_deny_call_from_deep_internal if {
	count(with_id(denies(fx("LY205_deny_call_from_deep_internal")), "LY205")) == 1
}

test_LY205_deny_call_from_env_dir_itself if {
	count(with_id(denies(fx("LY205_deny_call_from_env_dir_itself")), "LY205")) == 1
}

test_LY206_allow_chain if {
	count(with_id(denies(fx("LY206_allow_chain")), "LY206")) == 0
}

test_LY206_deny_module_cycle if {
	msgs := with_id(denies(fx("LY206_deny_module_cycle")), "LY206")
	count(msgs) == 2
	some ma in msgs
	contains(ma, "LY206 [循環] modules/a の")
	some mb in msgs
	contains(mb, "LY206 [循環] modules/b の")
}

test_LY206_deny_internal_cycle if {
	msgs := with_id(denies(fx("LY206_deny_internal_cycle")), "LY206")
	count(msgs) == 2
	some mi in msgs
	contains(mi, "usecases/u/internal/i の")
	some mj in msgs
	contains(mj, "usecases/u/internal/j の")
}

test_LY206_deny_self_call if {
	msgs := with_id(denies(fx("LY206_deny_self_call")), "LY206")
	count(msgs) == 1
	some m in msgs
	contains(m, "modules/b の")
}

test_LY206_deny_three_node_cycle if {
	count(with_id(denies(fx("LY206_deny_three_node_cycle")), "LY206")) == 3
}

test_LY201_deny_interpolated_relative_source if {
	count(with_id(denies(fx("LY201_deny_interpolated_relative_source_1")), "LY201")) == 1
	count(with_id(denies(fx("LY201_deny_interpolated_relative_source_2")), "LY201")) == 1
}

test_LY201_deny_non_string_source if {
	count(with_id(denies(fx("LY201_deny_non_string_source_1")), "LY201")) == 1
	count(with_id(denies(fx("LY201_deny_non_string_source_2")), "LY201")) == 1
}

test_LY203_deny_module_to_unplaced_dir if {
	msgs := with_id(denies(fx("LY203_deny_module_to_unplaced_dir")), "LY203")
	some m in msgs
	contains(m, "modules/a/sub")
}

test_LY203_deny_env_to_env if {
	count(with_id(denies(fx("LY203_deny_env_to_env")), "LY203")) == 1
}

test_LY203_deny_env_to_reference if {
	count(with_id(denies(fx("LY203_deny_env_to_reference")), "LY203")) == 1
}

test_LY203_deny_internal_to_usecase if {
	count(with_id(denies(fx("LY203_deny_internal_to_usecase")), "LY203")) == 1
}

test_LY203_deny_usecase_to_reference if {
	count(with_id(denies(fx("LY203_deny_usecase_to_reference")), "LY203")) == 1
}

test_LY203_deny_reference_to_own_internal if {
	count(with_id(denies(fx("LY203_deny_reference_to_own_internal")), "LY203")) == 1
}

# root の検査（conftest/hcl/root）は、env の root が usecases/<名前> だけを呼ぶことをこの規則に任せる。
test_LY203_deny_env_to_local_module if {
	msgs := with_id(denies(fx("LY203_deny_env_to_local_module")), "LY203")
	some m in msgs
	contains(m, "env/dev/sub")
}

test_LY203_deny_env_to_identity_root if {
	msgs := with_id(denies(fx("LY203_deny_env_to_identity_root")), "LY203")
	some m in msgs
	contains(m, "env/dev/identity")
}

test_LY203_deny_env_to_repository_root if {
	count(with_id(denies(fx("LY203_deny_env_to_repository_root")), "LY203")) == 1
}

# 構文として読んだ .tf があれば、block が無くても module のディレクトリである。
test_LY204_allow_module_dir_with_comment_only_tf if {
	count(with_id(denies(fx("LY204_allow_module_dir_with_comment_only_tf")), "LY204")) == 0
}

# .tftest.hcl だけを持つディレクトリは、構成の .tf を持たないので module の先ではない。
test_LY204_deny_source_dir_with_only_tftest if {
	only_with(with_id(denies(fx("LY204_deny_source_dir_with_only_tftest")), "LY204"), "usecases/u/internal/i")
}

# 検証の fixture（usecases/<use-case>/tests/integration/<名前>）は、それを持つユースケースの root だけを呼ぶ。
# provider と resource を持ってよく、usecase 直下の規則（LY101・LY102）に当たらない。
test_LY203_allow_fixture_to_own_usecase if {
	msgs := denies(fx("LY203_allow_fixture_to_own_usecase"))
	count(with_id(msgs, "LY203")) == 0
	count(with_id(msgs, "LY205")) == 0
	count(with_id(msgs, "LY101")) == 0
	count(with_id(msgs, "LY102")) == 0
}

test_LY203_deny_fixture_to_other_usecase if {
	only_with(with_id(denies(fx("LY203_deny_fixture_to_other_usecase")), "LY203"), "（fixture）の module.v が usecases/v を指します")
}

test_LY203_deny_fixture_to_module if {
	only_with(with_id(denies(fx("LY203_deny_fixture_to_module")), "LY203"), "（fixture）の module.a が modules/a を指します")
}

# 自分の internal を呼べるのは、アカウントかリージョンに1つの型の持ち主（宣言の singletons）のユースケースの fixture が、
# 宣言の fixture_internals が名指す module を呼ぶときだけである。
test_LY203_deny_fixture_to_own_internal if {
	only_with(with_id(denies(fx("LY203_deny_fixture_to_own_internal")), "LY203"), "（fixture）の module.i が usecases/u/internal/i を指します")
}

u_owns_singleton := object.union(fixture_decl, {
	"singletons": {"aws_s3_account_public_access_block": ["account-baseline", "u"]},
	"fixture_internals": {"u": ["i", "j"]},
})

as_owner(name) := denies_with(fx(name), listed_of(fx(name)), u_owns_singleton)

ly203_as_owner(name) := with_id(as_owner(name), "LY203")

to_own_internal := "（fixture）の module.i が usecases/u/internal/i を指します"

test_LY203_allow_singleton_owner_fixture_to_declared_internal if {
	msgs := as_owner("LY203_deny_fixture_to_own_internal")
	every id in ["LY001", "LY202", "LY203", "LY204", "LY205", "LY207", "LY208"] {
		count(with_id(msgs, id)) == 0
	}
}

# 持ち主の fixture が root を呼ぶ形は、そのまま通る。
test_LY203_allow_singleton_owner_fixture_to_root if {
	count(ly203_as_owner("LY203_allow_fixture_to_own_usecase")) == 0
}

# 持ち主は、singletons のどの型の持ち主でもよい。
test_LY203_allow_owner_of_another_singleton_type if {
	d := object.union(u_owns_singleton, {
		"singletons": {"aws_s3_account_public_access_block": ["account-baseline"], "aws_vpc": ["u"]},
		"not_attachments": {"aws_vpc": "アカウントの単位で設定する"},
	})
	doc := fx("LY203_deny_fixture_to_own_internal")
	count(with_id(denies_with(doc, listed_of(doc), d), "LY203")) == 0
}

# 宣言が名指さない internal は、持ち主の fixture でも呼べない。
test_LY203_deny_singleton_owner_fixture_to_undeclared_internal if {
	d := object.union(object.remove(u_owns_singleton, ["fixture_internals"]), {"fixture_internals": {"u": ["j"]}})
	doc := fx("LY203_deny_fixture_to_own_internal")
	only_with(with_id(denies_with(doc, listed_of(doc), d), "LY203"), to_own_internal)
}

test_LY203_deny_singleton_owner_without_fixture_internals_entry if {
	d := object.union(object.remove(u_owns_singleton, ["fixture_internals"]), {"fixture_internals": {}})
	doc := fx("LY203_deny_fixture_to_own_internal")
	only_with(with_id(denies_with(doc, listed_of(doc), d), "LY203"), to_own_internal)
}

# ほかのユースケースの宣言が名指す名前は借りられない。
test_LY203_deny_singleton_owner_fixture_to_internal_declared_for_other_usecase if {
	d := object.union(object.remove(u_owns_singleton, ["singletons", "fixture_internals"]), {
		"singletons": {"aws_s3_account_public_access_block": ["account-baseline", "u", "v"]},
		"fixture_internals": {"u": ["j"], "v": ["i"]},
	})
	doc := fx("LY203_deny_fixture_to_internal_declared_for_other_usecase")
	msgs := denies_with(doc, listed_of(doc), d)
	only_with(with_id(msgs, "LY203"), to_own_internal)
	count(with_id(msgs, "LY001")) == 0
}

# 形の崩れた型の持ち主は数えないが、ほかの型の正しい持ち主は数える。
test_LY203_allow_owner_of_well_formed_type_beside_malformed_type if {
	d := object.union(object.remove(u_owns_singleton, ["singletons"]), {
		"singletons": {"aws_s3_account_public_access_block": ["u", 1], "aws_vpc": ["u"]},
		"not_attachments": {"aws_vpc": "アカウントの単位で設定する"},
	})
	doc := fx("LY203_deny_fixture_to_own_internal")
	count(with_id(denies_with(doc, listed_of(doc), d), "LY203")) == 0
}

test_LY203_deny_owner_only_of_malformed_type if {
	d := object.union(object.remove(u_owns_singleton, ["singletons"]), {
		"singletons": {"aws_s3_account_public_access_block": ["u", 1], "aws_vpc": ["v"]},
		"not_attachments": {"aws_vpc": "アカウントの単位で設定する"},
	})
	doc := fx("LY203_deny_fixture_to_own_internal")
	only_with(with_id(denies_with(doc, listed_of(doc), d), "LY203"), to_own_internal)
}

# 宣言の形が崩れているとき、例外は開かない。
test_LY203_deny_fixture_to_own_internal_with_malformed_declaration if {
	doc := fx("LY203_deny_fixture_to_own_internal")
	every bad in [
		{"singletons": {}},
		{"singletons": null},
		{"singletons": [["u"]]},
		{"singletons": {"aws_s3_account_public_access_block": "u"}},
		{"singletons": {"aws_s3_account_public_access_block": {"k": "u"}}},
		{"singletons": {"aws_s3_account_public_access_block": []}},
		{"singletons": {"aws_s3_account_public_access_block": ["u", 1]}},
		{"singletons": {"aws_s3_account_public_access_block": ["u", "u"]}},
		{"fixture_internals": null},
		{"fixture_internals": [["i"]]},
		{"fixture_internals": {"u": "i"}},
		{"fixture_internals": {"u": {"k": "i"}}},
		{"fixture_internals": {"u": ["i", "i"]}},
		{"fixture_internals": {"u": ["i", 1]}},
	] {
		d := object.union(object.remove(u_owns_singleton, object.keys(bad)), bad)
		only_with(with_id(denies_with(doc, listed_of(doc), d), "LY203"), to_own_internal)
	}
}

test_LY203_deny_fixture_to_own_internal_without_declaration_keys if {
	doc := fx("LY203_deny_fixture_to_own_internal")
	every k in ["singletons", "fixture_internals"] {
		d := object.remove(u_owns_singleton, [k])
		only_with(with_id(denies_with(doc, listed_of(doc), d), "LY203"), to_own_internal)
	}
}

# 例外が開くのは、元が fixture で先が自分の internal のときだけである。
test_LY203_deny_singleton_owner_fixture_to_other_usecase_internal if {
	only_with(ly203_as_owner("LY203_deny_fixture_to_other_usecase_internal"), "（fixture）の module.k が usecases/v/internal/k を指します")
}

# 名前が同じでも、ほかのユースケースの internal は呼べない。
test_LY203_deny_singleton_owner_fixture_to_other_usecase_same_name_internal if {
	only_with(ly203_as_owner("LY203_deny_fixture_to_other_usecase_same_name_internal"), "（fixture）の module.i が usecases/v/internal/i を指します")
}

test_LY203_deny_singleton_owner_fixture_to_own_reference if {
	only_with(ly203_as_owner("LY203_deny_fixture_to_own_reference"), "（fixture）の module.r が usecases/u/reference を指します")
}

test_LY203_deny_singleton_owner_fixture_to_other_fixture if {
	only_with(ly203_as_owner("LY203_deny_fixture_to_other_fixture"), "（fixture）の module.y が usecases/u/tests/integration/y を指します")
}

test_LY203_deny_singleton_owner_reference_to_own_internal if {
	only_with(ly203_as_owner("LY203_deny_reference_to_own_internal"), "（reference）")
}

# --- LY207: 検証の fixture が呼ぶ module は1つまで ---

ly207_count(dir) := sprintf("LY207 [fixture の呼び出しの数] %s（fixture）が module を 2 つ呼びます", [dir])

test_LY207_deny_fixture_two_root_calls if {
	only_with(with_id(denies(fx("LY207_deny_fixture_two_root_calls")), "LY207"), ly207_count("usecases/u/tests/integration/x"))
}

test_LY207_deny_singleton_owner_fixture_root_and_own_internal if {
	msgs := as_owner("LY207_deny_fixture_root_and_own_internal")
	only_with(with_id(msgs, "LY207"), ly207_count("usecases/u/tests/integration/x"))
	count(with_id(msgs, "LY203")) == 0
}

# 宣言が名指す internal でも、2つは呼べない。先は許すので、落とすのは数だけである。
test_LY207_deny_singleton_owner_fixture_two_declared_internals if {
	msgs := as_owner("LY207_deny_fixture_two_declared_internals")
	only_with(with_id(msgs, "LY207"), ly207_count("usecases/u/tests/integration/x"))
	count(with_id(msgs, "LY203")) == 0
}

# --- LY208: 名指した internal から届く internal も、宣言に在ること ---

# fixture の木では usecases/u/internal/i が usecases/u/internal/j を呼ぶ。
test_LY208_deny_declared_internal_reaches_undeclared_internal if {
	d := object.union(object.remove(u_owns_singleton, ["fixture_internals"]), {"fixture_internals": {"u": ["i"]}})
	doc := fx("LY203_deny_fixture_to_own_internal")
	only_with(with_id(denies_with(doc, listed_of(doc), d), "LY208"), "usecases/u/internal/i は fixture_internals.u が名指す module ですが、宣言に無い usecases/u/internal/j に届きます")
}

test_LY208_allow_reached_internal_declared if {
	count(with_id(as_owner("LY203_deny_fixture_to_own_internal"), "LY208")) == 0
}

# 直に呼ぶ先だけでなく、その先から届く internal も見る。宣言済みの i と j のどちらからも、宣言に無い k に届く。
test_LY208_deny_transitive_reach if {
	msgs := with_id(as_owner("LY208_deny_transitive_reach"), "LY208")
	count(msgs) == 2
	only_with({m | some m in msgs; contains(m, "usecases/u/internal/i は")}, "宣言に無い usecases/u/internal/k に届きます")
	only_with({m | some m in msgs; contains(m, "usecases/u/internal/j は")}, "宣言に無い usecases/u/internal/k に届きます")
}

test_LY208_deny_name_declared_only_for_other_usecase if {
	d := object.union(object.remove(u_owns_singleton, ["singletons", "fixture_internals"]), {
		"singletons": {"aws_s3_account_public_access_block": ["account-baseline", "u", "v"]},
		"fixture_internals": {"u": ["i", "j"], "v": ["k"]},
	})
	doc := fx("LY208_deny_transitive_reach")
	count(with_id(denies_with(doc, listed_of(doc), d), "LY208")) == 2
}

# fixture がまだ呼んでいなくても、宣言が名指す module から見る。LY206_allow_chain の木に fixture は無い。
test_LY208_deny_without_fixture if {
	d := object.union(object.remove(u_owns_singleton, ["fixture_internals"]), {"fixture_internals": {"u": ["i"]}})
	doc := fx("LY206_allow_chain")
	only_with(with_id(denies_with(doc, listed_of(doc), d), "LY208"), "宣言に無い usecases/u/internal/j に届きます")
}

# ほかのユースケースの internal に届くことは LY203 が落とし、宣言に足せとは言わない。
test_LY208_allow_reach_into_other_usecase if {
	msgs := as_owner("LY208_allow_reach_into_other_usecase")
	count(with_id(msgs, "LY208")) == 0
	only_with(with_id(msgs, "LY203"), "usecases/u/internal/j/main.tf（internal）の module.k が usecases/v/internal/k を指します")
}

# 一般 module に届くことは見ない。
test_LY208_allow_declared_leaf_internal if {
	d := object.union(object.remove(u_owns_singleton, ["fixture_internals"]), {"fixture_internals": {"u": ["j"]}})
	doc := fx("LY203_deny_fixture_to_own_internal")
	count(with_id(denies_with(doc, listed_of(doc), d), "LY208")) == 0
}

# 数は fixture のディレクトリごとに数える。ファイルを分けても足し、別の fixture の分は足さない。
test_LY207_deny_fixture_calls_split_across_files if {
	only_with(with_id(denies(fx("LY207_deny_fixture_calls_split_across_files")), "LY207"), ly207_count("usecases/u/tests/integration/x"))
}

test_LY207_allow_two_fixtures_one_call_each if {
	msgs := denies(fx("LY207_allow_two_fixtures_one_call_each"))
	count(with_id(msgs, "LY207")) == 0
	count(with_id(msgs, "LY203")) == 0
}

# module を呼ばない fixture（backend への書き込みや入力の検査だけを確かめるもの）は数の検査に当たらない。
test_LY207_allow_fixture_without_module_call if {
	msgs := denies(fx("LY207_allow_fixture_without_module_call"))
	count(with_id(msgs, "LY207")) == 0
}

test_LY207_allow_fixture_one_call if {
	count(with_id(denies(fx("LY203_allow_fixture_to_own_usecase")), "LY207")) == 0
}

test_LY203_deny_fixture_to_own_reference if {
	only_with(with_id(denies(fx("LY203_deny_fixture_to_own_reference")), "LY203"), "（fixture）の module.r が usecases/u/reference を指します")
}

test_LY203_deny_fixture_to_other_fixture if {
	only_with(with_id(denies(fx("LY203_deny_fixture_to_other_fixture")), "LY203"), "（fixture）の module.y が usecases/u/tests/integration/y を指します")
}

# 自分の root を呼ぶことは、ほかの先を足すことを許さない。先（LY203）と数（LY207）の両方で落ちる。
test_LY203_deny_fixture_extra_call if {
	msgs := denies(fx("LY203_deny_fixture_extra_call"))
	only_with(with_id(msgs, "LY203"), "（fixture）の module.a が modules/a を指します")
	only_with(with_id(msgs, "LY207"), ly207_count("usecases/u/tests/integration/x"))
}

test_LY203_deny_env_to_fixture if {
	only_with(with_id(denies(fx("LY203_deny_env_to_fixture")), "LY203"), "env/dev/sub/main.tf（env）の module.x が usecases/u/tests/integration/x を指します")
}

test_LY203_deny_usecase_to_fixture if {
	only_with(with_id(denies(fx("LY203_deny_usecase_to_fixture")), "LY203"), "usecases/u/caller.tf（usecase）の module.x が usecases/u/tests/integration/x を指します")
}

test_LY203_deny_internal_to_fixture if {
	only_with(with_id(denies(fx("LY203_deny_internal_to_fixture")), "LY203"), "usecases/u/internal/j/caller.tf（internal）の module.x が usecases/u/tests/integration/x を指します")
}

test_LY203_deny_reference_to_fixture if {
	only_with(with_id(denies(fx("LY203_deny_reference_to_fixture")), "LY203"), "usecases/u/reference/caller.tf（reference）の module.x が usecases/u/tests/integration/x を指します")
}

test_LY203_deny_module_to_fixture if {
	only_with(with_id(denies(fx("LY203_deny_module_to_fixture")), "LY203"), "modules/b/caller.tf（module）の module.x が usecases/u/tests/integration/x を指します")
}

# fixture の層は tests/integration の直下の1段だけである。
test_LY205_deny_call_from_deep_fixture if {
	only_with(with_id(denies(fx("LY205_deny_call_from_deep_fixture")), "LY205"), "usecases/u/tests/integration/x/y/main.tf")
}

test_LY205_deny_call_from_shallow_fixture if {
	only_with(with_id(denies(fx("LY205_deny_call_from_shallow_fixture_1")), "LY205"), "usecases/u/tests/integration/main.tf")
	only_with(with_id(denies(fx("LY205_deny_call_from_shallow_fixture_2")), "LY205"), "usecases/u/tests/main.tf")
}

test_LY205_deny_call_from_non_integration_test_dir if {
	only_with(with_id(denies(fx("LY205_deny_call_from_non_integration_test_dir")), "LY205"), "usecases/u/tests/unit/x/main.tf")
}

security_tooling_decl := object.union(object.remove(fixture_decl, ["singletons"]), {
	"not_attachments": {"aws_macie2_account": "アカウントかリージョンの単位で設定する"},
	"singletons": {"aws_s3_account_public_access_block": ["account-baseline"], "aws_macie2_account": ["security-tooling"]},
	"fixture_internals": {"security-tooling": ["finding-notification"]},
})

security_tooling_denies(name, d) := result if {
	doc := fx(name)
	result := deny with input as doc
		with data.layer_decl as d
		with data.layer_files as listed_of(doc)
		with data.hcl_parsed_files as parsed_of(doc)
		with data.hcl_block_counts as counts_of(doc)
		with data.layer_schema as object.union(fixture_schema, {"aws_macie2_account": {"arguments": ["status"], "deprecated": [], "blocks": []}})
}

as_security_tooling(name) := security_tooling_denies(name, security_tooling_decl)

test_LY203_allow_security_tooling_fixture_to_finding_notification if {
	msgs := as_security_tooling("LY203_allow_security_tooling_fixture_to_finding_notification")
	every id in ["LY001", "LY202", "LY203", "LY204", "LY205", "LY207", "LY208", "LY306", "LY401"] {
		count(with_id(msgs, id)) == 0
	}
}

# 同じ fixture を、宣言の名指しを外して評価すると、その呼び出しを名指す LY203 が1件になる（呼び出しを評価していること）。
test_LY203_deny_security_tooling_fixture_without_declaration if {
	d := object.union(object.remove(security_tooling_decl, ["fixture_internals"]), {"fixture_internals": {}})
	msgs := security_tooling_denies("LY203_allow_security_tooling_fixture_to_finding_notification", d)
	only_with(with_id(msgs, "LY203"), "（fixture）の module.finding_notification が usecases/security-tooling/internal/finding-notification を指します")
}

test_LY203_deny_security_tooling_fixture_to_undeclared_internal if {
	msgs := as_security_tooling("LY203_deny_security_tooling_fixture_to_undeclared_internal")
	only_with(with_id(msgs, "LY203"), "（fixture）の module.finding_notification が usecases/security-tooling/internal/macie を指します")
	count(with_id(msgs, "LY001")) == 0
}
