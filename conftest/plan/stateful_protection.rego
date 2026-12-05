# ADR-0604 決定11-13（stateful な resource の保護）。保護の対象として宣言した型の削除・置換・管理からの除外と、
# 宣言した取り返しのつかない属性の変更を、root ごとの許可の宣言に載っていない限り落とす。別の resource と同じ設定を
# 書く引数（ADR-0402 決定17 の宣言）を書く変更は、許可の宣言によらず落とす。入力の path の basename（.json を除く）を root の名前として読む。
package plan.stateful_protection

import data.plan.lib

# 宣言が無ければ null にして、下の形の検査で落とす。参照のまま未定義にすると、どの規則も黙る。
default decl := null

decl := data.policy_plan.stateful_protection

root_of(path) := trim_suffix(base, ".json") if {
	parts := split(path, "/")
	base := parts[count(parts) - 1]
}

# 置換は actions に delete を含む（["delete", "create"] か ["create", "delete"]）。removed block の destroy = false は
# forget になり、実体を残したまま管理から外す。外した後の同じ型の作成が、実体の設定を黙って置き換えうる。
removals contains {"root": root_of(f.path), "path": f.path, "address": rc.address, "type": rc.type, "actions": rc.change.actions} if {
	some f in input
	some rc in f.contents.resource_changes
	object.get(rc, "mode", "managed") == "managed"
	some a in rc.change.actions
	a in {"delete", "forget"}
}

allowed(root, address) if {
	some a in object.get(decl.allow, root, [])
	a.address == address
}

matched(root, address) if {
	some r in removals
	r.root == root
	r.address == address
}

# plan の前の state に address の resource が在ること。state の無い root の plan は prior_state を持たず、どの address も
# state に無いと読む（Terraform は state が空なら prior_state を出さない）。
in_prior_state(f, address) if {
	walk(object.get(f.contents, ["prior_state", "values", "root_module"], {}), [path, m])
	module_path(path)
	is_object(m)
	some r in object.get(m, "resources", [])
	r.address == address
}

# root_module か、child_modules を辿った先の module だけを読む。resource の値の中の object を resource と読まない。
module_path(path) if {
	every i, p in path {
		module_step(i, p)
	}
}

module_step(i, p) if {
	i % 2 == 0
	p == "child_modules"
}

module_step(i, _) if i % 2 == 1

# 形の崩れた要素は removals にも許可の突き合わせにも現れないので、ここで落とす。
well_formed_change(rc) if {
	is_string(rc.address)
	is_string(rc.type)
	is_array(rc.change.actions)
}

# state-backend/ADR-0103 決定7（保持日数の短縮）。保護の対象に宣言した lifecycle で、有効な規則が版を消す
# 日数の最小か失効の日付の最早が、変更の前（priors）より早くなる変更を落とす。前に無ければ、どの値も早くなったと読む。
lifecycle_type := "aws_s3_bucket_lifecycle_configuration"

default shorten_allow := {}

shorten_allow := decl.shorten_allow if is_object(decl.shorten_allow)

# 日付は時刻の offset が混ざると文字列の順序が時刻の順序と一致しないので、ナノ秒に直して日数と同じ min で比べる。
limits(state, block, attr) := {n |
	some r in object.get(state, "rule", [])
	r.status == "Enabled"
	bs := object.get(r, block, [])
	is_array(bs)
	some b in bs
	n := limit_value(b[attr])
}

limit_value(v) := v if {
	is_number(v)
	v > 0
}

limit_value(v) := time.parse_rfc3339_ns(v) if {
	is_string(v)
	v != ""
}

# 読めない日付は、どの日付より早いかを決められない。
unreadable_date(state) if {
	some r in object.get(state, "rule", [])
	bs := object.get(r, "expiration", [])
	is_array(bs)
	some b in bs
	is_string(b.date)
	b.date != ""
	not time.parse_rfc3339_ns(b.date)
}

earlier(before, after, block, attr) if {
	count(limits(after, block, attr)) > 0
	count(limits(before, block, attr)) == 0
}

earlier(before, after, block, attr) if {
	count(limits(before, block, attr)) > 0
	min(limits(after, block, attr)) < min(limits(before, block, attr))
}

limit_attrs := [["noncurrent_version_expiration", "noncurrent_days"], ["expiration", "days"], ["expiration", "date"]]

protected_lifecycle(rc) if {
	object.get(rc, "mode", "managed") == "managed"
	rc.type == lifecycle_type
	rc.type in decl.protected_types
}

# 変更の前の値を持つ組。同じ address の更新と置換のほか、同じ plan で外した同じ型（address を替えた作成）と、作った同じ型を組にする。
priors contains {"f": f, "rc": rc, "before": rc.change.before} if {
	some f in input
	some rc in f.contents.resource_changes
	protected_lifecycle(rc)
	is_object(rc.change.before)
	is_object(rc.change.after)
}

priors contains {"f": f, "rc": rc, "before": gone.change.before} if {
	some f in input
	some rc in f.contents.resource_changes
	protected_lifecycle(rc)
	rc.change.actions == ["create"]
	is_object(rc.change.after)
	some gone in f.contents.resource_changes
	protected_lifecycle(gone)
	gone.address != rc.address
	some a in gone.change.actions
	a in {"delete", "forget"}
	is_object(gone.change.before)
}

reductions contains {"root": root_of(p.f.path), "path": p.f.path, "address": p.rc.address} if {
	some p in priors
	some pair in limit_attrs
	earlier(p.before, p.rc.change.after, pair[0], pair[1])
}

# 変更の後の値が apply まで決まらなければ、短くなるかを plan で読めない。
unknown_limit(au) if au == true

unknown_limit(au) if au.status == true

unknown_limit(au) if {
	some pair in limit_attrs
	bs := object.get(au, pair[0], [])
	bs == true
}

unknown_limit(au) if {
	some pair in limit_attrs
	bs := object.get(au, pair[0], [])
	is_array(bs)
	some b in bs
	unknown_block(b, pair[1])
}

unknown_block(b, _) if b == true

unknown_block(b, attr) if b[attr] == true

unknown_lifecycles contains {"path": p.f.path, "address": p.rc.address} if {
	some p in priors
	au := object.get(object.get(p.rc.change, "after_unknown", {}), "rule", [])
	au == true
}

unknown_lifecycles contains {"path": p.f.path, "address": p.rc.address} if {
	some p in priors
	au := object.get(object.get(p.rc.change, "after_unknown", {}), "rule", [])
	is_array(au)
	some r in au
	unknown_limit(r)
}

unknown_lifecycles contains {"path": p.f.path, "address": p.rc.address} if {
	some p in priors
	unreadable_date(p.rc.change.after)
}

# S3 は Bucket の lifecycle を1つの設定として置き換えるので、同じ Bucket の2つ目の lifecycle は先の規則を黙って
# 消す。bucket が plan で決まらない作成は突き合わせられない。
remaining_lifecycles contains {"f": f, "address": rc.address, "bucket": rc.change.after.bucket} if {
	some f in input
	some rc in f.contents.resource_changes
	protected_lifecycle(rc)
	is_object(rc.change.after)
	is_string(rc.change.after.bucket)
}

shared_buckets contains {"path": a.f.path, "bucket": a.bucket, "addresses": sort([a.address, b.address])} if {
	some a in remaining_lifecycles
	some b in remaining_lifecycles
	a.f.path == b.f.path
	a.bucket == b.bucket
	a.address < b.address
}

# 宣言が無ければ null にして、PLAN-STATE-00 で落とす。
default inline_decl := null

inline_decl := lib.inline_arguments

# 更新の前の値は、別の resource が書いた設定を読み戻したもの。
inline_writes contains {"path": f.path, "address": rc.address, "arg": arg} if {
	some f in input
	some rc in f.contents.resource_changes
	object.get(rc, "mode", "managed") == "managed"
	rc.type in decl.protected_types
	some arg, empty in inline_decl[rc.type]
	is_object(rc.change.after)
	object.get(rc.change.after, arg, empty) != baseline(rc.change, arg, empty)
}

inline_writes contains {"path": f.path, "address": rc.address, "arg": arg} if {
	some f in input
	some rc in f.contents.resource_changes
	object.get(rc, "mode", "managed") == "managed"
	rc.type in decl.protected_types
	some arg, _ in inline_decl[rc.type]
	not "delete" in rc.change.actions
	is_object(rc.change.before)
	lib.unknown_value(object.get(object.get(rc.change, "after_unknown", {}), arg, false))
}

baseline(change, arg, empty) := object.get(change.before, arg, empty) if {
	not "delete" in change.actions
	is_object(change.before)
}

baseline(change, _, empty) := empty if "delete" in change.actions

baseline(change, _, empty) := empty if not is_object(change.before)

shorten_allowed(root, address) if {
	some a in object.get(shorten_allow, root, [])
	a.address == address
}

shorten_matched(root, address) if {
	some r in reductions
	r.root == root
	r.address == address
}

shorten_matched(root, address) if {
	some r in image_reductions
	r.root == root
	r.address == address
}

# image-registry/ADR-0203（保持件数の短縮）。タグ付きのイメージを残す件数が、変更の前より少なくなる変更を落とす。
image_lifecycle_type := "aws_ecr_lifecycle_policy"

retained(state) := n if {
	is_object(state)
	is_string(state.policy)
	body := json.unmarshal(state.policy)
	ns := [r.selection.countNumber | some r in body.rules; r.selection.countType == "imageCountMoreThan"; is_number(r.selection.countNumber)]
	count(ns) > 0
	n := min(ns)
}

protected_image_lifecycle(rc) if {
	object.get(rc, "mode", "managed") == "managed"
	rc.type == image_lifecycle_type
	rc.type in decl.protected_types
}

image_priors contains {"f": f, "rc": rc, "before": rc.change.before} if {
	some f in input
	some rc in f.contents.resource_changes
	protected_image_lifecycle(rc)
	is_object(rc.change.before)
	is_object(rc.change.after)
}

image_priors contains {"f": f, "rc": rc, "before": gone.change.before} if {
	some f in input
	some rc in f.contents.resource_changes
	protected_image_lifecycle(rc)
	rc.change.actions == ["create"]
	is_object(rc.change.after)
	some gone in f.contents.resource_changes
	protected_image_lifecycle(gone)
	gone.address != rc.address
	some a in gone.change.actions
	a in {"delete", "forget"}
	is_object(gone.change.before)
	gone.change.before.repository == rc.change.after.repository
}

image_reductions contains {"root": root_of(p.f.path), "path": p.f.path, "address": p.rc.address} if {
	some p in image_priors
	retained(p.rc.change.after) < retained(p.before)
}

# 変更の後の件数を読めなければ、減るかを plan で読めない。
unknown_image_lifecycles contains {"path": p.f.path, "address": p.rc.address} if {
	some p in image_priors
	retained(p.before)
	not retained(p.rc.change.after)
}

# 作る lifecycle の repository が決まらなければ、同じ plan で外す lifecycle と組にできない。
unknown_image_lifecycles contains {"path": f.path, "address": rc.address} if {
	some f in input
	some rc in f.contents.resource_changes
	protected_image_lifecycle(rc)
	rc.change.actions == ["create"]
	is_object(rc.change.after)
	not is_string(object.get(rc.change.after, "repository", null))
}

verb(actions) := "置換" if count(actions) > 1

verb(actions) := "削除" if actions == ["delete"]

verb(actions) := "管理から除外" if actions == ["forget"]

# state Bucket と lifecycle の型を必ず含める（決定11、state-backend/ADR-0103 決定7）。宣言が崩れると、下の規則は未定義になって黙る。
well_formed(d) if {
	is_array(d.protected_types)
	"aws_s3_bucket" in d.protected_types
	lifecycle_type in d.protected_types
	image_lifecycle_type in d.protected_types
	every t in d.protected_types {
		is_string(t)
	}
	is_object(d.allow)
	every _, entries in d.allow {
		is_array(entries)
		every e in entries {
			is_string(e.address)
			is_string(e.reason)
			e.reason != ""
		}
	}
	is_object(object.get(d, "shorten_allow", {}))
	every _, entries in object.get(d, "shorten_allow", {}) {
		is_array(entries)
		every e in entries {
			is_string(e.address)
			is_string(e.reason)
			e.reason != ""
		}
	}
}

deny contains msg if {
	not inline_shape_ok
	msg := "[PLAN-STATE-00] 宣言の policy_plan.inline_arguments が、型ごとに空でない object（引数 → 書かないときの値 null か []）で documents と重ならない形ではありません"
}

inline_shape_ok if {
	lib.raw_inline_shape(data.policy_plan)
	lib.inline_arguments_shape(lib.effective_policy_plan)
}

deny contains msg if {
	not lib.layer_decl_ok
	msg := "[PLAN-STATE-00] 層の宣言 data.layer_decl（conftest/hcl/layer/decl.json）を読めていません。inline_arguments の一部はそこから導きます"
}

deny contains msg if {
	not well_formed(decl)
	msg := "[PLAN-STATE-00] 宣言の policy_plan.stateful_protection が、protected_types（aws_s3_bucket と aws_s3_bucket_lifecycle_configuration と aws_ecr_lifecycle_policy を含む）と allow・shorten_allow（root ごとの address と空でない reason の並び）の形を満たしていません"
}

deny contains msg if {
	some r in removals
	r.type in decl.protected_types
	not allowed(r.root, r.address)
	msg := sprintf("[PLAN-STATE-01] %s: 保護の対象 %s を%sします。意図した変更なら、root %s の許可の宣言に address と理由を足してください", [r.path, r.address, verb(r.actions), r.root])
}

deny contains msg if {
	some f in input
	root := root_of(f.path)
	some a in object.get(decl.allow, root, [])
	not matched(root, a.address)
	in_prior_state(f, a.address)
	msg := sprintf("[PLAN-STATE-02] %s: 許可の宣言 %s が、この plan のどの削除・置換・管理からの除外にも当たりません", [f.path, a.address])
}

# 削除・除外を当て終えた後に残った許可の項目。外した後の同じ型の作成を許したままにしない。
deny contains msg if {
	some f in input
	root := root_of(f.path)
	some a in object.get(decl.allow, root, [])
	not matched(root, a.address)
	not in_prior_state(f, a.address)
	msg := sprintf("[PLAN-STATE-11] %s: 許可の宣言 %s の address が、この plan の前の state に在りません。当て終えた削除・管理からの除外の項目なら取り除き、まだ作っていない resource の項目なら、作る変更が当たった後に足してください", [f.path, a.address])
}

deny contains msg if {
	some r in reductions
	not shorten_allowed(r.root, r.address)
	msg := sprintf("[PLAN-STATE-04] %s: %s が版を消す日数か日付を早めます。日数を過ぎた版はすぐに消えます。意図した変更なら、root %s の短縮の許可の宣言に address と理由を足してください", [r.path, r.address, r.root])
}

deny contains msg if {
	some u in unknown_image_lifecycles
	msg := sprintf("[PLAN-STATE-10] %s: %s がタグ付きのイメージを残す件数（imageCountMoreThan の countNumber）を plan で決めないか、読めない形にします。減るかを読めません。plan で決まる件数の規則にしてください", [u.path, u.address])
}

deny contains msg if {
	some r in image_reductions
	not shorten_allowed(r.root, r.address)
	msg := sprintf("[PLAN-STATE-09] %s: %s がタグ付きのイメージを残す件数を減らします。超えた分のイメージはすぐに消えます。意図した変更なら、root %s の短縮の許可の宣言に address と理由を足してください", [r.path, r.address, r.root])
}

deny contains msg if {
	some f in input
	root := root_of(f.path)
	some a in object.get(shorten_allow, root, [])
	not shorten_matched(root, a.address)
	msg := sprintf("[PLAN-STATE-05] %s: 短縮の許可の宣言 %s が、この plan のどの日数の短縮にも当たりません", [f.path, a.address])
}

deny contains msg if {
	some u in unknown_lifecycles
	msg := sprintf("[PLAN-STATE-06] %s: %s が版を消す日数か日付か規則の有効が plan で決まらないか、日付を RFC 3339 として読めず、短くなるかを読めません。plan で決まる RFC 3339 の値にしてください", [u.path, u.address])
}

deny contains msg if {
	some s in shared_buckets
	msg := sprintf("[PLAN-STATE-07] %s: %s と %s が同じ Bucket の lifecycle です。S3 は後に書いた方で先の規則を消します。1つにしてください", [s.path, s.addresses[0], s.addresses[1]])
}

deny contains msg if {
	some w in inline_writes
	msg := sprintf("[PLAN-STATE-08] %s: %s の %s を書く変更です。同じ設定は、それを書く別の resource で書いてください", [w.path, w.address, w.arg])
}

deny contains msg if {
	some f in input
	not is_array(object.get(f.contents, "resource_changes", null))
	msg := sprintf("[PLAN-STATE-03] %s: resource_changes が配列ではありません。plan の JSON の形を読めません", [f.path])
}

deny contains msg if {
	some f in input
	some i, rc in f.contents.resource_changes
	not well_formed_change(rc)
	msg := sprintf("[PLAN-STATE-03] %s: resource_changes[%d] が address・type・change.actions の形を満たしていません", [f.path, i])
}
