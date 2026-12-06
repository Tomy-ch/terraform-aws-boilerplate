# 既に state の鍵を持つアカウントへ出力の鍵を足す plan の宣言（data.policy_plan.state_backend.output_key_creating）。
# 出力の鍵の ARN を持つ文書（CI の role の inline policy、出力の2つの Bucket Policy）がその plan で決まらない。宣言があり、
# 期限の内で、その plan が宣言の出力の鍵を作るときだけ、正規の instance の決まらない文書の検査を止める
# （plan.state_backend_write_deny の 10、plan.resource_policy_exclusive の 03）。宣言の形と期限は
# plan.state_backend_write_deny の 00・11 が落とす。期限の形と上限は .github/*-bypass.toml と同じである。
package plan.lib

output_key_creating_decl := object.get(instance_sb_cfg, "output_key_creating", null)

day_ns := ((24 * 60) * 60) * 1000000000

# 期限の上限（今日から）。
output_key_creating_max_days := 90

# 期限はその日の終わり（UTC）まで有効。
output_key_creating_expiry_ns := time.parse_ns("2006-01-02", output_key_creating_decl.expires) + day_ns if {
	is_string(output_key_creating_decl.expires)
	regex.match(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`, output_key_creating_decl.expires)
}

well_formed_output_key_creating if {
	is_object(output_key_creating_decl)
	object.keys(output_key_creating_decl) == {"reason", "expires"}
	is_string(output_key_creating_decl.reason)
	trim_space(output_key_creating_decl.reason) != ""
	output_key_creating_expiry_ns
}

output_key_creating_expired if time.now_ns() >= output_key_creating_expiry_ns

output_key_creating_too_far if output_key_creating_expiry_ns > time.now_ns() + (output_key_creating_max_days + 1) * day_ns

output_key_address := object.get(instance_sb_cfg, "output_key", null)

output_key_created if {
	some c in changes
	c.rc.address == output_key_address
	c.rc.change.actions == ["create"]
}

# 正規の instance の、宣言で開く plan。メンバーの instance の作成の plan は creating が持つ。
output_key_creating(inst) if {
	inst.root == null
	well_formed_output_key_creating
	not output_key_creating_expired
	not output_key_creating_too_far
	output_key_created
}
