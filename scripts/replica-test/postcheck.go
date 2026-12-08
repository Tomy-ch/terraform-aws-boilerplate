package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/leftover"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	// postcheckAttempts と postcheckInterval は、削除の後の照合が列挙を読み直す回数の上限と間隔。IAM と S3 の一覧は、消した
	// 直後に消した資源を返しうる（結果整合）。
	postcheckAttempts = 6
	postcheckInterval = 10 * time.Second
)

// postcheck は、掃除の削除（aws-nuke）と鍵の予約の後に、照合と同じ列挙と分類をやり直し、消してよい余剰が残っていない
// こと、消さない余剰が無いこと、照合が余剰とした鍵（作業ファイルの deletable の kms-key）がどれも削除待ちで予定日が
// 宣言の窓の内側にあることを確かめます。消してよい余剰が残るか、照合の鍵が削除待ちでない間は、postcheckInterval をおいて
// postcheckAttempts 回まで読み直し、最後の回の行だけを出す。照合の作業ファイルを leftover.Read で読めないか、region が
// 違えば、aws を起動せずに replica.ErrPrecondition にする。読み直しの後に、削除待ちと確かめた照合の鍵を参照する alias を1回だけ
// 読む（checkKeyAliases）。aws は読み取りだけを起動する。
func (j *job) postcheck() error {
	pre, _, err := leftover.Read(j.d.readFile, j.o.work, j.d.now())
	if err != nil {
		return xerrors.Join(replica.ErrPrecondition, err)
	}

	if pre.Region != j.o.region {
		return xerrors.Wrap(replica.ErrPrecondition, "余剰の region が -region と違います")
	}

	// 照合と違う宣言で読み直すと、照合が余剰とした種類（鍵）を列挙しないまま「残っていない」と読む。
	kinds := map[string]string{}
	for kind, kd := range j.decl.Kinds {
		kinds[kind] = kd.Delete
	}

	if !maps.Equal(pre.Kinds, kinds) || pre.Tags != keyTags(j.decl) {
		return xerrors.Wrap(replica.ErrPrecondition, "余剰の作業ファイルの種類か tag が、-decl の宣言と違います")
	}

	for attempt := 1; ; attempt++ {
		inv, err := enumerate(j.d.aws, j.decl, j.o.region, nil)
		if err != nil {
			return err
		}

		var buf bytes.Buffer

		r := replica.NewReport(&buf)
		settled, pending := checkPostcheck(r, j.decl, pre, inv, inv.targets, j.o.region, j.d.now())

		if settled || attempt == postcheckAttempts {
			j.r.Note(fmt.Sprintf("削除の後の列挙を %d 回読んだ（上限 %d 回）", attempt, postcheckAttempts))

			if err := j.r.Absorb(r, &buf); err != nil {
				return err
			}

			return j.checkKeyAliases(pending)
		}

		j.d.sleep(postcheckInterval)
	}
}

// checkPostcheck は、削除の後の列挙を照合の分類にかけ、消してよい余剰と消さない余剰が種類ごとに0件であることと、照合の
// 余剰 pre の鍵がどれも削除待ちで予定日が宣言の窓の内側にあることを確かめた行を出します。消してよい余剰が0件で、pre の
// 鍵がどれも削除待ちなら true を返す（読み直しても変わらない）。あわせて、pre の鍵のうち削除待ちと確かめたものを返す。
func checkPostcheck(r *replica.Report, d declaration, pre leftover.Set, inv inventory, targets map[string]string, region string, now time.Time) (bool, []string) {
	set, _ := classify(d, inv, targets, region, now)

	for _, t := range d.DeclaredKinds() {
		if n := len(set.IDs(t)); n > 0 {
			r.Fail("削除の後も、消してよい余剰が残っている", residueFields(t, "", n)...)
		} else {
			r.OK("削除の後に、消してよい余剰が残っていない", residueFields(t, "", 0)...)
		}
	}

	for _, t := range d.DeclaredKinds() {
		if n := set.Undeletable[t]; n > 0 {
			r.Fail("余剰: 所有の根拠を確かめられないか、消せない状態の資源が残っている（人が確かめる）", residueFields(t, "", n)...)
		}
	}

	settled := set.Count() == 0
	bad := 0
	pending := []string{}

	if _, ok := d.Kinds[keyKind]; !ok {
		return settled, pending
	}

	for _, id := range pre.IDs(keyKind) {
		i := slices.IndexFunc(inv.keys, func(k replicaKey) bool { return k.id == id })
		if i >= 0 && inv.keys[i].state == keyResidue(d).State {
			pending = append(pending, id)
		}

		switch {
		case i < 0:
			r.Fail("照合が余剰とした鍵が、削除の後の列挙に見えない", residueFields("kms-key", "", 1)...)
		case inv.keys[i].state != keyResidue(d).State:
			r.Fail("照合が余剰とした鍵が、削除待ちになっていない", residueFields("kms-key", inv.keys[i].state, 1)...)

			settled = false
		case !inWindow(d, inv.keys[i].deletion, now):
			r.Fail("照合が余剰とした鍵の削除の予定日が、宣言の日数の窓の外", residueFields("kms-key", inv.keys[i].state, 1)...)
		default:
			continue
		}

		bad++
	}

	if bad == 0 {
		r.OK("照合が余剰とした鍵は、どれも削除待ちで、予定日が宣言の日数の窓の内側", residueFields("kms-key", keyResidue(d).State, len(pre.IDs(keyKind)))...)
	}

	return settled, pending
}

// checkKeyAliases は、削除待ちと確かめた照合の鍵ごとに kms list-aliases --key-id を読み、その鍵を参照する alias が
// 1つでも在れば NG の行を出します（所有者が待機の内に削除を取り消す）。Aliases の欄が無いか
// null の応答と続きの頁（Truncated か NextMarker）は replica.ErrResponse に、要求の失敗はそのまま返す。識別子と alias の名前は
// 出さない。
func (j *job) checkKeyAliases(keys []string) error {
	n := 0

	for _, id := range keys {
		raw, err := j.d.aws("kms", "list-aliases", "--region", j.o.region, "--key-id", id, "--output", "json")
		if err != nil {
			return err
		}

		var body struct {
			Aliases    *[]json.RawMessage `json:"Aliases"`
			Truncated  bool               `json:"Truncated"`
			NextMarker string             `json:"NextMarker"`
		}

		switch {
		case json.Unmarshal(raw, &body) != nil || body.Aliases == nil:
			return xerrors.Wrap(replica.ErrResponse, "kms list-aliases --key-id")
		case body.Truncated || body.NextMarker != "":
			return xerrors.Wrap(replica.ErrResponse, "kms list-aliases --key-id: 続きの頁が在る")
		}

		if len(*body.Aliases) > 0 {
			n++
		}
	}

	if n > 0 {
		j.r.Fail("予約した鍵を参照する alias が在る（待機の内に所有者が削除を取り消す）", residueFields("kms-key", "", n)...)
	} else {
		j.r.OK("予約した鍵を参照する alias が無い", residueFields("kms-key", "", len(keys))...)
	}

	return nil
}
