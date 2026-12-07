package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/awstime"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/leftover"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	// pendingWindowDays は、鍵の削除の予約の待機の日数（ADR-0702 決定26）。
	pendingWindowDays = 30
	// scheduleTolerance は、予約の応答の予定日を、いまから pendingWindowDays 日後と比べる窓の片側の幅。
	scheduleTolerance = 24 * time.Hour
	keyStatePending   = "PendingDeletion"
)

// schedulable は、予約してよい鍵の状態。ほかの状態（作成中・取り込み待ち・複製の削除待ちなど）の鍵は予約しない。
var schedulable = []string{"Enabled", "Disabled"}

// keyKind は、鍵の種類の公開の語（余剰の作業ファイルの deletable の key）。
const keyKind = "kms-key"

var (
	errSchedule = xerrors.New("❌ 鍵の削除の予約を判定できません")
	errKeyTags  = xerrors.New("❌ 鍵の tag が、照合が所有の根拠にした tag と合わない（予約しない）")
	errKeyAlias = xerrors.New("❌ 鍵を参照する alias が残っている（予約しない。鍵の削除は alias も消す）")
)

// scheduleKey の結果。
const (
	keyScheduled = iota // 予約した
	keyPending          // 既に削除待ちなので予約し直さなかった
	keyRefused          // 予約してよくない鍵なので予約しなかったか、予約の応答が期待と違った（NG の行を出した）
)

type keyMeta struct {
	account  string
	manager  string
	state    string
	multi    bool
	deletion time.Time
}

// scheduleKeys は、照合の余剰の鍵の削除を、1本ずつ状態を読み直してから pendingWindowDays 日で予約します。guard と削除
// （nuke -mode remove）の結果がどちらも 0 のときだけ aws を起動する —— 削除が消せないものを残した（1）run では、残った
// ものが Bucket か role か alias かをこの段は区別できず、消せなかった Bucket がその鍵を使いうるので何も予約しない（この
// 段は前提の欠けとして2を書く）。予約の前に、照合が消さない余剰とした Bucket が在れば何も読まずに errSchedule にし、
// s3api list-buckets を読んで
// 複製の run の接頭辞（作業ファイルの tags）で始まる Bucket が1つでも在れば、どの鍵も読まず予約もせずに errSchedule に
// する（一覧の失敗と読めない応答も同じ）—— 照合の余剰に無かった複製の Bucket も、その鍵を使いうる。鍵ごとの要求の失敗は、
// 残りの鍵の予約を続けてから errSchedule にする。予約した鍵の ✅ の行は、応答が期待どおりの鍵が1本以上あるときだけ出す。
func (j *job) scheduleKeys() error {
	if err := requireResult(j.d.readFile, j.o.work, stepGuard, 0); err != nil {
		return err
	}

	if err := requireResult(j.d.readFile, j.o.work, stepRemove, 0); err != nil {
		return err
	}

	g, s, err := j.readChecked()
	if err != nil {
		return err
	}

	j.o.region = g.Region

	if len(s.IDs(keyKind)) == 0 {
		j.r.ok("削除を予約する余剰の鍵が0件", keyFields("", 0)...)

		return nil
	}

	// 鍵を使いうる種類（種類の表の UsesKey）は Bucket だけ。その種類を足すときは、ここと下の残りの確かめを広げる。
	if n := s.Undeletable["s3-bucket"]; n > 0 {
		j.r.fail("照合が消さない余剰とした Bucket が在る（その Bucket が鍵を使いうるので、鍵を予約しない）", publicdiag.Field{Name: "kind", Value: "residue"},
			publicdiag.Field{Name: "resource", Value: "s3-bucket"}, publicdiag.Field{Name: "count", Value: strconv.Itoa(n)})

		return xerrors.Wrap(errSchedule, "消さない余剰の Bucket が在る")
	}

	n, err := j.remainingBuckets(s.Tags.RunPrefix)
	if err != nil {
		return err
	}

	if n > 0 {
		j.r.fail("複製の Bucket が削除の後も残っている（鍵を予約しない）", publicdiag.Field{Name: "kind", Value: "residue"},
			publicdiag.Field{Name: "resource", Value: "s3-bucket"}, publicdiag.Field{Name: "count", Value: strconv.Itoa(n)})

		return xerrors.Wrap(errSchedule, "複製の Bucket が残っている")
	}

	counts := map[int]int{}
	undecided := 0

	for _, id := range s.IDs(keyKind) {
		outcome, err := j.scheduleKey(g, s.Tags, id)

		var ae *awsError

		switch {
		case errors.As(err, &ae):
			j.r.fail("鍵の読み取りか予約の要求が失敗した", ae.fields...)

			undecided++
		case err != nil:
			j.r.fail(err.Error())

			undecided++
		default:
			counts[outcome]++
		}
	}

	if n := counts[keyScheduled]; n > 0 {
		j.r.ok(fmt.Sprintf("鍵の削除を %d 日で予約した", pendingWindowDays), keyFields(keyStatePending, n)...)
	}

	if n := counts[keyPending]; n > 0 {
		j.r.note("既に削除待ちの鍵は予約し直さない", keyFields(keyStatePending, n)...)
	}

	if undecided > 0 {
		return xerrors.Wrapf(errSchedule, "%d 本", undecided)
	}

	return nil
}

// remainingBuckets は、s3api list-buckets を読み、名前が複製の run の接頭辞 prefix で始まる Bucket の数を返します。Buckets の欄が無いか null か
// 0件の応答（sandbox には常駐の Bucket が在る）、Name の欠けたか空の要素、続きの頁（ContinuationToken）は errResponse に、
// 要求の失敗はそのまま返す。aws-nuke の削除の段は、再列挙に見えない Bucket を消えたと数え、S3Bucket の列挙は
// GetBucketTagging に失敗した Bucket を黙って落とすので、削除の結果が 0 でも Bucket が残りうる。
func (j *job) remainingBuckets(prefix string) (int, error) {
	var body struct {
		Buckets *[]struct {
			Name *string `json:"Name"`
		} `json:"Buckets"`
		ContinuationToken string `json:"ContinuationToken"`
	}

	if err := j.awsJSON(&body, "s3api", "list-buckets"); err != nil {
		return 0, err
	}

	switch {
	case body.Buckets == nil || len(*body.Buckets) == 0:
		return 0, xerrors.Wrap(errResponse, "s3api list-buckets: Buckets が無いか1件も無い")
	case body.ContinuationToken != "":
		return 0, xerrors.Wrap(errResponse, "s3api list-buckets: 続きの頁が在る")
	}

	n := 0

	for _, b := range *body.Buckets {
		if b.Name == nil || strings.TrimSpace(*b.Name) == "" {
			return 0, xerrors.Wrap(errResponse, "s3api list-buckets: Name がありません")
		}

		if strings.HasPrefix(*b.Name, prefix) {
			n++
		}
	}

	return n, nil
}

// scheduleKey は、鍵 id の状態を読み、予約してよければ、予約の直前に鍵の tag を tags と照らし、鍵を参照する alias が
// 残っていないことを確かめてから予約して応答を確かめ、keyScheduled・keyPending・keyRefused のどれかを返します。予約して
// よくない鍵（別のアカウント・顧客管理でない・multi-Region・予約できない状態）は NG の行を出して keyRefused にする。tag が
// 合わない鍵は予約せず errKeyTags を、alias が残る鍵は errKeyAlias を、要求の失敗と読めない応答は error を返す。
func (j *job) scheduleKey(g guardRecord, tags leftover.Tags, id string) (int, error) {
	m, err := j.describeKey(id)
	if err != nil {
		return keyRefused, err
	}

	switch {
	case m.account != g.Account:
		j.r.fail("鍵のアカウントが確認の記録のアカウントと違う（予約しない）", keyFields(m.state, 1)...)
	case m.manager != "CUSTOMER":
		j.r.fail("鍵が顧客管理の鍵でない（予約しない）", keyFields(m.state, 1)...)
	case m.multi:
		j.r.fail("鍵が multi-Region の鍵（予約しない）", keyFields(m.state, 1)...)
	case m.state == keyStatePending:
		return keyPending, nil
	case !slices.Contains(schedulable, m.state):
		j.r.fail("鍵が予約できる状態でない（予約しない）", keyFields(m.state, 1)...)
	default:
		if err := j.keyTagsMatch(tags, id); err != nil {
			return keyRefused, err
		}

		if err := j.keyHasNoAlias(id); err != nil {
			return keyRefused, err
		}

		return j.schedule(id)
	}

	return keyRefused, nil
}

// keyHasNoAlias は、鍵 id を参照する alias（kms list-aliases --key-id）が1つも無いことを確かめます。KMS は待機期間の
// 満了で鍵を参照する alias も消すので、複製の alias を消した後になお残る alias（照合の接頭辞の外の alias を含む）が在る
// 鍵は予約しない（errKeyAlias）。Aliases の欄が無い応答、続きの頁（Truncated か NextMarker）は errResponse に、要求の
// 失敗はそのまま返す。
func (j *job) keyHasNoAlias(id string) error {
	var body struct {
		Aliases    *[]json.RawMessage `json:"Aliases"`
		Truncated  bool               `json:"Truncated"`
		NextMarker string             `json:"NextMarker"`
	}

	if err := j.awsJSON(&body, "kms", "list-aliases", "--key-id", id); err != nil {
		return err
	}

	switch {
	case body.Aliases == nil:
		return xerrors.Wrap(errResponse, "kms list-aliases --key-id: Aliases がありません")
	case body.Truncated || body.NextMarker != "":
		return xerrors.Wrap(errResponse, "kms list-aliases --key-id: 続きの頁が在る")
	case len(*body.Aliases) > 0:
		return errKeyAlias
	}

	return nil
}

// keyTagsMatch は、鍵 id の tag（kms list-resource-tags）を読み、tags の run の tag の値が run の形に当たり、usecase の
// tag の値が tags の usecase と同じことを確かめます。どちらかの tag が無いか値が合わなければ errKeyTags を返す。Tags の
// 欄が無い応答、key か値の欠けた要素、同じ key の重なり、ページの続き（Truncated か NextMarker）は errResponse に、
// 要求の失敗はそのまま返す —— 読めない tag を合格にしない。
func (j *job) keyTagsMatch(tags leftover.Tags, id string) error {
	var body struct {
		Tags *[]struct {
			TagKey   *string `json:"TagKey"`
			TagValue *string `json:"TagValue"`
		} `json:"Tags"`
		Truncated  bool   `json:"Truncated"`
		NextMarker string `json:"NextMarker"`
	}

	if err := j.awsJSON(&body, "kms", "list-resource-tags", "--key-id", id); err != nil {
		return err
	}

	switch {
	case body.Tags == nil:
		return xerrors.Wrap(errResponse, "kms list-resource-tags")
	case body.Truncated || body.NextMarker != "":
		return xerrors.Wrap(errResponse, "kms list-resource-tags: ページの続きが在る")
	}

	values := map[string]string{}

	for _, t := range *body.Tags {
		if t.TagKey == nil || t.TagValue == nil {
			return xerrors.Wrap(errResponse, "kms list-resource-tags: key か値の欠けた tag")
		}

		if _, dup := values[*t.TagKey]; dup {
			return xerrors.Wrap(errResponse, "kms list-resource-tags: 同じ key の tag が2つ")
		}

		values[*t.TagKey] = *t.TagValue
	}

	if run, ok := values[tags.RunKey]; !ok || !tags.RunMatches(run) {
		return xerrors.Wrap(errKeyTags, "run の tag")
	}

	if usecase, ok := values[tags.UsecaseKey]; !ok || usecase != tags.Usecase {
		return xerrors.Wrap(errKeyTags, "usecase の tag")
	}

	return nil
}

// describeKey は、鍵の アカウント・管理者・状態・multi-Region と、削除待ちなら予定日を読みます。欄が欠けるか形に
// 当たらないか、別の鍵の応答か、削除待ちで予定日が無ければ errResponse にする。
func (j *job) describeKey(id string) (keyMeta, error) {
	var body struct {
		KeyMetadata *struct {
			KeyID        string          `json:"KeyId"`
			AWSAccountID string          `json:"AWSAccountId"`
			KeyManager   string          `json:"KeyManager"`
			KeyState     string          `json:"KeyState"`
			MultiRegion  *bool           `json:"MultiRegion"`
			DeletionDate json.RawMessage `json:"DeletionDate"`
		} `json:"KeyMetadata"`
	}

	if err := j.awsJSON(&body, "kms", "describe-key", "--key-id", id); err != nil {
		return keyMeta{}, err
	}

	m := body.KeyMetadata
	if m == nil || m.KeyID != id || !accountPattern.MatchString(m.AWSAccountID) || m.KeyManager == "" || m.KeyState == "" || m.MultiRegion == nil {
		return keyMeta{}, xerrors.Wrap(errResponse, "kms describe-key")
	}

	deletion, err := awstime.Parse(m.DeletionDate)
	if err != nil || (m.KeyState == keyStatePending && deletion.IsZero()) {
		return keyMeta{}, xerrors.Wrap(errResponse, "kms describe-key: DeletionDate")
	}

	return keyMeta{account: m.AWSAccountID, manager: m.KeyManager, state: m.KeyState, multi: *m.MultiRegion, deletion: deletion}, nil
}

// schedule は、鍵 id の削除を pendingWindowDays 日で予約し、応答が同じ鍵の、削除待ちの、待機が pendingWindowDays 日の、
// 予定日がいまから pendingWindowDays 日後の ±scheduleTolerance の内のものであることを確かめ、keyScheduled を返します。
// 応答の欄が欠けるか読めなければ errResponse にし、値が期待と違えば NG の行を出して keyRefused を返す（予約の要求は
// 通っているが、予約したとは数えない）。
func (j *job) schedule(id string) (int, error) {
	var body struct {
		KeyID               string          `json:"KeyId"`
		KeyState            string          `json:"KeyState"`
		PendingWindowInDays *int            `json:"PendingWindowInDays"`
		DeletionDate        json.RawMessage `json:"DeletionDate"`
	}

	if err := j.awsJSON(&body, "kms", "schedule-key-deletion", "--key-id", id, "--pending-window-in-days", strconv.Itoa(pendingWindowDays)); err != nil {
		return keyRefused, err
	}

	deletion, err := awstime.Parse(body.DeletionDate)
	if err != nil || deletion.IsZero() || body.KeyState == "" || body.PendingWindowInDays == nil {
		return keyRefused, xerrors.Wrap(errResponse, "kms schedule-key-deletion")
	}

	due := j.d.now().Add(pendingWindowDays * 24 * time.Hour)

	switch {
	case !strings.HasSuffix(body.KeyID, ":key/"+id):
		return keyRefused, xerrors.Wrap(errResponse, "kms schedule-key-deletion: 別の鍵の応答")
	case body.KeyState != keyStatePending || *body.PendingWindowInDays != pendingWindowDays:
		j.r.fail("予約の応答の状態か待機の日数が期待と違う", keyFields(body.KeyState, 1)...)
	case deletion.Before(due.Add(-scheduleTolerance)) || deletion.After(due.Add(scheduleTolerance)):
		j.r.fail("予約の応答の予定日が、いまから待機の日数の後の窓の外", keyFields(keyStatePending, 1)...)
	default:
		return keyScheduled, nil
	}

	return keyRefused, nil
}

// keyFields は、鍵の診断の欄。state が空か、publicdiag の state の語彙に無ければ状態の欄を出さない。
func keyFields(state string, n int) []publicdiag.Field {
	fields := []publicdiag.Field{{Name: "kind", Value: "residue"}, {Name: "resource", Value: "kms-key"}}
	if _, masked := publicdiag.Format(publicdiag.Field{Name: "state", Value: state}); state != "" && masked == 0 {
		fields = append(fields, publicdiag.Field{Name: "state", Value: state})
	}

	return append(fields, publicdiag.Field{Name: "count", Value: strconv.Itoa(n)})
}
