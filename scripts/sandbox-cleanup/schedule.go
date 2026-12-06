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

var errSchedule = xerrors.New("❌ 鍵の削除の予約を判定できません")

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

// scheduleKeys は、照合の余剰の鍵の削除を、1本ずつ状態を読み直してから pendingWindowDays 日で予約します。guard の結果が
// 0 で、削除（nuke -mode remove）の結果が在り2でないときだけ aws を起動する —— 削除が消せないものを残した（1）だけなら、
// 鍵の予約は alias の削除に依らないので続け、削除の出力を読めないか余剰の外を消そうとした（2）なら何も予約しない。
// 鍵ごとの要求の失敗は、残りの鍵の予約を続けてから errSchedule にする。予約した鍵の ✅ の行は、応答が期待どおりの鍵が
// 1本以上あるときだけ出す。
func (j *job) scheduleKeys() error {
	if err := requireResult(j.d.readFile, j.o.work, stepGuard, 0); err != nil {
		return err
	}

	if err := requireResult(j.d.readFile, j.o.work, stepRemove, 0, 1); err != nil {
		return err
	}

	g, s, err := j.readChecked()
	if err != nil {
		return err
	}

	j.o.region = g.Region

	if len(s.Keys) == 0 {
		j.r.ok("削除を予約する余剰の鍵が0件", keyFields("", 0)...)

		return nil
	}

	counts := map[int]int{}
	undecided := 0

	for _, id := range s.Keys {
		outcome, err := j.scheduleKey(g, id)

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

// scheduleKey は、鍵 id の状態を読み、予約してよければ予約して応答を確かめ、keyScheduled・keyPending・keyRefused の
// どれかを返します。予約してよくない鍵（別のアカウント・顧客管理でない・multi-Region・予約できない状態）は NG の行を
// 出して keyRefused にする。要求の失敗と読めない応答は error で返す。
func (j *job) scheduleKey(g guardRecord, id string) (int, error) {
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
		return j.schedule(id)
	}

	return keyRefused, nil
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
