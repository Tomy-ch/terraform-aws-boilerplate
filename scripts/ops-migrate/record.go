package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"strconv"
	"strings"

	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

type recordKind int

const (
	recordApproval recordKind = iota
	recordAttemptStart
	recordIntent
	recordResult
	recordAttemptEnd
	recordResolution
)

var (
	recordEnvPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	executionPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	// assumedRoleIDPattern は、STS が返す AssumedRoleId（`<role の ID>:<session の名前>`）の形です。
	assumedRoleIDPattern = regexp.MustCompile(`^(AROA[0-9A-Z]{1,124}):([A-Za-z0-9+=,.@_-]{2,64})$`)
)

// Bucket Policy が `${aws:userid}` 配下の manifest だけに書き込みを許すため、key に STS の `AssumedRoleId` を使う。
func manifestKey(env, executionID, assumedRoleID string) (string, error) {
	if _, err := executionPrefix(env, executionID); err != nil {
		return "", err
	}
	m := assumedRoleIDPattern.FindStringSubmatch(assumedRoleID)
	if m == nil || m[2] != executionID {
		return "", xerrors.Wrap(errRecordKey, "AssumedRoleId が role の ID と実行 ID の組ではありません")
	}

	return env + "/" + assumedRoleID + "/manifest.json", nil
}

func validManifestKey(key, env, executionID string) bool {
	id, ok := strings.CutPrefix(key, env+"/")
	if !ok {
		return false
	}
	id, ok = strings.CutSuffix(id, "/manifest.json")
	if !ok {
		return false
	}
	want, err := manifestKey(env, executionID, id)

	return err == nil && want == key
}

func checkManifestKey(m manifest, key, env, executionID string) error {
	want, err := manifestKey(env, executionID, m.PlanSession.AssumedRoleID)
	if err != nil || want != key {
		return xerrors.Wrap(errMismatch, "manifest の plan の session から組み直した key が、読んだ key と違います")
	}

	return nil
}

func executionPrefix(env, executionID string) (string, error) {
	if !recordEnvPattern.MatchString(env) || !executionPattern.MatchString(executionID) {
		return "", xerrors.Wrap(errRecordKey, "env か実行 ID の形が誤っています")
	}

	return env + "/" + executionID + "/", nil
}

// 承認の記録の根拠の種類です（ADR-0606 決定12）。basisEnvironment は environment の承認者による承認、basisDeployBranch
// はデプロイブランチの merge を承認とする env の、デプロイブランチの run による起動です。
const (
	basisEnvironment  = "environment"
	basisDeployBranch = "deploy-branch"
)

// approvalRecord は、承認の記録です。manifest の digest と版 ID の組に結び付ける（ADR-0606 決定12・15）。
//
// Basis が basisEnvironment の記録は、承認者と approve の行の本人による再確認（無ければ空の配列）を持つ。
// basisDeployBranch の記録は、run の OIDC の claim の Ref・SHA・Actor（起動者）を持ち、承認者と再確認を持たない。
// Basis が空の記録は、根拠の種類の項目を持たない旧い形で、試行の記録を読むときにだけ受ける（checkAttemptApproval）。
// JSON の形は MarshalJSON と UnmarshalJSON が決める。
type approvalRecord struct {
	ManifestDigest  string
	VersionID       string
	Environment     string
	Basis           string
	RunID           string
	Approver        string
	Reconfirmations []reconfirmation
	Ref             string
	SHA             string
	Actor           string
}

// legacyApproval は、根拠の種類を持たない旧い形の承認の記録の JSON です。
type legacyApproval struct {
	ManifestDigest  string           `json:"manifest_digest"`
	VersionID       string           `json:"version_id"`
	Environment     string           `json:"environment"`
	RunID           string           `json:"run_id"`
	Approver        string           `json:"approver"`
	Reconfirmations []reconfirmation `json:"reconfirmations"`
}

type environmentApproval struct {
	ManifestDigest  string           `json:"manifest_digest"`
	VersionID       string           `json:"version_id"`
	Environment     string           `json:"environment"`
	Basis           string           `json:"basis"`
	RunID           string           `json:"run_id"`
	Approver        string           `json:"approver"`
	Reconfirmations []reconfirmation `json:"reconfirmations"`
}

type deployBranchApproval struct {
	ManifestDigest string `json:"manifest_digest"`
	VersionID      string `json:"version_id"`
	Environment    string `json:"environment"`
	Basis          string `json:"basis"`
	RunID          string `json:"run_id"`
	Ref            string `json:"ref"`
	SHA            string `json:"sha"`
	Actor          string `json:"actor"`
}

// MarshalJSON は、根拠の種類の形で書きます。その形に無い項目は書かない（混ぜた値は checkApproval が拒む）。
func (r approvalRecord) MarshalJSON() ([]byte, error) {
	switch r.Basis {
	case basisEnvironment:
		re := r.Reconfirmations
		if re == nil {
			re = []reconfirmation{}
		}

		return json.Marshal(environmentApproval{r.ManifestDigest, r.VersionID, r.Environment, r.Basis, r.RunID, r.Approver, re})
	case basisDeployBranch:
		return json.Marshal(deployBranchApproval{r.ManifestDigest, r.VersionID, r.Environment, r.Basis, r.RunID, r.Ref, r.SHA, r.Actor})
	case "":
		return json.Marshal(legacyApproval{r.ManifestDigest, r.VersionID, r.Environment, r.RunID, r.Approver, r.Reconfirmations})
	}

	return nil, xerrors.Wrapf(errEncode, "承認の記録の根拠の種類 %q を知りません", r.Basis)
}

// UnmarshalJSON は、basis の項目の有無と値で形を選び、その形に無い項目を拒んで読みます。basis の項目が無ければ旧い形
// として読み、空文字・null・知らない値は拒む。鍵は、形の鍵の名前に大文字小文字まで一致するものだけを受け、重複した鍵を
// 拒む（encoding/json は鍵を大文字小文字を区別せずに当て、重複した鍵は後勝ちにするので、選んだ形と読んだ値が食い
// 違いうる）。再確認の要素の鍵も同じに照らす。読めなければ errRecord です。
func (r *approvalRecord) UnmarshalJSON(data []byte) error {
	keys, err := exactKeys(data)
	if err != nil {
		return err
	}
	var shape any
	raw, has := keys["basis"]
	if has {
		var basis *string
		if err := json.Unmarshal(raw, &basis); err != nil {
			return xerrors.Wrapf(errRecord, "承認の記録の basis が文字列ではありません: %v", err)
		}
		switch {
		case basis == nil:
			return xerrors.Wrap(errRecord, "承認の記録の basis が null です")
		case *basis == basisEnvironment:
			shape = &environmentApproval{}
		case *basis == basisDeployBranch:
			shape = &deployBranchApproval{}
		default:
			return xerrors.Wrapf(errRecord, "承認の記録の basis %q を知りません", *basis)
		}
	} else {
		shape = &legacyApproval{}
	}
	if err := keysOfShape(keys, shape); err != nil {
		return err
	}
	re, hasRe := keys["reconfirmations"]
	if _, isEnv := shape.(*environmentApproval); isEnv && (!hasRe || bytes.Equal(bytes.TrimSpace(re), []byte("null"))) {
		// 新しい environment の形は、再確認が0件でも空の配列を書く。欠けと null は、書いた記録ではない。
		return xerrors.Wrap(errRecord, "environment の形の承認の記録に、再確認の配列がありません")
	}
	if hasRe {
		if err := checkReconfirmationKeys(re); err != nil {
			return err
		}
	}
	if err := strictJSON(data, shape); err != nil {
		return err
	}
	switch v := shape.(type) {
	case *environmentApproval:
		*r = approvalRecord{ManifestDigest: v.ManifestDigest, VersionID: v.VersionID, Environment: v.Environment, Basis: v.Basis, RunID: v.RunID, Approver: v.Approver, Reconfirmations: v.Reconfirmations}
	case *deployBranchApproval:
		*r = approvalRecord{ManifestDigest: v.ManifestDigest, VersionID: v.VersionID, Environment: v.Environment, Basis: v.Basis, RunID: v.RunID, Ref: v.Ref, SHA: v.SHA, Actor: v.Actor}
	case *legacyApproval:
		*r = approvalRecord{ManifestDigest: v.ManifestDigest, VersionID: v.VersionID, Environment: v.Environment, RunID: v.RunID, Approver: v.Approver, Reconfirmations: v.Reconfirmations}
	}

	return nil
}

// exactKeys は、JSON の object の最上位の鍵と値を返します。object でない値、重複した鍵、object の後の余分な内容は
// errRecord です。
func exactKeys(data []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, xerrors.Wrap(errRecord, "承認の記録が object ではありません")
	}
	keys := map[string]json.RawMessage{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, xerrors.Wrapf(errRecord, "承認の記録の鍵を読めません: %v", err)
		}
		k, _ := t.(string)
		if _, dup := keys[k]; dup {
			return nil, xerrors.Wrapf(errRecord, "承認の記録の鍵 %q が重複しています", k)
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, xerrors.Wrapf(errRecord, "承認の記録の値を読めません: %v", err)
		}
		keys[k] = v
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return nil, xerrors.Wrap(errRecord, "承認の記録の object が閉じていません")
	}
	if _, err := dec.Token(); !xerrors.Is(err, io.EOF) {
		return nil, xerrors.Wrap(errRecord, "承認の記録の後に余分な内容があります")
	}

	return keys, nil
}

// keysOfShape は、keys のすべての鍵が、shape（JSON の struct へのポインタ）の json の鍵の名前に大文字小文字まで一致する
// ことを確かめます。
func keysOfShape(keys map[string]json.RawMessage, shape any) error {
	allowed := map[string]bool{}
	t := reflect.TypeOf(shape).Elem()
	for i := range t.NumField() {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		allowed[name] = true
	}
	for k := range keys {
		if !allowed[k] {
			return xerrors.Wrapf(errRecord, "承認の記録の鍵 %q は、この形の鍵ではありません", k)
		}
	}

	return nil
}

// checkReconfirmationKeys は、再確認の配列（null を含む）の各要素の鍵が、重複せず、再確認の鍵の名前に大文字小文字まで
// 一致することを確かめます。
func checkReconfirmationKeys(raw json.RawMessage) error {
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return xerrors.Wrapf(errRecord, "承認の記録の再確認が配列ではありません: %v", err)
	}
	for _, item := range items {
		keys, err := exactKeys(item)
		if err != nil {
			return err
		}
		if err := keysOfShape(keys, &reconfirmation{}); err != nil {
			return err
		}
	}

	return nil
}

// reconfirmation は、approve の行1つの本人による再確認です。
type reconfirmation struct {
	Line       int    `json:"line"`
	LineDigest string `json:"line_digest"`
	RunID      string `json:"run_id"`
	Approver   string `json:"approver"`
}

// AWS へ要求を送る前に試行開始を記録する（ADR-0606 決定14）。
// RunID は、その試行を起動した workflow の run、ApprovalDigest は、その試行が使う承認の記録（試行の approval.json）の digest です。
type attemptStartRecord struct {
	Attempt          int    `json:"attempt"`
	ManifestDigest   string `json:"manifest_digest"`
	RunID            string `json:"run_id"`
	ApprovalDigest   string `json:"approval_digest"`
	SessionARN       string `json:"session_arn"`
	AccessKeyID      string `json:"access_key_id"`
	Started          string `json:"started"`
	CredentialExpiry string `json:"credential_expiry"`
}

type attemptEndRecord struct {
	Attempt int    `json:"attempt"`
	Ended   string `json:"ended"`
}

// 行の意図を記録できなければ、その行の AWS 要求は送らない。
type intentRecord struct {
	Attempt int      `json:"attempt"`
	Line    int      `json:"line"`
	Argv    []string `json:"argv"`
	Token   string   `json:"token,omitempty"`
	Written string   `json:"written"`
}

// resultRecord は、行の結果の記録です。Requests は再試行とページングを含む要求の数、RequestIDs は応答から取れた要求 ID、
// ErrorCode は AWS のエラーの code（成功なら空）。エラーの文と応答の本体は公開しない（ADR-0606 決定18）。NotSent は、
// 意図を記録した後、送る直前の照らし直し（失効・制御ファイルのルール）で送らなかった理由で、そのとき Requests は 0。
type resultRecord struct {
	Attempt    int      `json:"attempt"`
	Line       int      `json:"line"`
	Requests   int      `json:"requests"`
	RequestIDs []string `json:"request_ids"`
	ErrorCode  string   `json:"error_code,omitempty"`
	NotSent    string   `json:"not_sent,omitempty"`
	Written    string   `json:"written"`
}

// resolutionRecord は、前の試行 IntentAttempt で意図だけが残った行を、送り直さずに事後の読み取りで達成と確かめた記録
// です（ADR-0606 決定14 の postcondition）。送信の結果ではない。Observed は事後の観測の字面です。
type resolutionRecord struct {
	Attempt       int    `json:"attempt"`
	Line          int    `json:"line"`
	IntentAttempt int    `json:"intent_attempt"`
	Observed      string `json:"observed"`
	Written       string `json:"written"`
}

// readRecord は、apply が行の前提か事後の読み取りを送る前に置く意図の記録です。Index は、その試行のその行の読み取りの
// 番号で、機構は1行に1回だけ読むので 1 です。送ったかは readResultRecord が示す。
type readRecord struct {
	Attempt int      `json:"attempt"`
	Line    int      `json:"line"`
	Index   int      `json:"index"`
	Argv    []string `json:"argv"`
	Written string   `json:"written"`
}

// readResultRecord は、読み取りの意図の後の記録です。応答を得た読み取りは RequestID を持ち、エラー応答ならそれに加えて
// ErrorCode を持つ。ただし、対象の無いことを AWS が 4xx の code で返した応答（notFound。KMS の NotFoundException、SNS の
// NotFound）は、対象の無いことの正常な観測として扱い、RequestID だけを持つ（ErrorCode を置かない）。送る直前の照らし直しで
// 送らなかった読み取りは NotSent（expired か denied）を持つ。どちらでもない読み取り（要求 ID のある応答を得られなかった）は
// 記録しない。
type readResultRecord struct {
	Attempt   int    `json:"attempt"`
	Line      int    `json:"line"`
	Index     int    `json:"index"`
	RequestID string `json:"request_id,omitempty"`
	ErrorCode string `json:"error_code,omitempty"`
	NotSent   string `json:"not_sent,omitempty"`
	Written   string `json:"written"`
}

func recordKey(kind recordKind, env, executionID string, attempt, line int) (string, error) {
	prefix, err := executionPrefix(env, executionID)
	if err != nil {
		return "", err
	}

	base := strings.TrimSuffix(prefix, "/")
	needLine := kind == recordIntent || kind == recordResult || kind == recordResolution
	if attempt < 1 || needLine != (line > 0) || line < 0 {
		return "", xerrors.Wrapf(errRecordKey, "種類 %d に試行 %d と行 %d は合いません", kind, attempt, line)
	}

	switch kind {
	case recordApproval:
		return fmt.Sprintf("%s/attempt-%d/approval.json", base, attempt), nil
	case recordAttemptStart:
		return fmt.Sprintf("%s/attempt-%d/start.json", base, attempt), nil
	case recordIntent:
		return fmt.Sprintf("%s/attempt-%d/line-%d/intent.json", base, attempt, line), nil
	case recordResult:
		return fmt.Sprintf("%s/attempt-%d/line-%d/result.json", base, attempt, line), nil
	case recordAttemptEnd:
		return fmt.Sprintf("%s/attempt-%d/end.json", base, attempt), nil
	case recordResolution:
		return fmt.Sprintf("%s/attempt-%d/line-%d/resolution.json", base, attempt, line), nil
	}

	return "", xerrors.Wrapf(errRecordKey, "知らない種類 %d", kind)
}

func readKey(env, executionID string, attempt, line, index int) (string, error) {
	return readKeyOf(env, executionID, attempt, line, index, ".json")
}

func readResultKey(env, executionID string, attempt, line, index int) (string, error) {
	return readKeyOf(env, executionID, attempt, line, index, ".result.json")
}

func readKeyOf(env, executionID string, attempt, line, index int, suffix string) (string, error) {
	intent, err := recordKey(recordIntent, env, executionID, attempt, line)
	if err != nil {
		return "", err
	}
	if index < 1 {
		return "", xerrors.Wrap(errRecordKey, "読み取りの番号は 1 から始まります")
	}

	return strings.TrimSuffix(intent, "intent.json") + "read-" + strconv.Itoa(index) + suffix, nil
}
