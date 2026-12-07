package replica

import (
	"bytes"
	"encoding/json"
	"errors"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/awstime"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// IdentityDeny と ResourceDeny は、publicdiag.CLI が明示の Deny を書いた policy の種類として取る reason。
const (
	IdentityDeny = "explicit:identity-based"
	ResourceDeny = "explicit:resource-based"
)

var (
	// KeyIDPattern は、単一リージョンの鍵の ID の形。
	KeyIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	// AccountPattern は、アカウントの ID の形。
	AccountPattern = regexp.MustCompile(`^[0-9]{12}$`)

	// ErrAWS は、aws を起動できないか、要求が失敗したことを表します。
	ErrAWS = xerrors.New("❌ aws の呼び出しが失敗しました")
	// ErrResponse は、aws か terraform の応答が、読む形に当たらないことを表します。
	ErrResponse = xerrors.New("❌ aws の応答を読めません")
)

// AWSFunc は aws を起動し、stdout を返します。要求の失敗は *AWSError で返す。
type AWSFunc func(args ...string) ([]byte, error)

// AWSError は、aws が要求の失敗で終えたこと。stderr は持たず、publicdiag.CLI が許可の文法で取った欄だけを持つ。
type AWSError struct {
	Call   string
	Fields []publicdiag.Field
}

func (e *AWSError) Error() string { return ErrAWS.Error() + ": " + e.Call }

func (e *AWSError) Unwrap() error { return ErrAWS }

// HostAWS は、bin を子プロセスとして起動する AWSFunc を返します。stderr は返す error に入れず（公開の面へ写されうる）、
// publicdiag.CLI が取る欄だけを *AWSError に入れる。
func HostAWS(bin string) AWSFunc {
	return func(args ...string) ([]byte, error) {
		path, err := exec.LookPath(bin)
		if err != nil {
			return nil, xerrors.Wrap(ErrAWS, "aws が見つかりません")
		}

		var stdout, stderr bytes.Buffer

		cmd := &exec.Cmd{Path: path, Args: append([]string{bin}, args...), Stdout: &stdout, Stderr: &stderr}
		if err := cmd.Run(); err != nil {
			fields, _ := publicdiag.CLI(stderr.String())

			return nil, &AWSError{Call: strings.Join(args[:min(len(args), 2)], " "), Fields: fields}
		}

		return stdout.Bytes(), nil
	}
}

// Rejection は、aws の要求の失敗。publicdiag.CLI が許可の文法で取った欄だけを持つ。
type Rejection struct {
	Fields []publicdiag.Field
}

// Try は aws を起動します。要求の失敗は2つ目の値で返し、aws を起動できなかったことだけを error で返す。
func Try(aws AWSFunc, args ...string) ([]byte, *Rejection, error) {
	out, err := aws(args...)

	var ae *AWSError

	switch {
	case errors.As(err, &ae):
		return nil, &Rejection{Fields: ae.Fields}, nil
	case err != nil:
		return nil, nil, err
	}

	return out, nil, nil
}

// Field は、fields の名前 name の欄の値を返します。無ければ空文字を返す。
func Field(fields []publicdiag.Field, name string) string {
	for _, f := range fields {
		if f.Name == name {
			return f.Value
		}
	}

	return ""
}

// ExplicitDeny は、要求の失敗の欄が、reason が接頭辞の明示の Deny による AccessDenied かを返します。reason は "explicit:"
// か、IdentityDeny・ResourceDeny。
func ExplicitDeny(fields []publicdiag.Field, reason string) bool {
	code := Field(fields, "code")

	return (code == "AccessDenied" || code == "AccessDeniedException") && strings.HasPrefix(Field(fields, "reason"), reason)
}

// S3Args は、s3api の op の引数列を、Bucket・extra・region・出力の形の順に組みます。
func S3Args(op, bucket, region string, extra ...string) []string {
	args := make([]string, 0, 8+len(extra))
	args = append(args, "s3api", op, "--bucket", bucket)
	args = append(args, extra...)

	return append(args, "--region", region, "--output", "json")
}

// ObjectVersion は、list-object-versions の版か delete marker の1つ。
type ObjectVersion struct {
	Key       string `json:"Key"`
	VersionID string `json:"VersionId"`
}

// ParseVersions は、list-object-versions の応答の版と delete marker を返します。欄の無い応答は空とし、Key か VersionId
// の無い要素は ErrResponse にする。空の stdout は、allowEmpty なら空とし、そうでなければ ErrResponse にする。aws が
// 該当の無い列挙を何も出さずに終えるかは確かめていないので、空を許すのは、空になりうる Bucket を消す側の列挙に限り、
// 在るはずの版を読む側は読めない応答として落とす。
func ParseVersions(raw []byte, allowEmpty bool) ([]ObjectVersion, []ObjectVersion, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		if allowEmpty {
			return nil, nil, nil
		}

		return nil, nil, xerrors.Wrap(ErrResponse, "s3api list-object-versions: 空の応答")
	}

	var body struct {
		Versions      []ObjectVersion `json:"Versions"`
		DeleteMarkers []ObjectVersion `json:"DeleteMarkers"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, nil, xerrors.Wrap(ErrResponse, "s3api list-object-versions")
	}

	for _, v := range slices.Concat(body.Versions, body.DeleteMarkers) {
		if v.Key == "" || v.VersionID == "" {
			return nil, nil, xerrors.Wrap(ErrResponse, "s3api list-object-versions: Key か VersionId がありません")
		}
	}

	return body.Versions, body.DeleteMarkers, nil
}

// KeyMetadata は、鍵の ID・管理者（AWS か CUSTOMER）・状態・multi-Region か・削除の予定日。
type KeyMetadata struct {
	ID       string
	Manager  string
	State    string
	Multi    bool
	Deletion time.Time
}

// DescribeKey は、鍵の ID・管理者・状態・multi-Region・削除の予定日を読みます（予定日の形は awstime.Parse）。管理者が
// AWS か CUSTOMER のどちらでもない応答は ErrResponse にする —— 読めない管理者の鍵を tag を見ずに照合から落とさない。
func DescribeKey(aws AWSFunc, region, id string) (KeyMetadata, error) {
	raw, err := aws("kms", "describe-key", "--region", region, "--key-id", id, "--output", "json")
	if err != nil {
		return KeyMetadata{}, err
	}

	var body struct {
		KeyMetadata *struct {
			KeyID        string          `json:"KeyId"`
			KeyManager   string          `json:"KeyManager"`
			KeyState     string          `json:"KeyState"`
			MultiRegion  *bool           `json:"MultiRegion"`
			DeletionDate json.RawMessage `json:"DeletionDate"`
		} `json:"KeyMetadata"`
	}
	if err := json.Unmarshal(raw, &body); err != nil || body.KeyMetadata == nil || body.KeyMetadata.KeyID == "" ||
		(body.KeyMetadata.KeyManager != "AWS" && body.KeyMetadata.KeyManager != "CUSTOMER") || body.KeyMetadata.KeyState == "" || body.KeyMetadata.KeyID != id || body.KeyMetadata.MultiRegion == nil {
		return KeyMetadata{}, xerrors.Wrap(ErrResponse, "kms describe-key")
	}

	m := body.KeyMetadata

	deletion, err := awstime.Parse(m.DeletionDate)
	if err != nil {
		return KeyMetadata{}, xerrors.Wrap(ErrResponse, "kms describe-key: DeletionDate")
	}

	return KeyMetadata{ID: m.KeyID, Manager: m.KeyManager, State: m.KeyState, Multi: *m.MultiRegion, Deletion: deletion}, nil
}

// KeyTags は、鍵の tag を読みます。Tags の欄が無いか null の応答、key か値の欠けた要素、同じ key の重なり、続きの頁
// （Truncated か NextMarker）は ErrResponse に、aws の失敗はそのまま返す —— 欠けた値を空文字として読まない。
func KeyTags(aws AWSFunc, region, id string) (map[string]string, error) {
	raw, err := aws("kms", "list-resource-tags", "--region", region, "--key-id", id, "--output", "json")
	if err != nil {
		return nil, err
	}

	var body struct {
		Tags *[]struct {
			TagKey   *string `json:"TagKey"`
			TagValue *string `json:"TagValue"`
		} `json:"Tags"`
		Truncated  bool   `json:"Truncated"`
		NextMarker string `json:"NextMarker"`
	}

	switch {
	case json.Unmarshal(raw, &body) != nil || body.Tags == nil:
		return nil, xerrors.Wrap(ErrResponse, "kms list-resource-tags")
	case body.Truncated || body.NextMarker != "":
		return nil, xerrors.Wrap(ErrResponse, "kms list-resource-tags: 続きの頁が在る")
	}

	tags := map[string]string{}

	for _, t := range *body.Tags {
		if t.TagKey == nil || t.TagValue == nil {
			return nil, xerrors.Wrap(ErrResponse, "kms list-resource-tags: key か値の欠けた tag")
		}

		if _, dup := tags[*t.TagKey]; dup {
			return nil, xerrors.Wrap(ErrResponse, "kms list-resource-tags: 同じ key の tag が2つ")
		}

		tags[*t.TagKey] = *t.TagValue
	}

	return tags, nil
}
