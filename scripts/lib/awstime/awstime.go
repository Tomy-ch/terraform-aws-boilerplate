// Package awstime は、aws CLI が JSON の出力に書く時刻の欄を読みます。aws CLI は既定で ISO 8601 の文字列を書き、
// cli_timestamp_format の設定によっては秒の数を書くので、どちらも同じ時刻に読む。
package awstime

import (
	"encoding/json"
	"math"
	"strconv"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// maxEpoch は、秒の数として読む上限（9999-12-31T23:59:59Z）。超える値は int64 の秒へ移すと溢れうる。
const maxEpoch = 253402300799

// ErrFormat は、時刻の欄が ISO 8601 の文字列でも、正の秒の数でもないことを表します。
var ErrFormat = xerrors.New("❌ aws CLI の時刻の欄を読めません")

// Parse は、欠けた欄と null を零値の時刻に、ISO 8601 の文字列と秒の数を時刻に読みます。
func Parse(raw json.RawMessage) (time.Time, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return time.Time{}, nil
	}

	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		t, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			return time.Time{}, ErrFormat
		}

		return t, nil
	}

	f, err := strconv.ParseFloat(string(raw), 64)
	if err != nil || f <= 0 || f > maxEpoch {
		return time.Time{}, ErrFormat
	}

	sec, frac := math.Modf(f)

	return time.Unix(int64(sec), int64(frac*1e9)).UTC(), nil
}
