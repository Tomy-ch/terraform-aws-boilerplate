package replica_test

import (
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
)

// 鍵の ID の形の合成の値。12 桁の数字の並びを持たない。
const hexKeyID = "0a1b2c3d-0a1b-4a1b-8a1b-0a1b2c3d4e5f"

func TestUnpublishable(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		text string
		want bool
	}{
		"ARN の頭（arn:aws:）を含む":              {"要求が arn:aws:iam::x で拒まれた", true},
		"ARN の頭（partition が aws-cn）":       {"鍵 arn:aws-cn:kms:x が残る", true},
		"ARN の頭（partition が aws-us-gov）":   {"鍵 arn:aws-us-gov:kms:x が残る", true},
		"arn: だけ（partition が続かない）":         {"値が arn: で始まらない", false},
		"partition の後ろの : が無い":             {"値が arn:aws で始まらない", false},
		"partition が aws でない（arn:<語>: の形）": {"値が arn:gcp: で始まる", true},
		"partition に数字を持つ":                 {"対象 arn:aws-test2:s3:::example-bucket", true},
		"大文字で書いた ARN の頭":                   {"対象 ARN:AWS:s3:::example-bucket", true},
		"arn: の後ろが空白":                      {"値は arn: aws の形でない", false},
		"_arn で終わる output の名前に区切りの : が続く":  {"state_key_arn: ❌ terraform output の値を読めません", false},
		"arn だけ（: が無い）":                    {"role の arn の形に当たらない", false},
		":// を含む":                          {"応答 https://example.invalid/x を読めない", true},
		":/ だけ（/ が1つ）":                     {"応答 https:/example.invalid を読めない", false},
		"12 桁の数字":                          {"アカウント 111111111111 の応答", true},
		"11 桁の数字":                          {"アカウント 11111111111 の応答", false},
		"13 桁の数字":                          {"値 1111111111111 を受けた", true},
		"区切りを挟んだ 12 個の数字":                  {"時刻 111111-111111 に読んだ", false},
		"鍵の ID":                            {"鍵 " + hexKeyID + " が残る", true},
		"鍵の ID の最後が 11 桁":                  {"鍵 " + hexKeyID[:len(hexKeyID)-1] + " が残る", false},
		"鍵の ID が文の頭と末尾に接する":                {hexKeyID, true},
		"種類の公開の語（vpc-endpoint）":            {"vpc-endpoint が、宣言の数と違う", false},
		"形を持たない固定の文":                       {"✅ 記録した鍵は、どれも削除待ち（30 日）", false},
		"空の文":                              {"", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, replica.Unpublishable(c.text, ""))
		})
	}

	t.Run("種類の表が ID の形を持つ種類は、頭の字面に 16進 8 桁で当たり、7 桁で当たらない", func(t *testing.T) {
		t.Parallel()

		leads := []string{}

		for _, k := range replica.Kinds() {
			p := k.IDPattern()
			if p == nil {
				continue
			}

			lead := strings.TrimSuffix(replica.Unanchored(p), "[0-9a-f]{8,17}")
			leads = append(leads, lead)

			require.Equal(t, regexp.QuoteMeta(lead), lead, "頭の字面が、正規表現の記号を持たない")
			assert.True(t, replica.Unpublishable("残った "+lead+"0a1b2c3d を消せない", ""), k.Name)
			assert.False(t, replica.Unpublishable("残った "+lead+"0a1b2c3 を消せない", ""), k.Name)
			assert.True(t, replica.Unpublishable(lead+"0a1b2c3d4e5f6a7b8", ""), k.Name)
		}

		assert.ElementsMatch(t, []string{"vpc-", "subnet-", "rtb-", "sg-", "vpce-"}, leads)
	})

	t.Run("run が空でなければ、その字面を含む文に当たる", func(t *testing.T) {
		t.Parallel()

		text := "複製 " + thisRun + " の Bucket が残る"

		assert.True(t, replica.Unpublishable(text, thisRun))
		assert.False(t, replica.Unpublishable(text, pastRun), "別の run の字面は、形でないので当たらない")
		assert.False(t, replica.Unpublishable("複製の Bucket が残る", thisRun))
	})

	t.Run("run が空なら、run の字面を見ない（どの文も空文字を含む、にしない）", func(t *testing.T) {
		t.Parallel()

		assert.False(t, replica.Unpublishable("複製 "+thisRun+" の Bucket が残る", ""))
		assert.False(t, replica.Unpublishable("確かめた", ""))
	})

	t.Run("lib のセンチネルと固定の文は、どれも当たらない", func(t *testing.T) {
		t.Parallel()

		for _, err := range []error{
			replica.ErrRecord, replica.ErrOutputs, replica.ErrUsage, replica.ErrNoChecks, replica.ErrDeclaration, replica.ErrAWS,
			replica.ErrResponse, replica.ErrNG, replica.ErrTerraform, replica.ErrPrecondition, replica.ErrUnpublishable,
		} {
			require.NotEmpty(t, err.Error())
			assert.False(t, replica.Unpublishable(err.Error(), thisRun), err.Error())
		}

		assert.False(t, replica.Unpublishable(replica.Withheld, thisRun))
	})
}

func TestPublicLine(t *testing.T) {
	t.Parallel()

	t.Run("当たらない文は、そのまま返す", func(t *testing.T) {
		t.Parallel()

		line, ok := replica.PublicLine("✅ 確かめた", thisRun)
		assert.True(t, ok)
		assert.Equal(t, "✅ 確かめた", line)
	})

	t.Run("形に当たる文は、固定の文に置き換え、字面を残さない", func(t *testing.T) {
		t.Parallel()

		line, ok := replica.PublicLine("❌ "+roleARN+" が拒まれた", "")
		assert.False(t, ok)
		assert.Equal(t, replica.Withheld, line)
	})

	t.Run("run の字面を含む文は、run を渡したときだけ置き換える", func(t *testing.T) {
		t.Parallel()

		text := "❌ " + thisRun + " が残る"

		line, ok := replica.PublicLine(text, thisRun)
		assert.False(t, ok)
		assert.Equal(t, replica.Withheld, line)

		line, ok = replica.PublicLine(text, "")
		assert.True(t, ok)
		assert.Equal(t, text, line)
	})
}

func Test_unanchored(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct{ pattern, want string }{
		"頭の ^ と末尾の $ を外す": {`^vpc-[0-9a-f]{8,17}$`, `vpc-[0-9a-f]{8,17}`},
		"どちらも無ければそのまま":    {`[0-9]{12}`, `[0-9]{12}`},
		"途中の ^ と $ は外さない": {`^a[^b]c\$d$`, `a[^b]c\$d`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, replica.Unanchored(regexp.MustCompile(c.pattern)))
		})
	}

	t.Run("鍵の ID の形は、外すと文の中の ID に当たる", func(t *testing.T) {
		t.Parallel()

		text := "鍵 " + hexKeyID + " が残る"

		require.False(t, replica.KeyIDPattern.MatchString(text))
		assert.True(t, regexp.MustCompile(replica.Unanchored(replica.KeyIDPattern)).MatchString(text))
	})
}
