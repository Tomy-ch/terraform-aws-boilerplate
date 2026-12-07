// Package tfoutput は、usecases/state-backend の Bucket の名前の規則と、CI の入口が plan と apply の出力の全文を
// 置く先（Bucket の種類と key の接頭辞）を持ちます。全文を書く側（tf-local）と、読めることを確かめる側（setup）が
// 同じ規則を使います。
package tfoutput

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/cientry"
)

// usecases/state-backend の Bucket の name（`<project>-<env>-<種類>`）の末尾。state・plan の出力・apply の出力。
const (
	BucketState = "tfstate"
	BucketPlan  = "tfplan"
	BucketApply = "tfapply"
)

// 全文の object の key の接頭辞。Pull Request の plan・デプロイブランチの木の plan（drift）・apply。
const (
	PrefixPR     = "pr/"
	PrefixBranch = "branch/"
	PrefixApply  = "apply/"
)

// bucketFormat は、`<name>-<account_id>-<region>-an` に、Bucket の name（`<project>-<env>-<種類>`）を入れた形。
const bucketFormat = "%s-%s-%s-%s-%s-an"

// BucketKinds は、Bucket の種類のすべて。state・plan の出力・apply の出力の順。
func BucketKinds() []string {
	return []string{BucketState, BucketPlan, BucketApply}
}

// BucketName は、種類 kind の Bucket の名前を組みます。値の検査は呼び出し元が持ちます。
func BucketName(project, env, kind, account, region string) string {
	return fmt.Sprintf(bucketFormat, project, env, kind, account, region)
}

// counter は、GitHub Actions の run・attempt と Pull Request の番号の形。0 で始まらない、20桁までの数字。
var counter = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)

// ValidCounter は、s が run・attempt・Pull Request の番号の形かを返します。
func ValidCounter(s string) bool {
	return counter.MatchString(s)
}

// ObjectName は、run の attempt が root（`<env>-<root の種類>`）の全文を置く object の、key の最後の段を返します。
// 値の検査は呼び出し元が持ちます。
func ObjectName(run, attempt, root string) string {
	return run + "-" + attempt + "-" + root + ".txt"
}

// IsObjectOf は、key の最後の `/` より後ろが、env の root の種類 root の全文の object の名前（[ObjectName] の形で、
// run と attempt が [ValidCounter] の番号）かを返します。`/` で終わる key は object の名前を持たないので false。
func IsObjectOf(key, env string, root cientry.Root) bool {
	head, ok := strings.CutSuffix(key[strings.LastIndex(key, "/")+1:], "-"+env+"-"+string(root)+".txt")
	if !ok {
		return false
	}

	run, attempt, ok := strings.Cut(head, "-")

	return ok && ValidCounter(run) && ValidCounter(attempt)
}

// Location は、全文を置く先。
type Location struct {
	// BucketKind は BucketPlan か BucketApply。
	BucketKind string
	Prefix     string
}

// LocationOf は、種別 kind の入口が root の種類 root の全文を置く先を返します。plan の全文と identity root の
// apply の全文は plan の出力の Bucket に、workload root の apply の全文は apply の出力の Bucket に置きます。
// 全文を置かない種別と、知らない root の種類には false を返します。
func LocationOf(kind string, root cientry.Root) (Location, bool) {
	if root != cientry.RootIdentity && root != cientry.RootWorkload {
		return Location{}, false
	}

	switch kind {
	case cientry.Plan:
		return Location{BucketPlan, PrefixPR}, true
	case cientry.Drift:
		return Location{BucketPlan, PrefixBranch}, true
	case cientry.Apply:
		if root == cientry.RootWorkload {
			return Location{BucketApply, PrefixApply}, true
		}

		return Location{BucketPlan, PrefixApply}, true
	default:
		return Location{}, false
	}
}
