package main

import (
	"encoding/json"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// 書き手の後の確認の、Config の配信元ごとの行（docs/setup/audit-evidence.md の 3）。

const (
	// auditConfigService は、配信の文の principal（Config の service）。
	auditConfigService = "config.amazonaws.com"
	// auditDeliveryAction は、配信の文の Action。
	auditDeliveryAction = "s3:PutObject"
	// auditSinceLayout は -since の形。
	auditSinceLayout = time.RFC3339
)

var (
	// auditDeliveryKey は、Config が配信した object の key の形（region・年・月・日の段の下の、ConfigHistory か
	// ConfigSnapshot の段のファイル）。Config が書き込みの確かめに置くファイルと、段の名前で終わる key は当たらない。
	auditDeliveryKey = regexp.MustCompile(`^AWSLogs/[0-9]{12}/Config/[a-z0-9-]+/[0-9]{1,4}/[0-9]{1,2}/[0-9]{1,2}/Config(History|Snapshot)/[^/]+$`)
	// auditSourceEnv は、配信元の env の名前の形。行に出すので、宣言の字面をこの形に限る。
	auditSourceEnv = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	auditRegion    = regexp.MustCompile(`^[a-z]{2,4}(-[a-z]+)+-[0-9]$`)
)

// configSource は、Config の配信元の env と、そのアカウントの ID。
type configSource struct {
	env string
	id  string
}

// parseAuditSince は -since を読む。空なら nil（いつの配信かを見ない）。UTC でない時刻は、人の読み違いを通さないよう
// 受けない。
func parseAuditSince(s string) (*time.Time, error) {
	if s == "" {
		return nil, nil //nolint:nilnil // 渡されていないことを nil で表す。
	}

	at, err := time.Parse(auditSinceLayout, s)
	if _, offset := at.Zone(); err != nil || offset != 0 {
		return nil, xerrors.Wrap(errUsage, "-since は UTC の RFC 3339 の時刻で渡します（例: 2026-12-07T15:00:00Z）")
	}

	return &at, nil
}

// resolveConfigSources は、宣言の env を、対応表 ids でアカウントの ID へ解く。対応表に無い env か、2つの env が同じ
// アカウントに解ければ errAWSResponse（どちらも、配信元ごとの行が指すアカウントを決められない）。
func resolveConfigSources(envs []string, ids map[string]string) ([]configSource, error) {
	sources := make([]configSource, 0, len(envs))
	seen := map[string]bool{}

	for _, env := range envs {
		id, found := ids[env]
		if !found {
			return nil, xerrors.Wrap(errAWSResponse, "宣言の配信元 "+env+" が、アカウントの ID の対応表にありません")
		}

		if seen[id] {
			return nil, xerrors.Wrap(errAWSResponse, "宣言の配信元 "+env+" が、ほかの配信元と同じアカウントに解けます")
		}

		seen[id] = true

		sources = append(sources, configSource{env: env, id: id})
	}

	return sources, nil
}

// policyStrings は、IAM の policy の値（文字列か、文字列の配列）の文字列の列。null と、null を含む配列は読めない値とする
// （encoding/json は null を空の文字列として受けるので、先に落とす）。
func policyStrings(raw json.RawMessage) ([]string, bool) {
	var s *string
	if json.Unmarshal(raw, &s) == nil {
		if s == nil {
			return nil, false
		}

		return []string{*s}, true
	}

	var list []*string
	if json.Unmarshal(raw, &list) != nil || slices.Contains(list, nil) {
		return nil, false
	}

	out := make([]string, len(list))
	for i, v := range list {
		out[i] = *v
	}

	return out, true
}

// oneString は、IAM の policy の値（文字列か、文字列1つの配列）の文字列。
func oneString(raw json.RawMessage) (string, bool) {
	list, ok := policyStrings(raw)
	if !ok || len(list) != 1 {
		return "", false
	}

	return list[0], true
}

// deliveryStatement は、Bucket Policy の文のうち、配信の文の判定に使う要素。
type deliveryStatement struct {
	Sid       string                                `json:"Sid"`
	Effect    string                                `json:"Effect"`
	Principal json.RawMessage                       `json:"Principal"`
	Action    json.RawMessage                       `json:"Action"`
	Resource  json.RawMessage                       `json:"Resource"`
	Condition map[string]map[string]json.RawMessage `json:"Condition"`
}

// delivers は、文が配信の文として数える対象であること。Sid が auditConfigDelivery で始まる文と、Sid に依らず
// object の書き込みを許す文（Action の型が auditDeliveryAction に当たる Allow）を数える。後者を数えないと、別の Sid で
// 足された配信の文を、宣言との突き合わせが見落とす。Action を読めない Allow も数える。
func (s deliveryStatement) delivers() bool {
	if strings.HasPrefix(s.Sid, auditConfigDelivery) {
		return true
	}

	if s.Effect != "Allow" {
		return false
	}

	actions, ok := policyStrings(s.Action)
	if !ok {
		return true
	}

	return slices.ContainsFunc(actions, func(a string) bool {
		matched, err := path.Match(strings.ToLower(a), strings.ToLower(auditDeliveryAction))

		return err != nil || matched
	})
}

// account は、文が landingARN の Bucket への、1つのアカウントの Config の配信の文であれば、そのアカウントの ID。
// Sid が auditConfigDelivery に ID を続けた形で、Resource の接頭辞と aws:SourceAccount がその ID、Effect が Allow、
// principal が Config の service だけ、Action が auditDeliveryAction だけであることを求める。aws:SourceAccount は、
// StringEquals にただ1つだけ在ることを求める（ほかの演算子に在れば、文が許す範囲が変わる）。
func (s deliveryStatement) account(landingARN string) (string, bool) {
	id, prefixed := strings.CutPrefix(s.Sid, auditConfigDelivery)
	if !prefixed || !accountID.MatchString(id) || s.Effect != "Allow" {
		return "", false
	}

	if action, ok := oneString(s.Action); !ok || action != auditDeliveryAction {
		return "", false
	}

	var principal map[string]json.RawMessage
	if json.Unmarshal(s.Principal, &principal) != nil || len(principal) != 1 {
		return "", false
	}

	if service, ok := oneString(principal["Service"]); !ok || service != auditConfigService {
		return "", false
	}

	if resource, ok := oneString(s.Resource); !ok || resource != landingARN+"/"+auditLandingPrefix+id+"/Config/*" {
		return "", false
	}

	var sourceAccounts []string

	for operator, keys := range s.Condition {
		for key, raw := range keys {
			if !strings.EqualFold(key, "aws:SourceAccount") {
				continue
			}

			v, ok := oneString(raw)
			if !ok || operator != "StringEquals" {
				return "", false
			}

			sourceAccounts = append(sourceAccounts, v)
		}
	}

	return id, slices.Equal(sourceAccounts, []string{id})
}

// checkConfigSourcePolicy は、受けの Bucket の Bucket Policy の配信の文（deliveryStatement.delivers）が、宣言の配信元
// sources とアカウントの集合で一致し、数も同じであることを確かめる（ADR-0702 決定15 の独立した経路の突き合わせ）。
// 一致すれば true。行には env の名前と件数だけを出す。
func checkConfigSourcePolicy(c *client, r *report, w io.Writer, v auditVault, sources []configSource) (bool, error) {
	var resp struct {
		Policy string `json:"Policy"`
	}

	if err := c.read(&resp, "s3api", "get-bucket-policy", "--bucket", v.landing); err != nil {
		return false, quietAWS("s3api get-bucket-policy", err)
	}

	var doc struct {
		Statement []deliveryStatement `json:"Statement"`
	}

	if err := json.Unmarshal([]byte(resp.Policy), &doc); err != nil || len(doc.Statement) == 0 {
		return false, xerrors.Wrap(errAWSResponse, "s3api get-bucket-policy: Statement の配列を読めません")
	}

	delivered := map[string]int{}
	statements, malformed := 0, 0

	for _, s := range doc.Statement {
		if !s.delivers() {
			continue
		}

		statements++

		if id, ok := s.account(v.landingARN); ok {
			delivered[id]++
		} else {
			malformed++
		}
	}

	var missing []string

	declared := map[string]bool{}

	for _, src := range sources {
		declared[src.id] = true

		if delivered[src.id] == 0 {
			missing = append(missing, src.env)
		}
	}

	undeclared := 0

	for id := range delivered {
		if !declared[id] {
			undeclared++
		}
	}

	matched := len(missing) == 0 && undeclared == 0 && statements == len(sources)
	r.check(matched, fmt.Sprintf("宣言の配信元と、受けの Bucket の Bucket Policy の配信の文の配信元（Sid・Resource・aws:SourceAccount）が一致する（宣言 %d、Bucket Policy %d）", len(sources), statements))

	if len(missing) > 0 {
		fmt.Fprintf(w, "  Bucket Policy に配信の文が無い配信元: %s\n", strings.Join(missing, "・"))
	}

	if undeclared > 0 {
		fmt.Fprintf(w, "  宣言に無いアカウントの配信の文: %d 件\n", undeclared)
	}

	if malformed > 0 {
		fmt.Fprintf(w, "  配信の文の形でない、object の書き込みを許す文か配信の Sid の文（Sid・Effect・principal・Action・Resource・aws:SourceAccount のどれかが違う）: %d 件\n", malformed)
	}

	return matched, nil
}

// landingObject は、受けの Bucket の object の key と、作成の時刻。
type landingObject struct {
	key     string
	created time.Time
}

// landingPage は、list-objects-v2 の1頁。
type landingPage struct {
	Contents []struct {
		Key          string `json:"Key"`
		LastModified string `json:"LastModified"`
	} `json:"Contents"`
	CommonPrefixes []struct {
		Prefix string `json:"Prefix"`
	} `json:"CommonPrefixes"`
	KeyCount    *int   `json:"KeyCount"`
	IsTruncated *bool  `json:"IsTruncated"`
	Next        string `json:"NextContinuationToken"`
}

// listLanding は、bucket の prefix の下を、頁を最後までたどって visit に渡す。visit が true を返せばそこで止める。
// delimited なら「/」で区切り、直下の段を CommonPrefixes に受ける。KeyCount が key と段の数の和でない、IsTruncated が
// 無い、key と段が prefix の下に無い、継続の token が欠けた・繰り返した、のどれかで errAWSResponse。aws の失敗の文
// には key も token も載せない。
func listLanding(c *client, bucket, prefix string, delimited bool, visit func(landingPage) (bool, error)) error {
	seen := map[string]bool{}
	token := ""

	for {
		args := []string{"s3api", "list-objects-v2", "--bucket", bucket, "--prefix", prefix, "--no-paginate"}
		if delimited {
			args = append(args, "--delimiter", "/")
		}

		if token != "" {
			args = append(args, "--continuation-token", token)
		}

		var page landingPage
		if err := c.read(&page, args...); err != nil {
			return quietAWS("s3api list-objects-v2", err)
		}

		if page.KeyCount == nil || *page.KeyCount != len(page.Contents)+len(page.CommonPrefixes) || page.IsTruncated == nil {
			return xerrors.Wrap(errAWSResponse, "s3api list-objects-v2: KeyCount か IsTruncated を読めません")
		}

		for _, o := range page.Contents {
			if !strings.HasPrefix(o.Key, prefix) {
				return xerrors.Wrap(errAWSResponse, "s3api list-objects-v2: 接頭辞の外の key が在ります")
			}
		}

		for _, p := range page.CommonPrefixes {
			if !strings.HasPrefix(p.Prefix, prefix) || p.Prefix == prefix || !strings.HasSuffix(p.Prefix, "/") {
				return xerrors.Wrap(errAWSResponse, "s3api list-objects-v2: 接頭辞の下の段を読めません")
			}
		}

		if *page.IsTruncated != (page.Next != "") || seen[page.Next] {
			return xerrors.Wrap(errAWSResponse, "s3api list-objects-v2: 継続の token を読めません")
		}

		stop, err := visit(page)
		if err != nil || stop || page.Next == "" {
			return err
		}

		seen[page.Next] = true
		token = page.Next
	}
}

// landingSegments は、prefix の直下の段の名前（末尾の「/」を除く）。
func landingSegments(c *client, bucket, prefix string) ([]string, error) {
	var segments []string

	err := listLanding(c, bucket, prefix, true, func(page landingPage) (bool, error) {
		for _, p := range page.CommonPrefixes {
			segments = append(segments, strings.TrimSuffix(strings.TrimPrefix(p.Prefix, prefix), "/"))
		}

		return false, nil
	})

	return segments, err
}

// numberedSegments は、prefix の直下の段を数として読み、keep が true を返す数の段の接頭辞を返す。Config の key の
// 年・月・日の段は桁をそろえないので、文字列でなく数で比べる。数でない段か、lo 以上 hi 以下でない数は errAWSResponse。
func numberedSegments(c *client, bucket, prefix string, lo, hi int, keep func(n int) bool) ([]string, []int, error) {
	segments, err := landingSegments(c, bucket, prefix)
	if err != nil {
		return nil, nil, err
	}

	var (
		prefixes []string
		numbers  []int
	)

	for _, s := range segments {
		n, err := strconv.Atoi(s)
		if err != nil || n < lo || n > hi || strings.TrimLeft(s, "0123456789") != "" {
			return nil, nil, xerrors.Wrap(errAWSResponse, "s3api list-objects-v2: Config の key の年・月・日の段を読めません")
		}

		if keep(n) {
			prefixes = append(prefixes, prefix+s+"/")
			numbers = append(numbers, n)
		}
	}

	return prefixes, numbers, nil
}

// sinceDayPrefixes は、region の接頭辞 prefix の下の、日の段の接頭辞のうち、since の UTC の日の前日以後のもの。
// 段の日付と LastModified の日付がずれる分を前日で受け、判定は LastModified で行う。
func sinceDayPrefixes(c *client, bucket, prefix string, since time.Time) ([]string, error) {
	floor := since.UTC().AddDate(0, 0, -1)
	fy, fm, fd := floor.Date()

	years, ys, err := numberedSegments(c, bucket, prefix, 1, 9999, func(y int) bool { return y >= fy })
	if err != nil {
		return nil, err
	}

	var days []string

	for i, year := range years {
		months, ms, err := numberedSegments(c, bucket, year, 1, 12, func(m int) bool { return ys[i] > fy || m >= int(fm) })
		if err != nil {
			return nil, err
		}

		for j, month := range months {
			found, _, err := numberedSegments(c, bucket, month, 1, 31, func(d int) bool {
				return ys[i] > fy || ms[j] > int(fm) || d >= fd
			})
			if err != nil {
				return nil, err
			}

			days = append(days, found...)
		}
	}

	return days, nil
}

// firstDelivery は、prefix の下の、Config が配信した object（key が auditDeliveryKey の形）の最初の1つ。
// since が nil でなければ、LastModified が since 以後のものに限る。
func firstDelivery(c *client, bucket, prefix string, since *time.Time) (landingObject, bool, error) {
	var (
		obj   landingObject
		found bool
	)

	err := listLanding(c, bucket, prefix, false, func(page landingPage) (bool, error) {
		for _, o := range page.Contents {
			if !auditDeliveryKey.MatchString(o.Key) {
				continue
			}

			created, err := time.Parse(time.RFC3339Nano, o.LastModified)
			if err != nil {
				return false, xerrors.Wrap(errAWSResponse, "s3api list-objects-v2: object の LastModified を読めません")
			}

			if since == nil || !created.Before(*since) {
				obj, found = landingObject{key: o.Key, created: created}, true

				return true, nil
			}
		}

		return false, nil
	})

	return obj, found, err
}

// findConfigDelivery は、受けの Bucket の、アカウント id の Config の接頭辞の下を、region の段をすべてたどって、
// Config が配信した object を1つ探す。見つけたらそこで止める。region の形でない段が1つでも在れば、探す前に
// errAWSResponse。
func findConfigDelivery(c *client, bucket, id string, since *time.Time) (landingObject, bool, error) {
	base := auditLandingPrefix + id + "/Config/"

	regions, err := landingSegments(c, bucket, base)
	if err != nil {
		return landingObject{}, false, err
	}

	if slices.ContainsFunc(regions, func(r string) bool { return !auditRegion.MatchString(r) }) {
		return landingObject{}, false, xerrors.Wrap(errAWSResponse, "s3api list-objects-v2: Config の key の region の段を読めません")
	}

	for _, region := range regions {
		prefixes := []string{base + region + "/"}

		if since != nil {
			if prefixes, err = sinceDayPrefixes(c, bucket, base+region+"/", *since); err != nil {
				return landingObject{}, false, err
			}
		}

		for _, prefix := range prefixes {
			obj, found, err := firstDelivery(c, bucket, prefix, since)
			if err != nil || found {
				return obj, found, err
			}
		}
	}

	return landingObject{}, false, nil
}

// checkConfigSource は、配信元 src が受けの Bucket に配信した object を1つ探し、保管庫の同じ key の replica と保持を
// 確かめる。since が nil なら、いつの配信かは見ない。行は env の名前で出し、key とアカウントの ID は載せない。
func checkConfigSource(c *client, r *report, w io.Writer, v auditVault, src configSource, days int, since *time.Time) error {
	label := "Config（" + src.env + "）"

	obj, found, err := findConfigDelivery(c, v.landing, src.id, since)
	if err != nil {
		return err
	}

	what := label + "が受けの Bucket に配信した object が在る（いつの配信かは見ていない）"
	if since != nil {
		what = label + "が " + since.UTC().Format(time.RFC3339Nano) + " 以後に受けの Bucket に配信した object が在る"
	}

	r.check(found, what)

	if !found {
		return nil
	}

	return checkConfigReplica(c, r, w, v, label, obj, days)
}

// checkConfigReplica は、受けの Bucket の object obj について、保管庫の同じ key に replica が在り、COMPLIANCE の保持が、
// 受けの Bucket での作成から days 日以上（auditRetentionSlack 未満の不足は許す）付くことを確かめる。
// 保持の起点は保証しないので（audit-evidence/ADR-0106 の検証方法）、受けの Bucket での作成からの差を確認にせず出す。
func checkConfigReplica(c *client, r *report, w io.Writer, v auditVault, label string, obj landingObject, days int) error {
	var ret struct {
		Retention *struct {
			Mode  string `json:"Mode"`
			Until string `json:"RetainUntilDate"`
		} `json:"Retention"`
	}

	// replica が無ければ NoSuchKey、在って保持が無ければ NoSuchObjectLockConfiguration で失敗する。
	err := c.read(&ret, "s3api", "get-object-retention", "--bucket", v.bucket, "--key", obj.key)
	absent := xerrors.Is(err, errAWSFailed) && strings.Contains(err.Error(), "NoSuchKey")
	unlocked := xerrors.Is(err, errAWSFailed) && strings.Contains(err.Error(), "NoSuchObjectLockConfiguration")

	if err != nil && !absent && !unlocked {
		return quietAWS("s3api get-object-retention", err)
	}

	r.check(!absent, label+": 保管庫の同じ key に replica が在る")

	if absent {
		return nil
	}

	found := err == nil
	if found && ret.Retention == nil {
		return xerrors.Wrap(errAWSResponse, "s3api get-object-retention: Retention がありません")
	}

	r.check(found, label+": replica に保持が付く")

	if !found {
		return nil
	}

	until, err := time.Parse(time.RFC3339Nano, ret.Retention.Until)
	if err != nil {
		return xerrors.Wrap(errAWSResponse, "s3api get-object-retention: RetainUntilDate を読めません")
	}

	origin := until.AddDate(0, 0, -days).Sub(obj.created)
	r.check(ret.Retention.Mode == auditRetentionMode, label+": replica の保持の mode が "+auditRetentionMode)
	r.check(origin > -auditRetentionSlack, fmt.Sprintf("%s: replica の保持の期限が、受けの Bucket での作成から %d 日以上（env の root の retention_days）", label, days))
	fmt.Fprintf(w, "  %s: replica の保持の起点は、受けの Bucket での作成から %s\n", label, origin.Round(time.Second))

	return nil
}

// checkConfigSources は、宣言の配信元 envs のそれぞれについて、受けの Bucket への配信と保管庫の replica を確かめる。
// 宣言の配信元と Bucket Policy の配信元が合わなければ、配信元ごとの行へ進まない。
func checkConfigSources(c *client, r *report, w io.Writer, v auditVault, envs []string, ids map[string]string, days int, since *time.Time) error {
	sources, err := resolveConfigSources(envs, ids)
	if err != nil {
		return err
	}

	matched, err := checkConfigSourcePolicy(c, r, w, v, sources)
	if err != nil || !matched {
		return err
	}

	for _, src := range sources {
		if err := checkConfigSource(c, r, w, v, src, days, since); err != nil {
			return err
		}
	}

	return nil
}
