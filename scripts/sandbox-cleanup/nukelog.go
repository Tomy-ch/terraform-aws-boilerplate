package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/leftover"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
)

// aws-nuke v3.69.1（libnuke v1.3.0）が --log-format json で書く行のうち、この driver が読む文。版を上げる変更は、ここを
// source と照らし直す。
const (
	nukeVersion    = "3.69.1"
	msgWouldRemove = "would remove"
	msgFiltered    = "filtered: "
	msgScan        = "Scan complete: "
	msgNone        = "No resource to delete."
	msgDryRun      = "The above resources would be deleted with the supplied configuration. Provide --no-dry-run to actually destroy resources."
	msgListFailed  = "listing failed:"
	msgNoLister    = "lister for resource type not found"
	// 削除の mode だけが書く文（libnuke の pkg/nuke/nuke.go の Run・HandleQueue・handleFailure と、aws-nuke の main.go の
	// logrus.Fatal）。失敗した資源ごとの理由の行は、msgFailedMarker の行の後に、msg を理由の文そのものとして書かれる。
	msgRequested    = "Removal requested: "
	msgComplete     = "Nuke complete: "
	msgFailedMarker = "There are resources in failed state, but none are ready for deletion, anymore."
	msgFatalFailed  = "failed"
	// msgMaxWait は、削除の周が --max-wait-retries を超えたときの fatal の文（libnuke の pkg/nuke/nuke.go の handleWaiting）。
	msgMaxWait = "max wait retries of %d exceeded"
)

// removeStates は、削除の段の資源の行の状態と、その行の msg（libnuke の pkg/queue/item.go の Print）。ここに無い状態
// （hold・new-dependency・pending-dependency）は、includes の型の Remove が返さないので、読めない行にする。
var removeStates = map[string]string{
	"pending":  "triggered remove",
	"waiting":  "waiting for removal",
	"failed":   "failed",
	"finished": "removed",
}

var msgBenign = []string{
	"starting scan for resources",
	"no-prompt flag set, continuing without prompting user",
	"waiting " + strconv.Itoa(promptDelay) + "s before continuing",
}

// msgEnrichment は、列挙の中の資源ごとの補助の要求が失敗した行（その資源は一覧から落ちるか、補助の値を欠いて残る）と、
// その要求の資源の種類と operation。
var msgEnrichment = map[string][2]string{
	"Failed to get listed role":                            {"iam-role", "GetRole"},
	"unknown failure during get object lock configuration": {"s3-bucket", "GetObjectLockConfiguration"},
}

// msgFatal は、aws-nuke が設定かアカウントの確認で止まった fatal の文の先頭と、公開の固定の文。
var msgFatal = []struct{ prefix, text string }{
	{"no blocklist defined", "blocklist が無い"},
	{"account is in blocklist", "アカウントが blocklist に在る"},
	{"account is not configured", "アカウントが設定の accounts に無い"},
	{"specified account doesn't have an alias", "account alias が無い"},
	{"you are trying to nuke an account with the alias", "account alias が blocklist の語を含む"},
}

var (
	// emptyingPattern は、削除の mode で S3Bucket の Remove が版か object の1頁に 500 を超える件数を消すときの、進みの info の
	// 行（aws-nuke の resources/s3-bucket-helpers.go）。
	emptyingPattern = regexp.MustCompile(`^S3Bucket: (\S+) - empty bucket operation in progress, this could take a while, please be patient$`)
	versionPattern  = regexp.MustCompile(`^aws-nuke - v?` + regexp.QuoteMeta(nukeVersion) + ` - [0-9A-Za-z._-]+$`)
	// v1CodePattern は、aws-sdk-go（v1）の awserr の文の先頭の `<code>: `。
	v1CodePattern = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9.]{0,63}): `)
	denyCodes     = []string{"AccessDenied", "AccessDeniedException"}
)

// nukeLine は、aws-nuke の JSON の log の1行の、この driver が読む欄。
type nukeLine struct {
	Level        string `json:"level"`
	Msg          string `json:"msg"`
	Type         string `json:"type"`
	Owner        string `json:"owner"`
	State        string `json:"state"`
	Name         string `json:"name"`
	PropName     string `json:"prop:Name"`
	ResourceType string `json:"resource_type"`
	Error        string `json:"error"`
	Total        *int   `json:"total"`
	Nukeable     *int   `json:"nukeable"`
	Filtered     *int   `json:"filtered"`
	Waiting      *int   `json:"waiting"`
	Failed       *int   `json:"failed"`
	Skipped      *int   `json:"skipped"`
	Finished     *int   `json:"finished"`
}

// finding は、公開の面へ出す、判定できないことの固定の文と診断の欄。
type finding struct {
	text   string
	fields []publicdiag.Field
}

type denial struct {
	fields []publicdiag.Field
	count  int
}

type nukeOutput struct {
	types     []nukeType          // 起動した includes の型
	listed    map[string]int      // 型ごとの、資源の行（消す・残す）の数
	remove    map[string][]string // 型ごとの、消すとした識別子
	removes   int
	filtered  int
	scans     []nukeLine         // Scan complete の行
	ends      []string           // 終わりの行（msgNone か msgDryRun）
	versions  int                // 固定した版の行の数
	denials   map[string]*denial // 拒否で落ちた補助の要求の、診断の行ごとの欄と数
	denied    map[[2]string]int  // 拒否で落ちた補助の要求の、資源の種類と operation ごとの数
	findings  []finding
	unparsed  int
	duplicate int // 同じ型で同じ識別子を2回消すとした行の数

	removing  bool                         // 削除の mode の出力として読む
	states    map[string]map[string]string // 型ごとの、削除の段の識別子ごとの最後の状態
	requests  []nukeLine                   // Removal requested の行
	completes []nukeLine                   // Nuke complete の行
	markers   int                          // msgFailedMarker の行の数
	tail      int                          // msgFailedMarker の行の後の、失敗した資源の行の数
	awaiting  bool                         // msgFailedMarker の行の後で、失敗した資源の行を読み、その理由の行をまだ読んでいない
	// tailBroken は、msgFailedMarker の行の後が、資源の行と理由の行の組の並びと最後の fatal の行の順序に当たらないこと。
	tailBroken bool
	tailSeen   map[[2]string]bool   // msgFailedMarker の行の後に読んだ、失敗した資源の型と識別子
	reasons    [][]publicdiag.Field // msgFailedMarker の行の後の、失敗の理由の行の診断の欄
	fatal      int                  // msgFatalFailed の fatal の行の数
}

func splitLines(raw []byte) []string {
	return strings.Split(string(raw), "\n")
}

// parseNukeOutput は、aws-nuke の出力の行を読みます。空の行のほかは、どれもこの driver が知る文に当たらなければ読めない行と
// 数える（知らない行を読み飛ばさない）。削除の段の行は removing のときだけ読み、dry-run の出力では読めない行にする。
func parseNukeOutput(lines []string, region string, removing bool, types []nukeType) nukeOutput {
	out := nukeOutput{
		types:  types,
		listed: map[string]int{}, remove: map[string][]string{}, denials: map[string]*denial{}, denied: map[[2]string]int{},
		removing: removing, states: map[string]map[string]string{},
	}

	for _, raw := range lines {
		if strings.TrimSpace(raw) == "" {
			continue
		}

		var l nukeLine
		if trimmed := strings.TrimSpace(raw); !strings.HasPrefix(trimmed, "{") || json.Unmarshal([]byte(trimmed), &l) != nil {
			out.unparsed++

			continue
		}

		if !out.read(l, region) {
			out.unparsed++
		}
	}

	return out
}

// read は、1行を読みます。この driver が知る文に当たらなければ false を返す。msgFailedMarker の行の後は、失敗した資源の
// 行と、失敗の理由の行と、終わりの fatal の行だけを読む。
func (o *nukeOutput) read(l nukeLine, region string) bool {
	if o.markers > 0 {
		return o.readTail(l, region)
	}

	switch {
	case l.Type != "" || l.State != "":
		return o.readItem(l, region)
	case o.removing && l.Level == "info" && strings.HasPrefix(l.Msg, msgRequested) && l.Waiting != nil && l.Failed != nil && l.Skipped != nil && l.Finished != nil:
		o.requests = append(o.requests, l)
	case o.removing && l.Level == "info" && strings.HasPrefix(l.Msg, msgComplete) && l.Failed != nil && l.Skipped != nil && l.Finished != nil:
		o.completes = append(o.completes, l)
	case o.removing && l.Level == "error" && l.Msg == msgFailedMarker:
		o.markers++
	case o.removing && l.Level == "info" && emptyingPattern.MatchString(l.Msg):
		return slices.Contains(o.remove["S3Bucket"], emptyingPattern.FindStringSubmatch(l.Msg)[1])
	case l.Level == "info" && strings.HasPrefix(l.Msg, msgScan) && l.Total != nil && l.Nukeable != nil && l.Filtered != nil:
		o.scans = append(o.scans, l)
	case l.Level == "info" && (l.Msg == msgNone || l.Msg == msgDryRun):
		o.ends = append(o.ends, l.Msg)
	case l.Level == "info" && versionPattern.MatchString(l.Msg):
		o.versions++
	case l.Level == "info" && slices.Contains(msgBenign, l.Msg):
	case l.Level == "error" && (strings.HasPrefix(l.Msg, msgListFailed) || l.Msg == msgNoLister):
		resource, ok := typeResource(o.types, l.ResourceType)
		if !ok {
			return false
		}

		o.findings = append(o.findings, finding{"列挙に失敗した型がある", append([]publicdiag.Field{{Name: "resource", Value: resource}}, errorFields(l.Error)...)})
	case o.removing && l.Level == "fatal" && l.Msg == msgFatalFailed:
		o.fatal++
	case o.removing && l.Level == "fatal" && l.Msg == fmt.Sprintf(msgMaxWait, maxWaitRetries):
		o.findings = append(o.findings, finding{text: fmt.Sprintf("aws-nuke が、消えるのを待つ周の上限（%d 周）を超えて止まった", maxWaitRetries)})
	case l.Level == "fatal":
		for _, f := range msgFatal {
			if strings.HasPrefix(l.Msg, f.prefix) {
				o.findings = append(o.findings, finding{text: "aws-nuke が設定かアカウントの確認で止まった: " + f.text})

				return true
			}
		}

		return false
	default:
		e, ok := msgEnrichment[l.Msg]
		if !ok || (l.Level != "error" && l.Level != "warning") {
			return false
		}

		// 起動していない型の補助の要求の行は、その型を aws-nuke が列挙したことになるので、読めない行にする。
		if !slices.ContainsFunc(o.types, func(t nukeType) bool { return t.resource == e[0] }) {
			return false
		}

		fields := errorFields(l.Error)
		if !isDeny(fields) {
			o.findings = append(o.findings, finding{"列挙の補助の要求が、拒否でない理由で失敗した", append([]publicdiag.Field{{Name: "resource", Value: e[0]}, {Name: "operation", Value: e[1]}}, fields...)})

			return true
		}

		fields = append(withoutField(fields, "operation"), publicdiag.Field{Name: "resource", Value: e[0]}, publicdiag.Field{Name: "operation", Value: e[1]})

		line, masked := publicdiag.Format(fields...)
		key := line + "/" + strconv.Itoa(masked)

		if o.denials[key] == nil {
			o.denials[key] = &denial{fields: fields}
		}

		o.denials[key].count++
		o.denied[e]++
	}

	return true
}

// readTail は、msgFailedMarker の行の後の1行を読みます。失敗した資源の行、型を持たない error の行（失敗の理由。msg は
// 理由の文そのもの）、msgFatalFailed の fatal の行のほかは false を返す。libnuke v1.3.0 の handleFailure
// （pkg/nuke/nuke.go）は、失敗の印の後に失敗した資源ごとに item.Print と、その理由の printLog.Error を続けて書き、
// aws-nuke の main.go が最後に fatal の failed を書く。この順序（資源・理由の組の並び、最後に fatal）に当たらない行と、
// 同じ資源の2つ目の行は tailBroken にする。
func (o *nukeOutput) readTail(l nukeLine, region string) bool {
	switch {
	case l.Type != "" || l.State != "":
		if l.State != "failed" || !o.readItem(l, region) {
			return false
		}

		key := [2]string{l.Type, l.PropName}
		if o.tailSeen == nil {
			o.tailSeen = map[[2]string]bool{}
		}

		o.tailBroken = o.tailBroken || o.awaiting || o.fatal > 0 || o.tailSeen[key]
		o.tailSeen[key] = true
		o.awaiting = true
		o.tail++
	case l.Level == "error":
		o.tailBroken = o.tailBroken || !o.awaiting || o.fatal > 0
		o.awaiting = false
		o.reasons = append(o.reasons, errorFields(l.Msg))
	case l.Level == "fatal" && l.Msg == msgFatalFailed:
		o.tailBroken = o.tailBroken || o.awaiting
		o.fatal++
	default:
		return false
	}

	return true
}

// readItem は、資源の1行を読みます。型が includes に無いか、その型を列挙するリージョンでないか、識別子の欄が
// 食い違うか、dry-run の状態（消す・残す）でなく、削除の mode の削除の段の状態（removeStates）でもなければ false を
// 返す。識別子は prop:Name で、name はその型の接頭辞を付けた形でなければならない。
func (o *nukeOutput) readItem(l nukeLine, region string) bool {
	t, ok := findType(o.types, l.Type)
	if !ok || l.Level != "info" || l.PropName == "" || l.Name != t.display+l.PropName || l.Owner != t.owner(region) {
		return false
	}

	id := l.PropName

	if msg, ok := removeStates[l.State]; ok && o.removing {
		if l.Msg != msg {
			return false
		}

		if o.states[t.name] == nil {
			o.states[t.name] = map[string]string{}
		}

		o.states[t.name][id] = l.State

		return true
	}

	switch {
	case l.State == "new" && l.Msg == msgWouldRemove:
		if slices.Contains(o.remove[t.name], id) {
			o.duplicate++
		}

		o.remove[t.name] = append(o.remove[t.name], id)
		o.removes++
	case l.State == "filtered" && strings.HasPrefix(l.Msg, msgFiltered):
		o.filtered++
	default:
		return false
	}

	o.listed[t.name]++

	return true
}

func (t nukeType) owner(region string) string {
	if t.global {
		return globalRegion
	}

	return region
}

// findType は、起動した includes の型 types から、名前が name の型を返します。includes の外の型（nukeTypes に在っても、
// この usecase で起動しなかった型）は false —— その型の行は、読めない行として判定できない（2）になる。
func findType(types []nukeType, name string) (nukeType, bool) {
	i := slices.IndexFunc(types, func(t nukeType) bool { return t.name == name })
	if i < 0 {
		return nukeType{}, false
	}

	return types[i], true
}

func typeResource(types []nukeType, name string) (string, bool) {
	t, ok := findType(types, name)

	return t.resource, ok
}

// errorFields は、aws-nuke の行の error の文から、許可の文法の欄を取ります。aws-sdk-go-v2 の文は publicdiag.SDK で、
// aws-sdk-go（v1）の `<code>: <message>` の文は code と、AccessDenied なら Action と理由の種類を取る。どちらにも
// 当たらなければ kind=unparsed だけを返す。
func errorFields(text string) []publicdiag.Field {
	if fields, ok := publicdiag.SDK(text); ok {
		return fields
	}

	m := v1CodePattern.FindStringSubmatch(text)
	if m == nil {
		return []publicdiag.Field{{Name: "kind", Value: "unparsed"}}
	}

	kind := "api-error"
	denied := publicdiag.Deny(text[len(m[0]):])

	if denied != nil {
		kind = "iam-deny"
	}

	return append([]publicdiag.Field{{Name: "kind", Value: kind}, {Name: "code", Value: m[1]}}, denied...)
}

// isDeny は、欄が IAM の拒否（AccessDenied の code と、拒否された Action）を表すかを返します。
func isDeny(fields []publicdiag.Field) bool {
	code := slices.IndexFunc(fields, func(f publicdiag.Field) bool { return f.Name == "code" && slices.Contains(denyCodes, f.Value) })
	action := slices.IndexFunc(fields, func(f publicdiag.Field) bool { return f.Name == "action" })

	return code >= 0 && action >= 0
}

func withoutField(fields []publicdiag.Field, name string) []publicdiag.Field {
	return slices.DeleteFunc(slices.Clone(fields), func(f publicdiag.Field) bool { return f.Name == name })
}

// report は、拒否と判定できないことの行を出し、判定できないことがあれば true を返します。版の行・Scan complete の行・
// 終わりの行がそれぞれ1つで、Scan complete の件数が資源の行の数と合い、終わりの行が消す行の有無と合い、どの型も
// 1件以上列挙されたこと（sandbox には常駐の Bucket・role・alias が必ず在る）を確かめる。列挙が拒否で資源を落とす型
// （nukeType.dropOnDeny）は、その要求の拒否の行が1つ以上在れば、0件を退化と読まない —— 常駐の role は掃除の role の
// Deny で GetRole が拒まれ、一覧から落ちる。拒まれた資源を黙って落とす型（nukeType.silentDrop）は、照合の余剰 s に
// その型の識別子が無く、落とす前の補助の要求の拒否の行（aws-nuke がその型を列挙した証拠）が1つ以上在るときだけ0件を
// 受ける。s は、照合が独立に列挙して（s3api list-buckets。失敗・拒否・空の応答は照合を 2 にし、nuke は余剰を読まずに
// 止まる）分けたものなので、その列挙が成功して余剰を0件とした場合に限られる。
func (o nukeOutput) report(r *report, s leftover.Set) bool {
	for _, key := range slices.Sorted(maps.Keys(o.denials)) {
		d := o.denials[key]
		r.note(fmt.Sprintf("列挙の補助の要求が拒まれた（%d 件。その資源は一覧から落ちうる。消す集合の一致で確かめる）", d.count), d.fields...)
	}

	findings := slices.Clone(o.findings)

	if o.unparsed > 0 {
		findings = append(findings, finding{text: fmt.Sprintf("読めない aws-nuke の出力の行が %d 行在る", o.unparsed)})
	}

	if o.versions != 1 {
		findings = append(findings, finding{text: "aws-nuke の版の行が、写像を確かめた版（" + nukeVersion + "）の1行でない"})
	}

	if o.duplicate > 0 {
		findings = append(findings, finding{text: fmt.Sprintf("同じ型の同じ資源を2回消すとした行が %d 行在る", o.duplicate)})
	}

	switch {
	case len(o.scans) != 1:
		findings = append(findings, finding{text: fmt.Sprintf("Scan complete の行が %d 行（1行でない）", len(o.scans))})
	case *o.scans[0].Total != o.removes+o.filtered || *o.scans[0].Nukeable != o.removes || *o.scans[0].Filtered != o.filtered:
		findings = append(findings, finding{text: "Scan complete の件数が、読んだ資源の行の数と合わない"})
	}

	switch {
	case o.removing:
		// 削除の mode の終わりの形は judgeRemoval が見る。
	case len(o.ends) != 1:
		findings = append(findings, finding{text: fmt.Sprintf("dry-run の終わりの行が %d 行（1行でない）", len(o.ends))})
	case (o.ends[0] == msgNone) != (o.removes == 0):
		findings = append(findings, finding{text: "dry-run の終わりの行が、消すとした行の有無と合わない"})
	}

	for _, t := range o.types {
		resource := []publicdiag.Field{{Name: "resource", Value: t.resource}}

		switch {
		case o.listed[t.name] > 0:
		case t.silentDrop != "" && len(t.ids(s)) == 0 && o.denied[[2]string{t.resource, t.silentDrop}] > 0:
			r.note("列挙された資源が0件だが、この型は拒まれた資源を黙って一覧から落とし、列挙の拒否の行が在り、照合の独立の列挙でも余剰が0件", resource...)
		case t.dropOnDeny != "" && o.denied[[2]string{t.resource, t.dropOnDeny}] > 0:
			r.note("列挙された資源が0件だが、資源を一覧から落とす補助の要求の拒否の行が在る（拒まれた資源の0件と読む）", resource...)
		default:
			findings = append(findings, finding{"列挙された資源が0件の型がある（列挙の退化）", resource})
		}
	}

	for _, f := range findings {
		r.fail(f.text, f.fields...)
	}

	return len(findings) > 0
}
