package main

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

// errNothingToProbe は、受け持ちの SCP の文がどれも試さない理由を持つので、試す要求が無いこと。試したことにはしないので、
// 成功として返さない。
var errNothingToProbe = xerrors.New("受け持ちの SCP の拒否を試す要求はありません")

// scpItem は、SCP の文の、宣言された Action（NotAction の文は NotAction）の項目の1つ。iam:Delete* のような項目は、そのまま
// 1つの項目である。
type scpItem struct {
	policy, sid, item string
}

func (i scpItem) String() string {
	return i.policy + " / " + i.sid + " / " + i.item
}

// itemReason は、文の items（宣言の項目）を試さない理由。ワイルドカードの項目を試すときは、ほかの一致する Action を打たない理由
// （scpPlan.wildcards）に使う。
type itemReason struct {
	policy, sid string
	items       []string
	reason      string
}

// statementReason は、試す要求を1つも持たない文の、文全体を試さない理由。
type statementReason struct {
	policy, sid, reason string
}

// overlapReason は、相手の文の項目 with が同じ配置で効く間だけ、項目を試さない理由。両方の文が同じ要求を拒みうるので、拒否の
// 出どころを見分けられない。相手の policy が配置で効かなくなれば理由は効かず、相手が宣言から消えれば照合が落とす。
type overlapReason struct {
	policy, sid, item string
	with              scpItem
	reason            string
}

// scpPlan は、staging-probe と organization-baseline-deny-probe が共有する、SCP の拒否の試しの閉じた一覧。どちらの入口が
// どの文を受け持つかは書かず、付け先の宣言から引く（stagingScope・denyScope）。
type scpPlan struct {
	probes []stagingProbe
	// items と statements と overlaps は、試さない項目と文の理由。wildcards は、試すワイルドカードの項目のうち、打たない Action の理由。
	items      []itemReason
	wildcards  []itemReason
	statements []statementReason
	overlaps   []overlapReason
	// exclusions は、試す要求の Action と名前に当たりうるが、打つ前の確かめで当たらないと決まる文（Sid）と、その確かめ。
	exclusions []stagingUntested
	// values と exceptions の照合規則は valueProblems を参照。
	values     []valueReason
	exceptions []exceptionReason
	// untestedPolicies は、PolicyStaging に付く SCP でない policy と、試さない理由。
	untestedPolicies []stagingUntested
}

// probeScope は、1つの入口が受け持つ SCP（cover）と、試しの間に sandbox に効く SCP（effective）。nonSCP は、cover の付け先に付く
// SCP でない policy。
type probeScope struct {
	label             string
	cover, effective  []string
	nonSCP            []string
	nothing           error
	requireUntestedPS bool
}

// stagingScope は、staging-probe の受け持ち: PolicyStaging に付けて試している SCP。試しの間は、写し・Root・メンバーごとの付けも効く。
func stagingScope(d stagingDecl) probeScope {
	s := probeScope{label: "PolicyStaging の SCP", nothing: errNothingStaged, requireUntestedPS: true}

	for _, p := range d.staged {
		if _, isSCP := d.sids[p]; isSCP {
			s.cover = append(s.cover, p)
		} else {
			s.nonSCP = append(s.nonSCP, p)
		}
	}

	s.effective = sortedUnique(append(append(slices.Clone(s.cover), scpsOf(d, d.mirrored)...), alwaysOn(d)...))

	return s
}

// denyScope は、organization-baseline-deny-probe の受け持ち: 通常の配置の sandbox に効く SCP。付け先に Sandbox を含む SCP と、
// Root に付く SCP と、sandbox が立ち上げ中でなければメンバーごとに付く SCP。Sandbox を含む SCP が無ければ、Root の SCP だけが
// 残っても受け持ちとして読まない（errDeclShape）。sandbox が立ち上げ中なら、通常の配置の前提の外なので errPrecondition。
func denyScope(d stagingDecl) (probeScope, error) {
	sandbox := scpsOf(d, d.mirrored)
	if len(sandbox) == 0 {
		return probeScope{}, xerrors.Wrap(errDeclShape, "最終の付け先に Sandbox を含む SCP がありません")
	}

	if d.member != "" && slices.Contains(d.bootstrapping, stagingEnv) {
		return probeScope{}, xerrors.Wrap(errPrecondition, "sandbox が立ち上げ中（bootstrapping）なので、"+d.member+" が sandbox に付かず、通常の配置ではありません")
	}

	all := sortedUnique(append(sandbox, alwaysOn(d)...))

	return probeScope{label: "sandbox に効く SCP", cover: all, effective: all, nothing: errNothingToProbe}, nil
}

// alwaysOn は、OU を問わず sandbox に付く SCP: Root の付けと、sandbox が立ち上げ中でないときのメンバーごとの付け。
func alwaysOn(d stagingDecl) []string {
	out := slices.Clone(d.root)
	if d.member != "" && !slices.Contains(d.bootstrapping, stagingEnv) {
		out = append(out, d.member)
	}

	return out
}

// scpsOf は、policies のうち SCP（service_control_policies に在る）のもの。
func scpsOf(d stagingDecl, policies []string) []string {
	var out []string

	for _, p := range policies {
		if _, isSCP := d.sids[p]; isSCP {
			out = append(out, p)
		}
	}

	return out
}

func sortedUnique(s []string) []string {
	slices.Sort(s)

	return slices.Compact(s)
}

// declaredItem は、要求が試す宣言の項目。書かなければ要求の Action そのもの。
func (p stagingProbe) declaredItem() string {
	if p.item != "" {
		return p.item
	}

	return p.action
}

// statementItems は、文の宣言の項目（Action か NotAction の一覧）。
func statementItems(s stagingStatement) []string {
	if len(s.notActions) > 0 {
		return s.notActions
	}

	return s.actions
}

func isWildcard(item string) bool {
	return strings.ContainsAny(item, "*?")
}

// activeOverlap は、項目 i を、相手の項目が scope で効くので試さない理由。
func activeOverlap(plan scpPlan, scope probeScope, i scpItem) (overlapReason, bool) {
	for _, o := range plan.overlaps {
		if o.policy == i.policy && o.sid == i.sid && o.item == i.item && slices.Contains(scope.effective, o.with.policy) {
			return o, true
		}
	}

	return overlapReason{}, false
}

// activeProbes は、scope が受け持つ SCP の要求のうち、効いている重なりの理由を持たないもの。
func activeProbes(plan scpPlan, scope probeScope) []stagingProbe {
	var out []stagingProbe

	for _, p := range plan.probes {
		if !slices.Contains(scope.cover, p.policy) {
			continue
		}

		if _, overlapped := activeOverlap(plan, scope, scpItem{p.policy, p.sid, p.declaredItem()}); overlapped {
			continue
		}

		out = append(out, p)
	}

	return out
}

// hasItem は、policy の文 sid が宣言に在り、item（空なら文だけ）を項目に持つか。
func hasItem(d stagingDecl, policy, sid, item string) bool {
	s, ok := d.statements[sid]
	if !ok || s.policy != policy {
		return false
	}

	return item == "" || slices.Contains(statementItems(s), item)
}

// planStaleProblems は、一覧の要求と理由が、宣言に無い文と項目を名指していないか。入口の受け持ちを問わず、一覧の全体を見る。
func planStaleProblems(d stagingDecl, plan scpPlan) []string {
	var problems []string

	for _, p := range plan.probes {
		item := p.declaredItem()

		switch {
		case !hasItem(d, p.policy, p.sid, ""):
			problems = append(problems, "試す文 "+p.policy+" / "+p.sid+" が service_control_policies に無い")
		case !hasItem(d, p.policy, p.sid, item):
			problems = append(problems, "試す項目 "+scpItem{p.policy, p.sid, item}.String()+" が宣言に無い")
		case !iamGlob(item, p.action, true):
			problems = append(problems, "試す要求の Action "+p.action+" が、項目 "+scpItem{p.policy, p.sid, item}.String()+" に当たらない")
		}
	}

	for kind, list := range map[string][]itemReason{"試さない項目": plan.items, "ワイルドカードの項目": plan.wildcards} {
		for _, r := range list {
			if len(r.items) == 0 || strings.TrimSpace(r.reason) == "" {
				problems = append(problems, kind+"の理由 "+r.policy+" / "+r.sid+" が項目か理由を持たない")
			}

			for _, it := range r.items {
				if !hasItem(d, r.policy, r.sid, it) {
					problems = append(problems, kind+" "+scpItem{r.policy, r.sid, it}.String()+" が宣言に無い")
				}

				if kind == "ワイルドカードの項目" && !isWildcard(it) {
					problems = append(problems, kind+" "+scpItem{r.policy, r.sid, it}.String()+" がワイルドカードではない")
				}
			}
		}
	}

	for _, r := range plan.statements {
		if !hasItem(d, r.policy, r.sid, "") || strings.TrimSpace(r.reason) == "" {
			problems = append(problems, "文の理由 "+r.policy+" / "+r.sid+" が宣言に無いか、理由が空")
		}
	}

	for _, o := range plan.overlaps {
		self := scpItem{o.policy, o.sid, o.item}

		switch {
		case !hasItem(d, o.policy, o.sid, o.item):
			problems = append(problems, "重なりの理由の項目 "+self.String()+" が宣言に無い")
		case !hasItem(d, o.with.policy, o.with.sid, o.with.item):
			problems = append(problems, "重なりの理由 "+self.String()+" の相手 "+o.with.String()+" が宣言に無い")
		case strings.TrimSpace(o.reason) == "":
			problems = append(problems, "重なりの理由 "+self.String()+" が空")
		}
	}

	for _, u := range plan.exclusions {
		if _, ok := d.statements[u.name]; !ok || strings.TrimSpace(u.reason) == "" {
			problems = append(problems, "当たらないと決まる文 "+u.name+" が宣言に無いか、理由が空")
		}
	}

	return problems
}

// countItem は、list の理由のうち、項目 i を名指すものの数。
func countItem(list []itemReason, i scpItem) int {
	count := 0

	for _, r := range list {
		if r.policy == i.policy && r.sid == i.sid {
			for _, it := range r.items {
				if it == i.item {
					count++
				}
			}
		}
	}

	return count
}

// checkSCPCoverage は、一覧が宣言と合うかを scope について確かめる。受け持ちの文の項目のそれぞれが、試す要求と理由（試さない
// 理由か、効いている重なりの理由）のちょうど一方を持つこと、試すワイルドカードの項目がほかの一致する Action を打たない理由を
// 持つこと、試す要求を持たない文が文全体の理由を持つこと、試す要求の名前が文に当たり、効いているほかの文に当たらないか当たらないと
// 決まること、試す文の値が覆われること（valueProblems）。合わなければ errDeclShape。合っていて試す要求が0件なら scope.nothing。
func checkSCPCoverage(d stagingDecl, plan scpPlan, scope probeScope, n stagingNames) error {
	problems := planStaleProblems(d, plan)

	active := activeProbes(plan, scope)
	requested := map[scpItem]int{}
	probedSids := map[string]bool{}
	seen := map[string]bool{}

	for _, p := range active {
		requested[scpItem{p.policy, p.sid, p.declaredItem()}]++
		probedSids[p.sid] = true

		key := strings.Join(p.args(n), " ")
		if seen[key] {
			problems = append(problems, "同じ要求 aws "+key+" が2つ在る")
		}

		seen[key] = true
	}

	var scopeSids []string

	for _, policy := range scope.cover {
		for _, sid := range d.sids[policy] {
			for _, it := range statementItems(d.statements[sid]) {
				i := scpItem{policy, sid, it}
				_, overlapped := activeOverlap(plan, scope, i)
				reasons := countItem(plan.items, i)

				if overlapped {
					reasons++
				}

				switch {
				case reasons > 1:
					problems = append(problems, "項目 "+i.String()+" の理由が2つ在る")
				case requested[i] > 0 && reasons > 0:
					problems = append(problems, "項目 "+i.String()+" は試す要求と理由の両方を持つ")
				case requested[i] == 0 && reasons == 0:
					problems = append(problems, "項目 "+i.String()+" は試す要求も理由も持たない")
				}

				rest := countItem(plan.wildcards, i)

				switch {
				case isWildcard(it) && requested[i] > 0 && rest != 1:
					problems = append(problems, "試すワイルドカードの項目 "+i.String()+" に、ほかの一致する Action を打たない理由が1つ無い")
				case requested[i] == 0 && rest > 0:
					problems = append(problems, "打たない項目 "+i.String()+" に、ワイルドカードの残りの理由を置けない")
				}
			}

			// 文全体の理由は、一覧が文の要求を1つも持たないときに要る。要求を持つが重なりで打たない文は、項目の重なりの理由が述べる。
			has := slices.ContainsFunc(plan.statements, func(r statementReason) bool { return r.policy == policy && r.sid == sid })
			listed := slices.ContainsFunc(plan.probes, func(p stagingProbe) bool { return p.policy == policy && p.sid == sid })

			switch {
			case listed && has:
				problems = append(problems, "文 "+policy+" / "+sid+" は試す要求を持つので、文全体の理由を置けない")
			case !listed && !has:
				problems = append(problems, "文 "+policy+" / "+sid+" は試す要求を持たないので、文全体を試さない理由が要る")
			}

			if probedSids[sid] {
				scopeSids = append(scopeSids, sid)
			}
		}
	}

	if scope.requireUntestedPS {
		names := make([]string, 0, len(plan.untestedPolicies))
		for _, u := range plan.untestedPolicies {
			names = append(names, u.name)

			if strings.TrimSpace(u.reason) == "" {
				problems = append(problems, "試さない policy "+u.name+" の理由が空")
			}
		}

		missing, extra := setDiff(scope.nonSCP, names)
		for _, p := range missing {
			problems = append(problems, p+" は SCP でも、試さない理由を持つ policy でもない")
		}

		for _, p := range extra {
			problems = append(problems, "試さない policy "+p+" が、PolicyStaging に付く SCP でない policy ではない")
		}
	}

	claims := make([]valueClaim, 0, len(active))

	for _, p := range active {
		res := p.resource(n)
		claims = append(claims, valueClaim{sid: p.sid, label: p.action + "（" + res + "）", resource: res})

		if !d.statements[p.sid].appliesTo(res, n.probeContext()) {
			problems = append(problems, "試す文 "+p.sid+" の Resource に、試しの要求の名前が当たらない（"+p.action+"）")
		}

		problems = append(problems, scopeOverlapProblems(d, plan, scope, p, n)...)
	}

	others := otherProbedSids(plan, scopeSids)
	problems = append(problems, valueProblems(d.statements, scopeSids, others, claims, plan.values, plan.exceptions, n.probeContext(), d.project)...)

	if len(problems) > 0 {
		return xerrors.Wrap(errDeclShape, scope.label+" の試しの一覧が organization-baseline の宣言と合いません: "+strings.Join(problems, "、"))
	}

	if len(active) == 0 {
		return scope.nothing
	}

	return nil
}

// otherProbedSids は、一覧が要求を持つ文のうち、sids に無いもの。ほかの入口が受け持つ文の値の理由を、この入口で古いと読まない。
func otherProbedSids(plan scpPlan, sids []string) []string {
	var out []string

	for _, p := range plan.probes {
		if !slices.Contains(sids, p.sid) && !slices.Contains(out, p.sid) {
			out = append(out, p.sid)
		}
	}

	return out
}

// scopeOverlapProblems は、scope で効く SCP の、p の文のほかの文のうち、p の Action と名前に当たり、当たらないと決まる理由を
// 持たない文。同じ policy のほかの文も見る。
func scopeOverlapProblems(d stagingDecl, plan scpPlan, scope probeScope, p stagingProbe, n stagingNames) []string {
	var problems []string

	for _, policy := range scope.effective {
		for _, sid := range d.sids[policy] {
			s := d.statements[sid]
			if sid == p.sid || !s.covers(p.action) || !s.appliesTo(p.resource(n), n.probeContext()) {
				continue
			}

			if !untested(plan.exclusions, sid) {
				problems = append(problems, policy+" の文 "+sid+" も "+p.action+" に当たり、拒否の出どころを見分けられない")
			}
		}
	}

	return problems
}

// printSCPUntested は、scope が受け持つ文のうち、試さない文と項目を理由を添えて出す。
func printSCPUntested(w io.Writer, plan scpPlan, scope probeScope) {
	fmt.Fprintln(w, "# 試さないもの")

	for _, r := range plan.statements {
		if slices.Contains(scope.cover, r.policy) {
			fmt.Fprintf(w, "  %s / %s: %s\n", r.policy, r.sid, r.reason)
		}
	}

	for _, r := range plan.items {
		if slices.Contains(scope.cover, r.policy) {
			fmt.Fprintf(w, "  %s / %s / %s: %s\n", r.policy, r.sid, strings.Join(r.items, "・"), r.reason)
		}
	}

	for _, o := range plan.overlaps {
		if slices.Contains(scope.cover, o.policy) && slices.Contains(scope.effective, o.with.policy) {
			fmt.Fprintf(w, "  %s: %s（%s と重なる）\n", scpItem{o.policy, o.sid, o.item}, o.reason, o.with)
		}
	}

	for _, r := range plan.wildcards {
		if slices.Contains(scope.cover, r.policy) {
			fmt.Fprintf(w, "  %s / %s / %s の打たない Action: %s\n", r.policy, r.sid, strings.Join(r.items, "・"), r.reason)
		}
	}

	if scope.requireUntestedPS {
		for _, u := range plan.untestedPolicies {
			fmt.Fprintf(w, "  %s: %s\n", u.name, u.reason)
		}
	}
}

// runSCPProbe は、p の前提を読み、崩れていなければ要求を打って、拒否を判定した行を r に足す。前提を読めない行は打たずに ❌ にする。
func runSCPProbe(c *client, r *report, p stagingProbe, n stagingNames) error {
	label := probeLabel(p, n)

	skip, err := p.pre(c, n)

	switch {
	case xerrors.Is(err, errAWSFailed):
		r.ng(label + " を試していない（前提を読めない: " + quietAWS("前提の読み取り", err).Error() + "）")

		return nil
	case xerrors.Is(err, errAWSResponse):
		r.ng(label + " を試していない（前提の応答を読めない）")

		return nil
	case err != nil:
		return err
	case skip != "":
		r.ng(label + " を試していない（" + skip + "）")

		return nil
	}

	res, err := c.call("", p.args(n)...)

	v, err := classifyProbe(p, res, err)
	if err != nil {
		return err
	}

	r.check(v.denied, label+": "+v.what)

	return nil
}

// requireSandboxBreakGlass は、staging-probe の前提: 資格情報が sandbox のアカウントの break-glass の role のセッションで、管理アカウントの
// 資格情報（o.orgAWS）で読んだ sandbox の配置が PolicyStaging の宣言と一致すること。崩れていれば、試しの要求を1つも打たずに止める。
// 試す要求が無ければ、前提の読み取りだけを起動し、前提の行と試さないものを出して errNothingStaged で止める（reportNothingStaged）。
func requireSandboxBreakGlass(o options, plan scpPlan, c *client, profile string, w io.Writer) error {
	decl, err := readStagingDecl(o.readFile, o.usecase, o.project)
	if err != nil {
		return err
	}

	scope := stagingScope(decl)

	var nothing error
	if len(activeProbes(plan, scope)) == 0 {
		// 試す要求が無い判定は試しの名前を使わないので、資格情報を読む前に確かめる。
		if nothing = checkSCPCoverage(decl, plan, scope, stagingNames{project: o.project, decl: decl}); !xerrors.Is(nothing, errNothingStaged) {
			return nothing
		}
	}

	_, home, err := orgUsedRegions(o)
	if err != nil {
		return err
	}

	// 試す要求が在るときは、role が違えばアカウントを読まない。試す要求が無いときは、前提の行をすべて出すので読む。
	s, err := readSandboxSession(c, o.project, decl.breakGlassRole, home, nothing != nil)
	if err != nil {
		return err
	}

	if nothing != nil {
		return reportNothingStaged(w, profile, decl, plan, scope, s)
	}

	if err := s.require(profile, decl.breakGlassRole); err != nil {
		return err
	}

	if err := checkPlacement(o, o.orgAWS, w, decl, stagingOU); err != nil {
		return err
	}

	fmt.Fprintf(w, "# 試す先: profile %s、region %s、role %s、アカウント %s\n", profile, c.region, decl.breakGlassRole, s.want)

	return nil
}

// reportNothingStaged は、試す要求が無いときの、資格情報の前提の行と試さないもの。
func reportNothingStaged(w io.Writer, profile string, decl stagingDecl, plan scpPlan, scope probeScope, s sandboxSession) error {
	r := newReport(w, "sandbox の break-glass の role のセッション（3.7 手順2 の前提）")
	r.check(s.role, "profile "+profile+" の資格情報が break-glass の role "+decl.breakGlassRole+" のセッションである")
	r.check(s.account, unreadable("profile "+profile+" のアカウントが ACTIVE の "+s.want+" である", s.accountErr))
	r.check(s.id, unreadable("profile "+profile+" のアカウントが、共有の parameter の "+stagingEnv+" のアカウントである", s.idErr))

	printSCPUntested(w, plan, scope)

	if s.accountErr != nil {
		return s.accountErr
	}

	if s.idErr != nil {
		return s.idErr
	}

	if r.result() != nil {
		return xerrors.Wrap(errNothingStaged, "sandbox の break-glass の role のセッションの前提が成り立ちません")
	}

	return errNothingStaged
}

// requireUsedRegion は、region が組織の使うリージョンの内であること。外なら DenyUnusedRegions の拒否と見分けられない。
func requireUsedRegion(o options, region string) error {
	used, _, err := orgUsedRegions(o)
	if err != nil {
		return err
	}

	if !slices.Contains(used, region) {
		return xerrors.Wrap(errPrecondition, "-region "+region+" が組織の使うリージョン（"+strings.Join(used, "、")+"）に無いので、ほかの SCP の拒否と見分けられない")
	}

	return nil
}

// probeSCP は、scope の要求を、n の名前で1つずつ打ち、拒まれたかを出す。要求はどれも拒まれたときに何も変えない形にし、その前提を
// 読めない要求は打たない。
func probeSCP(o options, d stagingDecl, plan scpPlan, scope probeScope, c *client, t *terminal, n stagingNames, title string) error {
	if err := checkSCPCoverage(d, plan, scope, n); err != nil {
		return err
	}

	active := activeProbes(plan, scope)

	fmt.Fprintf(t.out, "%s が拒むべき要求を %d 件打ちます。どれも、拒まれなければ何も変えない要求です\n", scope.label, len(active))

	for _, p := range active {
		fmt.Fprintf(t.out, "  %s\n", probeLabel(p, n))
	}

	if err := t.confirm(o.project); err != nil {
		return err
	}

	r := newReport(t.out, title)

	for _, p := range active {
		if err := runSCPProbe(c, r, p, n); err != nil {
			return err
		}
	}

	printSCPUntested(t.out, plan, scope)

	return r.result()
}

// probeStagingPolicies は、staging-probe: sandbox の break-glass の role の資格情報で、PolicyStaging で試している SCP が拒むべき
// 要求を打つ（organization-baseline の手順書 3.7 手順2）。
func probeStagingPolicies(o options, plan scpPlan, c *client, t *terminal) error {
	decl, err := readStagingDecl(o.readFile, o.usecase, o.project)
	if err != nil {
		return err
	}

	scope := stagingScope(decl)
	if len(activeProbes(plan, scope)) == 0 {
		return checkSCPCoverage(decl, plan, scope, stagingNames{project: o.project, decl: decl})
	}

	if err := requireUsedRegion(o, c.region); err != nil {
		return err
	}

	caller, err := readCaller(c)
	if err != nil {
		return quietAWS("sts get-caller-identity", err)
	}

	n := stagingNames{partition: caller.partition, account: caller.account, region: c.region, project: o.project, decl: decl}

	return probeSCP(o, decl, plan, scope, c, t, n, "PolicyStaging の SCP の試し（3.7 手順2）")
}

// requireOrgDenyCaller は、organization-baseline-deny-probe の前提: 資格情報が、ACTIVE で共有の parameter の sandbox の ID を持つ
// アカウントの break-glass の role のセッションで、管理アカウントの資格情報（o.orgAWS）で読んだ sandbox の配置が通常の配置の宣言と
// 一致すること。崩れていれば、試しの要求を1つも打たずに止める。
func requireOrgDenyCaller(o options, c *client, profile string, w io.Writer) error {
	decl, err := readStagingDecl(o.readFile, o.usecase, o.project)
	if err != nil {
		return err
	}

	if _, err := denyScope(decl); err != nil {
		return err
	}

	_, home, err := orgUsedRegions(o)
	if err != nil {
		return err
	}

	s, err := readSandboxSession(c, o.project, decl.breakGlassRole, home, false)
	if err != nil {
		return err
	}

	if err := s.require(profile, decl.breakGlassRole); err != nil {
		return err
	}

	if err := checkPlacement(o, o.orgAWS, w, decl, sandboxOU); err != nil {
		return err
	}

	fmt.Fprintf(w, "# 試す先: profile %s、region %s、role %s、アカウント %s\n", profile, c.region, decl.breakGlassRole, s.want)

	return nil
}

// probeOrganizationDeny は、organization-baseline-deny-probe: sandbox の break-glass の role の資格情報で、通常の配置の sandbox に
// 効く SCP が拒むべき要求を打つ。deny-baseline-stop の同じ値の put には、account-baseline の宣言の値を使う。
func probeOrganizationDeny(o options, plan scpPlan, c *client, t *terminal) error {
	decl, err := readStagingDecl(o.readFile, o.usecase, o.project)
	if err != nil {
		return err
	}

	scope, err := denyScope(decl)
	if err != nil {
		return err
	}

	values, err := readBaselineValues(o.readFile, o.usecase)
	if err != nil {
		return err
	}

	if err := requireUsedRegion(o, c.region); err != nil {
		return err
	}

	caller, err := readCaller(c)
	if err != nil {
		return quietAWS("sts get-caller-identity", err)
	}

	n := stagingNames{
		partition: caller.partition, account: caller.account, region: c.region, project: o.project, decl: decl,
		suffix: denyProbeSuffix, baseline: values,
	}

	if err := checkSCPCoverage(decl, plan, scope, n); err != nil {
		return err
	}

	if err := requireAdminRole(c, decl.breakGlassRole, caller.partition); err != nil {
		return err
	}

	return probeSCP(o, decl, plan, scope, c, t, n, "sandbox に効く SCP の拒否の確かめ（行ごとに読む）")
}
