package main

import (
	"fmt"
	"maps"
	"slices"
	"strconv"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/leftover"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
)

// 削除の mode の出力の終わりの形。
const (
	endUnknown = iota
	endNone    // 列挙に消すものが無かった（No resource to delete.。終了 0）
	endDone    // すべて消えた（Nuke complete。終了 0）
	endFailed  // 消せないものが残った（msgFailedMarker と fatal の failed。終了 1）
)

// removal は、削除の mode の出力を型ごとに余剰と照らしたもの。
type removal struct {
	removed map[string]int // 消えた識別子の数
	failed  map[string]int // 消せなかった識別子の数
	gone    map[string]int // 余剰のうち、削除の起動の列挙で消すとされなかった識別子の数（消えたか、列挙から黙って落ちた）
	outside map[string]int // 余剰の外の識別子を消すとした行か、削除の段の行の数
	stalled map[string]int // 列挙で消すとされたが、消えも失敗もしないまま終わった識別子の数
}

func total(m map[string]int) int {
	n := 0
	for _, v := range m {
		n += v
	}

	return n
}

// removal は、列挙で消すとした識別子と削除の段の最後の状態を、型ごとに余剰 s の識別子と照らします。
func (o nukeOutput) removal(s leftover.Set) removal {
	r := removal{removed: map[string]int{}, failed: map[string]int{}, gone: map[string]int{}, outside: map[string]int{}, stalled: map[string]int{}}

	for _, t := range includedTypes(s) {
		want := t.ids(s)
		listed := o.remove[t.name]

		for _, id := range listed {
			if !slices.Contains(want, id) {
				r.outside[t.name]++

				continue
			}

			switch o.states[t.name][id] {
			case "finished":
				r.removed[t.name]++
			case "failed":
				r.failed[t.name]++
			default:
				r.stalled[t.name]++
			}
		}

		for _, id := range want {
			if !slices.Contains(listed, id) {
				r.gone[t.name]++
			}
		}

		for id := range o.states[t.name] {
			if !slices.Contains(listed, id) {
				r.outside[t.name]++
			}
		}
	}

	return r
}

// end は、削除の mode の出力の終わりの形を返します。行の数と件数の欄が、どれか1つの形にちょうど当たらなければ
// endUnknown を返す。失敗の形は、失敗の印の後が「失敗した資源の行・その理由の行」の組の並びと、最後の fatal の1行で
// あることを求める（readTail）。成功と失敗の形は、最後の Removal requested の行（打ち切る前の最後の周の数）が、待つ資源が0で、
// 失敗・消えた・残した数が終わりの形の数と同じことも求める。
func (o nukeOutput) end(r removal) int {
	switch {
	case len(o.ends) == 1 && o.ends[0] == msgNone:
		if o.removes == 0 && len(o.states) == 0 && len(o.requests) == 0 && len(o.completes) == 0 && o.markers == 0 && o.fatal == 0 {
			return endNone
		}
	case len(o.ends) != 0 || len(o.requests) == 0 || total(r.stalled) > 0:
	case len(o.completes) == 1 && o.markers == 0 && o.fatal == 0:
		c := o.completes[0]
		if *c.Failed == 0 && total(r.failed) == 0 && *c.Finished == total(r.removed) && *c.Skipped == o.filtered &&
			o.lastRound(0, *c.Finished) {
			return endDone
		}
	case len(o.completes) == 0 && o.markers == 1 && o.fatal == 1 && !o.tailBroken:
		if failed := total(r.failed); failed > 0 && o.tail == failed && len(o.reasons) == failed && o.lastRound(failed, total(r.removed)) {
			return endFailed
		}
	}

	return endUnknown
}

// lastRound は、最後の Removal requested の行が、待つ資源0・失敗 failed・消えた finished・残した数が Scan complete の
// 残した数のものかを返します。
func (o nukeOutput) lastRound(failed, finished int) bool {
	l := o.requests[len(o.requests)-1]

	return *l.Waiting == 0 && *l.Failed == failed && *l.Finished == finished && *l.Skipped == o.filtered
}

// judgeRemoval は、削除の mode の aws-nuke の出力を判定し、型ごとの件数の行を出します。読めない出力（report が判定
// できないとしたもの）、余剰の外の識別子を消そうとした行、dry-run の集合に在って削除の起動の列挙に現れない余剰（消えた
// ことと区別できない）、終わりの形が成功（すべて消えた・列挙に消すものが無かった。
// 終了 0）とも失敗（消せないものが残った。終了 1）とも読めないものは errNukeOutput にする。失敗の形は NG（1）で、
// 消せなかった数と理由の診断の欄を出す —— 消せなかった資源を緑にしない。
func (j *job) judgeRemoval(out nukeOutput, s leftover.Set, code int) error {
	undecided := out.report(j.r, s)
	r := out.removal(s)

	for _, t := range includedTypes(s) {
		fields := func(n int) []publicdiag.Field {
			return []publicdiag.Field{{Name: "kind", Value: "residue"}, {Name: "resource", Value: t.resource}, {Name: "count", Value: strconv.Itoa(n)}}
		}

		j.r.ok(t.resource+": 消した", fields(r.removed[t.name])...)

		if n := r.gone[t.name]; n > 0 {
			j.r.fail(t.resource+": 余剰のうち、削除の起動の列挙に現れなかったものが在る（消えたのか、列挙から黙って落ちたのか区別できない）", fields(n)...)

			undecided = true
		}

		if n := r.failed[t.name]; n > 0 {
			j.r.fail(t.resource+": 消せなかった（残った資源は削除の後の照合が数える）", fields(n)...)
		}

		if n := r.outside[t.name]; n > 0 {
			j.r.fail(t.resource+": 余剰の外の識別子を消そうとした行が在る", fields(n)...)

			undecided = true
		}
	}

	reasons := map[string]int{}
	byLine := map[string][]publicdiag.Field{}

	for _, fields := range out.reasons {
		line, masked := publicdiag.Format(fields...)
		key := line + "/" + strconv.Itoa(masked)
		reasons[key]++
		byLine[key] = fields
	}

	for _, key := range slices.Sorted(maps.Keys(reasons)) {
		j.r.note(fmt.Sprintf("消せなかった理由（%d 件）", reasons[key]), byLine[key]...)
	}

	end := out.end(r)

	switch {
	case end == endUnknown:
		j.r.fail("削除の終わりの形が、成功とも消せないものが残った失敗とも読めない", publicdiag.Field{Name: "exit", Value: strconv.Itoa(code)})

		undecided = true
	case (end == endFailed) != (code == 1), end != endFailed && code != 0:
		j.r.fail("aws-nuke の終了コードが、削除の終わりの形と合わない", publicdiag.Field{Name: "exit", Value: strconv.Itoa(code)})

		undecided = true
	case end == endNone:
		j.r.ok("削除の起動の列挙に、消す余剰が残っていなかった")
	}

	if undecided {
		return errNukeOutput
	}

	return nil
}
