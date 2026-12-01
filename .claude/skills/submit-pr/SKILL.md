---
name: submit-pr
description: >-
  Push the current feature branch to `origin` and create or update its GitHub pull request, filling the body from `.github/pull_request_template.md` in Japanese and asking before any push. Its first action is to offer a pre-push `/impl-review` and `/test-review`; choosing either cancels submit-pr, since the fixes they produce must be committed first. It asks again after the PR exists, because that is when `/impl-review` can post its findings inline. Use it whenever the branch is ready to go up — 「PR 作って」「プルリクにして」. Do NOT use it to commit the working tree first (`commit`) or to merge the PR.
---

# Submit PR

This skill pushes the current branch to `origin` and ensures a GitHub pull request exists for it. It handles two cases automatically:

- **Create**: no PR exists for the current branch → push (with `-u` if no upstream) and open a new PR.
- **Update**: an open PR already exists → confirm with the user, then push (the PR's diff auto-updates).

The PR body is filled from `.github/pull_request_template.md`. The skill never auto-pushes, never overwrites an existing PR's title/body, and never force-pushes.

## Preconditions

- `gh` CLI is installed and authenticated (`gh auth status` succeeds).
- Current branch is not a protected branch（判定は Step 0）。
- Working tree is clean. If there are uncommitted changes, the skill aborts and suggests running `/commit` first.

## Step 0. Pre-flight Checks

Run in parallel:

```sh
git rev-parse --abbrev-ref HEAD                          # current branch
git status --porcelain                                   # working-tree state
git rev-parse --verify '@{u}' 2>/dev/null                # upstream existence
git log '@{u}'..HEAD --oneline 2>/dev/null               # unpushed commits (if upstream)
gh auth status
```

Bail out if any of the following:

- Branch is a protected branch → tell the user to switch to a feature branch.
- `git status --porcelain` is non-empty → tell the user to run `/commit` (or stash) first.
- `gh auth status` fails → tell the user to run `gh auth login`.

**保護対象のパターンを写さない**（ADR-0603 決定1-3、`AGENTS.md` *Git 規約*）。単一の宣言は
`.github/settings/branches.json` で、共通の ruleset（`.github/settings/rulesets/common.json`）の include は
そこから生成され、保護対象の全集合と一致することを `make repo-settings-check` が見る。glob を組み直さずに済む生成側を読む:

```sh
git rev-parse --abbrev-ref HEAD
jq -r '.conditions.ref_name.include[]' .github/settings/rulesets/common.json
```

現在のブランチが、その一覧のいずれか（`refs/heads/` を外し、`**/*` を glob として読む）に
当たるなら保護ブランチである。

The four valid working states going into Step 2:

| Upstream | Unpushed commits | Meaning |
| --- | --- | --- |
| none | n/a | First push case |
| set | > 0 | Subsequent push case |
| set | 0 | Nothing to push; PR may still need to be created |
| set | 0 + PR open | Nothing to do (handled in Step 2) |

### Step 1. Pre-push Local Review Gate (confirm)

Immediately after the pre-flight bail-outs pass — **before composing anything or pushing** — ask which pre-push reviews to run. Review before the change leaves the machine is the point: it inspects the local diff on a different model than the implementer and catches gaps (auth / IDOR, DI / SQL, shared-schema propagation) that mocked tests miss.

**Name both explicitly.** The Review Phase Protocol in `AGENTS.md` gives one subject to each skill — `/impl-review` the change, `/test-review` the tests — and neither offers to run the other. So this question is the only place both are visible at once, and listing just one would silently drop the other from every flow that goes through here. Do NOT auto-run either of them.

**`/settle-comments` is deliberately not on this list.** It is not a review whose return gets estimated; it runs unconditionally as the last step of implementing. Offering it as a checkbox would read as though there is a path that skips it. Say which of three states the change is in:

| State | What to do |
| --- | --- |
| ran | proceed, and say so |
| did not run | **send the user back to it.** The change is unfinished rather than unreviewed, and nothing offered here substitutes for it |
| nothing for it to audit | say that, and proceed |

**The third state is narrow.** It means the change touched no file whose comment stock is the subject — a skill's `SKILL.md`, prose under `docs/**`, a PR template. It does **not** mean "this change added no comments": `/settle-comments` audits the whole comment stock of every file the change touched, so a change that edits code without adding a comment still has something to audit. Claiming the third state when the second is true is how the step silently stops running.

Per the same protocol, **estimate each one's return before asking** — which layers the change touched, whether the tests moved at all, what an earlier skill in this session already covered — and say which you expect to pay off and which you expect to return nothing. Handing over unpriced checkboxes is the failure this protocol names.

`AskUserQuestion`:

- Question: 「push 前にどのレビューを実行しますか？（それぞれの見込みを添えて提示すること）」
- Options (multi-select; each carries this run's estimate and its reason):
  - 「`/impl-review`（変更そのもの — 実装者とは別モデルの独立・敵対レビュー）」
  - 「`/test-review`（テスト — 分岐 × 意味の網羅とシンボル網羅）」
  - 「実行済み / 不要（このまま進める）」 — continue to Step 2.
  - 「キャンセル」 — abort.

Selecting any review cancels submit-pr and guides the user to run them, in the order listed.

**On any review choice, cancel submit-pr and guide the user to review — do NOT chain a review skill inline and do NOT try to resume this run.** Print:

> submit-pr をキャンセルします。選択したレビュー（<選ばれたスキル名を列挙>）を実行し、指摘を修正してから `/commit` で確定し、改めて `/submit-pr` を実行してください。（clean tree でないと push できないため、レビュー修正の commit を先に済ませる必要があります。次回はこの Step 1 で「実行済み」を選べばそのまま進みます。）

Why a clean cancel rather than a pause-and-resume: a local review commonly produces fixes, which must be committed *before* submit-pr can run at all (the clean-tree precondition in Step 0, and the push in Step 6). Since the working tree will change anyway, there is nothing to "resume" — the next `/submit-pr` is a fresh, cheap run that flows straight through once the fixes are committed. Guiding (not inline-chaining) keeps submit-pr free of a review + fix + commit loop it should not own.

**Depth by change type** — scale the recommendation to what the diff touches (this same scaling also drives the post-PR review at Step 9):

- **Behavior-affecting code** (`usecases/**` / `modules/**` / `env/**` の `.tf`、`scripts/**` の `.go`、`.github/` 配下の宣言) → recommend the review by default.
- **Docs / tooling-dominant changes** (`docs/**`, `*.md`, `.claude/**`, `AGENTS.md`, CI config — no production behavior change) → note the lower ROI so the user can decline quickly; still ask.

Judge the dominant nature of the diff (changed paths / commit prefixes) for the default recommendation, but the user's choice always wins.

## Step 2. Detect Existing PR and Base Branch

```sh
gh pr view --json number,state,baseRefName,headRefName,url,title,body 2>/dev/null
make -s base-branch
```

Branch on the result:

- **PR exists and state is `OPEN`** → "update" path. Base branch is fixed (`baseRefName` from the result). The PR's own base is what the pull request is already merging into; nothing may re-resolve it.
- **PR exists but state is `MERGED` / `CLOSED`** → ask the user via `AskUserQuestion`:
  - Question: 「このブランチには `<state>` 状態の PR #N があります。新規 PR を作成しますか？」
  - Options: 「新規 PR を作成する」 / 「キャンセル」
- **No PR exists** → "create" path. The base is the branch `make base-branch` resolves: the latest release line, read from `origin`'s live state. Do not use `gh repo view --json defaultBranchRef` — the GitHub default branch lags behind the active release line, and a PR opened against it targets a generation-old base.

If `make base-branch` fails, stop and report it rather than guessing a base; opening a pull request against the wrong branch is not something the user can undo by editing the PR.

For the "create" path, confirm the resolved base via `AskUserQuestion` — a backport or a deliberate hotfix target is the case the resolver cannot know about:

- Question: 「ベースブランチをこれで作成しますか？」
- Options: 「`<resolved-base>` を使う」 / 「別のブランチを指定する」

Special early-exit cases:

- "update" path with 0 unpushed commits → tell the user there is nothing to push and stop. Print the existing PR URL.
- "create" path with 0 unpushed commits but the remote branch exists → continue to Step 3 (we will create a PR for whatever is already on the remote).

## Step 3. Gather Context and Read Template

Collect the inputs needed to compose title and body. `<base>` is the base branch decided in Step 2.

```sh
git log <base>..HEAD --pretty=format:'%h %s'                # commit titles
git log <base>..HEAD --pretty=format:'%h%n%s%n%b%n---'      # commit titles + bodies
git diff <base>...HEAD --shortstat                          # diff summary
git diff <base>...HEAD --name-only                          # changed files
```

Read `.github/pull_request_template.md` and use its `#` / `##` headers as the body's sections, in its order. Each section's HTML comment says what goes in it; read it, then strip it.

If the template is absent, stop and report it. Do not invent a substitute structure. Step 4 names some
sections to say where their content comes from —— **if a section Step 4 names is not in the template, stop
and report the mismatch** rather than writing it or dropping it. この照合だけが、テンプレートの節名が変わった
ことを知らせる。

## Step 4. Compose Title and Body

### Title

- Derive from the most significant change. Single-commit PR → use that commit's title (strip the leading `<Prefix>:` only if redundant). Multi-commit PR → summarize the overall intent in Japanese.
- ≤ 70 characters.
- If the branch name embeds an issue number (`feature/1234-...`, `bugfix/5678-...`), include `#1234` in the title naturally.
- For the "update" path: keep the existing PR title unchanged unless the user explicitly asks to change it.

### Body

Fill every template section in Japanese, following its HTML comment. Where a section needs a source the comment does not name, use these:

- **概要**: 1–3 sentences summarizing the PR's intent. Use commit messages as the primary source.
- **変更内容**: Bullet list grouped by area (ユースケース / 運用機構 / CI / 宣言 / テスト / ドキュメント など). Reference changed files and commit titles. Group meaningfully — do not paste a raw file list.
- **下した決定**: commit の本文と、`impl-issue` から委譲されたなら その run record。何を選び、何を選ばなかったか。
- **ADR が記録を求める判断**: diff（`git diff <base>...HEAD`）の中の記録先。判断を含みそうな変更が
  diff に在るのに、その記録先が diff に見当たらないときは、**訊かずに**その事実 —— どのファイルの
  変更が当たりそうか、記録先が diff に無いこと —— をこの節へ書く。空にも、判断を含まないという
  書き方にもしない。判断を含む変更が無ければ、節のコメントが指示する文言で書く。
- **検証**: 実行した検査と、それが何と言ったか。結論したことではなく。
  **未配線の道具について「実行した」と書かない** —— 何が未配線かは、書くときに `AGENTS.md`
  *現在の配線状態* を開いて確かめる。

If the branch name encodes an issue number, append `closes #N` at the bottom of the body (or fold it into 概要 if natural).

## Step 5. Confirm with the User

The pre-push impl-review decision was already made at **Step 1** (Phase 0) — do not re-ask it here.

Display the resolved title, base branch, push command, and full body.

### Create path

`AskUserQuestion`:

- Question: 「以下の内容で PR を作成しますか？」
- Options:
  - 「この内容で作成する」
  - 「draft で作成する」
  - 「title / body を修正したい」
  - 「キャンセル」

If the user chooses "修正したい", collect free-text feedback, regenerate the relevant section, and re-confirm.

### Update path

Display the unpushed commit list and diff summary. Then ask with the wording required by `CLAUDE.md`:

- Question: 「変更はローカルにコミット済みです。これらの変更をプルリクエストにプッシュしますか？」
- Options: 「push する」 / 「キャンセル」

## Step 6. Push

```sh
# First push (no upstream)
git push -u origin <branch>

# Subsequent push
git push
```

A branch cut from `origin/release/*` (the merged-PR recovery flow in `commit`) has its upstream pointing at that **protected** base, so a bare `git push` would target the protected branch. Always do the first push with the explicit refspec `git push -u origin <branch>` to repoint the upstream at the feature branch; only after that is a bare `git push` safe.

Never use `--force` or `--force-with-lease` unless the user has explicitly requested it.

On push failure (non-fast-forward, permission denied, network error, etc.), report the error verbatim to the user and stop. Do not attempt automatic recovery.

### pre-push が見るのは秘密の混入だけである

`pre-push` は `make secret-scan` と `make trufflehog-scan` だけを走らせる（`.lefthook.yaml`）。**重いゲートはここを通らない。**
それらは `pre-commit` と CI が持つので、push は「最後の検査」ではない。

混入を検出した場合の第一手は当該資格情報の**失効**であり、履歴からの除去ではない
（[ADR-0302](../../../docs/adr/0302-secret-leak-detection.md) 決定4）。push 済みであれば、
履歴を書き換えても漏洩の事実は取り消せない。

push した時点では CI がまだ何も言っていない。**Step 8 の報告で「検証済み」と書かないこと** ——
検査が何と言ったかは、その run が出すまで分からない。

## Step 7. Create or Update the PR

### Create the PR

```sh
gh pr create \
  --base "<base-branch>" \
  --title "<title>" \
  --body "$(cat <<'EOF'
<body>
EOF
)" [--draft]
```

### Update the PR

Step 6's push already updated the PR's diff. Do NOT touch the PR's title or body by default.

Only if the user explicitly asked to update them, run:

```sh
gh pr edit <number> [--title "<new-title>"] [--body "$(cat <<'EOF'
<new-body>
EOF
)"]
```

## Step 8. Report

Print the PR URL and a brief summary in Japanese. **CI の結果を `gh pr checks --watch` で待ち、
その判定をこの報告に含める。** 落ちたものがあれば、失敗したステップのログから読んで報告する
（`AGENTS.md` *使うコマンド*）—— 実行全体のログを引くと、失敗と無関係な出力が大量に混じる。
**検査が落ちている Pull Request を「検証済み」と書かない**（merge の可否は実環境への適用の可否と
同義である。[ADR-0601](../../../docs/adr/0601-change-delivery-path.md) 決定10）。

For the create path:

```text
PR を作成しました: <url>
ベース: <base-branch>
タイトル: <title>
コミット数: N
CI: <gh pr checks の最終結果。落ちたものがあればその名前>
```

For the update path:

```text
PR を更新しました: <url>
追加コミット数: N
CI: <gh pr checks の最終結果。落ちたものがあればその名前>
```

## Step 9. Post-PR Review (confirm)

After the PR URL is reported, **always ask the user whether to run a review** — do not skip this, and do not auto-run one.

**Step 1 already asked about these same two skills, so this step has to earn its second ask.** One thing changed, and it is enough: **`/impl-review` can now post.** Its Step 6 turns each surviving CONFIRMED / PLAUSIBLE into an inline review comment anchored to `path:line`, and it **skips that entirely when no open PR exists** — before the push a review can only print a local report, while here it leaves the findings where the next reader of the PR will see them.

`/test-review` gains nothing from the PR existing, and it is still listed — it is `/impl-review`'s peer under the Review Phase Protocol, and **neither skill will surface the other**, so dropping it here is the only way it goes missing.

**Name only skills that exist in `.claude/skills/`.** /code-review and /code-review ultra are Claude Code CLI built-ins, not skills of this repository. This step offers the repository's own reviewers; a CLI feature is the user's to reach for, and listing it here put a non-repository command among them.

Use `AskUserQuestion`:

- Question: 「PR を作成/更新しました。レビューを実行しますか？（それぞれの見込みを添えて提示すること）」
- Options:
  - 「`/impl-review`（変更そのもの — 指摘を PR へインラインで投稿できる）」
  - 「`/test-review`（テスト — 分岐 × 意味の網羅とシンボル網羅）」
  - 「レビューしない」

**Estimate each one's return before asking**, the same way Step 1 does — which layers the change touched, whether the tests moved, what already ran in this session. Handing over unpriced checkboxes is the failure the Review Phase Protocol names. Scale the default recommendation with the **Depth by change type** guidance in Step 1 (behavior-affecting code → recommend by default; docs / tooling-dominant → note the lower ROI). The user's choice always wins.

**`/settle-comments` is not on this list either**, and the same three states apply as at Step 1 — ran / did not run / nothing for it to audit. Say which one holds; do not let it pass silently.

**Report which reviews already ran, and on what scope.** A review answered before the push covered the commits that existed then; commits added in response to it are new, unaudited work (`AGENTS.md` *レビューへの応答は、それ自体が未レビューである*). State the unreviewed range — `<そのレビューの最後の commit>...HEAD` — so the second ask is priced against what is actually unexamined.

## Constraints

- ❌ Push to a protected branch（`.github/settings/rulesets/common.json` の include が持つ一覧）
- ❌ `git push --force` / `--force-with-lease` (only with explicit user instruction)
- ❌ Auto-update an existing PR's title or body (only on explicit user request)
- ❌ Push while the working tree has uncommitted changes
- ❌ Create a PR without user confirmation
- ❌ Push to an existing PR branch without re-confirming with the exact wording required by `CLAUDE.md`
- ✅ Use `.github/pull_request_template.md` as the body skeleton; stop and report when it is absent
- ✅ Japanese title and body
- ✅ HEREDOC for the body when calling `gh pr create` / `gh pr edit`
- ✅ Detect issue number from branch name and surface it in title / body

## Checklist

Before reporting completion, confirm:

- [ ] Current branch is not a protected branch
- [ ] (必須) Phase 0 (Step 1) で push 前 `/impl-review` の実行可否を確認した（レビューを選んだら submit-pr はキャンセルし、review→fix→commit→再実行へ案内）
- [ ] Working tree was clean before the push
- [ ] `gh auth status` passed
- [ ] PR template was read, and every one of its sections is filled in the body
- [ ] Title and body are Japanese
- [ ] Title ≤ 70 characters
- [ ] User confirmation was obtained before the push (mandatory for update path per `CLAUDE.md`)
- [ ] PR URL was reported to the user
- [ ] (必須) PR 作成/更新後に PR ベースのレビュー実行可否を確認した（深さは変更種別でスケール）
- [ ] No `--force` was used
