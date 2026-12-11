## organization-baseline の手順書（docs/setup/organization-baseline.md）の、人が実行する確認と手順の実行
## （.makefiles/README.md の `setup/`、ADR-0702 決定26・27）。

SETUP_USECASE = usecases/organization-baseline

# 人が渡す値はレシピの本文に埋めず、字面のまま環境変数で渡す。本文に埋めると、値の中の空白や `;` が、
# 外した資格情報の変数を足し直す引数や別のコマンドとして読まれる。
setup-organization-baseline-%: export SETUP_PROFILE = $(call literal_value,PROFILE)
setup-organization-baseline-%: export SETUP_ORG_PROFILE = $(call literal_value,ORG_PROFILE)
setup-organization-baseline-%: export SETUP_MEMBER_ENV = $(call literal_value,MEMBER_ENV)
setup-organization-baseline-%: export SETUP_DENY_PROFILES = $(call literal_value,DENY_PROFILES)
setup-organization-baseline-%: export SETUP_OU = $(call literal_value,OU)
setup-organization-baseline-%: export SETUP_REPORT_ID = $(call literal_value,REPORT_ID)
setup-organization-baseline-%: export SETUP_IDC_USER = $(call literal_value,IDC_USER)
setup-organization-baseline-%: export SETUP_IDC_USERS = $(call literal_value,IDC_USERS)
setup-organization-baseline-%: export SETUP_IDC_GROUPS = $(call literal_value,IDC_GROUPS)
setup-organization-baseline-%: export SETUP_ENVIRONMENTS = $(call literal_value,ENVIRONMENTS)
setup-organization-baseline-%: export SETUP_REPO = $(call literal_value,REPO)

# $(1)=入口 $(2)=入口に足す引数
define SETUP_RUN
@set -eu; unset_env=$$($(call TF_LOCAL,env-unset)); region=$$($(call TF_LOCAL,region "$(TF_BASE)/env/admin/identity")); env $$unset_env AWS_PROFILE="$$SETUP_PROFILE" AWS_EC2_METADATA_DISABLED=true $(call RUN_SCRIPT_HOST_ARGS,setup) $(1) -project $(TF_LOCAL_PROJECT) -region "$$region" $(2)
endef

.PHONY: setup-organization-baseline-member-emails ## 3.8 手順3: メンバーアカウントのメールを env ごとに入力して parameter に置く（PROFILE=<管理アカウントの profile>）
setup-organization-baseline-member-emails:
	$(call SETUP_RUN,member-emails,-usecase "$(SETUP_USECASE)")

.PHONY: setup-organization-baseline-member-emails-check ## 3.8 手順3 の確認: メールの parameter が env の一覧と在るアカウントに合う（PROFILE=<profile>）
setup-organization-baseline-member-emails-check:
	$(call SETUP_RUN,member-emails-check,-usecase "$(SETUP_USECASE)")

.PHONY: setup-organization-baseline-member-email-update ## 3.8 末尾: アカウントのメールを AWS の側で変え、parameter を合わせる（PROFILE=<profile> MEMBER_ENV=<env>）
setup-organization-baseline-member-email-update:
	$(call SETUP_RUN,member-email-update,-usecase "$(SETUP_USECASE)" -env "$$SETUP_MEMBER_ENV")

.PHONY: setup-organization-baseline-account-quota-check ## 3.8 手順2: アカウント数の上限が、在るアカウントと作るアカウントの計以上である（PROFILE=<profile>）
setup-organization-baseline-account-quota-check:
	$(call SETUP_RUN,account-quota-check,-usecase "$(SETUP_USECASE)")

.PHONY: setup-organization-baseline-member-accounts-check ## 3.8 手順4.1: メンバーアカウントが期待する OU に ACTIVE で在り、共有のアカウントの ID の parameter の env ごとの ID がそのアカウントを指す（PROFILE=<profile>、取り込みの ID は IDS=1）
setup-organization-baseline-member-accounts-check:
	$(call SETUP_RUN,member-accounts-check,-usecase "$(SETUP_USECASE)"$(if $(filter 1,$(IDS)), -ids))

.PHONY: setup-organization-baseline-stacksets-access ## 3.5: StackSets の信頼アクセスを有効にする（PROFILE=<profile>）
setup-organization-baseline-stacksets-access:
	$(call SETUP_RUN,stacksets-access,)

.PHONY: setup-organization-baseline-stacksets-access-check ## 3.5 の確認: StackSets の信頼アクセスと、その service-linked role が在る（PROFILE=<profile>）
setup-organization-baseline-stacksets-access-check:
	$(call SETUP_RUN,stacksets-access-check,)

.PHONY: setup-organization-baseline-stack-instances-check ## 3.5 の昇格の後: break-glass の StackSet が在り、メンバーアカウントのそれぞれに CURRENT の stack instance が在る（PROFILE=<profile>）
setup-organization-baseline-stack-instances-check:
	$(call SETUP_RUN,stack-instances-check,-usecase "$(SETUP_USECASE)")

.PHONY: setup-organization-baseline-service-access ## 3.9: サービスの信頼アクセス（CloudTrail・Config・Access Analyzer・EC2）を有効にする（PROFILE=<profile>）
setup-organization-baseline-service-access:
	$(call SETUP_RUN,service-access,)

.PHONY: setup-organization-baseline-service-access-check ## 3.9 の確認: サービスの信頼アクセス（CloudTrail・Config・Access Analyzer・EC2）がすべて有効である（PROFILE=<profile>）
setup-organization-baseline-service-access-check:
	$(call SETUP_RUN,service-access-check,)

.PHONY: setup-organization-baseline-ram-sharing ## 3.11: RAM の組織との共有を有効にする（PROFILE=<profile>）
setup-organization-baseline-ram-sharing:
	$(call SETUP_RUN,ram-sharing,)

.PHONY: setup-organization-baseline-ram-sharing-check ## 3.11 の確認: RAM の組織との共有が有効で、その service-linked role が在る（PROFILE=<profile>）
setup-organization-baseline-ram-sharing-check:
	$(call SETUP_RUN,ram-sharing-check,)

.PHONY: setup-organization-baseline-delegated-admin-check ## 3.9 の昇格の後: サービスの主体のそれぞれで、委任管理者が security のアカウントだけである（PROFILE=<profile>）
setup-organization-baseline-delegated-admin-check:
	$(call SETUP_RUN,delegated-admin-check,-usecase "$(SETUP_USECASE)")

.PHONY: setup-organization-baseline-inspector-preflight-check ## 3.9: Inspector を Organizations の policy で配る前提。信頼アクセスが有効で、委任管理者が宣言の委任先のアカウントだけで、管理アカウントに service-linked role が在る（PROFILE=<管理アカウントの profile>）
setup-organization-baseline-inspector-preflight-check:
	$(call SETUP_RUN,inspector-preflight-check,-usecase "$(SETUP_USECASE)")

.PHONY: setup-organization-baseline-inspector-status ## Inspector の有効化の policy を付ける前と後の観測。関連づけ・scan type ごとの状態・自動の有効化・実効の policy の有無を、判定せずに出す（PROFILE=<security の read-only の profile>、ORG_PROFILE=<管理アカウントの profile>）
setup-organization-baseline-inspector-status:
	$(call SETUP_RUN,inspector-status,-usecase "$(SETUP_USECASE)" -org-profile "$$SETUP_ORG_PROFILE")

.PHONY: setup-organization-baseline-inspector-member-status ## Inspector のメンバーの側の観測。service-linked role の有無と、リージョンごとの registry のスキャンの設定を、判定せずに出す（PROFILE=<そのアカウントの read-only の profile>、MEMBER_ENV=<env>）
setup-organization-baseline-inspector-member-status:
	$(call SETUP_RUN,inspector-member-status,-usecase "$(SETUP_USECASE)" -env "$$SETUP_MEMBER_ENV")

.PHONY: setup-organization-baseline-inspector-check ## Inspector の有効化の policy を付けた後: 付け先と覆うアカウント、実効の policy、関連づけ、scan type ごとの状態が宣言どおりである（PROFILE=<security の read-only の profile>、ORG_PROFILE=<管理アカウントの profile>）
setup-organization-baseline-inspector-check:
	$(call SETUP_RUN,inspector-check,-usecase "$(SETUP_USECASE)" -org-profile "$$SETUP_ORG_PROFILE")

.PHONY: setup-organization-baseline-guardduty-check ## GuardDuty の有効化の policy を付けた後: Root の型、付け先（宣言の OU と、直に付く管理アカウント）と覆うアカウント、範囲のアカウントと管理アカウントの実効の policy のリージョンと保護プランが宣言どおりで、範囲の外に実効の policy が無い（PROFILE=<管理アカウントの profile>）
setup-organization-baseline-guardduty-check:
	$(call SETUP_RUN,guardduty-check,-usecase "$(SETUP_USECASE)")

.PHONY: setup-organization-baseline-guardduty-member-check ## GuardDuty のアカウントの側（メンバーと管理アカウント）: 宣言のリージョンのそれぞれに detector がちょうど1つ ENABLED で在り、宣言の保護プランと Runtime Monitoring の agent の管理が ENABLED で、service-linked role が在る（PROFILE=<そのアカウントの read-only の profile>、MEMBER_ENV=<env。管理アカウントは admin>）
setup-organization-baseline-guardduty-member-check:
	$(call SETUP_RUN,guardduty-member-check,-usecase "$(SETUP_USECASE)" -env "$$SETUP_MEMBER_ENV")

.PHONY: setup-organization-baseline-organization-check ## 3.2: 組織の機能、Root の policy の種類、Root の直下の OU、IAM の組織の機能が宣言どおりである（PROFILE=<profile>）
setup-organization-baseline-organization-check:
	$(call SETUP_RUN,organization-check,-usecase "$(SETUP_USECASE)")

.PHONY: setup-organization-baseline-identity-center-check ## 3.3 手順1 の確認: 組織の管理アカウントの Identity Center のインスタンスが ACTIVE でただ1つ在る（PROFILE=<profile>）
setup-organization-baseline-identity-center-check:
	$(call SETUP_RUN,identity-center-check,)

.PHONY: setup-organization-baseline-identity-center-user-check ## 3.3 手順4 の確認: user が在り、その ID を出す。user の名前に環境の接尾辞が無い（PROFILE=<profile> IDC_USER=<user 名>）
setup-organization-baseline-identity-center-user-check:
	$(call SETUP_RUN,identity-center-user-check,-usecase "$(SETUP_USECASE)" -user "$$SETUP_IDC_USER")

.PHONY: setup-organization-baseline-identity-center-principals ## 3.3 手順6: 割当の主体の parameter を、label と user 名・group 名から ID を引いて置き直す（PROFILE=<profile> IDC_USERS=<label>=<user 名>[,...] IDC_GROUPS=<label>=<group 名>[,...]）
setup-organization-baseline-identity-center-principals:
	$(call SETUP_RUN,identity-center-principals,-users "$$SETUP_IDC_USERS" -groups "$$SETUP_IDC_GROUPS")

.PHONY: setup-organization-baseline-break-glass-login ## 3.4 手順1: パスワードの無い break-glass の user に、伏せて打ち込んだパスワードを置く（PROFILE=<profile>）
setup-organization-baseline-break-glass-login:
	$(call SETUP_RUN,break-glass-login,-usecase "$(SETUP_USECASE)")

.PHONY: setup-organization-baseline-break-glass-check ## 3.4 の確認: パスワードと FIDO の MFA だけが在り、TOTP とアクセスキーが無く、password policy が宣言どおりである（PROFILE=<profile>）
setup-organization-baseline-break-glass-check:
	$(call SETUP_RUN,break-glass-check,-usecase "$(SETUP_USECASE)")

.PHONY: setup-organization-baseline-break-glass-usage-check ## 3.6 の忘れ: break-glass の user のサインインと role の引き受けが45日以内である（PROFILE=<profile>）
setup-organization-baseline-break-glass-usage-check:
	$(call SETUP_RUN,break-glass-usage-check,-usecase "$(SETUP_USECASE)")

.PHONY: setup-organization-baseline-member-env-secrets ## メンバーの立ち上げ: メンバーの environment に secret AWS_ACCOUNT_ID（組織の <project>-<env> のアカウントの ID）を置く。在れば書かない（PROFILE=<管理アカウントの profile> ENVIRONMENTS=<env>[,<env>...] REPO=<owner>/<repo>、置き直すなら REPLACE=1）
setup-organization-baseline-member-env-secrets:
	$(call SETUP_RUN,member-env-secrets,-environments "$$SETUP_ENVIRONMENTS" -repo "$$SETUP_REPO"$(if $(REPLACE),$(if $(filter 1,$(REPLACE)), -replace,$(error REPLACE は 1 のときだけ効きます))))

.PHONY: setup-organization-baseline-staging-placement-check ## 3.7 手順1 の後: sandbox のアカウントの親が PolicyStaging で、PolicyStaging に直接付く policy が宣言と一致する（PROFILE=<管理アカウントの profile>）
setup-organization-baseline-staging-placement-check:
	$(call SETUP_RUN,staging-placement-check,-usecase "$(SETUP_USECASE)")

.PHONY: setup-organization-baseline-staging-probe ## 3.7 手順2: 管理アカウントの profile で sandbox の配置を確かめてから、PolicyStaging の SCP の文が拒むべき要求を1つずつ打ち、拒まれたかを出す。試す文が無ければ要求を打たず、前提と試さない一覧を出して 2 で終わる（PROFILE=<sandbox の break-glass の role の profile>、ORG_PROFILE=<管理アカウントの profile>）
setup-organization-baseline-staging-probe:
	$(call SETUP_RUN,staging-probe,-usecase "$(SETUP_USECASE)" -org-profile "$$SETUP_ORG_PROFILE")

.PHONY: setup-organization-baseline-deny-probe ## 3.18: 管理アカウントの profile で sandbox が通常の配置に在ることを確かめてから、sandbox に効く SCP が拒むべき要求を1つずつ打ち、SCP の明示の拒否で拒まれたかを行ごとに出す（PROFILE=<sandbox の break-glass の role の profile>、ORG_PROFILE=<管理アカウントの profile>）
setup-organization-baseline-deny-probe:
	$(call SETUP_RUN,organization-baseline-deny-probe,-usecase "$(SETUP_USECASE)" -org-profile "$$SETUP_ORG_PROFILE")

.PHONY: setup-organization-baseline-ec2-report ## 3.15 手順1: EC2 の account status report を始め、ReportId を出す（PROFILE=<report の role の profile>、MEMBER_ENV=<env> か OU=<Root の直下の OU 名> のちょうど1つ、ReportId を伏せずに出すなら IDS=1）
setup-organization-baseline-ec2-report:
	$(call SETUP_RUN,ec2-report,-usecase "$(SETUP_USECASE)" -env "$$SETUP_MEMBER_ENV" -ou "$$SETUP_OU"$(if $(filter 1,$(IDS)), -ids))

.PHONY: setup-organization-baseline-ec2-report-check ## 3.15 手順2: report の終わりを待ち、要約を ec2-defaults と突き合わせる（PROFILE=<report の role の profile>、ec2-report と同じ MEMBER_ENV か OU、REPORT_ID=<ec2-report が出した ReportId>）
setup-organization-baseline-ec2-report-check:
	$(call SETUP_RUN,ec2-report-check,-usecase "$(SETUP_USECASE)" -env "$$SETUP_MEMBER_ENV" -ou "$$SETUP_OU" -report-id "$$SETUP_REPORT_ID"$(if $(filter 1,$(IDS)), -ids))

.PHONY: setup-organization-baseline-ec2-report-cancel ## 3.15: 走っている account status report を止める（PROFILE=<report の role の profile>、ReportId を伏せずに出すなら IDS=1）
setup-organization-baseline-ec2-report-cancel:
	$(call SETUP_RUN,ec2-report-cancel,$(if $(filter 1,$(IDS)),-ids))

.PHONY: setup-organization-baseline-ec2-impact ## 3.15 手順3: ec2-defaults を付けると変わって困る resource を、メンバーアカウントの使えるリージョンのうち使うリージョンで読む（PROFILE=<そのアカウントの read-only の profile>、ORG_PROFILE=<report の role の profile>、MEMBER_ENV=<env>、ID を伏せずに出すなら IDS=1）
setup-organization-baseline-ec2-impact:
	$(call SETUP_RUN,ec2-impact,-usecase "$(SETUP_USECASE)" -env "$$SETUP_MEMBER_ENV" -org-profile "$$SETUP_ORG_PROFILE"$(if $(filter 1,$(IDS)), -ids))

.PHONY: setup-organization-baseline-ec2-defaults-check ## 3.15 手順5: ec2-defaults を付けた後に、課した値と管理主体を、メンバーアカウントの使えるリージョンのうち使うリージョンで確かめる（PROFILE=<そのアカウントの read-only の profile>、ORG_PROFILE=<report の role の profile>、MEMBER_ENV=<env>）
setup-organization-baseline-ec2-defaults-check:
	$(call SETUP_RUN,ec2-defaults-check,-usecase "$(SETUP_USECASE)" -env "$$SETUP_MEMBER_ENV" -org-profile "$$SETUP_ORG_PROFILE")

# 3.12 の手順9 は MEMBER_ENV のアカウントで行うので、region はそのアカウントの identity root の provider の region にする。
# $(1)=入口 $(2)=入口に足す引数
define SETUP_MEMBER_IDENTITY_RUN
@set -eu; unset_env=$$($(call TF_LOCAL,env-unset)); region=$$($(call TF_LOCAL,region "$(TF_BASE)/env/$$SETUP_MEMBER_ENV/identity")); env $$unset_env AWS_PROFILE="$$SETUP_PROFILE" AWS_EC2_METADATA_DISABLED=true $(call RUN_SCRIPT_HOST_ARGS,setup) $(1) -project $(TF_LOCAL_PROJECT) -region "$$region" $(2)
endef

.PHONY: setup-organization-baseline-output-read-check ## 3.12 手順9: MEMBER_ENV のアカウントで、plan と apply の出力の全文を terraform-plan の role が取り出せ、DENY_PROFILES の role が AccessDenied で読めず、terraform-plan の role が identity root の state を読めない（PROFILE=<terraform-plan の一時の profile>、DENY_PROFILES=<そのアカウントの read-only の profile>[,<管理アカウントでは organization_admin の一時の profile>]、MEMBER_ENV=<env>）
setup-organization-baseline-output-read-check:
	$(call SETUP_MEMBER_IDENTITY_RUN,output-read-check,-usecase "$(SETUP_USECASE)" -env "$$SETUP_MEMBER_ENV" -deny-profiles "$$SETUP_DENY_PROFILES")
