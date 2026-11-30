provider "aws" {
  region = "ap-northeast-1"
}

# 管理から外す（removed の forget）にも、state に記録した元の provider の設定が要る。forget はメンバーの API を
# 呼ばないので、メンバーの role を引き受けない。次の後片付けで removed と一緒に消す（docs/setup/member-bootstrap.md の 3.4）。
provider "aws" {
  alias  = "security"
  region = "ap-northeast-1"
}

provider "aws" {
  alias  = "log_archive"
  region = "ap-northeast-1"
}
