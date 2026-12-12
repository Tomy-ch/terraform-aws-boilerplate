variable "project" {
  description = "複製の project。`itst` に実行の識別子を続ける。複製の名前と tag `tabp:run` の値になる。"
  type        = string
  nullable    = false

  # 長さの上限を変えるときは、期待残存の宣言の project_max_length と、接尾辞を含む EventBridge の rule の名前の上限（64文字）を
  # 照合する。常駐の project は itst で始まらない。
  validation {
    condition     = can(regex("^itst[0-9a-z]{2,12}$", var.project))
    error_message = "project は itst で始め、実行の識別子（英小文字・数字の2-12文字）を続けてください。"
  }
}
