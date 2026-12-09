variable "project" {
  description = "複製の project。`itab` に実行の識別子を続ける。複製の名前と tag `tabp:run` の値になる。"
  type        = string
  nullable    = false

  # itab + 13文字で配信先の Bucket の名前（<project>-sandbox-config-<アカウント>-ap-northeast-1-an）が63文字になる（上限は63文字）。
  # 常駐の project は itab で始まらない。
  validation {
    condition     = can(regex("^itab[0-9a-z]{2,13}$", var.project))
    error_message = "project は itab で始め、実行の識別子（英小文字・数字の2-13文字）を続けてください。"
  }
}
