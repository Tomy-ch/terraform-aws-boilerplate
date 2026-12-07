variable "project" {
  description = "複製の project。接頭辞 itpa に実行の識別子を続ける。複製の名前と、実行の識別子の tag の値になる。"
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^itpa[0-9a-z]{2,12}$", var.project))
    error_message = "project は itpa で始め、実行の識別子（英小文字・数字の2-12文字）を続けてください。"
  }
}
