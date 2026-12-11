package jadx.emu.ext.dexguard

/** A JSON string literal (or `null`): quotes, backslashes and control characters escaped. */
internal fun jsonStr(s: String?): String {
    if (s == null) return "null"
    val sb = StringBuilder("\"")
    for (c in s) when (c) {
        '\\' -> sb.append("\\\\")
        '"' -> sb.append("\\\"")
        '\n' -> sb.append("\\n")
        '\r' -> sb.append("\\r")
        '\t' -> sb.append("\\t")
        else -> if (c < ' ') sb.append("\\u").append("%04x".format(c.code)) else sb.append(c)
    }
    return sb.append("\"").toString()
}
