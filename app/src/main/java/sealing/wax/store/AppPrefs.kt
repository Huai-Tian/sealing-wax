/* SPDX-License-Identifier: AGPL-3.0-only
 * 火漆 · Sealing Wax — https://github.com/Huai-Tian/sealing-wax
 * Copyright (C) 2026 Huai-Tian and contributors
 *
 * This program is free software: you can redistribute it and/or modify it
 * under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, version 3 of the License only. See the GNU
 * Affero General Public License for more details. You should have received
 * a copy of the license along with this program; if not, see
 * <https://www.gnu.org/licenses/>.
 */
package sealing.wax.store

import android.content.Context
import org.json.JSONObject
import java.io.File

/**
 * 应用级偏好(§6 白名单第三类对象,2026-11 宪法修正案):明文小文件、原子写、
 * 非秘密、删光全部会话仍存留。密文语种选择发生在一会话诞生之前,逐会话
 * 状态(blob/信封/历史)零牵连——§15 记录了这条结构性论证。
 *
 * 当前仅一项:密文语种("off" = base64 现状,或语言包名如 "zh-v1")。
 * 文件不存在 = 未设置 = 默认 off(新装零落盘字节)。
 */
object AppPrefs {

    private const val FILE = "preferences.json"
    private const val KEY_DISGUISE = "disguise"
    const val DISGUISE_OFF = "off"

    private fun file(context: Context): File = File(context.filesDir, FILE)

    /** 选中语种 id;null = 未设置(视为 off)。损坏文件静默按未设置处理
     *  (偏好非秘密非关键,从严回落默认态即可)。 */
    fun readDisguise(context: Context): String? = runCatching {
        val o = JSONObject(file(context).readText(Charsets.UTF_8))
        o.optString(KEY_DISGUISE).ifEmpty { null }
    }.getOrNull()

    /** 原子写(tmp + rename,同 Persistence 的信封纪律)。 */
    fun writeDisguise(context: Context, id: String) {
        val json = JSONObject().put(KEY_DISGUISE, id).toString()
        val dir = context.filesDir
        val tmp = File(dir, "$FILE.tmp")
        tmp.writeText(json, Charsets.UTF_8)
        if (!tmp.renameTo(file(context))) {
            tmp.delete()
            error("preferences rename failed")
        }
    }
}
