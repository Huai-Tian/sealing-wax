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

import org.json.JSONArray
import org.json.JSONObject
import java.util.Base64

/** Direction tags persisted inside the envelope (wire-independent). */
const val DIR_SENT = 0
const val DIR_RECEIVED = 1

/** One stored text message: ciphertext pieces only — 明文永不落盘. */
data class HistoryEntry(
    val dir: Int,
    val ts: Long,
    val fp: ByteArray,
    val pieces: List<String>,
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("d", dir)
        put("t", ts)
        put("f", b64(fp))
        put("p", JSONArray(pieces))
    }

    companion object {
        fun fromJson(o: JSONObject): HistoryEntry = HistoryEntry(
            dir = o.getInt("d"),
            ts = o.getLong("t"),
            fp = unb64(o.getString("f")),
            pieces = List(o.getJSONArray("p").length()) { o.getJSONArray("p").getString(it) },
        )
    }
}

/** File ledger entry (§7): name encrypted at rest inside the envelope. */
data class LedgerEntry(
    val name: String,
    val hash: ByteArray,
    val fp: ByteArray,
    val size: Long,
    val dir: Int,
    val counter: Long,
    val ts: Long,
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("n", name)
        put("h", b64(hash))
        put("f", b64(fp))
        put("s", size)
        put("d", dir)
        put("c", counter)
        put("t", ts)
    }

    companion object {
        fun fromJson(o: JSONObject): LedgerEntry = LedgerEntry(
            name = o.getString("n"),
            hash = unb64(o.getString("h")),
            fp = unb64(o.getString("f")),
            size = o.getLong("s"),
            dir = o.getInt("d"),
            counter = o.getLong("c"),
            ts = o.getLong("t"),
        )
    }
}

/** Everything a saved session keeps, minus counters (16B plaintext file).
 *  sas: the 9-digit identity fingerprint from the pairing — non-secret,
 *  shown in the chat top bar for lifelong re-verification (§6/§9). */
data class SavedSession(
    val id: String,
    var name: String,
    val role: Int,
    val sas: String,
    var padOn: Boolean,
    var padThreshold: Int,
    val createdMs: Long,
    var lastUsedMs: Long,
    val stateBlob: ByteArray,
    val history: MutableList<HistoryEntry> = mutableListOf(),
    val ledger: MutableList<LedgerEntry> = mutableListOf(),
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("v", 1)
        put("kind", "chat")
        put("name", name)
        put("role", role)
        put("sas", sas)
        put("padOn", padOn)
        put("padThresh", padThreshold)
        put("created", createdMs)
        put("lastUsed", lastUsedMs)
        put("state", b64(stateBlob))
        put("history", JSONArray().also { h -> history.forEach { h.put(it.toJson()) } })
        put("ledger", JSONArray().also { l -> ledger.forEach { l.put(it.toJson()) } })
    }

    companion object {
        fun fromJson(id: String, o: JSONObject): SavedSession {
            /* stateBlob 先行解码+构造失败就地清零(二十二轮审计建议,
             *  与 PublicSession.fromJson 同构):字段/历史解析异常时
             *  blob 未完成所有权转移,调用方 finally 够不到 */
            val stateBlob = unb64(o.getString("state"))
            return try {
                SavedSession(
                    id = id,
                    name = o.getString("name"),
                    role = o.getInt("role"),
                    sas = o.optString("sas", ""),
                    padOn = o.optBoolean("padOn", false),
                    padThreshold = o.optInt("padThresh", 1000),
                    createdMs = o.getLong("created"),
                    lastUsedMs = o.optLong("lastUsed", o.getLong("created")),
                    stateBlob = stateBlob,
                    history = MutableList(o.getJSONArray("history").length()) {
                        HistoryEntry.fromJson(o.getJSONArray("history").getJSONObject(it))
                    },
                    ledger = MutableList(o.getJSONArray("ledger").length()) {
                        LedgerEntry.fromJson(o.getJSONArray("ledger").getJSONObject(it))
                    },
                )
            } catch (t: Throwable) {
                stateBlob.fill(0)
                throw t
            }
        }
    }
}

internal fun b64(b: ByteArray): String = Base64.getEncoder().encodeToString(b)
internal fun unb64(s: String): ByteArray = Base64.getDecoder().decode(s)

/** 列表摘要(三方审计十六轮后续 B 项,收窄 AUDIT-34 首页密钥
 *  暴露面):首页只需 id/name/lastUsedMs——摘要信封(summary)与
 *  完整信封(envelope)分家,listSessions/listPublicSessions 只解
 *  摘要,会话密钥 blob(state/gateSecret/gateSeed)只在用户真正
 *  打开某一对象时解密一次。明文 JSON 极小(~100B)。 */
data class SessionSummary(
    val id: String,
    val name: String,
    val createdMs: Long,
    var lastUsedMs: Long,
    val kind: Int,    /* 0=chat,1=public;删除/改名弹窗分发用 */
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("v", 1)
        put("kind", if (kind == SUMMARY_PUBLIC) "public" else "chat")
        put("name", name)
        put("created", createdMs)
        put("lastUsed", lastUsedMs)
    }

    companion object {
        const val SUMMARY_CHAT = 0
        const val SUMMARY_PUBLIC = 1

        fun fromJson(id: String, o: JSONObject): SessionSummary = SessionSummary(
            id = id,
            name = o.getString("name"),
            createdMs = o.getLong("created"),
            lastUsedMs = o.optLong("lastUsed", o.getLong("created")),
            kind = if (o.optString("kind", "chat") == "public") SUMMARY_PUBLIC else SUMMARY_CHAT,
        )
    }
}

/** 公共会话种子长度,与核心层 SWX_GATE_SEED_LEN 一致(swx_session.h)。 */
const val GATE_SEED_LEN = 64

/** 公共会话 (§5/§15): a session frozen in pairing state — a standing door
 *  with a 静态邀请码. Holds the gate seed (64B CSPRNG output captured once
 *  at creation, NEVER derived from the 暗号 — §8: a 暗号-derived scalar
 *  would turn leakage into impersonation) and the 暗号 itself, both sealed
 *  in the Tink envelope (§6: creation is the explicit save act). No state
 *  blob, history, ledger or counters: at runtime the armed ctx is a
 *  standard inviter session that graduates into an ordinary client chat
 *  on finish — the door never chats, only the rooms it births do. */
data class PublicSession(
    val id: String,
    var name: String,
    val gateSeed: ByteArray,
    val gateSecret: ByteArray,
    val createdMs: Long,
    var lastUsedMs: Long,
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("v", 1)
        put("kind", "public")
        put("name", name)
        put("seed", b64(gateSeed))
        put("secret", b64(gateSecret))
        put("created", createdMs)
        put("lastUsed", lastUsedMs)
    }

    companion object {
        fun fromJson(id: String, o: JSONObject): PublicSession {
            /* 数组先行解码为局部变量(二十二轮审计建议+二十三轮
             *  AUDIT-69 收口):字段异常(坏数据/格式不合法)时构造
             *  未完成=所有权未转移,调用方 finally 够不到,失败路径
             *  就地清零再重抛。secret 的解码也纳入保护:seed 解码
             *  成功而 secret 解码失败(字段缺失/类型错/Base64 非法)
             *  时异常曾发生在保护块外,seed 无人清零(69 修复)。 */
            val seed = unb64(o.getString("seed"))
            val secret = try {
                unb64(o.getString("secret"))
            } catch (t: Throwable) {
                seed.fill(0)
                throw t
            }
            return try {
                PublicSession(
                    id = id,
                    name = o.getString("name"),
                    gateSeed = seed,
                    gateSecret = secret,
                    createdMs = o.getLong("created"),
                    lastUsedMs = o.optLong("lastUsed", o.getLong("created")),
                )
            } catch (t: Throwable) {
                seed.fill(0)
                secret.fill(0)
                throw t
            }
        }
    }
}
