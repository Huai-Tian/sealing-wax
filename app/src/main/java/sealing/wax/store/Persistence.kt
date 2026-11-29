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
import com.google.crypto.tink.Aead
import com.google.crypto.tink.KeyTemplates
import com.google.crypto.tink.aead.AeadConfig
import com.google.crypto.tink.integration.android.AndroidKeysetManager
import org.json.JSONObject
import java.io.File
import java.nio.ByteBuffer

/**
 * Disk layout (§6): everything under filesDir/sessions/<id>/.
 *  - envelope: Tink AEAD (Android Keystore master key) over the session JSON.
 *    Associated data = session id, binding each envelope to its directory.
 *  - counters: 16B plaintext (sendNext BE64 + recvHwm BE64), atomically
 *    written (tmp + rename) at the §4 sync moments.
 *  - replies: 公共门的已消费回复码指纹台账(16B/条 append,仅公共门
 *    目录存在;SWX-AUDIT-11)。
 *
 * The Tink keyset is created lazily on first save, so a user who never saves
 * a session leaves no new bytes on disk.
 */
object Persistence {

    private const val KEYSET_NAME = "swx_keyset"
    private const val PREF_FILE = "swx_keyset_prefs"
    private const val MASTER_KEY_URI = "android-keystore://sealing_wax_master_key"

    @Volatile
    private var aead: Aead? = null

    private fun aead(context: Context): Aead = aead ?: synchronized(this) {
        aead ?: run {
            AeadConfig.register()
            val handle = AndroidKeysetManager.Builder()
                .withSharedPref(context.applicationContext, KEYSET_NAME, PREF_FILE)
                .withKeyTemplate(KeyTemplates.get("AES256_GCM"))
                .withMasterKeyUri(MASTER_KEY_URI)
                .build()
                .keysetHandle
            handle.getPrimitive(Aead::class.java)
        }.also { aead = it }
    }

    private fun sessionsRoot(context: Context): File =
        File(context.filesDir, "sessions").apply { mkdirs() }

    private fun sessionDir(context: Context, id: String): File =
        File(sessionsRoot(context), id)

    /** Stable ordered listing; unreadable directories are skipped. */
    fun listSessions(context: Context): List<SavedSession> =
        sessionsRoot(context).listFiles { f -> f.isDirectory }
            ?.sortedBy { it.name }
            ?.mapNotNull { dir ->
                runCatching {
                    SavedSession.fromJson(dir.name, readEnvelope(context, dir.name))
                }.getOrNull()
            }
            .orEmpty()

    /** Saved-session directory count: lets callers tell "empty because the
     *  load failed" from "empty because fresh install" (listSessions swallows
     *  per-session errors, including a transient first Tink/Keystore init at
     *  ultra-early cold start, as an empty list). */
    fun sessionDirCount(context: Context): Int =
        sessionsRoot(context).listFiles { f -> f.isDirectory }?.size ?: 0

    fun readSession(context: Context, id: String): SavedSession? =
        runCatching { SavedSession.fromJson(id, readEnvelope(context, id)) }.getOrNull()

    fun saveSession(context: Context, s: SavedSession) {
        writeEnvelope(context, s.id, s.toJson().toString().toByteArray(Charsets.UTF_8))
    }

    /* ---- 公共会话 (§5/§15): same envelope layout, kind-discriminated.
     *  chat envelopes lack "kind" on old saves and default to "chat". */

    fun listPublicSessions(context: Context): List<PublicSession> =
        sessionsRoot(context).listFiles { f -> f.isDirectory }
            ?.sortedBy { it.name }
            ?.mapNotNull { dir ->
                runCatching {
                    val o = readEnvelope(context, dir.name)
                    if (o.optString("kind", "chat") != "public") null
                    else PublicSession.fromJson(dir.name, o)
                }.getOrNull()
            }
            .orEmpty()

    fun readPublicSession(context: Context, id: String): PublicSession? =
        runCatching {
            val o = readEnvelope(context, id)
            check(o.optString("kind", "chat") == "public")
            PublicSession.fromJson(id, o)
        }.getOrNull()

    fun savePublicSession(context: Context, p: PublicSession) {
        writeEnvelope(context, p.id, p.toJson().toString().toByteArray(Charsets.UTF_8))
    }

    fun deleteSession(context: Context, id: String) {
        sessionDir(context, id).deleteRecursively()
    }

    /** Tink AEAD over the object JSON, atomically written (tmp + rename). */
    private fun writeEnvelope(context: Context, id: String, plaintext: ByteArray) {
        val dir = sessionDir(context, id).apply { mkdirs() }
        val sealed = aead(context).encrypt(plaintext, id.toByteArray(Charsets.UTF_8))
        val tmp = File(dir, "envelope.tmp")
        tmp.writeBytes(sealed)
        if (!tmp.renameTo(File(dir, "envelope"))) {
            tmp.delete()
            error("envelope rename failed")
        }
    }

    private fun readEnvelope(context: Context, id: String): JSONObject {
        val sealed = File(sessionDir(context, id), "envelope").readBytes()
        val plain = aead(context).decrypt(sealed, id.toByteArray(Charsets.UTF_8))
        return JSONObject(String(plain, Charsets.UTF_8))
    }

    /** [sendNext, recvHwm];null = 计数器文件缺失或长度损坏——
     * fail-closed(三方审计五轮 SWX-AUDIT-07):缺失/损坏不得静默初始化
     * 成 [1,0],否则把损坏状态伪装成合法初始状态,防重放高水位被清零,
     * 旧密文重放全过 AEAD。调用方必须拒绝打开该会话。 */
    fun readCounters(context: Context, id: String): LongArray? {
        val f = File(sessionDir(context, id), "counters")
        if (!f.exists()) return null
        val b = f.readBytes()
        if (b.size != 16) return null
        val buf = ByteBuffer.wrap(b)
        return longArrayOf(buf.long, buf.long)
    }

    /** Atomic 16B write: sendNext BE64 || recvHwm BE64. */
    fun writeCounters(context: Context, id: String, sendNext: Long, recvHwm: Long) {
        val dir = sessionDir(context, id).apply { mkdirs() }
        val b = ByteBuffer.allocate(16).putLong(sendNext).putLong(recvHwm).array()
        val tmp = File(dir, "counters.tmp")
        /* 持久化屏障(三方审计六轮 SWX-REC-01):fd.sync() 保证数据先于
         * rename 落盘(断电下 rename 不至于指向空文件);rename 后的
         * 目录 fsync 保证目录条目幸存断电。计数器先于信封落盘的保存序
         * (SWX-AUDIT-07)依赖这一屏障才在断电场景下依然成立。目录
         * fsync 走 android.system.Os,失败降级不阻断(尽力而为的加固,
         * rename 的原子可见性语义不受影响) */
        java.io.FileOutputStream(tmp).use { o ->
            o.write(b)
            o.fd.sync()
        }
        if (!tmp.renameTo(File(dir, "counters"))) {
            tmp.delete()
            error("counters rename failed")
        }
        runCatching {
            val fd = android.system.Os.open(dir.path, android.system.OsConstants.O_RDONLY, 0)
            try {
                android.system.Os.fsync(fd)
            } finally {
                android.system.Os.close(fd)
            }
        }
    }

    /* ---- 门级回复码台账(三方审计六轮 SWX-AUDIT-11) ----
     * 公共门静态邀请码恒等复现旧邀请份额,录下的旧回复码本可重放通过
     * finish 重新导出旧会话密钥。台账给每扇门记下已消费回复码的指纹:
     * finish 前查、见过即拒、成功后追加。能重放的码必然配对成功过
     * (消费记录里有);未配对的码重放无对应密钥(密钥在客户 SPAKE2
     * 标量里),只造得出配对幻影。文件挂 sessions/<id>/replies,
     * 删门随删(deleteSession 递归清目录)。 */

    /** 台账记录长度:回复码载荷 BLAKE2b-256 指纹取前 16B(客户回复码
     *  含 32B 当场 CSPRNG 份额,两条不同码撞指纹概率 2^-256 级)。 */
    private const val REPLY_FP_LEN = 16

    /** 门 [id] 是否已消费过指纹 [fp](线性扫)。台账缺失/不可读 = 视为
     *  无记录放行,与写失败静默放行同一姿态,不写任何日志(logcat 本身
     *  是落盘,与反持久化原则冲突)。尾部残缺记录(断电截断的 append)
     *  自然跳过,与"写失败照常配对"一致:残缺的那次配对本就没记上。 */
    fun replySeen(context: Context, id: String, fp: ByteArray): Boolean {
        val b = runCatching {
            File(sessionDir(context, id), "replies").takeIf { it.exists() }?.readBytes()
        }.getOrNull() ?: return false
        var i = 0
        while (i + REPLY_FP_LEN <= b.size) {
            if (b.copyOfRange(i, i + REPLY_FP_LEN).contentEquals(fp)) return true
            i += REPLY_FP_LEN
        }
        return false
    }

    /** 追加一条已消费回复码指纹。写失败(磁盘满等)静默、照常配对、
     *  不写任何日志(用户裁决:日志即落盘):台账是重放防线而非配对
     *  前置条件,失败只留下"该码可再重放一次"的残余,已记入设计文档。 */
    fun recordReply(context: Context, id: String, fp: ByteArray) {
        runCatching {
            val dir = sessionDir(context, id).apply { mkdirs() }
            java.io.FileOutputStream(File(dir, "replies"), true).use { o ->
                o.write(fp)
                o.fd.sync()
            }
        }
    }
}
