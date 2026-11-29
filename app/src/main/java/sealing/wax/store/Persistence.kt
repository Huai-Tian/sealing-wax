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
        tmp.writeBytes(b)
        if (!tmp.renameTo(File(dir, "counters"))) {
            tmp.delete()
            error("counters rename failed")
        }
    }
}
