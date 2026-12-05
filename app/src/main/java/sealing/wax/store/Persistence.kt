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

    /** Stable ordered listing; unreadable directories are skipped.
     *  摘要信封(三方审计十六轮后续 B 项,收窄 AUDIT-34 首页密钥
     *  暴露面):列表只解 summary 小信封(~100B 明文,无密钥材料),
     *  无 summary 文件时回退解完整信封并回填。升级前保存的会话
     *  (旧封条,只绑 id)不设兼容(十八轮 AUDIT-49+所有者裁决:
     *  无旧用户),解不开即从列表消失,无迁移。 */
    fun listSessions(context: Context): List<SessionSummary> =
        sessionsRoot(context).listFiles { f -> f.isDirectory }
            ?.sortedBy { it.name }
            ?.mapNotNull { dir ->
                runCatching {
                    readSummary(context, dir.name, isPublic = false)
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

    /** 主信封=事务提交点(二十八轮审计):信封写成功即保存成立,
     *  摘要是可重建缓存,写失败不得把已提交的保存伪装成失败
     *  (此前摘要硬抛→UI 报保存失败→重试创建第二个会话目录,
     *  首页出现重复会话;对齐 AUDIT-50 派生缓存原则)。 */
    fun saveSession(context: Context, s: SavedSession) {
        writeEnvelope(context, s.id, s.toJson().toString().toByteArray(Charsets.UTF_8))
        runCatching { writeSummary(context, s.id, summaryOf(s)) }
            .onFailure { invalidateSummary(sessionDir(context, s.id)) }
    }

    /** 摘要失效(三方审计三十六轮 NEW-02):摘要写失败即删旧摘要。
     *  快路径只校验 kind,旧摘要会在信封更新后无限期以旧名/旧时间
     *  面世(改名+摘要写失败即漂移,且不止此前入册的"断电到首次
     *  打开"窗口);删除后下次读取快路径落空,走权威信封兜底并
     *  自愈回填。尽力而为:删失败不抛,漂移回到既有残余面 */
    internal fun invalidateSummary(dir: File) {
        runCatching { File(dir, "summary").delete() }
    }

    /* ---- 公共会话 (§5/§15): same envelope layout, kind-discriminated.
     *  chat envelopes lack "kind" on old saves and default to "chat". */

    fun listPublicSessions(context: Context): List<SessionSummary> =
        sessionsRoot(context).listFiles { f -> f.isDirectory }
            ?.sortedBy { it.name }
            ?.mapNotNull { dir ->
                runCatching {
                    readSummary(context, dir.name, isPublic = true)
                }.getOrNull()
            }
            .orEmpty()

    fun readPublicSession(context: Context, id: String): PublicSession? =
        runCatching {
            val o = readEnvelope(context, id)
            check(o.optString("kind", "chat") == "public")
            PublicSession.fromJson(id, o)
        }.getOrNull()

    /** 同 [saveSession]:主信封=事务提交点,摘要尽力而为(写失败
     *  失效旧摘要,同三十六轮 NEW-02)。台账生命周期拆分(批N,七轮
     *  审计 SWX-01 收口):初始化只属于新门创建事务(信封不存在),
     *  已有门的保存先校验账本健康,缺失/损坏一律拒绝——初始化挂
     *  在通用保存上会令 arm(每次武装都再保存)重建丢失的账本为
     *  合法空本,旧回复码重放绕过整个台账防线(批M 缺口)。 */
    fun savePublicSession(context: Context, p: PublicSession) {
        if (!gateLedgerPreSave(sessionDir(context, p.id))) {
            throw IllegalStateException("SWX_E_LEDGER")
        }
        writeEnvelope(context, p.id, p.toJson().toString().toByteArray(Charsets.UTF_8))
        runCatching { writeSummary(context, p.id, summaryOf(p)) }
            .onFailure { invalidateSummary(sessionDir(context, p.id)) }
    }

    /** 公共门重命名(二十一轮 AUDIT-68 收敛到层):改名只该动 name,
     *  却需解密整份信封(含 gateSeed/gateSecret 长期密钥材料),统一
     *  在层内 finally 清零,未来新增元数据修改不再依赖调用方自觉;
     *  返回会话是否存在。所有权规则(AUDIT-65):readPublicSession
     *  返回对象的数组清零由调用方负责,凡直读的调用方须 try/finally。 */
    fun renamePublicSession(context: Context, id: String, name: String): Boolean {
        val p = readPublicSession(context, id) ?: return false
        try {
            p.name = name
            savePublicSession(context, p)
            return true
        } finally {
            p.gateSeed.fill(0)
            p.gateSecret.fill(0)
        }
    }

    /** 普通会话重命名(同 AUDIT-68 同构):stateBlob 同为密钥材料,
     *  一并 finally 清零;返回会话是否存在。 */
    fun renameSession(context: Context, id: String, name: String): Boolean {
        val s = readSession(context, id) ?: return false
        try {
            s.name = name
            saveSession(context, s)
            return true
        } finally {
            s.stateBlob.fill(0)
        }
    }

    /** 摘要提取:写完整信封时同步写摘要,防两者漂移。 */
    private fun summaryOf(s: SavedSession) = SessionSummary(
        id = s.id, name = s.name, createdMs = s.createdMs,
        lastUsedMs = s.lastUsedMs, kind = SessionSummary.SUMMARY_CHAT,
    )

    private fun summaryOf(p: PublicSession) = SessionSummary(
        id = p.id, name = p.name, createdMs = p.createdMs,
        lastUsedMs = p.lastUsedMs, kind = SessionSummary.SUMMARY_PUBLIC,
    )

    /** 摘要读取:优先 summary 信封(无密钥,首页安全),命中即返回,
     *  完整信封不触碰。summary 缺失/坏/漂移才解完整信封(解密一次)
     *  并以信封为权威回填。kind 校验防 chat/public 目录错位。
     *  域分离收口(十八轮 AUDIT-49):AAD 只认 id||0x00||用途名,
     *  旧封条(只绑 id)密文在摘要位解不开即拒,无迁移路径——升级
     *  前保存的会话解不开,从列表消失(所有者裁决无旧用户,不兼容)。 */
    private fun readSummary(context: Context, id: String, isPublic: Boolean): SessionSummary {
        val sf = File(sessionDir(context, id), "summary")
        val cached: SessionSummary? = if (sf.exists()) {
            runCatching {
                SessionSummary.fromJson(id, readEnvelope(context, id, "summary"))
            }.getOrNull()
        } else null
        if (cached != null && cached.kind == if (isPublic) {
                SessionSummary.SUMMARY_PUBLIC
            } else {
                SessionSummary.SUMMARY_CHAT
        }
        ) {
            return cached    /* 快路径:密钥信封零触碰 */
        }
        /* 无摘要/漂移兜底:解完整信封,以之为权威 */
        val o = readEnvelope(context, id)
        val kindMatches = o.optString("kind", "chat") == if (isPublic) "public" else "chat"
        if (!kindMatches) error("kind mismatch")
        val cur = SessionSummary(
            id = id,
            name = o.getString("name"),
            createdMs = o.getLong("created"),
            lastUsedMs = o.optLong("lastUsed", o.getLong("created")),
            kind = if (isPublic) SessionSummary.SUMMARY_PUBLIC else SessionSummary.SUMMARY_CHAT,
        )
        /* 回填尽力而为(十八轮 AUDIT-50):写失败保留原状,列表照常
         *  返回权威数据,下次列表再试 */
        runCatching { writeSummary(context, id, cur) }
        return cur
    }

    /** 摘要回填(十七轮 AUDIT-47 打开即自愈;十八轮 AUDIT-50 尽力而
     *  为):打开会话必解完整信封,顺手以其为权威刷新 summary。摘要
     *  是可从完整信封重新生成的派生缓存,写入失败(磁盘满/IO 错)
     *  不得阻断会话打开——内部吞异常,失败保留原摘要,下次打开或
     *  保存(saveSession 同步写摘要)时自然重试。 */
    internal fun backfillSummary(context: Context, s: SavedSession) {
        runCatching { writeSummary(context, s.id, summaryOf(s)) }
    }

    internal fun backfillSummary(context: Context, p: PublicSession) {
        runCatching { writeSummary(context, p.id, summaryOf(p)) }
    }

    /** 写摘要信封(原子,同 writeEnvelope 屏障语义;数据可靠性级别)。 */
    private fun writeSummary(context: Context, id: String, s: SessionSummary) {
        writeEnvelope(context, id, "summary", s.toJson().toString().toByteArray(Charsets.UTF_8))
    }

    /** 删除会话/公共门(十二轮 AUDIT-23 先斩信封,十九轮 AUDIT-51
     *  补摘要锚点):第一步删 envelope 与 summary 两个列表可见性锚点
     *  (摘要信封改造后快路径命中即返回、不查信封,只斩信封而递归
     *  清理物理失败时,残留摘要会让已删会话以幽灵形态回首页),
     *  对象立即从列表不可见=语义上已销毁;信封删失败则整体保留并
     *  返回 false(调用方如实提示,门/台账完整,可重试);锚点删除
     *  成功后再清内存兜底与余下目录,中途崩溃只留不可见孤儿目录,
     *  无害。结构上杜绝"信封在而台账没了"的可用不一致态:可见性
     *  锚点永远先走(二十轮 AUDIT-57 维持信封先删:先删摘要会让
     *  崩溃残余变成删除丢失/会话复活——信封在则非孤儿,列表兜底
     *  从完整信封重建摘要,权威数据未按用户意图销毁;信封先走的
     *  残余=幽灵,已删暂可见、点开报错可重删、下次启动清扫收口,
     *  方向安全,与十二轮裁决同向)。物理清理失败(锚点已删后
     *  deleteRecursively 失败)仍返回 true:逻辑删除已完成。
     *  **幽灵精确条件(二十轮 AUDIT-56 勘误:十九轮"三重物理全败"
     *  的表述与控制流不符):envelope 删除成功之后,summary 删除
     *  与递归清理双双失败**(信封删失败即整体保留,不走后续);
     *  残余如实入册,由启动清扫 clearOrphanSessions 兜底回收。 */
    fun deleteSession(context: Context, id: String): Boolean =
        deleteSessionAt(sessionDir(context, id))

    /** 删除(文件层,internal 供 JVM 单测):返回信封是否删除成功。
     *  [del]/[delTree] 注入删除实现(二十轮 AUDIT-58,同十二轮
     *  AUDIT-21 给目录同步注入的测试法):生产默认 File API,
     *  测试模拟失败路径,幽灵精确条件由注入用例钉死。 */
    internal fun deleteSessionAt(
        dir: File,
        del: (File) -> Boolean = { it.delete() },
        delTree: (File) -> Boolean = { it.deleteRecursively() },
        syncDir: (File) -> Boolean = ::fsyncDir,
    ): Boolean {
        val env = File(dir, "envelope")
        if (env.exists() && !del(env)) return false
        /* 信封删除目录项持久化(三方审计三十八轮):先斩信封后同步
         *  会话目录,把"信封已删"钉死为持久事实——此后断电丢掉
         *  后续清理,残留是孤儿态(无信封,列表不可见,启动清扫
         *  兜底);同步失败+断电丢信封删除=整目录原样复活(一致
         *  态,用户可重删)。两个方向都安全,但无 fsync 时
         *  deleteSession 返回成功≠删除已持久化,重启可能幽灵复活;
         *  尽力而为,失败不阻断清理(JVM 无 Os 时安全降级) */
        syncDir(dir)
        del(File(dir, "summary"))    /* 摘要锚点尽力斩:失败与递归清理同残余级 */
        forgetRepliesAt(dir)
        delTree(dir)
        /* 会话目录删除后的父目录同步(三十八轮):目录项删除也要
         *  fsync 才有断电保证,否则 deleteSession 返回成功≠删除
         *  已持久化,重启幽灵复活;尽力而为 */
        dir.parentFile?.let(syncDir)
        return true
    }

    /** 启动孤儿清扫(十三轮审计建议C+所有者裁决启动清扫):无
     *  envelope 的 session 目录不可见(列表按信封枚举)且永远不可
     *  能再变合法——崩溃留的"有计数器无信封"孤儿(五轮保存序
     *  倒置注释即预测此态)、删除流程信封删成功后的清理残留(十二
     *  轮先斩信封)。删除之无副作用;失败静默(下次启动再扫),
     *  不写任何日志(反持久化)。 */
    fun clearOrphanSessions(context: Context) {
        clearOrphanSessionsAt(sessionsRoot(context))
    }

    /** 孤儿清扫(文件层,internal 供 JVM 单测直调)。 */
    internal fun clearOrphanSessionsAt(root: File) {
        root.listFiles { f -> f.isDirectory }?.forEach { dir ->
            if (!File(dir, "envelope").exists()) dir.deleteRecursively()
        }
    }

    /** Tink AEAD over the object JSON, atomically written (tmp + rename).
     *  持久化屏障(十二轮 REC-02,对齐 writeCounters 同款):fd.sync
     *  保证密文内容先于 rename 落盘,rename 后目录 fsync 保证"信封
     *  在目录里"的目录项幸存断电——创建公共门后断电不再让已发布的
     *  静态码对应的门凭空消失,保存的会话历史不再裸奔。信封是数据
     *  可靠性屏障:目录 fsync 尽力而为失败不阻断(残余=信封丢失=
     *  对象不可见,无安全回退面,入册)。**新建会话目录补父目录
     *  fsync**(十三轮审计建议B):mkdirs 出的 <id> 目录自己在
     *  sessions/ 里的目录项是屏障链最后一环(字节→文件名→目录项),
     *  与台账 AUDIT-16 首建屏障同构;失败同样尽力而为(丢失后果=
     *  对象整体消失,九轮 AUDIT-17 已论证无重放路径)。 */
    private fun writeEnvelope(context: Context, id: String, plaintext: ByteArray) {
        writeEnvelope(context, id, "envelope", plaintext)
    }

    /** 文件名参数化:同一信封格式写 envelope(完整对象)与 summary
     *  (列表摘要,B 项收窄首页暴露面)两用;AAD 域分离(十七轮
     *  AUDIT-46):id 拼 NUL 分隔拼文件用途,旧封条两文件同 AAD 时
     *  合法密文搬家仍通过认证,首页可能把完整信封当摘要解(文件层
     *  攻击,需能改应用私有文件);域分离后新格式搬家即拒。 */
    private fun writeEnvelope(context: Context, id: String, name: String, plaintext: ByteArray) {
        val dir = sessionDir(context, id)
        val freshDir = !dir.exists()    /* 新建目录:信封落盘后补父目录 fsync */
        dir.apply { mkdirs() }
        val sealed = try {
            aead(context).encrypt(plaintext, aadFor(id, name))
        } finally {
            /* 明文字节用毕即清(二十轮 AUDIT-60):调用方移交的临时
             *  JSON 数组加密后无人再引用,成功/异常双路清零;JSON
             *  构造与 Base64 的 String 副本不可变、无法原地清零,
             *  §12 JVM 层既有边界如实声明 */
            plaintext.fill(0)
        }
        val tmp = File(dir, "$name.tmp")
        java.io.FileOutputStream(tmp).use { o ->
            o.write(sealed)
            o.fd.sync()
        }
        if (!tmp.renameTo(File(dir, name))) {
            tmp.delete()
            error("$name rename failed")
        }
        fsyncDir(dir)
        if (freshDir) fsyncDir(sessionsRoot(context))
    }

    private fun readEnvelope(context: Context, id: String): JSONObject =
        readEnvelope(context, id, "envelope")

    private fun readEnvelope(context: Context, id: String, name: String): JSONObject {
        val sealed = File(sessionDir(context, id), name).readBytes()
        /* 只认新封条(十七轮 AUDIT-46 域分离;十八轮 AUDIT-49 收口,
         *  所有者裁决无旧用户不设兼容):曾留"新封条失败回退旧封条"
         *  的迁移路径,但迁移会把搬到摘要位的完整信封密文重新封装
         *  成合法摘要(fromJson 只取 name/created/lastUsed/kind,完整
         *  信封字段全够,审计构造实锤)——回退删除后旧封条密文在任何
         *  位置都解不开,跨用途搬家从根上无路。 */
        val plain = aead(context).decrypt(sealed, aadFor(id, name))
        return try {
            JSONObject(String(plain, Charsets.UTF_8))
        } finally {
            /* 解密明文用毕即清(二十一轮 AUDIT-64):信封明文含密钥
             *  材料的 Base64,JSON 构造完即清零字节数组;String 与
             *  JSONObject 内部的不可变字符串副本无法原地清零,
             *  §12 JVM 层既有边界如实声明 */
            plain.fill(0)
        }
    }

    /** AAD 域分隔(十七轮 AUDIT-46):id || 0x00 || 用途名;0x00 分隔
     *  杜绝 id 尾字节与用途名拼接的歧义。 */
    private fun aadFor(id: String, name: String): ByteArray =
        id.toByteArray(Charsets.UTF_8) + byteArrayOf(0x00) + name.toByteArray(Charsets.UTF_8)

    /** [sendNext, recvHwm];null = 计数器文件缺失或长度损坏——
     * fail-closed(三方审计五轮 SWX-AUDIT-07):缺失/损坏不得静默初始化
     * 成 [1,0],否则把损坏状态伪装成合法初始状态,防重放高水位被清零,
     * 旧密文重放全过 AEAD。调用方必须拒绝打开该会话。 */
    fun readCounters(context: Context, id: String): LongArray? =
        readCountersAt(sessionDir(context, id))

    /** 计数器读取(文件层,十轮批Q 有界读取;十一轮批R 严格封死:
     *  17B 固定缓冲,internal 供 JVM 单测直调):合法文件恒 16B,
     *  读前长度即拒(异常膨胀不做 readBytes 大分配,十轮审计 SWX-02);
     *  读循环最多读 17B(恰 16 且 EOF 才接受,不足=截断拒,读到第
     *  17B=长度检查与读取之间被同 UID 并发扩展的 TOCTOU 窄窗,
     *  批Q 的 readBytes 在此窗仍做全量分配,十一轮审计点名的
     *  防御性缺口;固定缓冲后无论读取瞬间文件多大,分配恒 17B,
     *  结构上封死)。读异常收敛为 null(fail-closed 拒打开)。
     *  并发注入式竞态测试不做(碰运气的 flaky 用例违背测试纪律,
     *  该窗口由缓冲尺寸结构保证,十一轮批R 裁决)。 */
    internal fun readCountersAt(dir: File): LongArray? {
        val f = File(dir, "counters")
        if (!f.exists()) return null
        if (f.length() != 16L) return null
        val b = ByteArray(17)
        val n = try {
            var m = 0
            java.io.FileInputStream(f).use { s ->
                while (m < b.size) {
                    val r = s.read(b, m, b.size - m)
                    if (r <= 0) break
                    m += r
                }
            }
            m
        } catch (_: Exception) {
            return null
        }
        if (n != 16) return null
        val buf = ByteBuffer.wrap(b, 0, 16)
        return longArrayOf(buf.long, buf.long)
    }

    /** Atomic 16B write: sendNext BE64 || recvHwm BE64. */
    fun writeCounters(context: Context, id: String, sendNext: Long, recvHwm: Long) {
        writeCountersAt(sessionDir(context, id), sendNext, recvHwm)
    }

    /** 计数器落盘(文件层,十二轮 AUDIT-21 重构):[syncDir] 注入目录
     *  同步实现(生产默认 fsyncDir,测试模拟失败)。目录 fsync 失败
     *  不再静默丢弃:进 pendingDirSync 待同步标记(计数器与台账共用,
     *  键=目录路径,语义=该目录有未持久化目录项);每次计数器写入
     *  本就无条件 fsync=天然重试点,成功即清除标记;台账写入看到
     *  标记也会补同步(跨函数联动)。残余:最末次写之后 fsync 失败
     *  且进程再无同步点即被杀+断电,窗口极窄(Android 退出必走
     *  onStop 的 syncNow),入册。 */
    internal fun writeCountersAt(
        dir: File,
        sendNext: Long,
        recvHwm: Long,
        syncDir: (File) -> Boolean = ::fsyncDir,
    ) {
        /* 首建目录的父链屏障(三方审计三十八轮):保存序先写计数器,
         *  会话目录由这里的 mkdirs 首建——writeEnvelope 的
         *  freshDir=!exists 探测随后恒为否,sessions/ 的 fsync 曾被
         *  跳过,新目录项无断电保证(保存完成后断电,重启新会话
         *  整个消失)。首建时在此补链:父目录(sessions/,含 <id>
         *  目录项)+祖父(filesDir,含 sessions/ 目录项;不探测
         *  sessions/ 是否本轮新建——首启动的读列表等路径也可能先
         *  建它,探测有漏网;建会话是低频事件,无条件补两个 fsync)。
         *  尽力而为,失败回到既有 pendingDirSync 残余同级 */
        val freshDir = !dir.exists()
        dir.mkdirs()
        val b = ByteBuffer.allocate(16).putLong(sendNext).putLong(recvHwm).array()
        val tmp = File(dir, "counters.tmp")
        /* 持久化屏障(三方审计六轮 SWX-REC-01):fd.sync() 保证数据先于
         * rename 落盘(断电下 rename 不至于指向空文件);rename 后的
         * 目录 fsync 保证目录条目幸存断电。计数器先于信封落盘的保存序
         * (SWX-AUDIT-07)依赖这一屏障才在断电场景下依然成立 */
        java.io.FileOutputStream(tmp).use { o ->
            o.write(b)
            o.fd.sync()
        }
        if (!tmp.renameTo(File(dir, "counters"))) {
            tmp.delete()
            error("counters rename failed")
        }
        /* 目录 fsync(十二轮 AUDIT-21):失败进待同步标记,不再静默 */
        if (syncDir(dir)) pendingDirSync.remove(dir.path) else pendingDirSync.add(dir.path)
        if (freshDir) {
            dir.parentFile?.let(::fsyncDir)
            dir.parentFile?.parentFile?.let(::fsyncDir)
        }
    }

    /** 目录 fsync 持久化屏障(REC-01 首用,八轮 SWX-AUDIT-16 提共用):
     *  文件 fd.sync 只保证内容落盘,新建文件的"文件名进目录"这一
     *  目录项需父目录 fsync 才有断电保证(Linux fsync(2) 语义)。
     *  返回是否成功:计数器与台账失败方走 pendingDirSync 待同步
     *  标记(十二轮 AUDIT-21);台账新建场景按写失败降级走内存
     *  兜底;信封(writeEnvelope)尽力而为失败不阻断(REC-02)。 */
    private fun fsyncDir(dir: File): Boolean =
        runCatching {
            val fd = android.system.Os.open(dir.path, android.system.OsConstants.O_RDONLY, 0)
            try {
                android.system.Os.fsync(fd)
            } finally {
                android.system.Os.close(fd)
            }
        }.isSuccess

    /* ---- 门级回复码台账(三方审计六轮 SWX-AUDIT-11) ----
     * 公共门静态邀请码恒等复现旧邀请份额,录下的旧回复码本可重放通过
     * finish 重新导出旧会话密钥。台账给每扇门记下已消费回复码的指纹:
     * 查、见过即拒、记账消费。记账时机(十二轮 AUDIT-22):记账先于
     * finish,"记账即消费"——finish 成功后才记账的顺序在两步之间留有
     * 崩溃窗口(配对已成而码未记,重启后旧码重放即白捡一次)。能重放
     * 的码必然配对成功过(消费记录里有);未配对的码重放无对应密钥
     * (密钥在客户 SPAKE2 标量里),只造得出配对幻影。文件挂
     * sessions/<id>/replies,删门随删(先斩信封式删除,内存兜底一并清)。 */

    /** 台账记录长度:回复码载荷 BLAKE2b-256 指纹取前 16B。碰撞域是
     * 截断后的 128 bit:两条不同码撞出同一指纹,单对概率 2^-128,
     * 已消费 n 条时的误拒概率不超过 n·2^-128(百万客户约 2^-108,
     * 仍完全可忽略)。口径勘误(三方七轮 SWX-AUDIT-12):六轮注释
     * 曾误按 32B 随机份额的 2^-256 描述;份额保证不同次 reply 载荷
     * 互异,但台账比较的是 16B 截断指纹,碰撞分析必须按 128 bit。 */
    private const val REPLY_FP_LEN = 16

    /** 台账容量上限(三方审计四十二轮 NEXT-01,连续多轮点名后从
     *  将来项升格落地):16B/条无限追加+查询全文件 readBytes 线性扫,
     *  诱导门主持续粘贴伪造码可推高账本与查询内存(1 万次 160KB、
     *  1000 万次 160MB)。达上限拒绝**新配对**(既有所有者裁决方向:
     *  不淘汰旧指纹——轮转删除会重开旧码重放),删门重建即恢复;
     *  正常个人门万次配对 160KB,65536 条=1MiB 上限永触不到;
     *  预记账的"错码也烧"语义不受影响(烧码发生在上限检查之后)。 */
    internal const val REPLY_LEDGER_MAX = 65_536

    /** 台账文件头(批M,六轮审计 SWX-01):16B magic,建门即随目录
     *  诞生(ensureLedgerHeadAt),把"合法空账本"与"被清零/掏空/
     *  旧格式"区分开——空台账是含头的非零文件,清零后头缺失即故障。
     *  无完整性认证:蓄意伪造合法头需本地文件写权限,意味着攻击者
     *  已有 shell/root 级能力(直接窃取会话密钥更优),所有者裁决
     *  2026-12-03 不防;本头防的是误删、清零、截断、替换与异常
     *  膨胀(全部故障场景),非抗篡改。 */
    internal val REPLY_LEDGER_HEAD: ByteArray =
        "SWXREPLY1".toByteArray(Charsets.US_ASCII).let { it.copyOf(REPLY_FP_LEN) }

    /** 写盘失败兜底(三方七轮 SWX-AUDIT-14 增补):recordReply 落盘
     *  失败时指纹进内存集合,replySeen 先查内存再查盘——磁盘满期间
     *  只要进程存活,重放防线不断;进程重启后回到现状(盘上没写上
     *  就是没写上,与六轮裁决的残余同级)。内存态不落盘,与反持久化
     *  不冲突;键用 sessionDir 路径(同一扇门恒定)。 */
    private val memLedger =
        java.util.concurrent.ConcurrentHashMap<String, MutableSet<java.nio.ByteBuffer>>()

    /** 内存兜底全局总量计数(批EE 二十三轮 P4):各门分别有 memCap
     *  上限,但多门同处"可读不可写"时集合可叠加——全局原子计数封
     *  总量;add 成功 +1,forgetRepliesAt(删门)按门内条数 -1 */
    private val memLedgerGlobal = java.util.concurrent.atomic.AtomicLong(0)

    /** 目录 fsync 待重试标记(三方十轮 SWX-AUDIT-19 首用,十二轮
     *  AUDIT-21 扩展至计数器,两者共用):目录项 fsync 失败后保留
     *  标记(键=目录路径),后续写入看到标记即重试,成功清除。台账侧
     *  的原发缺陷:首建失败后追加会因文件已存在跳过 fresh 分支,失败
     *  状态被遗忘,目录项从此无人补同步,断电丢整本账,且后续记录因
     *  返回 true 连内存兜底都没有,窗口比 AUDIT-16 更宽。计数器侧
     *  (AUDIT-21):fsyncDir 失败曾被静默丢弃,现在进标记,每次计数
     *  器写入本就无条件 fsync=天然重试点。进程内状态,重启即失的
     *  闭环:断电真丢了文件名则重启后 fresh 重新成立,自然再走
     *  首建屏障。 */
    private val pendingDirSync = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()

    /** 门 [id] 的台账查询:内存兜底优先,再扫盘上台账。三态(五轮批L;
     *  批M 起语义勘误,九轮审计 SWX-03 注释同步):UNSEEN=台账健康
     *  (带头、在限内)且指纹未录;文件不存在与存在但读不出同为
     *  UNREADABLE(门禁侧拒绝新配对,fail-closed)——建门即落头后
     *  "不存在"只剩外部删除/旧格式两态,皆故障。不变量:不存在
     *  合法账本的已创建公共门,永远不能通过正常配对流程。 */
    fun replySeen(context: Context, id: String, fp: ByteArray): LedgerRead =
        replySeenAt(sessionDir(context, id), fp)

    /** 公共门保存前置(批N,七轮审计 SWX-01 收口,internal 供 JVM
     *  单测直调):信封不存在=新门创建事务,初始化台账头;信封存在
     *  =已有门,只校验账本健康(四查),缺失/损坏一律拒绝保存——
     *  武装/改名/lastUsedMs 更新全走保存入口,坏账本的门在入口即拒
     *  (SWX_E_LEDGER),不再等配对提交时才拦;初始化权限从通用保存
     *  收回到新门事务,批M 的"arm 重建丢失账本为合法空本"绕过路径
     *  (正常操作即可触发旧码重放)关闭。返回 false=调用方拒绝保存。 */
    internal fun gateLedgerPreSave(dir: File): Boolean {
        if (!File(dir, "envelope").exists()) {
            ensureLedgerHeadAt(dir)
            return true
        }
        return ledgerBytesIfHealthy(dir) != null
    }

    /** 建门台账头初始化(批M,六轮审计 SWX-01):replies 生来带头,
     *  "门已初始化"与"账本存在"从此绑定,读取侧文件缺失即故障,
     *  不再与"新门未迎客"混淆。批N 起只在新门创建事务内被
     *  gateLedgerPreSave 调用,不再挂通用保存路径。头先于信封
     *  落盘:崩溃半态只剩"头在信封不在"的孤儿(启动清扫回收),
     *  "门在头缺"非本宇宙可达态。目录首建的父链补 fsync 对齐
     *  三十八轮 writeCountersAt/writeEnvelope 同款——本函数抢先
     *  mkdirs 后二者对目录新建的探测恒为否,补链责任在此。头写
     *  失败抛=建门失败(头是门禁件,非信封的尽力而为件);目录
     *  fsync 失败走 pendingDirSync 标记链重试(不阻断;真断电丢
     *  文件名则台账缺失,读取侧故障即拒兜底)。已存在文件三分
     *  (八轮审计 SWX-02):健康=幂等跳过;损坏=无信封孤儿目录里的
     *  垃圾(本函数只在新门分支被调,门不存在=文件无人引用),
     *  覆盖重写头=自动清理——否则新门 ID 撞上损坏孤儿时建成
     *  即坏(武装时头不匹配被拒),新门分支永不"成功但账本坏";
     *  不存在=新建。非普通文件(九轮审计 SWX-02:replies 是目录,
     *  FileOutputStream 打开必抛令新门创建失败):同为孤儿垃圾,
     *  受控清理(deleteRecursively)后重建头——已有门场景的目录
     *  占位不经过本函数(批L/批N 的读取/保存拒绝面),此处只
     *  服务新门自愈。 */
    private fun ensureLedgerHeadAt(dir: File) {
        val f = File(dir, "replies")
        if (ledgerBytesIfHealthy(dir) != null) return    /* 健康:幂等 */
        if (f.isDirectory) f.deleteRecursively()    /* 目录占位=孤儿垃圾 */
        val freshDir = !dir.exists()
        dir.mkdirs()
        java.io.FileOutputStream(f).use { o ->
            o.write(REPLY_LEDGER_HEAD)
            o.fd.sync()
        }
        if (fsyncDir(dir)) pendingDirSync.remove(dir.path) else pendingDirSync.add(dir.path)
        if (freshDir) {
            dir.parentFile?.let(::fsyncDir)
            dir.parentFile?.parentFile?.let(::fsyncDir)
        }
    }

    /** 追加一条消费指纹(十二轮 AUDIT-22:记账先于 finish,"记账即
     *  消费",崩溃窗口分析见 SessionManager.completeInvite;十三轮
     *  审计建议A 裁决:上盘结果交调用方决策):写盘失败不写任何日志
     *  (用户裁决:日志即落盘),失败指纹进内存兜底。四十二轮起
     *  返回 LedgerWrite:CAPPED=达容量上限拒绝新配对(码未记账
     *  未消费,不进内存兜底)。 */
    internal fun recordReply(context: Context, id: String, fp: ByteArray): LedgerWrite =
        recordReplyAt(sessionDir(context, id), fp)

    /** 台账查询(业务组合层,internal 供 JVM 单测直调):内存兜底
     *  优先,再扫盘上文件台账。 */
    internal fun replySeenAt(dir: File, fp: ByteArray): LedgerRead {
        if (memLedger[dir.path]?.contains(java.nio.ByteBuffer.wrap(fp)) == true) return LedgerRead.SEEN
        return replySeenLedger(dir, fp)
    }

    /** 台账记账(业务组合层,internal 供 JVM 单测直调)。返回上盘
     *  结果(十三轮审计建议A 拆层,所有者裁决拒配对策略;四十二轮
     *  起返回枚举,CAPPED 细分):FULL/CONTENT_ONLY 都算已上盘
     *  (配对继续);FAILED=字节未上盘,调用方(completeInvite)拒绝
     *  配对(SWX_E_IO);CAPPED=达容量上限,拒绝新配对且**不进内存
     *  兜底**(码未消费)。CONTENT_ONLY 与 FAILED 都进内存兜底:
     *  前者是双保险(断电真丢文件名时盘上内容不可达,内存那份仍
     *  拦),后者是"码已烧"标记(进程存活期间同码重贴按 E_REPLAY
     *  拒)。[syncDir] 注入目录同步实现(九轮 AUDIT-18):生产默认
     *  fsyncDir,测试模拟失败路径。 */
    internal fun recordReplyAt(
        dir: File,
        fp: ByteArray,
        syncDir: (File) -> Boolean = ::fsyncDir,
        /* 内存兜底容量(批DD 二十二轮 P3,默认=磁盘同款上限;JVM 测试
         * 注入小值,同 copyIn maxBytes 先例);globalCap=全局总量上限
         * (批EE 二十三轮 P4,多门叠加封顶,默认=单门同款) */
        memCap: Int = REPLY_LEDGER_MAX,
        globalCap: Long = REPLY_LEDGER_MAX.toLong(),
    ): LedgerWrite {
        val w = recordReplyLedger(dir, fp, syncDir)
        if (w == LedgerWrite.CONTENT_ONLY || w == LedgerWrite.FAILED) {
            /* 内存兜底容量上限(批DD 二十二轮 P3,审计"可读不可写"场景
             * 独立确认):账本健康可读但追加持续失败(磁盘满/只读)时,
             * 不同新码逐条进内存可无限增长至 OOM——磁盘容量上限拦不
             * 住这条(读仍成功,新指纹恒 UNSEEN,每次都走写失败+内存
             * 路径)。达上限=防线饱和:拒绝新配对(返回 FAILED 语义,
             * 调用方 completeInvite 拒配对,码不消费),已记指纹全部
             * 保留(淘汰=旧码重放复活),磁盘恢复后自然回落(写入成功
             * 不进内存);CONTENT_ONLY 撞上限同样降级 FAILED——内容
             * 虽已上盘,内存双保险已无位,fail-closed 方向取严。
             * 全局总量(批EE 二十三轮 P4):多门同处失败态时集合叠
             * 加,原子计数封全局——门级上限之外的第二道;批KK(二十
             * 九轮 P3-2)原子化:旧 check-then-act(先读 global 再
             * incrementAndGet)跨门无共同锁,末位并发可突破 globalCap
             * (当前调用路径 sessionDispatcher 串行未触发,函数并发
             * 保证补全)——改 CAS 预留(get<cap 先占位)+set.add 失败
             * (重复指纹)回滚 decrementAndGet,跨门并发下上限不可破 */
            val set = memLedger.computeIfAbsent(dir.path) {
                java.util.Collections.synchronizedSet(mutableSetOf())
            }
            val accepted = synchronized(set) {
                if (set.size < memCap) {
                    var reserved = false
                    while (!reserved) {
                        val cur = memLedgerGlobal.get()
                        if (cur >= globalCap) {
                            break    /* 全局满:拒绝 */
                        }
                        if (memLedgerGlobal.compareAndSet(cur, cur + 1)) {
                            reserved = true
                        }
                    }
                    if (reserved) {
                        val added = set.add(java.nio.ByteBuffer.wrap(fp))
                        if (!added) {
                            memLedgerGlobal.decrementAndGet()   /* 重复:回滚预留 */
                        }
                        added
                    } else {
                        false
                    }
                } else {
                    false
                }
            }
            if (!accepted) return LedgerWrite.FAILED
        }
        return w
    }

    /** 清除该门的内存兜底与目录同步标记(删门随删):门没了防线即
     *  无意义;门 id 是 UUID 前缀不复用,残留本也无害,清理是姿态;
     *  全局总量计数随减(批EE)。 */
    internal fun forgetRepliesAt(dir: File) {
        memLedger.remove(dir.path)?.let { set ->
            val n = synchronized(set) { set.size }
            if (n > 0) memLedgerGlobal.addAndGet(-n.toLong())
        }
        pendingDirSync.remove(dir.path)
    }

    /** 台账健康检查(批N,供保存前置与查询共用):四查全过返回台账
     *  字节(含头),任一不过返回 null。①文件不存在;②长度超上限
     *  (六轮 SWX-02:读前检查,不做大分配,防异常膨胀文件 OOM;
     *  头+满额条数之外的字节只可能来自异常膨胀,写侧 CAPPED 拒绝
     *  续写);③读异常;④头 magic 不匹配(清零/截短/替换/旧格式)。
     *  不写任何日志(logcat 本身是落盘,与反持久化原则冲突)。 */
    private fun ledgerBytesIfHealthy(dir: File): ByteArray? {
        val f = File(dir, "replies")
        if (!f.exists()) return null
        if (f.length() > REPLY_LEDGER_HEAD.size + REPLY_FP_LEN.toLong() * REPLY_LEDGER_MAX) {
            return null
        }
        val b = try {
            f.readBytes()
        } catch (_: Exception) {
            return null
        }
        if (b.size < REPLY_LEDGER_HEAD.size ||
            !b.copyOfRange(0, REPLY_LEDGER_HEAD.size).contentEquals(REPLY_LEDGER_HEAD)
        ) {
            return null
        }
        return b
    }

    /** 台账查询(文件层):带头线性扫 16B/条。三态(五轮批L,翻案三方
     *  七轮 SWX-AUDIT-13"不可读=放行"的可用性取舍,2026-12-03 所有者
     *  裁决:门禁类功能的重放防线不静默降级,故障即拒,删门重建即
     *  恢复);批M(六轮 SWX-01)补全"被掏空"半边:建门即落头
     *  (ensureLedgerHeadAt)之后,"门在而账本不在"只剩外部删除与
     *  1.1.0 无头旧门两态,皆按故障即拒——"文件不存在=新门放行"
     *  的猜测语义废止。尾部残缺记录(断电截断)跳过:残缺的那次
     *  配对按"写失败照常配对"残余处理,半行不算损坏态(物理截断
     *  是正常现象,若半行即锁门则一次断电永久打不开门,过度)。 */
    internal fun replySeenLedger(dir: File, fp: ByteArray): LedgerRead {
        val b = ledgerBytesIfHealthy(dir) ?: return LedgerRead.UNREADABLE
        var i = REPLY_LEDGER_HEAD.size
        while (i + REPLY_FP_LEN <= b.size) {
            if (b.copyOfRange(i, i + REPLY_FP_LEN).contentEquals(fp)) return LedgerRead.SEEN
            i += REPLY_FP_LEN
        }
        return LedgerRead.UNSEEN
    }

    /** 台账追加(文件层):append 前先把文件裁齐到整行。断电截断的
     *  半行若不裁,后续记录从错位处续写,行界永久错乱,截断后记的
     *  指纹永远扫不到、对应回复码可无限重放(三方七轮审计测试建议
     *  走查时发现的缺陷);裁掉的半行=写了一半没写上的记录,与写
     *  失败残余同级。新建文件在内容 sync 后对父目录补 fsync(八轮
     *  SWX-AUDIT-16):fd.sync 只落内容不落目录项,断电可丢文件名,
     *  "无记录"降级恰给首码重放窗口。目录同步的重试语义(十轮
     *  SWX-AUDIT-19):失败保留待同步标记,后续追加看到标记即重试,
     *  成功清除——首建失败不能放任目录项永久裸奔。成功路径不重复
     *  同步(新建或待重试时才做)。[syncDir] 注入目录同步实现(九轮
     *  AUDIT-18):生产默认 fsyncDir,测试模拟失败路径。返回值
     *  (十三轮审计建议A 拆层):FULL=字节+目录项双确认;CONTENT_ONLY
     *  =字节已上盘但目录 fsync 未确认(标记链兜底);FAILED=字节
     *  未上盘(磁盘满/IO 错,不抛异常由调用方决策)。 */
    internal fun recordReplyLedger(
        dir: File,
        fp: ByteArray,
        syncDir: (File) -> Boolean = ::fsyncDir,
    ): LedgerWrite {
        val f = File(dir, "replies")
        /* 容量上限(四十二轮 NEXT-01):达限拒新配对,不淘汰旧指纹
         *  (重开旧码重放),删门重建恢复;检查在一切写之前,拒绝
         *  路径零写入零状态。批M 口径含头:满额=头 16B+MAX 条 */
        if (f.length() >= REPLY_FP_LEN.toLong() * (REPLY_LEDGER_MAX + 1)) {
            return LedgerWrite.CAPPED
        }
        val fresh = !f.exists()    /* 新建文件:记账后需补父目录 fsync */
        val wrote = runCatching {
            dir.mkdirs()
            if (!fresh && f.length() % REPLY_FP_LEN != 0L) {
                /* 头恰 16B=整行对齐,裁齐恒保头(截断残尾收在条目区) */
                java.io.RandomAccessFile(f, "rw").use { raf ->
                    raf.setLength(f.length() / REPLY_FP_LEN * REPLY_FP_LEN)
                }
            }
            java.io.FileOutputStream(f, true).use { o ->
                if (fresh) o.write(REPLY_LEDGER_HEAD)    /* 批M:新生账本带头 */
                o.write(fp)
                o.fd.sync()
            }
        }.isSuccess
        if (!wrote) return LedgerWrite.FAILED
        /* 目录项持久化:新建或存在待同步标记(上次失败)时执行;
         *  成功清除标记,失败保留并报 CONTENT_ONLY——盘上字节已写
         *  上,查询内存+盘两路都能命中,无重复伤害 */
        if (fresh || pendingDirSync.contains(dir.path)) {
            if (syncDir(dir)) {
                pendingDirSync.remove(dir.path)
            } else {
                pendingDirSync.add(dir.path)
                return LedgerWrite.CONTENT_ONLY
            }
        }
        return LedgerWrite.FULL
    }

    /** 台账追加结果(十三轮审计建议A 拆层;四十二轮加 CAPPED):
     *  FULL=字节上盘且目录项已确认;CONTENT_ONLY=字节上盘但目录
     *  fsync 未确认(标记链兜底+内存兜底双保险,配对照常);FAILED
     *  =字节未上盘(调用方拒绝配对,内存兜底烧码);CAPPED=容量
     *  上限已达(拒绝新配对,码未消费)。 */
    internal enum class LedgerWrite { FULL, CONTENT_ONLY, FAILED, CAPPED }

    /** 台账查询结果(五轮批L,翻案 SWX-AUDIT-13):SEEN=指纹已见
     *  (重放拒);UNSEEN=未见且台账健康(带头、在限内、指纹未录,
     *  放行);UNREADABLE=故障即拒(六轮批M 起含:文件不存在/读
     *  异常/头缺失/超限——门禁的重放防线不静默降级为"当空白
     *  账本",删门重建即恢复)。 */
    enum class LedgerRead { SEEN, UNSEEN, UNREADABLE }
}
