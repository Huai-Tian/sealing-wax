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

import java.io.File
import java.nio.file.Files
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import sealing.wax.SessionManager

/** 门级回复码台账(三方审计六轮 SWX-AUDIT-11)的行为测试
 *  (七轮审计测试建议清单落地,八轮 SWX-AUDIT-15 补业务组合层):
 *  重复必拒/不误拒新客户/截断对齐/读失败降级/写失败静默/规模
 *  正确性 + 内存兜底组合链与删门清理。纯 JVM 直测 internal 入口,
 *  不依赖 Android 运行时与设备(内存兜底的 Context 包装由组合层
 *  等价覆盖)。并发项不测:配对路径全在主线程串行执行,查与记
 *  之间无竞态窗口(设计约束,非测试漏洞)。换语言外衣项不单测:
 *  指纹在 undressPair 之后计算,同一码同载荷同指纹是 BLAKE2
 *  确定性 + 结构保证,无 Android 资源无法在此复现。 */
class PersistenceReplyLedgerTest {

    /** 每个用例独立临时目录,互不污染。 */
    private fun dir(): File = Files.createTempDirectory("swx-ledger").toFile()

    /** 测试指纹:SHA-256(seed) 前 16B,seed 互异则指纹互异(排除
     *  测试自身的数据碰撞,与产品用 BLAKE2b 无关)。 */
    private fun fp(seed: Int): ByteArray =
        java.security.MessageDigest.getInstance("SHA-256")
            .digest(byteArrayOf(seed.toByte(), (seed ushr 8).toByte()))
            .copyOf(16)

    @Test
    fun missingLedgerRejected() {
        /* 六轮批M(翻案"缺失=新门放行"):建门即落头(ensureLedgerHeadAt)
         *  之后,"门目录在而台账不在"只剩外部删除与 1.1.0 无头旧门
         *  两态,皆按故障即拒——新门迎客由建门时的头文件保证,不再
         *  依赖对缺失的猜测 */
        val d = dir()
        assertEquals(Persistence.LedgerRead.UNREADABLE, Persistence.replySeenLedger(d, fp(1)))
    }

    @Test
    fun gateInitWritesHeadAndEmptyLedgerIsValid() {
        /* 六轮批M:建门台账头初始化——空账本=含 16B 头的非零文件,
         *  首客放行(UNSEEN);批N 起初始化入口=gateLedgerPreSave 的
         *  新门分支(信封不存在);幂等(已带头不重写不追加) */
        val d = dir()
        assertTrue(Persistence.gateLedgerPreSave(d))
        assertEquals(Persistence.REPLY_LEDGER_HEAD.size.toLong(), File(d, "replies").length())
        assertEquals(Persistence.LedgerRead.UNSEEN, Persistence.replySeenLedger(d, fp(1)))
        assertTrue(Persistence.gateLedgerPreSave(d))
        assertEquals(Persistence.REPLY_LEDGER_HEAD.size.toLong(), File(d, "replies").length())
    }

    @Test
    fun countersBoundedReadRejectsAbnormalSizes() {
        /* 十轮审计 SWX-02:计数器合法恒 16B,读前长度即拒(异常膨胀
         *  不做 readBytes 大分配,与台账读上限同哲学);读后复验
         *  (窄窗截断防御);正常 roundtrip 不受影响 */
        val d = dir()
        Persistence.writeCountersAt(d, 1L, 0L) { true }
        val c = Persistence.readCountersAt(d)
        assertEquals(2, c!!.size)
        assertEquals(1L, c[0])
        assertEquals(0L, c[1])
        /* 膨胀:读前即拒 */
        java.io.RandomAccessFile(File(d, "counters"), "rw").use { it.setLength(1024L) }
        assertNull(Persistence.readCountersAt(d))
        /* 截断:读前即拒 */
        java.io.RandomAccessFile(File(d, "counters"), "rw").use { it.setLength(8L) }
        assertNull(Persistence.readCountersAt(d))
        /* 缺失:null(既有 fail-closed 语义) */
        File(d, "counters").delete()
        assertNull(Persistence.readCountersAt(d))
    }

    @Test
    fun corruptedOrphanLedgerRebuiltOnNewGate() {
        /* 八轮 SWX-02:无信封孤儿目录里的损坏账本(新门 ID 碰撞落点)
         *  =无人引用的垃圾,新门初始化覆盖重建头——新门照常可用,
         *  不出现"建成即坏"(武装时头不匹配被拒);清零/无头/超限
         *  孤儿同样重建 */
        val d = dir()
        File(d, "replies").writeBytes(ByteArray(48))    /* 无头损坏孤儿 */
        assertTrue(Persistence.gateLedgerPreSave(d))
        assertEquals(Persistence.LedgerRead.UNSEEN, Persistence.replySeenLedger(d, fp(1)))
        assertEquals(Persistence.LedgerWrite.FULL, Persistence.recordReplyLedger(d, fp(1)))
        assertEquals(Persistence.LedgerRead.SEEN, Persistence.replySeenLedger(d, fp(1)))
        /* 清零孤儿同样重建(仍无信封=仍新门分支) */
        java.io.RandomAccessFile(File(d, "replies"), "rw").use { it.setLength(0L) }
        assertTrue(Persistence.gateLedgerPreSave(d))
        assertEquals(Persistence.LedgerRead.UNSEEN, Persistence.replySeenLedger(d, fp(2)))
        /* 超限孤儿同样重建 */
        java.io.RandomAccessFile(File(d, "replies"), "rw").use {
            it.setLength(Persistence.REPLY_LEDGER_HEAD.size + 16L * (Persistence.REPLY_LEDGER_MAX + 2))
        }
        assertTrue(Persistence.gateLedgerPreSave(d))
        assertEquals(Persistence.LedgerRead.UNSEEN, Persistence.replySeenLedger(d, fp(3)))
        assertEquals(Persistence.REPLY_LEDGER_HEAD.size.toLong(), File(d, "replies").length())
        /* 目录占位孤儿(九轮 SWX-02):受控清理后重建,新门照常可用
         *  (已有门场景的目录占位不经过新门分支,批L 拒绝面仍在) */
        File(d, "replies").delete()
        File(File(d, "replies").apply { mkdirs() }, "entry").writeBytes(ByteArray(1))
        assertTrue(Persistence.gateLedgerPreSave(d))
        assertEquals(Persistence.LedgerRead.UNSEEN, Persistence.replySeenLedger(d, fp(4)))
        assertEquals(Persistence.REPLY_LEDGER_HEAD.size.toLong(), File(d, "replies").length())
    }

    @Test
    fun ledgerLifecycleBlocksReplayAfterLoss() {
        /* 七轮批N(审计要求的生命周期回归,文件层等价:信封存在性=
         *  门判据):创建(信封落)→消费→删账本→重新保存必须拒→
         *  旧码必须拒——批M 缺口:arm 再保存会重建合法空头令旧码
         *  重放,此用例为发布阻断级 */
        val d = dir()
        /* 新门创建事务:初始化头(信封尚不存在) */
        assertTrue(Persistence.gateLedgerPreSave(d))
        File(d, "envelope").writeBytes(ByteArray(8))    /* 信封落盘=门建成 */
        /* 首配对:客户 A 回复码记账 */
        assertEquals(Persistence.LedgerWrite.FULL, Persistence.recordReplyLedger(d, fp(1)))
        assertEquals(Persistence.LedgerRead.SEEN, Persistence.replySeenLedger(d, fp(1)))
        /* 账本丢失(误删/备份降级)后重新武装/保存:必须拒绝 */
        File(d, "replies").delete()
        assertFalse(Persistence.gateLedgerPreSave(d))
        assertEquals(Persistence.LedgerRead.UNREADABLE, Persistence.replySeenLedger(d, fp(1)))
        /* 清零/旧格式/超限同样在保存入口即拒 */
        File(d, "replies").writeBytes(ByteArray(0))
        assertFalse(Persistence.gateLedgerPreSave(d))
        File(d, "replies").writeBytes(fp(1))
        assertFalse(Persistence.gateLedgerPreSave(d))
        java.io.RandomAccessFile(File(d, "replies"), "rw").use {
            it.setLength(Persistence.REPLY_LEDGER_HEAD.size + 16L * (Persistence.REPLY_LEDGER_MAX + 2))
        }
        assertFalse(Persistence.gateLedgerPreSave(d))
        /* 正常门(头+记录)保存放行且不动台账 */
        File(d, "replies").delete()
        Persistence.recordReplyLedger(d, fp(1))
        assertTrue(Persistence.gateLedgerPreSave(d))
        assertEquals(Persistence.LedgerRead.SEEN, Persistence.replySeenLedger(d, fp(1)))
        assertEquals(    /* 台账未被初始化函数覆盖:记录仍在 */
            Persistence.REPLY_LEDGER_HEAD.size + 16L, File(d, "replies").length(),
        )
    }

    @Test
    fun deletedLedgerAfterPairingRejected() {
        /* 六轮 SWX-01 主场景:已配对门的历史账本被删除(误删/清理
         *  工具/备份降级)→ 查询回 UNREADABLE 拒新配对,不再回退成
         *  "新门"放行旧码重放 */
        val d = dir()
        Persistence.recordReplyLedger(d, fp(1))
        File(d, "replies").delete()
        assertEquals(Persistence.LedgerRead.UNREADABLE, Persistence.replySeenLedger(d, fp(1)))
        assertEquals(Persistence.LedgerRead.UNREADABLE, Persistence.replySeenLedger(d, fp(2)))
    }

    @Test
    fun zeroedLedgerRejected() {
        /* 六轮 SWX-01:账本被清空成零字节文件(掏空)→ 头缺失即拒;
         *  这是 16B 头存在的意义:空账本是含头的非零文件,清零与
         *  合法空态可区分 */
        val d = dir()
        Persistence.recordReplyLedger(d, fp(1))
        java.io.RandomAccessFile(File(d, "replies"), "rw").use { it.setLength(0L) }
        assertEquals(Persistence.LedgerRead.UNREADABLE, Persistence.replySeenLedger(d, fp(1)))
        assertEquals(Persistence.LedgerRead.UNREADABLE, Persistence.replySeenLedger(d, fp(2)))
    }

    @Test
    fun replacedHeadlessLedgerRejected() {
        /* 六轮 SWX-01:账本被替换成无头内容(同长零块)→ 头不匹配
         *  即拒;SWX-01 的删除/清空/替换三态全部覆盖 */
        val d = dir()
        Persistence.recordReplyLedger(d, fp(1))
        File(d, "replies").writeBytes(ByteArray(48))
        assertEquals(Persistence.LedgerRead.UNREADABLE, Persistence.replySeenLedger(d, fp(1)))
    }

    @Test
    fun legacyHeadlessLedgerRejected() {
        /* 六轮批M 迁移代价钉死:1.1.0 旧格式(纯 16B 指纹流,无头)
         *  读为 UNREADABLE 锁门,删门重建即恢复(所有者裁决:无旧
         *  用户宇宙,代价约等于零) */
        val d = dir()
        File(d, "replies").writeBytes(fp(1))
        assertEquals(Persistence.LedgerRead.UNREADABLE, Persistence.replySeenLedger(d, fp(1)))
    }

    @Test
    fun oversizedLedgerRejectedBeforeLoad() {
        /* 六轮 SWX-02:台账超上限(异常膨胀,写侧 CAPPED 不可能有
         *  合法超限)→ 读前长度检查即拒,不做 readBytes 大分配 */
        val d = dir()
        val f = File(d, "replies")
        java.io.RandomAccessFile(f, "rw").use {
            it.write(Persistence.REPLY_LEDGER_HEAD)
            it.setLength(Persistence.REPLY_LEDGER_HEAD.size +
                16L * (Persistence.REPLY_LEDGER_MAX + 2))
        }
        assertEquals(Persistence.LedgerRead.UNREADABLE, Persistence.replySeenLedger(d, fp(1)))
    }

    @Test
    fun replayRejectedAfterRecord() {
        /* 审计#1:同一旧回复码重复提交必须拒绝(核心攻击链防线) */
        val d = dir()
        assertEquals(Persistence.LedgerWrite.FULL, Persistence.recordReplyLedger(d, fp(1)))
        assertEquals(Persistence.LedgerRead.SEEN, Persistence.replySeenLedger(d, fp(1)))
    }

    @Test
    fun distinctClientsNotRejected() {
        /* 审计#3:两个不同客户先后配对,互不误拒 */
        val d = dir()
        Persistence.recordReplyLedger(d, fp(1))
        assertEquals(Persistence.LedgerRead.UNSEEN, Persistence.replySeenLedger(d, fp(2)))
        Persistence.recordReplyLedger(d, fp(2))
        assertEquals(Persistence.LedgerRead.SEEN, Persistence.replySeenLedger(d, fp(1)))
        assertEquals(Persistence.LedgerRead.SEEN, Persistence.replySeenLedger(d, fp(2)))
    }

    @Test
    fun truncatedTailSkippedAndRealigned() {
        /* 审计#5:台账被截断 = 残缺记录跳过;且 append 前必须裁齐
         * 行界,否则后续记录从错位处续写、永远扫不到(截断错位缺陷
         * 的回归测试,修复前的行为就是第三段断言失败) */
        val d = dir()
        Persistence.recordReplyLedger(d, fp(1))
        Persistence.recordReplyLedger(d, fp(2))
        Persistence.recordReplyLedger(d, fp(3))
        /* 模拟断电截断:头 + 1 条完整 + 4B 半行(批M 起文件含 16B 头) */
        java.io.RandomAccessFile(File(d, "replies"), "rw").use {
            it.setLength(32L + 4)
        }
        assertEquals(Persistence.LedgerRead.SEEN, Persistence.replySeenLedger(d, fp(1)))    /* 完整行仍可查 */
        assertEquals(Persistence.LedgerRead.UNSEEN, Persistence.replySeenLedger(d, fp(2)))   /* 被截掉的查不到(既定残余) */
        /* 新记录:裁齐 4B 残尾后从行界追加,可查(修复点) */
        Persistence.recordReplyLedger(d, fp(4))
        assertEquals(Persistence.LedgerRead.SEEN, Persistence.replySeenLedger(d, fp(4)))
        assertEquals(Persistence.LedgerRead.SEEN, Persistence.replySeenLedger(d, fp(1)))
        assertEquals(Persistence.LedgerRead.UNSEEN, Persistence.replySeenLedger(d, fp(2)))
    }

    @Test
    fun unreadableLedgerRejectsPairing() {
        /* 五轮 SWX-02(批L,翻案七轮 SWX-AUDIT-13):台账不可读(此处
         * 用目录占位制造损坏态)= 故障即拒(fail-closed),不再按无
         * 记录放行——门禁的重放防线不静默降级,删门重建即恢复 */
        val d = dir()
        File(d, "replies").mkdirs()
        assertEquals(Persistence.LedgerRead.UNREADABLE, Persistence.replySeenLedger(d, fp(1)))
    }

    @Test
    fun writeFailureSilentAndReported() {
        /* 审计#6:写失败不抛异常(照常配对语义),返回 FAILED 供
         * 调用方拒配对(十三轮建议A);此处 replies 被目录占位 = 写必败 */
        val d = dir()
        File(d, "replies").mkdirs()
        assertEquals(Persistence.LedgerWrite.FAILED, Persistence.recordReplyLedger(d, fp(1)))
    }

    @Test
    fun memoryFallbackRejectsReplayAfterWriteFailure() {
        /* SWX-AUDIT-15(八轮补业务组合层):写盘持续失败(replies 被
         * 目录占位),指纹必须进内存兜底;进程存活期间重放必拒、
         * 互不误伤,重复失败记账不误事;recordReplyAt 返回 FAILED
         * (字节未上盘,十三轮建议A 拒配对信号;四十二轮起返回
         * 枚举)。批L 起,占位期间非兜底码的盘查按 UNREADABLE 故
         * 障即拒(旧语义为放行,但记账 FAILED 本就会拒配对,查询
         * 分支的变化不影响结局,只更早一步拒绝) */
        val d = dir()
        File(d, "replies").mkdirs()
        assertEquals(Persistence.LedgerWrite.FAILED, Persistence.recordReplyAt(d, fp(1)))
        assertEquals(Persistence.LedgerRead.SEEN, Persistence.replySeenAt(d, fp(1)))
        assertEquals(Persistence.LedgerRead.UNREADABLE, Persistence.replySeenAt(d, fp(2)))
        assertEquals(Persistence.LedgerWrite.FAILED, Persistence.recordReplyAt(d, fp(1)))
        assertEquals(Persistence.LedgerRead.SEEN, Persistence.replySeenAt(d, fp(1)))
    }

    @Test
    fun memoryFallbackCapsAtLimitWhenLedgerReadableButUnwritable() {
        /* 批DD 二十二轮 P3(审计"账本可读但追加失败"点名场景,现有
         * 用例的占位目录令读写俱坏,未覆盖此态):台账健康可读、
         * 文件只读不可追加——不同新码逐条进内存可无限增长至
         * OOM;修复=内存兜底达上限(memCap 注入 1)拒绝新配对
         * (FAILED 语义,码不消费),已记指纹全保留(淘汰=旧码
         * 重放复活),未记的新码不误标(UNSEEN 可重试) */
        val d = dir()
        /* 建门事务:初始化台账头(批N 起建门即落头) */
        assertTrue(Persistence.gateLedgerPreSave(d))
        val f = java.io.File(d, "replies")
        assertTrue(f.exists())
        /* 账本可读,追加失败:文件只读(setWritable(false)) */
        assertTrue(f.setWritable(false))
        assertEquals(Persistence.LedgerRead.UNSEEN, Persistence.replySeenAt(d, fp(1)))
        /* 第 1 条:写失败进内存(memCap=1 未满) */
        assertEquals(Persistence.LedgerWrite.FAILED,
            Persistence.recordReplyAt(d, fp(1), memCap = 1))
        assertEquals(Persistence.LedgerRead.SEEN, Persistence.replySeenAt(d, fp(1)))
        /* 第 2 条:内存达上限——拒绝新配对同 FAILED,新码不进内存
         * (不误标,码未消费可重试) */
        assertEquals(Persistence.LedgerWrite.FAILED,
            Persistence.recordReplyAt(d, fp(2), memCap = 1))
        assertEquals(Persistence.LedgerRead.UNSEEN, Persistence.replySeenAt(d, fp(2)))
        /* 已记的第 1 条仍拦(保留不淘汰) */
        assertEquals(Persistence.LedgerRead.SEEN, Persistence.replySeenAt(d, fp(1)))
        /* 磁盘恢复:追加成功(FULL),不再依赖内存,新码正常 */
        assertTrue(f.setWritable(true))
        assertEquals(Persistence.LedgerWrite.FULL,
            Persistence.recordReplyAt(d, fp(2), memCap = 1))
        assertEquals(Persistence.LedgerRead.SEEN, Persistence.replySeenAt(d, fp(2)))
    }

    @Test
    fun globalMemLedgerCapRejectsAcrossGates() {
        /* 批EE 二十三轮 P4(审计:单门有上限但多门同处"可读不可写"
         * 时集合可叠加,全局无硬上限):全局原子计数封总量——门 1
         * 记入后全局满(globalCap=1),门 2 拒新配对(码不消费);
         * 已记指纹仍拦;计数是 object 单例跨用例共享,反射归零隔离 */
        val g = Persistence::class.java.getDeclaredField("memLedgerGlobal")
        g.isAccessible = true
        (g.get(Persistence) as java.util.concurrent.atomic.AtomicLong).set(0)
        val d1 = dir()
        val d2 = dir()
        File(d1, "replies").mkdirs()
        File(d2, "replies").mkdirs()
        /* 门 1:占位目录=写失败,内存进(globalCap=1 未满) */
        assertEquals(Persistence.LedgerWrite.FAILED,
            Persistence.recordReplyAt(d1, fp(1), memCap = 10, globalCap = 1))
        assertEquals(Persistence.LedgerRead.SEEN, Persistence.replySeenAt(d1, fp(1)))
        /* 门 2:全局已满——拒(与门级饱和同 FAILED 语义) */
        assertEquals(Persistence.LedgerWrite.FAILED,
            Persistence.recordReplyAt(d2, fp(2), memCap = 10, globalCap = 1))
        /* 门 2 的新码不误标(未进内存,盘查=占位 UNREADABLE) */
        assertEquals(Persistence.LedgerRead.UNREADABLE,
            Persistence.replySeenAt(d2, fp(2)))
        /* 门 1 已记指纹仍拦(保留不淘汰) */
        assertEquals(Persistence.LedgerRead.SEEN, Persistence.replySeenAt(d1, fp(1)))
        /* 清零收尾,不污染后续用例的全局计数 */
        (g.get(Persistence) as java.util.concurrent.atomic.AtomicLong).set(0)
    }

    @Test
    fun deleteSessionClearsMemoryLedger() {
        /* SWX-AUDIT-15:删门随清内存兜底(deleteSession 的内存半边);
         * 清后盘查落到占位目录 = UNREADABLE(批L fail-closed) */
        val d = dir()
        File(d, "replies").mkdirs()
        Persistence.recordReplyAt(d, fp(1))
        assertEquals(Persistence.LedgerRead.SEEN, Persistence.replySeenAt(d, fp(1)))
        Persistence.forgetRepliesAt(d)
        assertEquals(Persistence.LedgerRead.UNREADABLE, Persistence.replySeenAt(d, fp(1)))
    }

    @Test
    fun thousandEntriesAllFindable() {
        /* 审计#8:规模正确性与读取开销量级(16B/条线性扫,千条
         * 16KB,读 + 全量扫毫秒级;个人门主量级远低于此) */
        val d = dir()
        val n = 1000
        for (i in 1..n) {
            assertEquals(Persistence.LedgerWrite.FULL, Persistence.recordReplyLedger(d, fp(i)))
        }
        for (i in 1..n) {
            assertEquals("fp($i) 记账后必须可查",
                Persistence.LedgerRead.SEEN, Persistence.replySeenLedger(d, fp(i)))
        }
        assertEquals(Persistence.LedgerRead.UNSEEN, Persistence.replySeenLedger(d, fp(n + 1)))
    }

    @Test
    fun ledgerCapRejectsNewPairingWithoutBurningCode() {
        /* 三方审计四十二轮 NEXT-01:台账达容量上限(65536 条=1MiB)
         *  拒新配对;①文件层预填满 16B×MAX 的台账,新指纹报 CAPPED;
         *  ②CAPPED 不进内存兜底(码未消费:重贴同码不是 REPLAY,
         *  与 FAILED 的烧码语义相反);③旧指纹查询照常(防重放
         *  语义无损);④不淘汰旧指纹(不删任何记录) */
        val d = dir()
        val f = File(d, "replies")
        f.parentFile.mkdirs()
        java.io.RandomAccessFile(f, "rw").use {
            it.write(Persistence.REPLY_LEDGER_HEAD)    /* 批M:合法满额态含头 */
            it.setLength(16L * (Persistence.REPLY_LEDGER_MAX + 1))    /* 头 + MAX 条 */
        }
        assertEquals(Persistence.LedgerWrite.CAPPED, Persistence.recordReplyLedger(d, fp(1)))
        assertEquals(Persistence.LedgerWrite.CAPPED, Persistence.recordReplyAt(d, fp(1)))
        assertEquals(Persistence.LedgerRead.UNSEEN, Persistence.replySeenAt(d, fp(1)))    /* 未烧:重贴不是 REPLAY */
        assertEquals(    /* 旧台账未被动:仍是头 + MAX 条 */
            16L * (Persistence.REPLY_LEDGER_MAX + 1), f.length(),
        )
        /* 未达限时正常记账(上限-1 条处恰可再记一条) */
        java.io.RandomAccessFile(f, "rw").use {
            it.setLength(16L * Persistence.REPLY_LEDGER_MAX)
        }
        assertEquals(Persistence.LedgerWrite.FULL, Persistence.recordReplyLedger(d, fp(2)))
        assertEquals(Persistence.LedgerWrite.CAPPED, Persistence.recordReplyLedger(d, fp(3)))
        d.deleteRecursively()
    }

    @Test
    fun dirFsyncFailureDegradesToMemFallback() {
        /* SWX-AUDIT-18:首建台账目录 fsync 失败(注入假实现)——
         * ①文件层报 CONTENT_ONLY(字节已上盘,目录项未确认,十三轮
         * 建议A 拆层);②盘上其实已写成功(文件层查询命中);③组
         * 合层内存兜底接管(两路查询皆命中)且 recordReplyAt 返回
         * true(字节上盘=配对照常,目录 fsync 失败不拒配对) */
        val d = dir()
        val fail = { _: File -> false }
        assertEquals(
            Persistence.LedgerWrite.CONTENT_ONLY,
            Persistence.recordReplyLedger(d, fp(1), fail),
        )
        assertEquals(Persistence.LedgerRead.SEEN, Persistence.replySeenLedger(d, fp(1)))    /* 盘上其实写上了 */
        assertEquals(    /* 字节上盘:CONTENT_ONLY=配对照常 */
            Persistence.LedgerWrite.CONTENT_ONLY,
            Persistence.recordReplyAt(d, fp(2), fail),
        )
        assertEquals(Persistence.LedgerRead.SEEN, Persistence.replySeenAt(d, fp(1)))         /* 盘上真记录 */
        assertEquals(Persistence.LedgerRead.SEEN, Persistence.replySeenAt(d, fp(2)))         /* 内存兜底记录 */
        assertEquals(Persistence.LedgerRead.UNSEEN, Persistence.replySeenAt(d, fp(3)))        /* 他人不受影响 */
    }

    @Test
    fun retryDirectorySyncAfterInitialFailure() {
        /* SWX-AUDIT-19:首建目录 fsync 失败后,失败状态不能被遗忘——
         * ①首次写入失败 → 内存兜底接管;②第二次写入(文件已存在)
         *  必须看到待同步标记重试,本次成功 → 清标记、返回 true(不
         *  再内存兜底);③后续写入不再重复同步(调用计数恰为 2) */
        val d = dir()
        var calls = 0
        var succeed = false
        val fail = { _: File -> calls++; succeed }
        /* 首次:新建 + 目录同步失败 → 按写失败降级,标记保留 */
        Persistence.recordReplyAt(d, fp(1), fail)
        assertEquals(Persistence.LedgerRead.SEEN, Persistence.replySeenAt(d, fp(1)))    /* 内存兜底已接管 */
        /* 第二次:重试目录同步,成功 → 清标记 */
        succeed = true
        Persistence.recordReplyAt(d, fp(2), fail)
        assertEquals(Persistence.LedgerRead.SEEN, Persistence.replySeenAt(d, fp(2)))    /* 盘上真记录 */
        /* 第三次:标记已清 → 不再重复同步 */
        Persistence.recordReplyAt(d, fp(3), fail)
        assertEquals(Persistence.LedgerRead.SEEN, Persistence.replySeenAt(d, fp(3)))
        assertEquals("重试恰一次:首建 1 次 + 重试 1 次", 2, calls)
    }

    @Test
    fun countersDirSyncFailureMarkedAndCrossCleared() {
        /* SWX-AUDIT-21:计数器目录 fsync 失败进待同步标记(不再静默),
         * 台账追加看到标记即补同步(跨函数联动);计数器再写且同步
         * 成功后标记清除,台账追加回到跳过分支 */
        val d = dir()
        /* 先建台账,消耗 fresh 机会(此后追加只走标记分支) */
        Persistence.recordReplyLedger(d, fp(0))
        /* 计数器目录 fsync 失败 → 标记进;文件本身已写上 */
        Persistence.writeCountersAt(d, 1L, 0L) { false }
        assertEquals(16L, File(d, "counters").length())
        /* Windows JVM 的 renameTo 目标存在即失败(Linux rename(2) 原子
         * 替换目标,真机多次覆写不受影响);本用例测标记生命周期,不测
         * 文件存在性,手动清目标绕开平台差异 */
        File(d, "counters").delete()
        /* 台账追加:replies 已存在(fresh=false),标记在 → 补同步被触发 */
        var calls = 0
        Persistence.recordReplyLedger(d, fp(1)) { calls++; true }
        assertEquals(1, calls)
        /* 计数器再写且同步成功 → 标记清除 */
        Persistence.writeCountersAt(d, 2L, 0L) { true }
        /* 台账再追加:无 fresh 无标记 → 跳过,不再同步 */
        Persistence.recordReplyLedger(d, fp(2)) { calls++; true }
        assertEquals(1, calls)
    }

    @Test
    fun deleteRemovesEnvelopeFirstAndReportsFailure() {
        /* SWX-AUDIT-23 先斩信封:信封可删 → 全目录清理返回 true;
         * 信封删除失败(目录占位模拟 I/O 失败态)→ 返回 false,
         * 台账与其余文件保留可重试;无信封孤儿目录 → 清理返回 true */
        val d1 = dir()
        File(d1, "counters").writeBytes(ByteArray(16))
        File(d1, "replies").writeBytes(ByteArray(16))
        assertTrue(Persistence.deleteSessionAt(d1))
        assertFalse(d1.exists())
        /* 信封删除失败:整体保留(台账不能被丢下) */
        val d2 = dir()
        File(File(d2, "envelope").apply { mkdirs() }, "x").writeBytes(ByteArray(1))
        File(d2, "replies").writeBytes(ByteArray(16))
        assertFalse(Persistence.deleteSessionAt(d2))
        assertTrue(File(d2, "replies").exists())
        /* 孤儿目录(无信封):清理 */
        val d3 = dir()
        File(d3, "replies").writeBytes(ByteArray(16))
        assertTrue(Persistence.deleteSessionAt(d3))
        assertFalse(d3.exists())
    }

    @Test
    fun orphanSweepRemovesDirsWithoutEnvelope() {
        /* 十三轮审计建议C 启动清扫:无信封目录(崩溃残留/删除清理
         * 失败残留)被回收;有信封目录(活会话/活门)绝不触碰 */
        val root = Files.createTempDirectory("swx-root").toFile()
        val live = File(root, "live-session").apply { mkdirs() }
        File(live, "envelope").writeBytes(ByteArray(8))
        val orphan1 = File(root, "crash-orphan").apply { mkdirs() }
        File(orphan1, "counters").writeBytes(ByteArray(16))
        val orphan2 = File(root, "delete-leftover").apply { mkdirs() }
        File(orphan2, "replies").writeBytes(ByteArray(16))
        Persistence.clearOrphanSessionsAt(root)
        assertTrue(live.exists())
        assertTrue(File(live, "envelope").exists())
        assertFalse(orphan1.exists())
        assertFalse(orphan2.exists())
    }

    @Test
    fun filePadValidMarkerAndZerosAccepted() {
        /* SWX-AUDIT-43:合法末片填充 [真实数据][0x80][0x00⁺] 通过 */
        val pt = ByteArray(64)
        System.arraycopy("real file bytes".toByteArray(), 0, pt, 0, 14)
        pt[14] = 0x80.toByte()    /* 填充起点=meta.size 边界 */
        SessionManager.checkFilePad(pt, 14)
        /* 真实数据含 0x00 亦合法(二进制文件)——起点由 size 推算,
         * 填充区([起点+1, 末] 之外)保持全零 */
        val bin = ByteArray(16)
        bin[0] = 0x11
        bin[1] = 0x00    /* 真实数据含 NUL 合法 */
        bin[2] = 0x22
        bin[3] = 0x00
        bin[4] = 0x80.toByte()
        SessionManager.checkFilePad(bin, 4)
    }

    @Test(expected = IllegalArgumentException::class)
    fun filePadMissingMarkerRejected() {
        val pt = ByteArray(32)
        System.arraycopy("data".toByteArray(), 0, pt, 0, 4)
        /* padStart 处是 0x00 而非 0x80 */
        SessionManager.checkFilePad(pt, 4)
    }

    @Test(expected = IllegalArgumentException::class)
    fun filePadNonzeroTailRejected() {
        val pt = ByteArray(32)
        System.arraycopy("data".toByteArray(), 0, pt, 0, 4)
        pt[4] = 0x80.toByte()
        pt[20] = 0x01.toByte()    /* 填充区出现非零字节 */
        SessionManager.checkFilePad(pt, 4)
    }

    @Test(expected = IllegalArgumentException::class)
    fun filePadNoPaddingRejected() {
        /* padStart==pt.size(无填充却超长声明)=非法 */
        SessionManager.checkFilePad(ByteArray(8), 8)
    }

    @Test
    fun padFrameLastAccepted() {
        /* SWX-AUDIT-48:填充恰在末帧(idx=total-1)通过——单帧与多帧 */
        SessionManager.padFrameMustBeLast(0, 1)
        SessionManager.padFrameMustBeLast(4, 5)
    }

    @Test(expected = IllegalArgumentException::class)
    fun padFrameNotLastRejected() {
        /* 伪造"多帧全填充凑总数"容器:填充出现在非末帧(idx<total-1)即拒 */
        SessionManager.padFrameMustBeLast(2, 5)
    }

    @Test(expected = IllegalArgumentException::class)
    fun padFrameBeyondLastRejected() {
        /* idx 越过 total-1 同样拒(帧数自洽由 expectedIdx/total 把守,
         *  此处钉死末帧语义边界) */
        SessionManager.padFrameMustBeLast(5, 5)
    }

    @Test
    fun deleteChopsVisibilityAnchors() {
        /* 十九轮 AUDIT-51:先斩信封+摘要两个可见性锚点。摘要快路径
         *  命中即返回、不查信封,锚点不齐则删除物理失败时幽灵会
         *  回首页;幽灵精确条件见 ghostConditionIsSummaryAndTree
         *  BothFailing(二十轮 AUDIT-56 勘误) */
        val d = dir()
        File(d, "envelope").writeBytes(byteArrayOf(1))
        File(d, "summary").writeBytes(byteArrayOf(2))
        File(d, "counters").writeBytes(ByteArray(16))
        File(d, "replies").writeBytes(ByteArray(16))
        assertTrue(Persistence.deleteSessionAt(d))
        assertFalse(File(d, "envelope").exists())
        assertFalse(File(d, "summary").exists())
        assertFalse(d.exists())
    }

    @Test
    fun deleteSyncsSessionDirThenParent() {
        /* 三十八轮:删除的目录项持久化——信封斩后同步会话目录
         *  (钉死"已删"事实,断电后丢后续清理=孤儿态,启动清扫兜底),
         *  目录树删后同步父目录(否则返回成功≠删除已持久化,
         *  重启幽灵复活);注入记录调用顺序 */
        val d = dir()
        File(d, "envelope").writeBytes(byteArrayOf(1))
        val calls = mutableListOf<File>()
        val ok = Persistence.deleteSessionAt(
            d,
            syncDir = { f -> calls.add(f); true },
        )
        assertTrue(ok)
        assertEquals(listOf(d, d.parentFile!!), calls)
        d.deleteRecursively()
    }

    @Test
    fun envelopeDeleteFailureKeepsEverything() {
        /* 二十轮 AUDIT-58:信封删失败立即整体返回 false(十二轮
         *  AUDIT-23 可重试语义),后续任何删除都不发生 */
        val d = dir()
        File(d, "envelope").writeBytes(byteArrayOf(1))
        File(d, "summary").writeBytes(byteArrayOf(2))
        File(d, "counters").writeBytes(ByteArray(16))
        val ok = Persistence.deleteSessionAt(
            d,
            del = { f -> if (f.name == "envelope") false else f.delete() },
        )
        assertFalse(ok)
        assertTrue(File(d, "envelope").exists())
        assertTrue(File(d, "summary").exists())
        assertTrue(File(d, "counters").exists())
        d.deleteRecursively()
    }

    @Test
    fun ghostConditionIsSummaryAndTreeBothFailing() {
        /* 二十轮 AUDIT-56 勘误钉死:幽灵精确条件=envelope 删除成功后,
         *  summary 删除与递归清理双双失败(并非"三重全败":信封删
         *  失败即整体保留不走后续)。注入模拟该条件,断言残留形态 */
        val d = dir()
        File(d, "envelope").writeBytes(byteArrayOf(1))
        File(d, "summary").writeBytes(byteArrayOf(2))
        File(d, "counters").writeBytes(ByteArray(16))
        val ok = Persistence.deleteSessionAt(
            d,
            del = { f -> if (f.name == "summary") false else f.delete() },
            delTree = { false },
        )
        assertTrue(ok)    /* 逻辑删除已完成(信封已销毁) */
        assertFalse(File(d, "envelope").exists())
        assertTrue(File(d, "summary").exists())    /* 残留=幽灵源 */
        d.deleteRecursively()
    }

    @Test
    fun satAddSaturatesAtCounterCeiling() {
        /* 四十轮发现一钉死:预支加法的饱和边界——c[0] 可达导入钳位
         *  上限 INT64_MAX(2^63-1 帧),朴素 +PREPAY 回绕成负数写盘,
         *  下次 import fail-closed 拒 → 会话无法恢复;三处调用
         *  (openSaved 尾/saveLiveAs 两处)统一 satAdd,此处断言
         *  四态:常规和/恰好饱和/上限+余量/上限+预支 */
        assertEquals(3L, SessionManager.satAdd(1L, 2L))
        assertEquals(Long.MAX_VALUE, SessionManager.satAdd(Long.MAX_VALUE - 1L, 1L))
        assertEquals(Long.MAX_VALUE, SessionManager.satAdd(Long.MAX_VALUE - 127L, 128L))
        assertEquals(Long.MAX_VALUE, SessionManager.satAdd(Long.MAX_VALUE, 128L))
        assertEquals(Long.MAX_VALUE, SessionManager.satAdd(Long.MAX_VALUE, Long.MAX_VALUE))
    }

    @Test
    fun staleSummaryInvalidatedOnWriteFailure() {
        /* 三十六轮 NEW-02:摘要写失败时旧摘要必须失效——快路径只
         *  校验 kind,信封更新(如改名)后旧摘要残留会无限期以旧名
         *  面世;删除后下次读取落空,走权威信封兜底自愈回填 */
        val d = dir()
        File(d, "summary").writeBytes(byteArrayOf(1))   /* 旧摘要占位 */
        Persistence.invalidateSummary(d)
        assertFalse(File(d, "summary").exists())
        /* 目录级删除失败(非空目录)时尽力而为不抛,漂移回到
         *  既有残余面(信封权威,打开即自愈) */
        File(d, "summary").mkdirs()
        File(File(d, "summary"), "occupied").writeBytes(byteArrayOf(2))
        Persistence.invalidateSummary(d)
        assertTrue(File(d, "summary").exists())
        d.deleteRecursively()
    }
}
