/* SPDX-License-Identifier: AGPL-3.0-only
 * 火漆 · Sealing Wax — https://github.com/Huai-Tian/sealing-wax
 * Copyright (C) 2026 Huai-Tian and contributors
 *
 * This program is free software: you can redistribute it and/or modify it
 * under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, version 3 of the License only. See the GNU
 * Affero General Public License for more details. You should have received a
 * copy of the license along with this program; if not, see
 * <https://www.gnu.org/licenses/>.
 */
package sealing.wax

import java.io.File
import java.io.IOException
import java.io.InputStream
import java.nio.file.Files
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** 进程级导入状态机(十五轮批W)的确定性测试:审计十五轮点名批V 版
 *  tripleRequestStaysSerial 未测到真正三连发(C 是等 A 退出后才启
 *  动)——本版重写为 C 在 A 持锁未退时启动并断言进不了复制段;新增
 *  复制线程断言(SWX-11 行为证据)、等锁取消零开流(SWX-12 D 缺口
 *  结构证明)、交付槽生命周期(SWX-13)。批V 的孤儿回收/claim/超限/
 *  顽固流用例随新 API 重写保留。ImportCoord 是 object 单例,跨用例
 *  共享登记态:被取消用例滞留的在途快照由后续用例锁内 sweep 回收
 *  (自身即回收语义的行为验证)。 */
class ImportCoordTest {

    /** 每个用例独立临时目录。 */
    private fun dir(): File = Files.createTempDirectory("swx-import").toFile()

    /** 追踪流:read 发生线程记录(线程断言)+复制段占用检测(并行
     *  复制即记违规)+block=true 时阻塞在 gate 上直到 close 放行
     *  (模拟 provider 阻塞+supersede close 解除) */
    private class TrackedStream(
        private val data: ByteArray,
        private val inCopy: AtomicBoolean? = null,
        private val violated: AtomicBoolean? = null,
        private val entered: CountDownLatch? = null,
        private val block: Boolean = false,
        private val readThread: AtomicReference<Thread?>? = null,
    ) : InputStream() {
        private val gate = Semaphore(0)
        private val closed = AtomicBoolean(false)
        private var pos = 0

        override fun read(): Int {
            entered?.countDown()
            readThread?.set(Thread.currentThread())
            if (inCopy != null && violated != null) {
                if (inCopy.getAndSet(true)) violated.set(true)
            }
            try {
                if (block) {
                    if (closed.get()) throw IOException("closed")
                    gate.acquire()    /* 阻塞:由 close 放行 */
                    if (closed.get()) throw IOException("closed")
                }
                return if (pos < data.size) data[pos++].toInt() and 0xFF else -1
            } finally {
                inCopy?.set(false)
            }
        }

        override fun close() {
            closed.set(true)
            gate.release()
        }
    }

    /** 真 A/B/C 三连发(十五轮审计批评后重写):A 阻塞持锁→B 等锁
     *  被取消→**C 在 A 未退出时启动**——断言 C 的复制段在 A 释放锁
     *  之前不可进入(cEntered 不触发),supersede 令 A 退出后 C 才
     *  放行并正确完成;批V 版的 C 是等 A 退出后才启动,没测到审计
     *  场景 */
    @Test
    fun abcThirdWaitsForLockHolder() = runBlocking {
        val d = dir()
        val violated = AtomicBoolean(false)
        val aEntered = CountDownLatch(1)
        val cEntered = CountDownLatch(1)
        val scope = CoroutineScope(Dispatchers.Default)
        val a = TrackedStream(ByteArray(4), AtomicBoolean(), violated, aEntered, block = true)
        val jobA = scope.launch { ImportCoord.copyIn(open = { a }, tmpDir = d) }
        assertTrue("A 未进入复制段", aEntered.await(5, TimeUnit.SECONDS))
        /* B:等锁时被取消(审计 SWX-08 场景) */
        var resB: File? = null
        val jobB = scope.launch {
            resB = ImportCoord.copyIn(
                open = { TrackedStream("b".toByteArray(), AtomicBoolean(), violated) },
                tmpDir = d,
            )
        }
        jobB.cancelAndJoin()
        assertTrue(jobB.isCancelled)
        assertEquals("B 取消不得产出文件", null, resB)
        /* C:A 仍未退出(阻塞持锁)时启动——真三连发 */
        var resC: File? = null
        val cBytes = "CCCC".toByteArray()
        val c = TrackedStream(cBytes, AtomicBoolean(), violated, cEntered)
        val jobC = scope.launch { resC = ImportCoord.copyIn(open = { c }, tmpDir = d) }
        assertFalse(
            "A 持锁阻塞中,C 不得进入复制段(批V 版未测到的场景)",
            cEntered.await(400, TimeUnit.MILLISECONDS),
        )
        /* supersede 解除 A:A 退出释放锁,C 才进入并完成 */
        ImportCoord.supersede()
        jobA.join()
        assertTrue("A 退出后 C 正常放行", cEntered.await(5, TimeUnit.SECONDS))
        jobC.join()
        val f = resC
        assertNotNull("C 必须完成复制", f)
        ImportCoord.claim(f!!)
        assertTrue("C 复制内容正确", f.readBytes().contentEquals(cBytes))
        assertFalse("任意时刻至多一个复制任务", violated.get())
        assertEquals("A 半成品与 B 零残留", 1, d.listFiles()!!.size)
        f.delete()
        Unit
    }

    /** 复制必须离开调用线程(批W SWX-11 行为证据):copyIn 全链 IO
     *  ——read 发生线程不等于调用线程;此前复制跑在调用方(主线程)
     *  令取消机制在最需要时失效,审计定 P1 */
    @Test
    fun copyRunsOffCallerThread() = runBlocking {
        val d = dir()
        val readThread = AtomicReference<Thread?>(null)
        val f = ImportCoord.copyIn(
            open = { TrackedStream("x".toByteArray(), readThread = readThread) },
            tmpDir = d,
        )
        ImportCoord.claim(f)
        val t = readThread.get()
        assertNotNull("read 必须已执行", t)
        assertTrue("复制必须离开调用线程(批W SWX-11)", t !== Thread.currentThread())
        f.delete()
        Unit
    }

    /** 等锁取消零开流(批W SWX-12 D 缺口结构证明):B 在锁上等待时
     *  被取消——开流回调零执行,根本无流可泄;此前裸流由调用方
     *  锁外打开,等锁取消即泄漏 */
    @Test
    fun cancelledWaiterNeverOpensStream() = runBlocking {
        val d = dir()
        val aEntered = CountDownLatch(1)
        val scope = CoroutineScope(Dispatchers.Default)
        val a = TrackedStream(ByteArray(4), entered = aEntered, block = true)
        val jobA = scope.launch { ImportCoord.copyIn(open = { a }, tmpDir = d) }
        assertTrue(aEntered.await(5, TimeUnit.SECONDS))
        var opened = false
        val jobB = scope.launch {
            ImportCoord.copyIn(
                open = { opened = true; TrackedStream("b".toByteArray()) },
                tmpDir = d,
            )
        }
        jobB.cancelAndJoin()
        assertFalse("等锁被取消:开流回调零执行(SWX-12 D)", opened)
        ImportCoord.supersede()
        jobA.join()
        assertEquals("A 半成品已删、B 零残留", 0, d.listFiles()!!.size)
        Unit
    }

    /** 交接窗口孤儿回收(批V SWX-09 语义保持):copyIn 返回但调用方
     *  未及 claim 即消失,文件留登记表,下次锁内开头回收 */
    @Test
    fun orphanSweepedOnNextCopyIn() = runBlocking {
        val d = dir()
        val orphan = ImportCoord.copyIn(
            open = { TrackedStream("hello".toByteArray()) }, tmpDir = d,
        )
        assertTrue(orphan.exists())
        val f2 = ImportCoord.copyIn(
            open = { TrackedStream("world".toByteArray()) }, tmpDir = d,
        )
        ImportCoord.claim(f2)
        assertFalse("交接孤儿必被下次回收", orphan.exists())
        assertTrue(f2.exists())
        assertEquals(1, d.listFiles()!!.size)
        f2.delete()
        Unit
    }

    /** claim 移交所有权(批V SWX-09 语义保持):已 claim 的文件脱离
     *  在途登记,后续 copyIn 不误回收 */
    @Test
    fun claimTransfersOwnership() = runBlocking {
        val d = dir()
        val f1 = ImportCoord.copyIn(
            open = { TrackedStream("one".toByteArray()) }, tmpDir = d,
        )
        ImportCoord.claim(f1)
        val f2 = ImportCoord.copyIn(
            open = { TrackedStream("two".toByteArray()) }, tmpDir = d,
        )
        ImportCoord.claim(f2)
        assertTrue("已 claim 的文件不被误删", f1.exists())
        assertTrue(f2.exists())
        assertEquals(2, d.listFiles()!!.size)
        f1.delete()
        f2.delete()
        Unit
    }

    /** 超限中止即清理(三十三轮上限随迁):maxBytes 注入小值触发
     *  SWX_E_LEN 路径,半成品删除+登记清零 */
    @Test
    fun oversizeAbortsAndCleans() = runBlocking {
        val d = dir()
        var thrown = false
        try {
            val f = ImportCoord.copyIn(
                open = { TrackedStream(ByteArray(64)) },
                tmpDir = d,
                maxBytes = 8L,
            )
            ImportCoord.claim(f)
        } catch (e: IllegalStateException) {
            /* error("SWX_E_LEN") */
            thrown = true
        }
        assertTrue(thrown)
        assertEquals("超限半成品零残留", 0, d.listFiles()!!.size)
        Unit
    }

    /** 顽固流(close 无效)挂账验证(批V 起):持锁者卡死时,锁等待者
     *  可被立即取消——不死锁应用,不变量"无并行复制、无文件堆积",
     *  滞留由进程死亡兜底;release 模拟"最终解除"防线程泄漏 */
    @Test
    fun stubbornStreamDoesNotDeadlockWaiters() = runBlocking {
        val d = dir()
        val aEntered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val stubborn = object : InputStream() {
            override fun read(): Int {
                aEntered.countDown()
                release.await(5, TimeUnit.SECONDS)    /* close 不解除:顽固 provider */
                return -1
            }
            override fun close() { /* 顽固 provider:close 不放行 */ }
        }
        val scope = CoroutineScope(Dispatchers.Default)
        val jobA = scope.launch { ImportCoord.copyIn(open = { stubborn }, tmpDir = d) }
        assertTrue(aEntered.await(5, TimeUnit.SECONDS))
        val jobB = scope.launch {
            ImportCoord.copyIn(open = { TrackedStream("x".toByteArray()) }, tmpDir = d)
        }
        val start = System.nanoTime()
        jobB.cancelAndJoin()
        assertTrue("锁等待必须可取消", jobB.isCancelled)
        assertTrue(
            "取消退出要快(锁等待非死锁)",
            TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start) < 5000,
        )
        /* 收尾:放行顽固流令 A 退出(防测试线程泄漏),A 在恢复点被
         *  取消,其空文件成为交接孤儿——留给后续用例 sweep 验证 */
        release.countDown()
        jobA.cancelAndJoin()
    }

    /** 交付会话槽生命周期(批W SWX-13):开槽原子+后到覆盖删旧快照
     *  +cancelDeliver 连快照一并清理+closeDeliver 只清槽(文件删除
     *  归交付协程 finally,槽不做删除避免双删竞争) */
    @Test
    fun deliverSessionLifecycle() {
        val f1 = File.createTempFile("dlv1", ".tmp")
        val f2 = File.createTempFile("dlv2", ".tmp")
        ImportCoord.openDeliver(f1, ByteArray(32), 1L, "n1")
        assertEquals(f1, ImportCoord.deliver?.file)
        /* 后到覆盖:旧会话快照删除,新会话接管 */
        ImportCoord.openDeliver(f2, ByteArray(32), 2L, "n2")
        assertFalse("后到覆盖删旧快照", f1.exists())
        assertEquals(f2, ImportCoord.deliver?.file)
        assertEquals("n2", ImportCoord.deliver?.name)
        /* closeDeliver 只清槽:文件删除归交付协程 finally */
        ImportCoord.closeDeliver()
        assertEquals(null, ImportCoord.deliver)
        assertTrue("closeDeliver 不删文件", f2.exists())
        /* cancelDeliver:清槽连快照一并删 */
        ImportCoord.openDeliver(f2, ByteArray(32), 2L, "n2")
        ImportCoord.cancelDeliver()
        assertEquals(null, ImportCoord.deliver)
        assertFalse("cancelDeliver 删快照", f2.exists())
        f1.delete()
        f2.delete()
    }
}
