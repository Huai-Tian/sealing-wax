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

import java.io.ByteArrayInputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.nio.file.Files
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** 进程级导入协调器(十四轮批V)的确定性并发测试:审计点名要求的
 *  A/B/C 连发串行、阻塞流解除、所有权误清、交接孤儿回收与挂起
 *  可取消性,全部 JVM 直测不依赖 Android 运行时。ImportCoord 是
 *  object 单例,跨用例共享登记态:被取消用例滞留在途快照时,后续
 *  用例锁内 sweep 会回收(自身即 sweep 语义的行为验证),目录各用
 *  独立互不干扰。资源协议:每个用例收尾删除已 claim 的文件,未
 *  claim 的依赖 sweep 或进程退出(系统临时目录,与既有
 *  PersistenceReplyLedgerTest 同款)。 */
class ImportCoordTest {

    /** 每个用例独立临时目录。 */
    private fun dir(): File = Files.createTempDirectory("swx-import").toFile()

    /** 追踪流:所有复制路径的 read 都过 inCopy 占用检测(并行复制
     *  即记违规,对应审计"任何时刻最多一个复制任务");block=true
     *  时 read 阻塞在 gate 上直到 close 放行,模拟 provider 阻塞
     *  +supersede close 解除;entered 供测试确认任务已进复制段 */
    private class TrackedStream(
        private val data: ByteArray,
        private val inCopy: AtomicBoolean,
        private val violated: AtomicBoolean,
        private val entered: CountDownLatch? = null,
        private val block: Boolean = false,
    ) : InputStream() {
        private val gate = Semaphore(0)
        private val closed = AtomicBoolean(false)
        private var pos = 0

        override fun read(): Int {
            entered?.countDown()
            if (inCopy.getAndSet(true)) violated.set(true)
            try {
                if (block) {
                    if (closed.get()) throw IOException("closed")
                    gate.acquire()    /* 阻塞:由 close 放行 */
                    if (closed.get()) throw IOException("closed")
                }
                return if (pos < data.size) data[pos++].toInt() and 0xFF else -1
            } finally {
                inCopy.set(false)
            }
        }

        override fun close() {
            closed.set(true)
            gate.release()
        }
    }

    /** A/B/C 三连发(审计 SWX-08 复现场景):A 阻塞在 provider read;
     *  B 到达后在锁上等待时被 C 取消——批U 的 join 链在此竞态下
     *  C 只等 B 而 A 未退即开复制;Mutex 版 B 在锁等待(可取消
     *  挂起点)直接退出,C 等 A 释放锁,A 经 supersede close 解除
     *  阻塞、异常清理退出。断言:全程零并行复制、B/C 退出零文件、
     *  A 半成品即删、C 复制内容正确 */
    @Test
    fun tripleRequestStaysSerial() = runBlocking {
        val d = dir()
        val inCopy = AtomicBoolean(false)
        val violated = AtomicBoolean(false)
        val aEntered = CountDownLatch(1)
        val a = TrackedStream(ByteArray(4), inCopy, violated, aEntered, block = true)
        val scope = CoroutineScope(Dispatchers.Default)
        var resA: File? = null
        var resB: File? = null
        val jobA = scope.launch { resA = ImportCoord.copyIn(a, d) }
        assertTrue("A 未进入复制段", aEntered.await(5, TimeUnit.SECONDS))
        /* B:在锁上等待(A 持锁)时被取消——锁等待是可取消挂起点 */
        val jobB = scope.launch {
            resB = ImportCoord.copyIn(
                TrackedStream("b".toByteArray(), inCopy, violated), d,
            )
        }
        jobB.cancelAndJoin()
        assertTrue(jobB.isCancelled)
        assertEquals("B 取消不得产出文件", null, resB)
        /* C 到达:取消 A+close 阻塞流,A 异常清理退出释放锁 */
        jobA.cancel()
        ImportCoord.supersede()
        jobA.join()
        assertEquals("A 取消不得产出文件", null, resA)
        assertEquals("A 半成品与 B 零残留", 0, d.listFiles()!!.size)
        val cBytes = "CCCC".toByteArray()
        val f = ImportCoord.copyIn(
            TrackedStream(cBytes, inCopy, violated), d,
        )
        ImportCoord.claim(f)
        assertTrue("C 复制内容正确", f.readBytes().contentEquals(cBytes))
        assertFalse("任意时刻至多一个复制任务", violated.get())
        f.delete()
        Unit
    }

    /** 交接窗口孤儿回收(SWX-09):copyIn 返回但调用方未及 claim 即
     *  消失(挂起点被取消的等价路径)——文件留登记表,下一次 copyIn
     *  锁内开头回收 */
    @Test
    fun orphanSweepedOnNextCopyIn() = runBlocking {
        val d = dir()
        val bytes = "hello".toByteArray()
        /* 故意不 claim:模拟返回后赋值前协程被取消 */
        val orphan = ImportCoord.copyIn(ByteArrayInputStream(bytes), d)
        assertTrue(orphan.exists())
        val b2 = "world".toByteArray()
        val f2 = ImportCoord.copyIn(ByteArrayInputStream(b2), d)
        ImportCoord.claim(f2)
        assertFalse("交接孤儿必被下次回收", orphan.exists())
        assertTrue(f2.exists())
        assertEquals(1, d.listFiles()!!.size)
        f2.delete()
        Unit
    }

    /** claim 移交所有权(SWX-09):已 claim 的文件脱离在途登记,
     *  后续 copyIn 不得误回收 */
    @Test
    fun claimTransfersOwnership() = runBlocking {
        val d = dir()
        val f1 = ImportCoord.copyIn(ByteArrayInputStream("one".toByteArray()), d)
        ImportCoord.claim(f1)
        val f2 = ImportCoord.copyIn(ByteArrayInputStream("two".toByteArray()), d)
        ImportCoord.claim(f2)
        assertTrue("已 claim 的文件不被误删", f1.exists())
        assertTrue(f2.exists())
        assertEquals(2, d.listFiles()!!.size)
        f1.delete()
        f2.delete()
        Unit
    }

    /** 超限中止即清理(三十三轮上限语义随迁):maxBytes 注入小值,
     *  SWX_E_LEN 抛出路径的半成品删除与登记清零 */
    @Test
    fun oversizeAbortsAndCleans() = runBlocking {
        val d = dir()
        var thrown = false
        try {
            val f = ImportCoord.copyIn(
                ByteArrayInputStream(ByteArray(64)), d, maxBytes = 8L,
            )
            ImportCoord.claim(f)
        } catch (e: IllegalStateException) {
            /* error("SWX_E_LEN") */
            thrown = true
        }
        assertTrue(thrown)
        assertEquals("超限半成品零残留", 0, d.listFiles()!!.size)
    }

    /** close 无效的顽固流(极端挂账入册验证):A 卡死持锁时,新任务
     *  在锁上等待且可被立即取消——不死锁应用,不变量为"无并行
     *  复制、无文件堆积";滞留由进程死亡兜底。测试以 release 模拟
     *  "最终解除"防线程泄漏,不改变被测行为 */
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
        val jobA = scope.launch { ImportCoord.copyIn(stubborn, d) }
        assertTrue(aEntered.await(5, TimeUnit.SECONDS))
        val jobB = scope.launch {
            ImportCoord.copyIn(ByteArrayInputStream("x".toByteArray()), d)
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
}
