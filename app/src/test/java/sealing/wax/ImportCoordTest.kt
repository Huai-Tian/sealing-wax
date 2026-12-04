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
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** 进程级导入状态机(批X 二版 十六轮)的确定性测试。SWX-16 修正:
 *  scope 全部 SupervisorJob+Default(A 的预期关闭异常不再取消
 *  作用域连带 C,十六轮审计实测批W 版 7/8 失败于此)+onLockAttempt
 *  协调器钩子(B 到达锁等待的确定性信号,审计点名批W 版 B 无此
 *  证明)。SWX-14 两个新用例均走显式序列(页面销毁=cancel+
 *  supersede/open 放行后取消),不依赖协程完成钩子——批X 一版
 *  依赖 Job 钩子自动关流在阻塞 read 场景死锁(教训入册)。SWX-15:
 *  交付槽身份化生命周期。ImportCoord 是 object 单例,跨用例共享
 *  登记态:被取消用例滞留的在途快照由后续用例锁内 sweep 回收
 *  (自身即回收语义的行为验证)。 */
class ImportCoordTest {

    /** 每个用例独立临时目录。 */
    private fun dir(): File = Files.createTempDirectory("swx-import").toFile()

    /** 追踪流:read 发生线程记录+复制段占用检测(并行复制即记违规)
     *  +block=true 时阻塞在 gate 上直到 close 放行(模拟 provider
     *  阻塞+supersede close 解除) */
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

    /** 真 A/B/C 三连发(批W 起;批X 二版补 B 到达锁等待的确定性信号):
     *  A 阻塞持锁→B 发起锁请求后被取消→C 在 A 未退出时启动,断言
     *  C 的复制段在 A 释放锁之前不可进入;supersede 令 A 退出后 C
     *  放行完成。A 的协程体显式 catch 预期 IOException(SupervisorJob
     *  双保险,十六轮审计建议) */
    @Test
    fun abcThirdWaitsForLockHolder() = runBlocking {
        val d = dir()
        val violated = AtomicBoolean(false)
        val aEntered = CountDownLatch(1)
        val cEntered = CountDownLatch(1)
        /* 锁请求信号:A(拿锁)+B(等待)各一次=2,确定性证明 B 已
         *  到达 Mutex 等待(批X 二版,审计点名批W 版缺此证明) */
        val lockAttempts = CountDownLatch(2)
        ImportCoord.onLockAttempt = { lockAttempts.countDown() }
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val a = TrackedStream(ByteArray(4), AtomicBoolean(), violated, aEntered, block = true)
        val jobA = scope.launch {
            try {
                ImportCoord.copyIn(open = { a }, tmpDir = d)
            } catch (e: IOException) {
                /* 预期:supersede 关流解除阻塞(十六轮 SWX-16) */
            }
        }
        assertTrue("A 未进入复制段", aEntered.await(5, TimeUnit.SECONDS))
        /* B:发起锁请求(第二个 hook)后确认到达等待,再取消 */
        var resB: File? = null
        val jobB = scope.launch {
            resB = ImportCoord.copyIn(
                open = { TrackedStream("b".toByteArray(), AtomicBoolean(), violated) },
                tmpDir = d,
            )
        }
        assertTrue("B 必须到达锁等待(hook 确定性信号)", lockAttempts.await(5, TimeUnit.SECONDS))
        jobB.cancelAndJoin()
        assertTrue(jobB.isCancelled)
        assertEquals("B 取消不得产出文件", null, resB)
        /* C:A 仍未退出(阻塞持锁)时启动——真三连发 */
        var resC: File? = null
        val cBytes = "CCCC".toByteArray()
        val c = TrackedStream(cBytes, AtomicBoolean(), violated, cEntered)
        val jobC = scope.launch { resC = ImportCoord.copyIn(open = { c }, tmpDir = d) }
        assertFalse(
            "A 持锁阻塞中,C 不得进入复制段",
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
        assertEquals("A 半成品由内部 catch 删、B 零残留,目录只剩 C 的文件", 1, d.listFiles()!!.size)
        f.delete()
        ImportCoord.onLockAttempt = null
        Unit
    }

    /** 页面销毁完整序列(批X 二版 SWX-14):read 阻塞中 cancel+
     *  supersede(ChatScreen onDispose 的实际序列,不依赖协程完成
     *  钩子——批X 一版钩子自动关流在阻塞 read 场景循环死锁,教训
     *  入册)——流必关、协程必退、锁必释放、零残留 */
    @Test
    fun supersedeClosesBlockedStreamWithoutNewIntent() = runBlocking {
        val d = dir()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val aEntered = CountDownLatch(1)
        val closed = AtomicBoolean(false)
        val a = object : InputStream() {
            private val gate = Semaphore(0)
            override fun read(): Int {
                aEntered.countDown()
                gate.acquire()    /* 阻塞:仅由 close 释放 */
                return -1
            }
            override fun close() {
                closed.set(true)
                gate.release()
            }
        }
        var resA: File? = null
        val jobA = scope.launch {
            try {
                resA = ImportCoord.copyIn(open = { a }, tmpDir = d)
            } catch (e: IOException) {
                /* 预期:supersede 关流解除阻塞 */
            }
        }
        assertTrue(aEntered.await(5, TimeUnit.SECONDS))
        /* 页面销毁序列:取消协程+显式关流(旋转/离开组合) */
        jobA.cancel()
        ImportCoord.supersede()
        jobA.join()
        assertTrue("取消+supersede 必须关流(SWX-14)", closed.get())
        assertEquals("取消不得产出文件", null, resA)
        /* 锁必须已释放:后续导入立即能进(否则 withTimeout 失败) */
        val f2 = withTimeout(2000) {
            ImportCoord.copyIn(
                open = { TrackedStream("ok".toByteArray()) }, tmpDir = d,
            )
        }
        ImportCoord.claim(f2)
        assertTrue(f2.readBytes().contentEquals("ok".toByteArray()))
        f2.delete()
        assertEquals("A 半成品零残留", 0, d.listFiles()!!.size)
        Unit
    }

    /** open 阻塞返回后取消必释放(批X 二版 SWX-14 第二用例,审计点名
     *  "open 阻塞时发起新导入,旧任务不永久占用协调器"):open 回调
     *  阻塞模拟 binder 慢;取消后放行 open——流打开后 read 循环第一
     *  轮取消检查即退出,use 关流+锁释放(批W 机制,零新依赖) */
    @Test
    fun openBlockedTaskReleasesOnCancel() = runBlocking {
        val d = dir()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val openStarted = CountDownLatch(1)
        val openGate = Semaphore(0)
        val closed = AtomicBoolean(false)
        var resA: File? = null
        val jobA = scope.launch {
            resA = ImportCoord.copyIn(
                open = {
                    openStarted.countDown()
                    openGate.acquire()    /* open 阻塞:模拟 binder 慢 */
                    object : InputStream() {
                        override fun read(): Int = -1
                        override fun close() { closed.set(true) }
                    }
                },
                tmpDir = d,
            )
        }
        assertTrue(openStarted.await(5, TimeUnit.SECONDS))
        jobA.cancel()
        openGate.release()    /* open 放行:流返回即进 use */
        jobA.join()
        assertTrue("open 返回后流必关(use 兜底)", closed.get())
        assertEquals(null, resA)
        val f2 = withTimeout(2000) {
            ImportCoord.copyIn(
                open = { TrackedStream("ok".toByteArray()) }, tmpDir = d,
            )
        }
        ImportCoord.claim(f2)
        f2.delete()
        assertEquals("A 半成品零残留", 0, d.listFiles()!!.size)
        Unit
    }

    /** 复制必须离开调用线程(批W SWX-11 行为证据保留):copyIn 全链
     *  IO——read 发生线程不等于调用线程 */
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

    /** 等锁取消零开流(批W SWX-12 D 缺口结构证明保留):B 在锁上等待
     *  时被取消——开流回调零执行,根本无流可泄 */
    @Test
    fun cancelledWaiterNeverOpensStream() = runBlocking {
        val d = dir()
        val aEntered = CountDownLatch(1)
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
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

    /** 交接窗口孤儿回收(批V SWX-09 语义保留) */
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

    /** claim 移交所有权(批V SWX-09 语义保留) */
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

    /** 超限中止即清理(三十三轮上限随迁) */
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
     *  可被立即取消——不死锁应用;release 模拟"最终解除"防线程泄漏 */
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
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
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
        release.countDown()
        jobA.cancelAndJoin()
    }

    /** 交付会话槽身份化生命周期(批X 二版 SWX-15):原子取走(双取
     *  null)+身份化收尾(旧 session 不清新槽)+覆盖终结前任(删旧
     *  快照)+cancelDeliver 身份匹配删快照/取走后无操作 */
    @Test
    fun deliverSessionLifecycle() {
        val f1 = File.createTempFile("dlv1", ".tmp")
        val f2 = File.createTempFile("dlv2", ".tmp")
        /* 开槽+原子取走 */
        ImportCoord.openDeliver(f1, ByteArray(32), 1L, "n1")
        val s1 = ImportCoord.takePendingPick()
        assertNotNull(s1)
        assertEquals(f1, s1!!.file)
        assertEquals("n1", s1.name)
        /* 取走即消费:第二次取 null,双回调双消费不可能 */
        assertNull(ImportCoord.takePendingPick())
        /* closeDeliver 身份化:槽空时旧 session 收尾无操作;
         *  文件归交付协程删,close 不删 */
        ImportCoord.closeDeliver(s1)
        assertTrue(f1.exists())
        /* 装新槽后,旧 session 的收尾不得清新槽 */
        ImportCoord.openDeliver(f2, ByteArray(32), 2L, "n2")
        val s2 = ImportCoord.takePendingPick()
        assertNotNull(s2)
        assertEquals(f2, s2!!.file)
        ImportCoord.openDeliver(f2, ByteArray(32), 2L, "n2")
        ImportCoord.closeDeliver(s1)    /* 旧身份 */
        assertNotNull("旧协程清新槽被挡(SWX-15 第二交错)", ImportCoord.takePendingPick())
        /* 覆盖终结前任:openDeliver 删旧快照 */
        ImportCoord.openDeliver(f1, ByteArray(32), 1L, "n1")
        ImportCoord.openDeliver(f2, ByteArray(32), 2L, "n2")
        assertFalse("前任快照被覆盖终结删除", f1.exists())
        /* cancelDeliver 身份匹配:槽装着该事务时删快照清槽
         *  (身份须取自槽中现役——takePendingPick 取走即消费,
         *  槽已空身份必不匹配) */
        val s3 = ImportCoord.deliver
        assertNotNull(s3)
        ImportCoord.cancelDeliver(s3!!)
        assertFalse("cancelDeliver 身份匹配删快照", f2.exists())
        assertNull(ImportCoord.deliver)
        /* 取走后 cancelDeliver 无操作:消费即终结,槽空身份不
         *  匹配,不删该 session 的文件 */
        val f3 = File.createTempFile("dlv3", ".tmp")
        ImportCoord.openDeliver(f3, ByteArray(32), 3L, "n3")
        val s4 = ImportCoord.takePendingPick()
        assertNotNull(s4)
        ImportCoord.cancelDeliver(s4!!)
        assertTrue("取走后 cancel 无操作", f3.exists())
        /* cancelDeliver 身份不匹配(槽空):不删文件不炸 */
        ImportCoord.cancelDeliver(s1)
        assertTrue("身份不匹配 cancel 无操作", s1.file === f1)
        f1.delete()
        f2.delete()
        f3.delete()
    }
}
