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
import kotlinx.coroutines.CancellationException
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

/** 进程级导入状态机(批Y 十七轮)的确定性测试:任务身份三重贯穿的
 *  行为验证——①锁内接管(SWX-18,审计独立复现的 claim 竞态:前任
 *  返回未及认领、新任务拿锁删文件而前任任务活着,修复=新任务终结
 *  前任整个后续任务);②交付代际(SWX-15,旧选择器回调错配);③
 *  链 tag(SWX-19,页面销毁不误伤他链);④取消清理(SWX-17,取走
 *  后取消快照必删)。批W/X 用例随新协议保留(A 的预期 IOException
 *  显式 catch,十七轮审计测试质量项)。ImportCoord 是 object 单例,
 *  跨用例共享登记态:被取消用例滞留的在途快照由后续用例锁内
 *  sweep 回收(自身即回收语义的行为验证)。 */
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

    /** 真 A/B/C 三连发(批W 起;批X 二版确定性信号):A 阻塞持锁→
     *  B 发起锁请求后被取消→C 在 A 未退出时启动,断言 C 的复制段
     *  在 A 释放锁之前不可进入;supersede 令 A 退出后 C 放行完成 */
    @Test
    fun abcThirdWaitsForLockHolder() = runBlocking {
        val d = dir()
        val violated = AtomicBoolean(false)
        val aEntered = CountDownLatch(1)
        val cEntered = CountDownLatch(1)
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
        /* supersede 解除 A:A 退出释放锁;C 拿锁时接管协议 cancel+join
         *  已死的 A(no-op)后正常复制 */
        ImportCoord.supersede()
        jobA.join()
        assertTrue("A 退出后 C 正常放行", cEntered.await(5, TimeUnit.SECONDS))
        jobC.join()
        val f = resC
        assertNotNull("C 必须完成复制", f)
        ImportCoord.claim(f!!)
        assertTrue("C 复制内容正确", f.readBytes().contentEquals(cBytes))
        assertFalse("任意时刻至多一个复制任务", violated.get())
        assertEquals("A 半成品由内部 catch 删、B 零残留", 1, d.listFiles()!!.size)
        f.delete()
        ImportCoord.onLockAttempt = null
        Unit
    }

    /** claim 竞态由锁内接管协议终结(批Y SWX-18,审计独立复现场景):
     *  A 的 copyIn 已返回、claim 前续体被延迟(挂起)——B 到达拿锁,
     *  批W 语义=文件被 sweep 删而 A 的任务还活着继续用;批Y 修复=
     *  B 锁内终结 A(cancel→join,A 的取消 catch 自删快照)后独占 */
    @Test
    fun claimRaceResolvedByTakeover() = runBlocking {
        val d = dir()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val aReturned = CountDownLatch(1)
        var aCancelled = false
        var resA: File? = null
        val jobA = scope.launch {
            try {
                resA = ImportCoord.copyIn(
                    open = { TrackedStream("aaaa".toByteArray()) }, tmpDir = d,
                )
                aReturned.countDown()
                /* 模拟审计复现:续体被延迟,claim 未执行 */
                kotlinx.coroutines.delay(10_000L)
                ImportCoord.claim(resA!!)
            } catch (e: CancellationException) {
                /* A 的取消路径:自删快照(真实代码=调用方 catch) */
                aCancelled = true
                resA?.delete()
            }
        }
        assertTrue(aReturned.await(5, TimeUnit.SECONDS))
        /* B 到达:锁内接管 cancel A(delay 挂起点解除→catch 自删)→
         *  join 等 A 收尾 → sweep 兜底 → B 独占复制 */
        val bBytes = "bbbb".toByteArray()
        val fB = ImportCoord.copyIn(open = { TrackedStream(bBytes) }, tmpDir = d)
        ImportCoord.claim(fB)
        jobA.join()
        assertTrue("A 被接管协议终结(claim 竞态闭合)", aCancelled)
        assertNotNull(resA)
        assertFalse("A 的快照已被其取消路径删除", resA!!.exists())
        assertTrue(fB.readBytes().contentEquals(bBytes))
        fB.delete()
        assertEquals("零残留", 0, d.listFiles()!!.size)
        Unit
    }

    /** 页面销毁完整序列(批X 二版起;批Y 改链限定语义验证在
     *  taggedSupersedeSparesOtherChain):read 阻塞中 cancel+
     *  supersede(全局,接管路径)——流必关、协程必退、锁必释放、
     *  零残留 */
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
        jobA.cancel()
        ImportCoord.supersede()
        jobA.join()
        assertTrue("取消+supersede 必须关流(SWX-14)", closed.get())
        assertEquals("取消不得产出文件", null, resA)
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

    /** 链限定关流(批Y SWX-19):SAF 页面销毁只关 SAF 链——av 链
     *  阻塞导入不被 saf 的 supersedeTag 误伤;匹配链才被终结 */
    @Test
    fun taggedSupersedeSparesOtherChain() = runBlocking {
        val d = dir()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val aEntered = CountDownLatch(1)
        val closed = AtomicBoolean(false)
        val gate = Semaphore(0)
        val av = object : InputStream() {
            override fun read(): Int {
                aEntered.countDown()
                gate.acquire()    /* 阻塞:仅由 close 释放 */
                /* close 后的解除必须抛异常走取消清理路径(EOF 会
                 * 令空文件正常完成=测试陷阱) */
                if (closed.get()) throw IOException("closed")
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
                resA = ImportCoord.copyIn(
                    open = { av }, tmpDir = d, tag = ImportCoord.CHAIN_ACTION_VIEW,
                )
            } catch (e: IOException) {
                /* 预期:本链 supersede 关流解除 */
            }
        }
        assertTrue(aEntered.await(5, TimeUnit.SECONDS))
        /* SAF 页面销毁:只关 SAF 链——av 的阻塞 read 不受影响 */
        ImportCoord.supersedeTag(ImportCoord.CHAIN_SAF)
        assertFalse("链不匹配不关流", closed.get())
        /* av 链自己接管/销毁时才关 */
        ImportCoord.supersedeTag(ImportCoord.CHAIN_ACTION_VIEW)
        assertTrue("链匹配关流", closed.get())
        jobA.cancelAndJoin()
        assertEquals(null, resA)
        assertEquals(0, d.listFiles()!!.size)
        Unit
    }

    /** open 阻塞返回后取消必释放(批X 二版起):open 回调阻塞模拟
     *  binder 慢;取消后放行 open——流打开后 read 循环第一轮取消
     *  检查即退出,use 兜底关流+锁释放(批W 机制零新依赖) */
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

    /** 复制必须离开调用线程(批W SWX-11 行为证据) */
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
     *  被取消——开流回调零执行,根本无流可泄;A 的预期关闭异常
     *  显式 catch(十七轮审计测试质量项:未捕获堆栈噪音) */
    @Test
    fun cancelledWaiterNeverOpensStream() = runBlocking {
        val d = dir()
        val aEntered = CountDownLatch(1)
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val a = TrackedStream(ByteArray(4), entered = aEntered, block = true)
        val jobA = scope.launch {
            try {
                ImportCoord.copyIn(open = { a }, tmpDir = d)
            } catch (e: IOException) {
                /* 预期:supersede 关流解除 */
            }
        }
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

    /** 交接窗口孤儿回收(批V SWX-09 语义保留):copyIn 返回但调用方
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

    /** 交付会话槽生命周期(批X 二版+批Y 更新):代际自增+原子取走+
     *  身份化收尾+覆盖终结前任+取消无条件删快照(SWX-17) */
    @Test
    fun deliverSessionLifecycle() {
        val f1 = File.createTempFile("dlv1", ".tmp")
        val f2 = File.createTempFile("dlv2", ".tmp")
        /* 开槽返回带代际的会话,gen 严格自增 */
        val s1 = ImportCoord.openDeliver(f1, ByteArray(32), 1L, "n1")
        val g1 = s1.gen
        assertTrue(g1 >= 1L)
        assertEquals(f1, s1.file)
        assertEquals("n1", s1.name)
        /* 原子取走:第二次取 null,双回调双消费不可能 */
        assertEquals(s1, ImportCoord.takePendingPick())
        assertNull(ImportCoord.takePendingPick())
        /* closeDeliver 身份化:槽空时旧 session 收尾无操作;
         *  文件归交付协程删,close 不删 */
        ImportCoord.closeDeliver(s1)
        assertTrue(f1.exists())
        /* 旧 session 的收尾不得清新槽 */
        ImportCoord.openDeliver(f2, ByteArray(32), 2L, "n2")
        val s2 = ImportCoord.takePendingPick()
        assertNotNull(s2)
        assertTrue("代际自增", s2!!.gen > g1)
        ImportCoord.openDeliver(f2, ByteArray(32), 2L, "n2")
        ImportCoord.closeDeliver(s1)    /* 旧身份 */
        assertNotNull("旧协程清新槽被挡(SWX-15 第二交错)", ImportCoord.takePendingPick())
        /* 覆盖终结前任:openDeliver 删旧快照 */
        ImportCoord.openDeliver(f1, ByteArray(32), 1L, "n1")
        ImportCoord.openDeliver(f2, ByteArray(32), 2L, "n2")
        assertFalse("前任快照被覆盖终结删除", f1.exists())
        /* cancelDeliver:槽装着该事务时删快照清槽 */
        val s3 = ImportCoord.deliver
        assertNotNull(s3)
        ImportCoord.cancelDeliver(s3!!)
        assertFalse("cancelDeliver 删快照", f2.exists())
        assertNull(ImportCoord.deliver)
        f1.delete()
        f2.delete()
    }

    /** 取走后取消必删快照(批Y SWX-17,审计确定的泄漏路径):模拟
     *  CreateDocument 返回 null 的真实 UI 取消——取走(槽空)后
     *  cancelDeliver 无条件删文件;批X 二版靠槽匹配删在此场景
     *  必不成立=泄漏至 1GiB 累积,测试曾错误固化该行为 */
    @Test
    fun takeawayCancelDeletesSnapshot() {
        val f = File.createTempFile("dlv", ".tmp")
        val s = ImportCoord.openDeliver(f, ByteArray(32), 1L, "n")
        val taken = ImportCoord.takePendingPick()
        assertEquals(s, taken)
        assertNull(ImportCoord.deliver)    /* 槽已空 */
        ImportCoord.cancelDeliver(taken!!)
        assertFalse("取走后取消快照必删(SWX-17 修复)", f.exists())
        assertNull(ImportCoord.deliver)
    }

    /** 交付代际绑定(批Y SWX-15):A 的会话被 B 覆盖后,旧回调取走
     *  的是 B 的会话——gen 与 A 记录的不匹配=事务已终结,调用方
     *  防御清理不交付(输出 URI 与内容错配不可能);协调器层的
     *  gen 语义直接验证,ChatScreen 的 gen 校验同构 */
    @Test
    fun stalePickerGenMismatch() {
        val f1 = File.createTempFile("dlv1", ".tmp")
        val f2 = File.createTempFile("dlv2", ".tmp")
        /* A 开槽并记录 gen(模拟 ChatScreen myPickGen)。注:批Z 单
         *  请求纪律(awaitDeliverFree)已封死产品路径的覆盖接管,本
         *  用例保留为协调器 API 层的防御语义验证 */
        val sA = ImportCoord.openDeliver(f1, ByteArray(32), 1L, "a")
        val genA = sA.gen
        /* 直接覆盖(防御层):槽换 B,删 A 快照 */
        val sB = ImportCoord.openDeliver(f2, ByteArray(32), 2L, "b")
        assertFalse("A 快照被 B 覆盖终结删除", f1.exists())
        assertTrue(sB.gen > genA)
        /* A 的回调迟归:取走的是 B 的会话,gen 与 A 记录不匹配 */
        val takenByA = ImportCoord.takePendingPick()
        assertEquals(sB, takenByA)
        assertFalse(
            "旧回调 gen 不匹配=事务已终结,不交付",
            takenByA!!.gen == genA,
        )
        assertTrue("B 的会话仍完好可交付", f2.exists())
        /* B 自己的回调按 B 记录的 gen 匹配交付 */
        assertTrue(takenByA.gen == sB.gen)
        f2.delete()
    }

    /** 单请求纪律真实状态模型(批Z SWX-20,十八轮审计点名既有
     *  stalePickerGenMismatch 是"局部常量模拟"而非真实模型):A 的
     *  picker pending 期间 B 的导入协程 awaitDeliverFree 挂起排队
     *  ——不覆盖接管;A 回调消费后 B 才放行开槽,旧回调不可能
     *  消费新会话(失效链=B 更新 myPickGen 后旧回调读到新值)由
     *  排队时序封死 */
    @Test
    fun pickerSingleRequestDiscipline() = runBlocking {
        val f1 = File.createTempFile("dlv1", ".tmp")
        val f2 = File.createTempFile("dlv2", ".tmp")
        /* A 开槽(picker pending) */
        val sA = ImportCoord.openDeliver(f1, ByteArray(32), 1L, "a")
        val genA = sA.gen
        /* B 的导入协程:开槽前排入 awaitDeliverFree(槽被 A 占) */
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val bThru = CountDownLatch(1)
        var bSession: ImportCoord.DeliverSession? = null
        val jobB = scope.launch {
            ImportCoord.awaitDeliverFree()    /* 排队挂起 */
            bThru.countDown()                /* 放行信号 */
            bSession = ImportCoord.openDeliver(f2, ByteArray(32), 2L, "b")
        }
        /* 排队未放行:槽仍是 A,单请求纪律成立 */
        assertFalse("B 必须排队等待(不覆盖接管)", bThru.await(400, TimeUnit.MILLISECONDS))
        assertEquals("槽仍是 A 的 pending 事务", sA, ImportCoord.deliver)
        /* A 的回调返回消费自己的事务 */
        val takenByA = ImportCoord.takePendingPick()
        assertEquals(sA, takenByA)
        assertNull(ImportCoord.deliver)
        /* B 放行:awaitDeliverFree 返回后才开槽 */
        assertTrue("A 消费后 B 放行", bThru.await(5, TimeUnit.SECONDS))
        jobB.join()
        val sb = bSession
        assertNotNull("B 正常开槽", sb)
        assertTrue("B 的代际晚于 A", sb!!.gen > genA)
        assertEquals("B 的会话在槽", sb, ImportCoord.deliver)
        /* B 的回调消费自己的事务(gen 校验必然匹配) */
        assertEquals(sb, ImportCoord.takePendingPick())
        /* A 的回调已消费完毕,不可能再消费 B(单请求纪律时序保证) */
        f1.delete()
        f2.delete()
        Unit
    }

    /** 接管超时响亮失败(批Z SWX-21 情况 B):顽固 provider(close
     *  无效)持锁时,B 的锁等待注入小超时——超时抛普通异常(
     *  SWX_E_TAKEOVER,不被调用方取消 catch 吞)可重试,不再永挂;
     *  批Y 的"join 无上限"落实为有界 */
    @Test
    fun takeoverTimesOutLoudly() = runBlocking {
        val d = dir()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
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
        val jobA = scope.launch { ImportCoord.copyIn(open = { stubborn }, tmpDir = d) }
        assertTrue(aEntered.await(5, TimeUnit.SECONDS))
        /* B:锁等待注入小超时→响亮失败 */
        var thrown = false
        val start = System.nanoTime()
        try {
            ImportCoord.copyIn(
                open = { TrackedStream("b".toByteArray()) },
                tmpDir = d,
                takeoverTimeoutMs = 300L,
            )
        } catch (e: IllegalStateException) {
            /* error("SWX_E_TAKEOVER") */
            thrown = true
        }
        assertTrue("顽固持锁者下接管超时响亮失败", thrown)
        assertTrue(
            "超时失败要快(百毫秒级,非永挂)",
            TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start) < 5000,
        )
        /* 测试收尾:放行顽固流令 A 退出(防线程泄漏) */
        release.countDown()
        jobA.cancelAndJoin()
        Unit
    }

    /** 锁前身份的锁外取消(批Z SWX-21 情况 A):A 卡 provider open
     *  阶段(流未开、无物可关)时,supersede 不等锁即 cancel 其
     *  任务(锁前登记的 Active.job)——open 返回后第一轮取消检查
     *  即退出锁释放;A 无需手动 cancel */
    @Test
    fun supersedeCancelsOpenBlockedTask() = runBlocking {
        val d = dir()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val openStarted = CountDownLatch(1)
        val openGate = Semaphore(0)
        val closed = AtomicBoolean(false)
        var resA: File? = null
        val jobA = scope.launch {
            try {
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
            } catch (e: IOException) {
                /* 预期路径之一 */
            } catch (e: IllegalStateException) {
                /* 批BB 起的另一预期路径:supersede 已摘 Active,
                 *  open 返回后 CAS 发布必败→关流+SWX_E_TAKEOVER
                 *  (非法态响亮退出,防未捕获堆栈噪音) */
            }
        }
        assertTrue(openStarted.await(5, TimeUnit.SECONDS))
        /* supersede(锁外,不等 A 释放锁):摘下 Active+cancel 任务 */
        ImportCoord.supersede()
        openGate.release()    /* open 返回→read 第一轮取消检查退出 */
        jobA.join()    /* A 以取消结束,无需测试侧 cancel */
        assertEquals("取消不得产出文件", null, resA)
        assertTrue("open 返回后流必关(use 兜底)", closed.get())
        /* 锁已释放:后续导入立即能进 */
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

    /** 失效会话自愈(批AA SWX-23,十九轮审计独立复现):开槽后
     *  调用方删快照但漏清槽(launch 失败漏清的等价模型)——槽指向
     *  已删文件的失效会话,下一导入的 awaitDeliverFree 轮询发现
     *  快照已亡即主动清槽放行,导入功能不被失败事务永久锁死 */
    @Test
    fun launchFailureSelfHeals() = runBlocking {
        val f = File.createTempFile("dlv", ".tmp")
        /* 模拟批AA 前的失败路径:开槽后 catch 删快照但漏清槽 */
        ImportCoord.openDeliver(f, ByteArray(32), 1L, "a")
        f.delete()
        assertNotNull("失效会话占槽", ImportCoord.deliver)
        /* 下一导入的等待:自愈清槽→放行 */
        val freed = CountDownLatch(1)
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val jobB = scope.launch {
            ImportCoord.awaitDeliverFree()
            freed.countDown()
        }
        assertTrue(
            "失效事务被自愈清理,等待者放行(不永久锁死)",
            freed.await(2, TimeUnit.SECONDS),
        )
        assertNull(ImportCoord.deliver)
        jobB.join()
        Unit
    }

    /** Provider 打开真取消(批AA SWX-21,十九轮审计三轮点名的
     *  CancellationSignal 集成):A 卡在 provider open(测试用可控
     *  gate 模拟 binder 阻塞)且注册了取消句柄——supersede 摘下
     *  Active 时句柄被调用(=CancellationSignal.cancel),模拟
     *  provider 对信号响应解除 open 阻塞并抛 OperationCanceled
     *  等价异常——A 退出锁释放,新导入立即可进;不依赖测试放行 */
    @Test
    fun cancelSignalInterruptsOpen() = runBlocking {
        val d = dir()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val openStarted = CountDownLatch(1)
        val gate = Semaphore(0)
        val signalCancelled = AtomicBoolean(false)
        var resA: File? = null
        val jobA = scope.launch {
            try {
                resA = ImportCoord.copyIn(
                    open = { register ->
                        /* 模拟 provider:open 阻塞在 gate,取消信号
                         *  到达时解除并抛 OperationCanceledException
                         *  等价异常 */
                        register {
                            signalCancelled.set(true)
                            gate.release()
                        }
                        openStarted.countDown()
                        gate.acquire()    /* open 阻塞:仅由取消信号解除 */
                        throw IOException("OperationCanceled")
                    },
                    tmpDir = d,
                )
            } catch (e: IOException) {
                /* 预期:取消信号触发的 provider 异常 */
            }
        }
        assertTrue(openStarted.await(5, TimeUnit.SECONDS))
        /* supersede:CAS 摘 Active→cancel 句柄→信号解除 open 阻塞 */
        ImportCoord.supersede()
        jobA.join()    /* A 退出(open 抛→use 未进→锁释放) */
        assertTrue("取消句柄被调用(真取消,非测试放行)", signalCancelled.get())
        assertEquals(null, resA)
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

    /** 取错会话放回槽(批AA SWX-24):gen 不匹配的回调取到的是新
     *  事务的会话(旧的已被覆盖终结)——放回槽令新事务的回调照常
     *  消费交付;取出会话必进终态(交付/取消/放回) */
    @Test
    fun stalePickerRestoredToSlot() {
        val f1 = File.createTempFile("dlv1", ".tmp")
        val f2 = File.createTempFile("dlv2", ".tmp")
        val sA = ImportCoord.openDeliver(f1, ByteArray(32), 1L, "a")
        val sB = ImportCoord.openDeliver(f2, ByteArray(32), 2L, "b")    /* 覆盖(防御场景) */
        assertFalse("A 快照已被覆盖终结", f1.exists())
        assertTrue(sB.gen > sA.gen)
        /* A 的回调迟归:取到 B 的会话,gen 不匹配→放回槽 */
        val takenByA = ImportCoord.takePendingPick()
        assertEquals(sB, takenByA)
        ImportCoord.restorePick(takenByA!!)
        assertEquals("取错会话已放回槽", sB, ImportCoord.deliver)
        /* B 的回调照常消费交付 */
        assertEquals(sB, ImportCoord.takePendingPick())
        assertTrue("B 的快照完好可交付", f2.exists())
        f2.delete()
    }

    /** 注册竞态(批BB SWX-25,二十轮审计独立复现的精确交错):A 发布
     *  Active 后、register 前被 supersede 摘除——修复前句柄注册进
     *  已死列表无人调用(Provider 拿未取消 signal 的 open 阻塞不可
     *  解除,取消链断裂);修复后 CancelRegistry 记忆取消状态,此后
     *  register 的句柄立即被调,open 阻塞仍可解除,A 退出锁释放。
     *  门控全用 CountDownLatch(带超时上限,无 Semaphore 许可计数
     *  陷阱);钩子在 join 后立即置 null,后续 f2 不再走钩子 */
    @Test
    fun cancelBeforeRegisterStillCancelsHandle() = runBlocking {
        val d = dir()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val aAtHook = CountDownLatch(1)
        val resumeA = CountDownLatch(1)
        ImportCoord.onBeforeOpen = {
            aAtHook.countDown()
            resumeA.await(5, TimeUnit.SECONDS)    /* 等 supersede 完成后才放行 */
        }
        val handleCancelled = AtomicBoolean(false)
        val handleFired = CountDownLatch(1)
        var resA: File? = null
        val jobA = scope.launch {
            try {
                resA = ImportCoord.copyIn(
                    open = { register ->
                        register {
                            handleCancelled.set(true)
                            handleFired.countDown()    /* 句柄取消解除 open 阻塞 */
                        }
                        handleFired.await(5, TimeUnit.SECONDS)    /* open 阻塞:仅由句柄解除 */
                        throw IOException("OperationCanceled")
                    },
                    tmpDir = d,
                )
            } catch (e: IOException) {
                /* 预期:取消信号触发的 provider 异常 */
            }
        }
        /* A 到达钩子(Active 已发布,register 未执行) */
        assertTrue(aAtHook.await(5, TimeUnit.SECONDS))
        /* 精确交错:此刻 supersede——句柄尚未注册,registry 记忆
         *  取消状态后 A 的 register 必须立即触发取消 */
        ImportCoord.supersede()
        resumeA.countDown()    /* 放行 A 进入 register */
        jobA.join()
        ImportCoord.onBeforeOpen = null    /* 立即清钩子:f2 不走钩子 */
        assertTrue(
            "取消先于注册:句柄必须立即被调(注册器记忆取消状态)",
            handleCancelled.get(),
        )
        assertEquals("取消不得产出文件", null, resA)
        /* A 退出锁释放:后续导入立即能进 */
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

    /** 旧任务不得重新发布 Active(批BB SWX-25 关联问题):A 被
     *  supersede 摘除后,Provider 无视取消仍返回了流——CAS 发布
     *  必败:立即关闭刚返回的流+响亮退出,active 保持 null(状态
     *  所有权不破坏),新任务正常登记。门控同款 latch 纪律 */
    @Test
    fun staleTaskCannotRepublishActive() = runBlocking {
        val d = dir()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val aAtHook = CountDownLatch(1)
        val resumeA = CountDownLatch(1)
        ImportCoord.onBeforeOpen = {
            aAtHook.countDown()
            resumeA.await(5, TimeUnit.SECONDS)
        }
        val closed = AtomicBoolean(false)
        var resA: File? = null
        val jobA = scope.launch {
            try {
                resA = ImportCoord.copyIn(
                    open = {
                        /* 顽固 provider:无视取消,直接返回流 */
                        object : InputStream() {
                            override fun read(): Int = -1
                            override fun close() { closed.set(true) }
                        }
                    },
                    tmpDir = d,
                )
            } catch (e: IllegalStateException) {
                /* 预期:旧任务 CAS 发布必败→SWX_E_TAKEOVER */
            }
        }
        assertTrue(aAtHook.await(5, TimeUnit.SECONDS))
        ImportCoord.supersede()    /* 先摘除再放行:open 返回时已无所有权 */
        resumeA.countDown()
        jobA.join()
        ImportCoord.onBeforeOpen = null    /* 立即清钩子 */
        assertEquals("旧任务不得产出", null, resA)
        assertTrue("CAS 失败必须关掉刚返回的流", closed.get())
        /* 新任务正常登记接管(锁已释放) */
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

    /** 输入流关闭失败清理(批CC SWX-26,二十一轮审计独立复现):read
     *  正常供数+文件复制成功,close() 主动抛 IOException——修复前
     *  use 的 close 在内层清理之后、返回之前抛异常,调用方拿不到
     *  File,lastSnap 残留(近 1GiB 快照滞留缓存到下次导入);修复后
     *  主关闭在清理责任覆盖内:文件必删+登记必清+锁释放 */
    @Test
    fun closeFailureStillCleansSnapshot() = runBlocking {
        val d = dir()
        val closeFailed = AtomicBoolean(false)
        val badClose = object : InputStream() {
            private val data = "abc".toByteArray()
            private var pos = 0
            override fun read(): Int =
                if (pos < data.size) data[pos++].toInt() and 0xFF else -1
            override fun close() {
                closeFailed.set(true)
                throw IOException("close failed")
            }
        }
        var thrown = false
        try {
            val f = ImportCoord.copyIn(open = { badClose }, tmpDir = d)
            ImportCoord.claim(f)
        } catch (e: IOException) {
            /* 预期:输入流 close 抛出的异常如实传播 */
            thrown = true
        }
        assertTrue("close 异常必须传播(响亮失败)", thrown)
        assertTrue("close 确实抛过异常(用例有效性)", closeFailed.get())
        assertEquals(
            "close 失败路径的快照必删(SWX-26 修复)",
            0, d.listFiles()!!.size,
        )
        /* 锁已释放:后续导入正常(黑盒验证 lastSnap 无残留影响) */
        val f2 = withTimeout(2000) {
            ImportCoord.copyIn(
                open = { TrackedStream("ok".toByteArray()) }, tmpDir = d,
            )
        }
        ImportCoord.claim(f2)
        assertTrue(f2.readBytes().contentEquals("ok".toByteArray()))
        f2.delete()
        assertEquals("零残留", 0, d.listFiles()!!.size)
        Unit
    }

    /** 魔数前置不符即拒(批DD SWX-AUDIT-01):头部非 SWX1 → 不复制
     *  整文件即抛(导出组件"任意大文件都复制"的资源面收窄——
     *  断言 read 调用只发生头部轮次,1MiB 流零搬运)+文件清理零
     *  残留 */
    @Test
    fun containerProbeMismatchAbortsBeforeCopy() = runBlocking {
        val d = dir()
        val reads = java.util.concurrent.atomic.AtomicInteger(0)
        val stream = object : InputStream() {
            private val data = ByteArray(1 shl 20)    /* 1MiB 全零供复制 */
            private var pos = 0
            override fun read(): Int {
                reads.incrementAndGet()
                return if (pos < data.size) data[pos++].toInt() and 0xFF else -1
            }
        }
        var thrown = false
        try {
            val f = ImportCoord.copyIn(
                open = { stream }, tmpDir = d,
                expectSwx = true,
            )
            ImportCoord.claim(f)
        } catch (e: IllegalStateException) {
            /* error("SWX_E_MAGIC") */
            thrown = e.message == "SWX_E_MAGIC"
        }
        assertTrue("长度域非法必须以 SWX_E_MAGIC 拒绝", thrown)
        assertTrue(
            "只读头部轮次(4 次),1MiB 不被搬运",
            reads.get() <= 4,
        )
        assertEquals("坏文件零残留", 0, d.listFiles()!!.size)
        Unit
    }

    /** 容器结构预检合法通过+头部照写入(批II,批DD 魔数前置勘误):
     *  真实 .swx 布局 [frame_len 4B BE][帧]——首 4B 是长度前缀,
     *  帧内 magic 在传输掩码区不可预检(真机 bug 根因);合法长度域
     *  66 ≤ len ≤ 8MiB+82 过预检,快照内容=前缀+帧完整 */
    @Test
    fun containerProbePassesRealLayout() = runBlocking {
        val d = dir()
        val frame = ByteArray(66) { ((it * 7 + 3) and 0xFF).toByte() }
        val prefix = byteArrayOf(
            0, 0, 0, 66,   /* len=66 BE,恰下界 */
        )
        val body = prefix + frame
        val f = ImportCoord.copyIn(
            open = { TrackedStream(body) }, tmpDir = d,
            expectSwx = true,
        )
        ImportCoord.claim(f)
        assertTrue(
            "长度前缀照写入,快照内容完整",
            f.readBytes().contentEquals(body),
        )
        f.delete()
        Unit
    }

    /** 长度域下界排斥(批II):len=65 < 66 下界即拒——wire-spec §8
     *  记录长度合法域是预检的唯一无密钥判据 */
    @Test
    fun containerProbeRejectsBelowLowerBound() = runBlocking {
        val d = dir()
        val body = byteArrayOf(0, 0, 0, 65) + ByteArray(65)
        var thrown = false
        try {
            val f = ImportCoord.copyIn(
                open = { TrackedStream(body) }, tmpDir = d,
                expectSwx = true,
            )
            ImportCoord.claim(f)
        } catch (e: IllegalStateException) {
            thrown = e.message == "SWX_E_MAGIC"
        }
        assertTrue("len=65 必须以 SWX_E_MAGIC 拒绝", thrown)
        assertEquals("坏文件零残留", 0, d.listFiles()!!.size)
        Unit
    }

    /** 临时文件创建失败零开流(批EE 二十三轮 SWX-AUDIT-03):重排后
     *  createTempFile 先于 open——缓存目录不可写时流根本未打开,
     *  结构性无泄漏(开流回调零调用);旧序 open 在前而建文件在后,
     *  建文件抛异常时已开之流无人关,反复触发积累文件描述符 */
    @Test
    fun tempFileFailureNeverOpensStream() = runBlocking {
        val bad = File(System.getProperty("java.io.tmpdir"),
            "swx-noexist-${System.nanoTime()}")
        var opened = false
        var thrown = false
        try {
            val f = ImportCoord.copyIn(
                open = { opened = true; TrackedStream("x".toByteArray()) },
                tmpDir = bad,
            )
            ImportCoord.claim(f)
        } catch (e: java.io.IOException) {
            /* createTempFile 对不存在目录抛 IOException */
            thrown = true
        }
        assertTrue("建文件失败必须响亮抛出", thrown)
        assertFalse(
            "建文件失败时开流回调零调用(先建文件后开流)",
            opened,
        )
        Unit
    }

    /** 预读的零返回防御(批EE 二十三轮 P4):契约外 provider 的
     *  read(b,off,len) 反复返 0 时退回单字节读,预读不空转;注意
     *  InputStream 默认重载会把单参 read() 的 0 当 NUL 字节照存,
     *  故契约外零返回必须由带参重载直接产生(此即被测路径);
     *  批II:数据前 4B 构造成合法长度域(len=70),批JJ:数据须为
     *  完整记录链(4+70,额外字节会被截断检查拒) */
    @Test
    fun magicPrereadZeroReturnFallback() = runBlocking {
        val d = dir()
        val data = byteArrayOf(0, 0, 0, 70) + ByteArray(70)
        var pos = 0
        var zeroOnce = false
        val naughty = object : InputStream() {
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                if (!zeroOnce) {
                    zeroOnce = true
                    return 0    /* 契约外零返回 */
                }
                return if (pos < data.size) {
                    b[off] = data[pos++]
                    1
                } else {
                    -1
                }
            }
            override fun read(): Int =
                if (pos < data.size) data[pos++].toInt() and 0xFF else -1
        }
        val f = ImportCoord.copyIn(
            open = { naughty }, tmpDir = d,
            expectSwx = true,
        )
        ImportCoord.claim(f)
        assertTrue(
            "零返回不阻断复制,内容完整",
            f.readBytes().contentEquals(data),
        )
        f.delete()
        Unit
    }

    /** 全记录链校验:合法双记录链过+快照完整(批JJ 二十八轮,
     *  审计三级验证第一级完整化——首前缀之外,后续每条记录的
     *  长度前缀都须落入合法域) */
    @Test
    fun containerChainPassesTwoRecords() = runBlocking {
        val d = dir()
        val r1 = ByteArray(66) { ((it * 3 + 1) and 0xFF).toByte() }
        val r2 = ByteArray(70) { ((it * 5 + 2) and 0xFF).toByte() }
        val body = byteArrayOf(0, 0, 0, 66) + r1 + byteArrayOf(0, 0, 0, 70) + r2
        val f = ImportCoord.copyIn(
            open = { TrackedStream(body) }, tmpDir = d,
            expectSwx = true,
        )
        ImportCoord.claim(f)
        assertTrue("双记录链完整复制", f.readBytes().contentEquals(body))
        f.delete()
        Unit
    }

    /** 第二条记录前缀非法即拒(批JJ):伪造者只骗过首前缀不够——
     *  每帧边界都须再构造合法长度域 */
    @Test
    fun containerChainRejectsSecondBadPrefix() = runBlocking {
        val d = dir()
        /* 首条合法(66)+ 第二前缀 len=0(非法域) */
        val body = byteArrayOf(0, 0, 0, 66) + ByteArray(66) + byteArrayOf(0, 0, 0, 0)
        var thrown = false
        try {
            val f = ImportCoord.copyIn(
                open = { TrackedStream(body) }, tmpDir = d,
                expectSwx = true,
            )
            ImportCoord.claim(f)
        } catch (e: IllegalStateException) {
            thrown = e.message == "SWX_E_MAGIC"
        }
        assertTrue("第二条前缀非法必须以 SWX_E_MAGIC 拒绝", thrown)
        assertEquals("坏文件零残留", 0, d.listFiles()!!.size)
        Unit
    }

    /** 帧体中途 EOF=截断容器拒(批JJ):首前缀合法(len=66)但只给
     *  30B 帧体即 EOF——EOF 必须停在记录边界 */
    @Test
    fun containerChainRejectsTruncatedFrame() = runBlocking {
        val d = dir()
        val body = byteArrayOf(0, 0, 0, 66) + ByteArray(30)
        var thrown = false
        try {
            val f = ImportCoord.copyIn(
                open = { TrackedStream(body) }, tmpDir = d,
                expectSwx = true,
            )
            ImportCoord.claim(f)
        } catch (e: IllegalStateException) {
            thrown = e.message == "SWX_E_MAGIC"
        }
        assertTrue("截断容器必须以 SWX_E_MAGIC 拒绝", thrown)
        assertEquals("坏文件零残留", 0, d.listFiles()!!.size)
        Unit
    }
}
