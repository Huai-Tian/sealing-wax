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
import java.io.InputStream
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/** 进程级导入状态机(十五轮批W 结构性收敛,所有者裁决"不头痛医头"):
 *  输入流、快照、交付会话在每一阶段的唯一且可验证所有者都在这里。
 *  **IO 纪律(十五轮 SWX-11,P1)**:copyIn 整体 withContext(Dispatchers.
 *  IO)——锁等待、开流、复制、写盘全部离开主线程;两个调用入口
 *  (ACTION_VIEW 的 importScope=Main / SAF 的 rememberCoroutineScope)
 *  在主线程只会挂起等待(可取消),onNewIntent 与 supersede 随时可
 *  执行,取消接管在慢速 provider 下依然即时。此前复制跑主线程,
 *  主线程卡在 read() 时取消机制根本没机会执行,协调器全部设计在
 *  最需要它的时刻失效。
 *  快照本身的历史理由(五轮 SWX-AUDIT-09):provider 对同一 URI 的
 *  多次打开可能返回不同内容(云桥接/同步竞态),hash/元数据/解密
 *  三次读取必须同源——首次打开即整流复制进应用私有快照。
 *  **流所有权(十五轮 SWX-12)**:调用方不再传裸流——copyIn 收
 *  "开流回调",流在锁内 IO 内才打开,use 覆盖从此到复制完成的
 *  全部路径;等锁被取消时开流回调零执行(无物可泄),创建临时
 *  文件失败/输出流打开失败/复制异常/正常返回四路流必关(批V 的
 *  四个缺口结构消除)。
 *  **快照交接协议(批V 语义保留)**:createTempFile 瞬间登记进
 *  lastSnap,成功返回不清(等调用方 claim 移交),挂起点被取消的
 *  "复制完成却无人接收"交接窗口孤儿由下次 copyIn 锁内开头回收
 *  (串行保证回收时无并发持有者);claim 与下次回收的竞争裁决为
 *  单槽后到覆盖语义——与 ACTION_VIEW 既有语义对齐,被覆盖链
 *  exists 检查响亮失败,入册。
 *  **交付会话槽(十五轮 SWX-13)**:SAF 收件与 ACTION_VIEW 注入
 *  两链共用的交付状态(快照/hash/尺寸/元数据名)由协调器单槽
 *  持有,hash/peek 全部完成后原子开槽——系统文件选择器
 *  (CreateDocument)打开期间旋转设备不再丢状态,回调跨重建读取;
 *  ChatScreen 不再用 remember 持有交付状态。
 *  纯 Kotlin 不依赖 Android:并发、取消、所有权、交接、交付槽
 *  全场景 JVM 确定性直测(ImportCoordTest)。
 *  极端挂账(close 无效的 provider 流):单任务卡锁,不变量为
 *  "无并行复制、无文件堆积",滞留半成品由进程重启清扫兜底。 */
object ImportCoord {

    /** 收件容器尺寸上限(三方审计三十三轮):用户主动选择的提供器
     *  文件可无限输出(本地资源消耗面,非远程触发);上限取宽松的
     *  1GiB——不限制正常 IM 文件(8MiB/片,64 片已属大文件),超限
     *  中止并删快照,防 cacheDir 无界增长耗尽存储。测试可注入小值 */
    private const val IMPORT_MAX_BYTES = 1L shl 30

    /** 交付会话(十五轮批W SWX-13):pickTarget 回调跨 Activity
     *  重建读取的全部状态;构造收敛到 openDeliver,外部只读 */
    class DeliverSession internal constructor(
        val file: File,
        val hash: ByteArray,
        val size: Long,
        val name: String,
    )

    /** 单任务串行互斥(十四轮 SWX-08):同一时刻至多一个任务在
     *  复制段内;锁等待可取消,被取代即退出 */
    private val mutex = Mutex()

    /** 当前活动输入流:新请求 supersede 主动 close,令阻塞 read
     *  以异常解除(协程取消不打断阻塞 IO,close 才是解除手段);
     *  清理带所有权检查(===input 比对,旧任务不误清新任务) */
    @Volatile
    private var activeStream: InputStream? = null

    /** 在途快照登记(批V SWX-09):创建瞬间登记,成功返回不清(等
     *  claim),取消/异常路径函数内删;交接窗口孤儿由下次回收 */
    @Volatile
    private var lastSnap: File? = null

    /** 交付会话槽(批W SWX-13;批X 二版 SWX-15 身份化):唯一所有者
     *  =协调器,跨重建存续;回调侧原子取走消费(takePendingPick,
     *  双回调双消费不可能),收尾身份化(closeDeliver/cancelDeliver
     *  带 session,槽仍属该事务才动作,旧协程清新事务槽被结构
     *  挡死);后到导入 openDeliver 覆盖即终结前任事务 */
    @Volatile
    var deliver: DeliverSession? = null
        private set

    /** 测试钩子(批X 二版 SWX-16):copyIn 锁请求发起处回调,JVM
     *  用例"任务到达锁等待"的确定性信号;生产恒 null 零开销 */
    @Volatile
    var onLockAttempt: (() -> Unit)? = null

    /** 新请求接管(调用方在取消旧任务后调用):close 当前活动流,
     *  令旧任务的阻塞 read 立即解除,随后旧任务走异常清理退出。
     *  无论流属于哪个任务,语义都是"关掉现在正活跃的导入" */
    fun supersede() {
        activeStream?.let { s -> runCatching { s.close() } }
        activeStream = null
    }

    /** 交付会话开槽(hash/peek 全部完成后调用):后到覆盖=前任
     *  事务终结(批X 二版 SWX-15,审计方案二"前一请求尚未返回时
     *  终结它,再允许新请求接管")——删旧快照装新槽;前任的 pending
     *  回调返回时槽属新事务,其防御分支只清理自己的用户目标 */
    fun openDeliver(file: File, hash: ByteArray, size: Long, name: String) {
        deliver?.let { it.file.delete() }
        deliver = DeliverSession(file, hash, size, name)
    }

    /** 回调侧原子取走(批X 二版 SWX-15):消费即清槽,同一事务不可
     *  能被两个回调双消费;回调与 openDeliver 同在主线程,无并发交错 */
    fun takePendingPick(): DeliverSession? = deliver.also { deliver = null }

    /** 交付收尾(身份化,批X 二版):槽仍属该事务才清——旧交付协程
     *  清新事务的槽被结构挡死;快照文件删除归交付协程 finally */
    fun closeDeliver(s: DeliverSession) {
        if (deliver === s) deliver = null
    }

    /** 取消交付(身份化,批X 二版):槽属该事务才删快照清槽;槽已被
     *  覆盖时前任快照已由 openDeliver 删除,无操作 */
    fun cancelDeliver(s: DeliverSession) {
        if (deliver === s) {
            s.file.delete()
            deliver = null
        }
    }

    /** 锁内单槽串行复制(十五轮批W:全链 IO+开流回调化):交接孤儿
     *  回收→锁内开流→登记流→复制(取消检查每轮 read 返回后生效)
     *  →半成品异常即删→返回后调用方完成赋值并 claim。
     *  open 回调在锁内 IO 内执行——等锁被取消时零调用,流的生命
     *  周期完全由 use 收口;maxBytes 参数供 JVM 测试注入小值 */
    suspend fun copyIn(
        open: () -> InputStream,
        tmpDir: File,
        maxBytes: Long = IMPORT_MAX_BYTES,
    ): File = withContext(Dispatchers.IO) {
        /* 测试钩子(批X 二版 SWX-16):锁请求发起处回调,任务到达
         *  锁等待的确定性信号 */
        onLockAttempt?.invoke()
        mutex.withLock {
            /* 上次任务的交接窗口孤儿(返回后赋值前被取消):串行
             *  保证此刻无并发持有者,直接回收 */
            lastSnap?.let { it.delete() }
            lastSnap = null
            open().use { i ->
                activeStream = i
                try {
                    val f = File.createTempFile("swxin", ".tmp", tmpDir)
                    lastSnap = f
                    try {
                        f.outputStream().use { o ->
                            var total = 0L
                            val buf = ByteArray(1 shl 16)
                            while (true) {
                                currentCoroutineContext().ensureActive()
                                val n = i.read(buf)
                                if (n < 0) break
                                /* 零返回防御(三方审计四十二轮):契约外
                                 *  provider 反复返 0 令循环空转;退回
                                 *  单字节读取消歧义 */
                                if (n == 0) {
                                    val one = i.read()
                                    if (one < 0) break
                                    o.write(one)
                                    if (++total > maxBytes) {
                                        error("SWX_E_LEN")    /* 超限(三十三轮) */
                                    }
                                    continue
                                }
                                total += n
                                if (total > maxBytes) {
                                    error("SWX_E_LEN")    /* 超限(三十三轮) */
                                }
                                o.write(buf, 0, n)
                            }
                        }
                    } catch (e: Exception) {
                        f.delete()
                        if (lastSnap === f) lastSnap = null
                        throw e
                    }
                    f
                } finally {
                    if (activeStream === i) activeStream = null
                }
            }
        }
    }

    /** 调用方成功接收(返回值已赋给局部)后移交所有权:清在途登记;
     *  claim 前在挂起点被取消的文件由下次 copyIn 回收 */
    fun claim(f: File) {
        if (lastSnap === f) lastSnap = null
    }
}
