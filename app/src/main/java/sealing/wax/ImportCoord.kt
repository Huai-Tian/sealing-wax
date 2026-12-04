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
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/** 进程级导入状态机(批Y 十七轮:任务身份贯穿——复制锁、快照认领、
 *  输出选择器三概念曾被审计指出各自持状态而无一身份贯穿,本轮统一):
 *  **代际(gen)+任务(Job)+链(tag)三重身份**:
 *  ①锁内接管协议(SWX-18/19):copyIn 锁内登记本任务 Job;新任务拿锁
 *  后 cancel 前任+关其活动流(阻塞 read 解除)+join 等其收尾(前任
 *  取消 catch 自删快照)——claim 竞态(前任返回未及认领、新任务先拿
 *  锁删文件而前任任务还活着继续读)结构性闭合:后到=终结前任整个
 *  后续任务,而非只删登记;跨入口(SAF/ACTION_VIEW 不同作用域)的
 *  前任同样被终结——单槽语义完整落地;
 *  ②交付代际(SWX-15):DeliverSession 内置自增 gen,回调侧校验
 *  "取走的 session 与启动选择器时记录的 gen 匹配"——旧选择器回调
 *  在后到导入覆盖后返回时识别出事务已终结,防御清理不交付,输出
 *  URI 与内容错配不可能;
 *  ③链 tag(SWX-19):supersedeTag 只关自己链的活动流,页面销毁
 *  不误伤另一条链(ACTION_VIEW)的导入;
 *  ④取消清理(SWX-17):cancelDeliver 无条件删快照——事务已死文件
 *  必删,槽位清理保留身份匹配防误清新事务;此前"取走后 cancel 因
 *  槽已空不删"是确定的泄漏路径(用户取消输出选择,快照至 1GiB
 *  滞留累积)。
 *  历史语义(批V/W 保持):Mutex 单槽串行(三连发结构封死)/开流
 *  回调锁内 IO 内(等锁取消零开流)/lastSnap 交接窗口孤儿下次回收
 *  /复制上限 1GiB(超限中止即删)/IO 全链(主线程只剩可取消等待)。
 *  取消关流纪律(批X 二版教训入册):协程取消不打断同步 read,Job
 *  完成钩子默认只在最终完成时回调(卡阻塞 read 的协程永不到完成态
 *  =循环死锁)——关流必须由调用方显式发起;锁内接管的关流(新任务
 *  侧)是显式发起,前任的阻塞 read 由 close 解除后其取消检查生效。
 *  open 阶段(批Y SWX-14 部分修):锁内开流前补快速取消检查;open
 *  同步阻塞(binder)不可中断,由 Android binder 固有超时兜底,新任
 *  务的接管 join 有界等待;CancellationSignal 集成列后续项入册。
 *  极端挂账(close 无效 provider 流):单任务卡锁,接管 join 永挂,
 *  不变量"无并行复制、无文件堆积",进程重启清扫兜底。 */
object ImportCoord {

    /** 收件容器尺寸上限(三方审计三十三轮):用户主动选择的提供器
     *  文件可无限输出(本地资源消耗面,非远程触发);上限取宽松的
     *  1GiB——不限制正常 IM 文件(8MiB/片,64 片已属大文件),超限
     *  中止并删快照,防 cacheDir 无界增长耗尽存储。测试可注入小值 */
    private const val IMPORT_MAX_BYTES = 1L shl 30

    /** 导入链身份常量(批Y SWX-19):SAF 收件与 ACTION_VIEW 注入 */
    const val CHAIN_SAF = "saf"
    const val CHAIN_ACTION_VIEW = "av"

    /** 交付会话(批W SWX-13;批X 二版身份化;批Y 加代际):gen 由
     *  openDeliver 自增——回调侧校验取走的会话与启动选择器时记录
     *  的代际匹配,旧选择器回调在后到覆盖后返回=事务已终结 */
    class DeliverSession internal constructor(
        val gen: Long,
        val file: File,
        val hash: ByteArray,
        val size: Long,
        val name: String,
    )

    /** 单任务串行互斥(十四轮 SWX-08):同一时刻至多一个任务在
     *  复制段内;锁等待可取消,被取代即退出 */
    private val mutex = Mutex()

    /** 当前活动输入流+所属链(批Y SWX-19):supersedeTag 只关匹配
     *  链;清理带所有权检查(===input 比对,旧任务不误清新任务) */
    @Volatile
    private var activeStream: InputStream? = null

    @Volatile
    private var activeTag: String? = null

    /** 最近一次 copyIn 任务的 Job(批Y SWX-18):锁内登记,新任务
     *  接管时 cancel+join 终结之;完成后不清(指向已完成 Job 无害,
     *  下任接管时 cancel/join 均 no-op),claim 竞态的终结对象 */
    @Volatile
    private var activeTask: Job? = null

    /** 在途快照登记(批V SWX-09):创建瞬间登记,成功返回不清(等
     *  claim),取消/异常路径函数内删;交接窗口孤儿由下次回收 */
    @Volatile
    private var lastSnap: File? = null

    /** 交付会话槽(批W/X/Y 语义演进):原子取走消费+身份化收尾
     *  +代际绑定+取消无条件删快照 */
    @Volatile
    var deliver: DeliverSession? = null
        private set

    /** 交付事务代际(批Y SWX-15):每次开槽自增,回调侧比对 */
    private var pickGen = 0L

    /** 测试钩子(批X 二版 SWX-16):copyIn 锁请求发起处回调,JVM
     *  用例"任务到达锁等待"的确定性信号;生产恒 null 零开销 */
    @Volatile
    var onLockAttempt: (() -> Unit)? = null

    /** 全局接管关流(ACTION_VIEW 新请求/测试):close 当前活动流,
     *  令旧任务的阻塞 read 以异常解除(协程取消不打断同步 IO,close
     *  才是解除手段);锁内接管协议的关流步骤同此语义 */
    fun supersede() {
        activeStream?.let { s -> runCatching { s.close() } }
        activeStream = null
        activeTag = null
    }

    /** 链限定关流(批Y SWX-19):页面销毁只终结自己链的导入——
     *  ChatScreen onDispose 用 CHAIN_SAF,不误伤 ACTION_VIEW 正在
     *  进行的导入;链不匹配无操作 */
    fun supersedeTag(tag: String) {
        if (activeTag == tag) {
            activeStream?.let { s -> runCatching { s.close() } }
            activeStream = null
            activeTag = null
        }
    }

    /** 交付会话开槽(hash/peek 全部完成后调用):后到覆盖=前任
     *  事务终结(批X 二版,审计方案二)——删旧快照装新槽;返回带
     *  代际的 session,调用方记录 gen 供回调校验(批Y SWX-15) */
    fun openDeliver(file: File, hash: ByteArray, size: Long, name: String): DeliverSession {
        deliver?.let { it.file.delete() }
        val s = DeliverSession(++pickGen, file, hash, size, name)
        deliver = s
        return s
    }

    /** 回调侧原子取走(批X 二版 SWX-15):消费即清槽,同一事务不可
     *  能被两个回调双消费;调用方(回调/openDeliver)全在主线程,
     *  无并发交错;取走后必须校验 gen 匹配(批Y) */
    fun takePendingPick(): DeliverSession? = deliver.also { deliver = null }

    /** 交付收尾(身份化,批X 二版):槽仍属该事务才清——旧交付协程
     *  清新事务的槽被结构挡死;快照文件删除归交付协程 finally */
    fun closeDeliver(s: DeliverSession) {
        if (deliver === s) deliver = null
    }

    /** 取消交付(批Y SWX-17):事务已死快照必删——无条件删文件,
     *  不依赖槽位(取走后槽已空,身份检查必不成立的泄漏路径由此
     *  修复);槽位清理保留身份匹配,防误清新事务 */
    fun cancelDeliver(s: DeliverSession) {
        s.file.delete()
        if (deliver === s) deliver = null
    }

    /** 锁内单槽串行复制(批Y 接管协议):锁请求钩子→拿锁→终结
     *  前任(cancel+关流+join)→sweep 孤儿→开流前快速取消检查
     *  →锁内开流→登记流/tag/任务→复制(取消检查每轮 read 返回后
     *  生效)→半成品异常即删→返回后调用方完成赋值并 claim。
     *  open 回调在锁内 IO 内执行——等锁被取消时零调用,流的生命
     *  周期完全由 use 收口;maxBytes 参数供 JVM 测试注入小值 */
    suspend fun copyIn(
        open: () -> InputStream,
        tmpDir: File,
        maxBytes: Long = IMPORT_MAX_BYTES,
        tag: String? = null,
    ): File {
        /* 调用方协程 Job(必须在 withContext 外捕获):withContext 内
         *  currentCoroutineContext()[Job] 是它创建的内部 job
         *  (DispatchedCoroutine),copyIn 完成即死,cancel 传播不到
         *  调用方外层的后续任务(claim 竞态的接管对象恰是外层);
         *  外层捕获=真正可终结的调用方协程 */
        val me = currentCoroutineContext()[Job]
        return withContext(Dispatchers.IO) {
        /* 测试钩子(批X 二版 SWX-16):锁请求发起处回调 */
        onLockAttempt?.invoke()
        mutex.withLock {
            /* 锁内接管(批Y SWX-18):终结前任任务——cancel 令其续体
             *  尽快退出,关其活动流令阻塞 read 解除,join 等其收尾
             *  (前任的取消 catch 自删快照);前任退出后 sweep 清残余,
             *  新任务独占。join 挂起在本协程取消时自然抛出(锁释放)。
             *  前任=自己(同协程顺序两次导入,如测试序列与链内复用)
             *  跳过——自我 cancel+join 是结构死锁 */
            activeTask?.let { prev ->
                if (prev !== me) {
                    prev.cancel()
                    activeStream?.let { s -> runCatching { s.close() } }
                    activeStream = null
                    activeTag = null
                    prev.join()
                }
            }
            /* 上次任务的交接窗口孤儿(返回后赋值前被取消):串行
             *  保证此刻无并发持有者,直接回收 */
            lastSnap?.let { it.delete() }
            lastSnap = null
            /* 开流前快速取消检查(批Y SWX-14):等锁期间被取消的
             *  任务在拿锁后立即退出,不发起 open */
            currentCoroutineContext().ensureActive()
            open().use { i ->
                activeStream = i
                activeTag = tag
                /* 本任务登记(供下一任接管):跨 withContext 取到
                 *  调用方 Job,前任续体(claim 前的延迟)可被终结 */
                activeTask = me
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
                    if (activeStream === i) {
                        activeStream = null
                        activeTag = null
                    }
                    /* activeTask 保留:完成后指向已完成 Job(下任
                     *  cancel/join 均 no-op),claim 竞态窗口的
                     *  终结对象由此贯穿 */
                }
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
