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
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout

/** 进程级导入状态机(批Z 十八轮:身份原子化+单请求纪律+有界接管)。
 *  **Active 原子封装(十八轮 SWX-22)**:流/链/任务三元合并为不可
 *  分割的 Active,AtomicReference 整体替换——查 tag 与关流之间
 *  "读到 stale tag、前任已清、新任已登记"的交错由 CAS 封死,只有
 *  仍持有旧状态引用的赢家才执行关流+取消;三独立 @Volatile 变量
 *  的跨链误关窗口结构性消除。
 *  **锁前身份+有界接管(十八轮 SWX-21)**:拿锁后 open 之前即登记
 *  Active(流未开)——A 卡 provider open 阶段(无流可关)时,
 *  supersede/supersedeTag 不等锁即可 cancel 其任务,open 返回后
 *  第一轮取消检查即退出锁释放;锁等待与前任 join 均有界(默认
 *  30s,可注入)——顽固持锁/顽固前任下新导入响亮失败(SWX_E_
 *  TAKEOVER,普通异常不被取消 catch 吞)可重试,不再永挂;open
 *  同步 binder 调用本身不可中断(由 binder 固有超时兜底),
 *  CancellationSignal 集成列后续项入册。
 *  **交付单请求纪律(十八轮 SWX-20)**:awaitDeliverFree——上一事
 *  务的选择器未返回(槽占用)时新导入挂起排队而非覆盖接管;回调
 *  只对应唯一 pending 事务,可变共享代际(myPickGen 被 B 更新后
 *  旧回调读到新值=校验形同虚设的失效链)由排队时序封死。
 *  历史语义(批V/W/X/Y 保持):Mutex 单槽串行/开流回调锁内 IO 内/
 *  lastSnap 交接孤儿下次回收/复制上限 1GiB/IO 全链/锁内接管终结
 *  前任(claim 竞态闭合)/交付代际+身份化收尾+取消无条件删快照。
 *  取消关流纪律(批X 二版教训):协程取消不打断同步 read,关流由
 *  调用方显式发起(supersede 系 CAS 关流+取消任务)。
 *  极端挂账:顽固 provider(close 无效)持锁时,后续导入在超时
 *  上限内响亮失败,不变量"无并行复制、无文件堆积",滞留半成品
 *  由进程重启清扫兜底。 */
object ImportCoord {

    /** 收件容器尺寸上限(三方审计三十三轮):用户主动选择的提供器
     *  文件可无限输出(本地资源消耗面,非远程触发);上限取宽松的
     *  1GiB,超限中止并删快照,防 cacheDir 无界增长耗尽存储 */
    private const val IMPORT_MAX_BYTES = 1L shl 30

    /** 接管时限(批Z 十八轮):锁等待与前任 join 的上界——宽于
     *  Android binder 前台超时的量级;顽固持锁者/顽固前任下新
     *  导入在此上限响亮失败可重试 */
    private const val TAKEOVER_TIMEOUT_MS = 30_000L

    /** 导入链身份常量(批Y SWX-19):SAF 收件与 ACTION_VIEW 注入 */
    const val CHAIN_SAF = "saf"
    const val CHAIN_ACTION_VIEW = "av"

    /** 交付会话(批W 起;批Y 加代际):gen 由 openDeliver 自增,
     *  回调侧校验取走的会话与启动选择器时记录的代际匹配 */
    class DeliverSession internal constructor(
        val gen: Long,
        val file: File,
        val hash: ByteArray,
        val size: Long,
        val name: String,
    )

    /** Provider 打开的取消句柄(批AA 十九轮 SWX-21):open 回调内
     *  创建并经 register 注册——接管/销毁路径取消任务时同步调用,
     *  Android 侧由调用方桥接 android.os.CancellationSignal,令
     *  openAssetFileDescriptor 抛 OperationCanceledException 解除
     *  持锁阻塞(真取消,不只让等待者超时);纯 Kotlin 接口可测 */
    fun interface CancelHandle {
        fun cancel()
    }

    /** 取消句柄注册器(批BB 二十轮 SWX-25):取消状态在注册器内部
     *  记忆——cancelAll 先置 cancelled 再取消全部;此后任何 register
     *  立即调用新句柄。消除"A 发布 Active 后、register 前被
     *  supersede 摘除"的竞态窗口(修复前句柄注册进已死列表无人
     *  调用,Provider 拿未取消 signal 的 open 阻塞不可解除,取消链
     *  断裂);不变量:已取消的任务永远不能再注册一个没有被取消
     *  的句柄;持锁仅做状态判断,句柄调用在锁外(外部代码不持锁) */
    private class CancelRegistry {
        private val lock = Any()
        private var cancelled = false
        private val handles = mutableListOf<CancelHandle>()

        fun register(h: CancelHandle) {
            val cancelNow = synchronized(lock) {
                if (cancelled) true else {
                    handles.add(h)
                    false
                }
            }
            if (cancelNow) h.cancel()
        }

        fun cancelAll() {
            val pending = synchronized(lock) {
                cancelled = true
                handles.toList()
            }
            pending.forEach { h -> runCatching { h.cancel() } }
        }
    }

    /** 活动导入的不可分割状态(批Z SWX-22;批AA 加取消句柄;批BB
     *  registry 换 List):流+链+任务+注册器四元一体;stream 为
     *  null=open 阶段未返(任务已登记,注册器可真取消 open 阻塞);
     *  完成后整体保留(含 job)供下一任接管——claim 竞态的终结
     *  对象由此贯穿,清理仅三个写者:supersede 系 CAS/接管段/
     *  下任登记覆盖 */
    private class Active(
        val stream: InputStream?,
        val tag: String?,
        val job: Job?,
        val registry: CancelRegistry,
    )

    /** 单任务串行互斥(十四轮 SWX-08):同一时刻至多一个任务在
     *  复制段内;锁等待有界(批Z,超时=响亮失败) */
    private val mutex = Mutex()

    /** 活动导入原子引用(批Z SWX-22):CAS 封死跨链交错 */
    private val active = AtomicReference<Active?>(null)

    /** 在途快照登记(批V SWX-09):创建瞬间登记,成功返回不清(等
     *  claim),取消/异常路径函数内删;交接窗口孤儿由下次回收 */
    @Volatile
    private var lastSnap: File? = null

    /** 交付会话槽(批W/X/Y 语义演进):原子取走消费+身份化收尾
     *  +代际绑定+取消无条件删快照+单请求纪律(批Z awaitDeliverFree) */
    @Volatile
    var deliver: DeliverSession? = null
        private set

    /** 交付事务代际(批Y SWX-15):每次开槽自增,回调侧比对 */
    private var pickGen = 0L

    /** 测试钩子(批X 二版 SWX-16):copyIn 锁请求发起处回调,JVM
     *  用例"任务到达锁等待"的确定性信号;生产恒 null 零开销 */
    @Volatile
    var onLockAttempt: (() -> Unit)? = null

    /** 测试钩子(批BB SWX-25):copyIn 的 ensureActive 之后、open
     *  之前回调——制造"A 发布 Active 后、register 前被 supersede"
     *  的精确交错;生产恒 null 零开销 */
    @Volatile
    var onBeforeOpen: (() -> Unit)? = null

    /** 全局接管(ACTION_VIEW 新请求/测试):CAS 摘下当前活动导入,
     *  关其流(阻塞 read 以异常解除)+取消其任务(卡 open 阶段者
     *  由 open 返回后的取消检查退出);协程取消不打断同步 IO,
     *  close+cancel 才是接管手段(批X 二版纪律) */
    fun supersede() {
        while (true) {
            val cur = active.get() ?: return
            if (active.compareAndSet(cur, null)) {
                /* signal 先于关流:open 阻塞由取消信号解除(真取消,
                 *  批AA SWX-21;批BB registry 记忆取消状态,此后
                 *  register 的句柄立即被调),流阻塞由 close 解除 */
                cur.registry.cancelAll()
                cur.stream?.let { s -> runCatching { s.close() } }
                cur.job?.cancel()
                return
            }
        }
    }

    /** 链限定接管(SAF 页面销毁,批Y SWX-19;批Z 原子化):CAS 摘下
     *  匹配链的活动导入——stale tag 交错下 CAS 必败不误关新任 */
    fun supersedeTag(tag: String) {
        while (true) {
            val cur = active.get() ?: return
            if (cur.tag != tag) return
            if (active.compareAndSet(cur, null)) {
                cur.registry.cancelAll()
                cur.stream?.let { s -> runCatching { s.close() } }
                cur.job?.cancel()
                return
            }
        }
    }

    /** 交付槽空闲等待(批Z SWX-20 单请求纪律;批AA 失效自愈):
     *  上一事务的选择器未返回(槽占用)时新导入挂起排队而非覆盖
     *  接管——回调只对应唯一 pending 事务,可变共享代际的失效链
     *  (B 更新 myPickGen 后旧回调读到新值校验必过)由排队时序封
     *  死;**失效事务自愈(批AA SWX-23)**:槽内会话的快照已亡
     *  (launch 失败漏清等任何路径)时主动清槽放行——导入功能不被
     *  失败事务永久锁死;不引入超时(超时误伤慢慢选文件的正常
     *  用户);轮询间隙粗粒度(选择器交互以秒计),挂起可取消 */
    suspend fun awaitDeliverFree() {
        while (deliver != null) {
            val s = deliver
            if (s != null && !s.file.exists()) {
                cancelDeliver(s)
            } else {
                delay(100L)
            }
        }
    }

    /** 交付会话开槽(hash/peek 全部完成后、选择器已空闲后调用):
     *  后到覆盖=前任事务终结(删旧快照装新槽);返回带代际的
     *  session,调用方记录 gen 供回调校验(批Y SWX-15) */
    fun openDeliver(file: File, hash: ByteArray, size: Long, name: String): DeliverSession {
        deliver?.let { it.file.delete() }
        val s = DeliverSession(++pickGen, file, hash, size, name)
        deliver = s
        return s
    }

    /** 回调侧原子取走(批X 二版):消费即清槽,同一事务不可能被
     *  两个回调双消费;调用方全在主线程,无并发交错 */
    fun takePendingPick(): DeliverSession? = deliver.also { deliver = null }

    /** 交付收尾(身份化,批X 二版):槽仍属该事务才清——旧交付协程
     *  清新事务的槽被结构挡死;快照文件删除归交付协程 finally */
    fun closeDeliver(s: DeliverSession) {
        if (deliver === s) deliver = null
    }

    /** 取消交付(批Y SWX-17):事务已死快照必删——无条件删文件,
     *  不依赖槽位;槽位清理保留身份匹配,防误清新事务 */
    fun cancelDeliver(s: DeliverSession) {
        s.file.delete()
        if (deliver === s) deliver = null
    }

    /** 放回取错的会话(批AA SWX-24):gen 不匹配的回调取到的是新
     *  事务的会话(旧会话已被覆盖终结)——放回槽令新事务的回调
     *  照常消费交付,取错方只防御清理自己的输出目标 */
    fun restorePick(s: DeliverSession) {
        if (deliver == null) deliver = s
    }

    /** 锁内单槽串行复制(批Z:锁等待+join 双超时,Active 原子化):
     *  锁请求钩子→有界锁等待→锁内接管前任(cancel+关流+有界
     *  join)→登记本任务身份(open 前,卡 open 者可被锁外取消)
     *  →sweep 孤儿→开流前快速取消检查→锁内开流→补全 Active
     *  流引用→复制→半成品异常即删→返回后调用方赋值+claim。
     *  顽固持锁/顽固前任下本函数超时响亮失败(SWX_E_TAKEOVER,
     *  普通异常,不被调用方的取消 catch 吞),可重试 */
    suspend fun copyIn(
        /* open 回调批AA 扩展:register 注册 provider 打开的取消句柄
         *  (Android 侧桥接 CancellationSignal),接管/销毁路径真
         *  取消持锁阻塞的 open;不注册=无信号可用,退回超时保护 */
        open: (register: (CancelHandle) -> Unit) -> InputStream,
        tmpDir: File,
        maxBytes: Long = IMPORT_MAX_BYTES,
        tag: String? = null,
        takeoverTimeoutMs: Long = TAKEOVER_TIMEOUT_MS,
        /* .swx 容器结构预检(批II 真机回归修复,批DD 魔数前置勘误):
         * .swx = [frame_len 4B BE][帧] 记录序列(wire-spec §8)——文件
         * 头 4 字节是长度前缀;帧内 magic "SWX1" 在传输掩码区(HKDF
         * (session_key,"mask"||nonce) XOR,识别端无会话密钥不可解)。
         * 旧 expectMagic="SWX1" 比对磁盘头 4 字节自引入即必然失败
         * (批DD 引入起无真机回归覆盖,真机"手动解密/其他应用打开"
         * 全链 SWX_E_MAGIC)。无密钥可验的结构特征=首记录长度合法
         * 域 66 ≤ len ≤ 8MiB+82(§8 记录长度合法域):真容器恒过;
         * 随机文件 ~0.2% 穿透,穿透者由后续 hash/容器合约照常拒;
         * 批DD 资源面语义保留(须构造合法长度域才骗得过预检) */
        expectSwx: Boolean = false,
    ): File {
        /* 调用方协程 Job(必须在 withContext 外捕获,批Y 深坑:
         *  withContext 内 currentCoroutineContext()[Job] 是它创建
         *  的内部 DispatchedCoroutine,完成即死,cancel 传播不
         *  到调用方外层续体) */
        val me = currentCoroutineContext()[Job]
        return withContext(Dispatchers.IO) {
            /* 测试钩子(批X 二版 SWX-16):锁请求发起处回调 */
            onLockAttempt?.invoke()
            /* 有界锁等待(批Z SWX-21 情况 B):顽固持锁者下不永挂,
             *  超时响亮失败可重试;轮询式(本版 kotlinx 的 tryLock
             *  无超时重载,withTimeout+lock 有已获锁仍抛超时的竞
             *  泄漏窗口),tryLock 即时返回+可取消 delay,获锁成功
             *  即出循环无边界竞态;正常路径首次尝试即成功零开销 */
            val deadline = System.nanoTime() +
                TimeUnit.MILLISECONDS.toNanos(takeoverTimeoutMs)
            while (!mutex.tryLock()) {
                currentCoroutineContext().ensureActive()
                if (System.nanoTime() >= deadline) {
                    error("SWX_E_TAKEOVER")
                }
                delay(5L)
            }
            try {
                /* 锁内接管(批Y SWX-18;批Z 有界 join):终结前任
                 *  调用 Job——claim 竞态(前任返回未及认领而续体
                 *  延迟)结构性闭合;join 超时转普通异常(调用方
                 *  响亮失败,不被取消 catch 吞);前任=自己(同协程
                 *  顺序两次导入)跳过——自我 cancel+join 是死锁 */
                active.get()?.let { prev ->
                    if (prev.job !== me) {
                        /* signal 先于关流(批AA SWX-21):持锁阻塞的
                         *  open 由取消信号真解除(批BB registry) */
                        prev.registry.cancelAll()
                        prev.job?.cancel()
                        prev.stream?.let { s -> runCatching { s.close() } }
                        active.set(null)
                        try {
                            withTimeout(takeoverTimeoutMs) { prev.job?.join() }
                        } catch (e: TimeoutCancellationException) {
                            error("SWX_E_TAKEOVER")
                        }
                    }
                }
                /* 锁前身份(批Z SWX-21 情况 A;批AA registry;批BB
                 *  preActive 引用):拿锁后立即登记任务身份(open
                 *  之前,流未开)——A 卡 provider open 阶段时 supersede
                 *  系不等锁即可 cancel;preActive 供 open 返回后的
                 *  CAS 发布检查(已被摘除的旧任务不得重新发布) */
                val registry = CancelRegistry()
                val preActive = Active(null, tag, me, registry)
                active.set(preActive)
                /* 失败任务不留接管登记(批CC SWX-26 附带,close 失败
                 *  用例实测发现):异常/取消退出的调用方立即走自身
                 *  catch 清理,无延迟 claim 场景——残留 Active(job=
                 *  可能仍活着的调用者协程)会令同链后续导入的接管
                 *  段误杀上游调用者(实测:同 runBlocking 内第二次
                 *  copyIn 的接管 cancel 了活着的主协程);正常完成
                 *  不清(延迟 claim 竞态的接管对象由此保留,批Y) */
                var f: File? = null
                try {
                /* 上次任务的交接窗口孤儿(返回后赋值前被取消):
                 *  串行保证此刻无并发持有者,直接回收 */
                lastSnap?.let { it.delete() }
                lastSnap = null
                /* 开流前快速取消检查(批Y):等锁期间被取消的任务
                 *  拿锁后立即退出,不发起 open */
                currentCoroutineContext().ensureActive()
                /* 测试钩子(批BB SWX-25):制造"发布后、register 前
                 *  被 supersede"的精确交错 */
                onBeforeOpen?.invoke()
                /* 临时文件先于开流(批EE 二十三轮 SWX-AUDIT-03):
                 *  createTempFile 失败(cacheDir 不可写/磁盘满)
                 *  时流尚未打开——结构性无泄漏(审计:旧序 open 在
                 *  前而复制 try 在后,建文件抛异常时已开之流无人
                 *  关,反复触发积累文件描述符);f 声明于外层 try
                 *  外,前段失败由外层 catch 兜底删除 */
                f = File.createTempFile("swxin", ".tmp", tmpDir)
                lastSnap = f
                val i = open { h -> registry.register(h) }
                /* CAS 发布检查(批BB SWX-25):open 返回后仅当
                 *  Active 仍指向本任务的 preActive 才补流引用
                 *  ——已被 supersede/接管摘除的旧任务不得重新
                 *  发布(违反状态所有权);CAS 失败=已取消任务,
                 *  立即关闭刚返回的流+响亮退出(普通异常,调用方
                 *  既有 gen 门/scope.isActive 检查静默) */
                if (!active.compareAndSet(
                        preActive, Active(i, tag, me, registry),
                    )
                ) {
                    runCatching { i.close() }
                    error("SWX_E_TAKEOVER")
                }
                /* 清理责任六路全覆盖(批CC SWX-26):单层 try/catch
                 *  覆盖输出写入/输出流关闭/输入流主关闭——此前
                 *  open().use 的输入流 close 在内层清理之后、返回
                 *  之前抛异常,调用方拿不到 File,lastSnap 残留至
                 *  下次导入(近 1GiB 快照滞留缓存);finally 兜底关
                 *  流(正常路径已关,幂等) */
                try {
                    f!!.outputStream().use { o ->
                        var total = 0L
                        /* 记录链帧体剩余计数(批JJ 全记录链状态机,预读段
                         * 验证首条后赋值;零=前缀收集态) */
                        var frameRemain = 0L
                        val buf = ByteArray(1 shl 16)
                        /* 魔数前置(批DD SWX-AUDIT-01):先读满并验证
                         *  头部(短于头部=容器缺失,普通异常)——已读
                         *  字节照常写入暂存,后续数据同循环复制;
                         *  零返回防御同复制循环(批EE 二十三轮 P4:
                         *  契约外 provider 反复返 0 令预读空转) */
                        if (expectSwx) {
                            /* 容器结构预检(批II):读满 4B 长度前缀验合法域
                             * (66 ≤ len ≤ 8MiB+82,wire-spec §8)——短于
                             * 4B=容器缺失,普通异常;已读字节照常写入暂存,
                             * 后续数据同循环复制;零返回防御同复制循环
                             * (批EE 二十三轮 P4:契约外 provider 反复返 0
                             * 令预读空转) */
                            val head = ByteArray(4)
                            var got = 0
                            while (got < head.size) {
                                currentCoroutineContext().ensureActive()
                                var n = i.read(head, got, head.size - got)
                                if (n < 0) break
                                if (n == 0) {
                                    /* 零长度返回:退回单字节读取消歧义 */
                                    val one = i.read()
                                    if (one < 0) break
                                    head[got] = one.toByte()
                                    n = 1
                                }
                                got += n
                            }
                            val lenBE = ((head[0].toInt() and 0xFF) shl 24) or
                                ((head[1].toInt() and 0xFF) shl 16) or
                                ((head[2].toInt() and 0xFF) shl 8) or
                                (head[3].toInt() and 0xFF)
                            if (got != head.size ||
                                lenBE !in 66..((8L shl 20) + 82)
                            ) {
                                error("SWX_E_MAGIC")
                            }
                            o.write(head)
                            total += head.size
                            /* 首条记录已验证:链状态机从首帧体起步 */
                            frameRemain = lenBE.toLong()
                        }
                        /* 全记录链状态机(批JJ 二十八轮,审计三级验证的
                         * 第一级完整化):复制循环内嵌两态推进——"帧体
                         * 剩余计数"态整块消费,"长度前缀收集"态逐字节收
                         * 集 4B;每条记录前缀落入 wire-spec §8 合法域
                         * 66 ≤ len ≤ 8MiB+82,非法即拒;EOF 停在帧体/
                         * 前缀中途=截断容器,循环外验。伪造文件须构造
                         * 整条合法长度链(每帧边界再伪造一次前缀)才能
                         * 骗过复制阶段,批II 首前缀预检的"只查第一条"
                         * 缺口闭合;真实性责任仍在后两级(BLAKE2 摘要+
                         * 解掩 AEAD 认证),预检不承担真实性(审计原话) */
                        val chainPrefix = ByteArray(4)
                        var chainPos = 0
                        fun feedChain(chunk: ByteArray, off: Int, len: Int) {
                            var p = off
                            var r = len
                            while (r > 0) {
                                if (frameRemain > 0) {
                                    /* 快路径:整块消费帧体计数 */
                                    val take = minOf(frameRemain, r.toLong()).toInt()
                                    frameRemain -= take
                                    p += take
                                    r -= take
                                } else {
                                    chainPrefix[chainPos] = chunk[p]
                                    chainPos++
                                    p++
                                    r--
                                    if (chainPos == 4) {
                                        val l = ((chainPrefix[0].toInt() and 0xFF) shl 24) or
                                            ((chainPrefix[1].toInt() and 0xFF) shl 16) or
                                            ((chainPrefix[2].toInt() and 0xFF) shl 8) or
                                            (chainPrefix[3].toInt() and 0xFF)
                                        if (l !in 66..((8L shl 20) + 82)) {
                                            error("SWX_E_MAGIC")
                                        }
                                        chainPos = 0
                                        frameRemain = l.toLong()
                                    }
                                }
                            }
                        }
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
                                if (expectSwx) {
                                    feedChain(byteArrayOf(one.toByte()), 0, 1)
                                }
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
                            if (expectSwx) {
                                feedChain(buf, 0, n)
                            }
                        }
                        /* 截断容器检查(批JJ):EOF 必须停在记录边界
                         * (帧体计数清零+前缀无半收)——帧体中途/前缀
                         * 半途 EOF=截断,SWX_E_MAGIC 拒 */
                        if (expectSwx && (frameRemain > 0 || chainPos > 0)) {
                            error("SWX_E_MAGIC")
                        }
                    }
                    /* 输入流主关闭在 try 内(批CC SWX-26):close
                     *  抛出的异常落入同一 catch=文件清理责任
                     *  覆盖"输入流关闭失败" */
                    i.close()
                    f!!
                } catch (e: Exception) {
                    f?.delete()
                    if (f != null && lastSnap === f) lastSnap = null
                    /* 失败任务清自己的接管登记:仅当 active 仍属
                     *  本任务(job===me)才 CAS 清——已被 supersede
                     *  摘除或新任务已发布时不误清;取消同样是
                     *  失败路径,一并清 */
                    while (true) {
                        val cur = active.get() ?: break
                        if (cur.job !== me) break
                        if (active.compareAndSet(cur, null)) break
                    }
                    throw e
                } finally {
                    runCatching { i.close() }
                    /* 已关流的 stale 引用重复关幂等无害 */
                }
                } catch (e: Exception) {
                    /* 前段失败(取消检查/建文件/open/CAS 非法态):f
                     *  兜底删除(批EE SWX-AUDIT-03 重排后 open 失败
                     *  时 f 已建)+清接管登记 */
                    f?.delete()
                    if (f != null && lastSnap === f) lastSnap = null
                    while (true) {
                        val cur = active.get() ?: break
                        if (cur.job !== me) break
                        if (active.compareAndSet(cur, null)) break
                    }
                    throw e
                }
            } finally {
                mutex.unlock()
            }
        }
    }

    /** 调用方成功接收(返回值已赋给局部)后移交所有权:清在途登记;
     *  claim 前在挂起点被取消的文件由下次 copyIn 回收 */
    fun claim(f: File) {
        if (lastSnap === f) lastSnap = null
    }
}
