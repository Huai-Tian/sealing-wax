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
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/** 进程级导入协调器(十四轮批V SWX-08/09/10):ACTION_VIEW 与 SAF
 *  收件共用同一把互斥锁、同一个活动流登记与同一个在途快照登记。
 *  快照本身的历史理由(五轮 SWX-AUDIT-09):provider 对同一 URI 的
 *  多次打开可能返回不同内容(云桥接/同步竞态),hash/元数据/解密
 *  三次读取必须同源——首次打开即整流复制进应用私有快照,后续
 *  inspect/peek/decrypt 全部读快照。
 *  批V 结构裁决:①审计对"join 链可被中间取消断开"(SWX-08)的
 *  批评由 Mutex 结构封死——锁等待是可取消挂起点,被取代任务立即
 *  退出不复制;持锁任务不退出,任何新任务都进不了复制段,A/B/C
 *  任意连发时"同时刻至多一个复制任务"是结构保证;②临时文件在
 *  createTempFile 瞬间登记进 inFlightSnap(SWX-09),复制成功返回
 *  时不清登记——调用方拿到返回值并完成赋值后显式 claim 移交
 *  所有权;任何挂起点被取消产生的"复制完成却无人接收"交接窗口
 *  孤儿,都留在登记表内,由下次 copyIn 锁内开头回收(串行保证
 *  回收时无并发持有者);③finally 清理带所有权检查(=== 比对),
 *  旧任务退出不误清新任务的登记(审计 SWX-08 第二点)。
 *  纯 Kotlin 不依赖 Android:A/B/C 连发、阻塞流取消、所有权误清、
 *  交接孤儿回收等场景可 JVM 确定性直测(ImportCoordTest)。
 *  极端挂账(close 无效的 provider 流):单任务卡锁,后续任务在
 *  锁上可取消退出——不变量为"无并行复制、无文件堆积",滞留半
 *  成品由进程重启清扫(clearDecryptStaging)兜底,入册台账。 */
object ImportCoord {

    /** 收件容器尺寸上限(三方审计三十三轮):用户主动选择的提供器
     *  文件可无限输出(本地资源消耗面,非远程触发);上限取宽松的
     *  1GiB——不限制正常 IM 文件(8MiB/片,64 片已属大文件),超限
     *  中止并删快照,防 cacheDir 无界增长耗尽存储。测试可注入小值 */
    private const val IMPORT_MAX_BYTES = 1L shl 30

    /** 单任务串行互斥(十四轮 SWX-08):同一时刻至多一个任务在
     *  复制段内;锁等待可取消,被取代即退出 */
    private val mutex = Mutex()

    /** 当前活动输入流:新请求 supersede 主动 close,令阻塞 read
     *  以异常解除(协程取消不打断阻塞 IO,close 才是解除手段,
     *  十三轮批U SWX-01 语义迁入);清理带所有权检查 */
    @Volatile
    private var activeStream: InputStream? = null

    /** 在途快照登记(十四轮 SWX-09):创建瞬间登记,成功返回不清
     *  (等 claim),取消/异常路径函数内删;交接窗口孤儿由下次
     *  copyIn 开头回收 */
    @Volatile
    private var inFlightSnap: File? = null

    /** 新请求接管(调用方在取消旧任务后调用):close 当前活动流,
     *  令旧任务的阻塞 read 立即解除,随后旧任务走异常清理退出。
     *  无论流属于哪个任务,语义都是"关掉现在正活跃的导入" */
    fun supersede() {
        activeStream?.let { s -> runCatching { s.close() } }
        activeStream = null
    }

    /** 锁内单槽串行复制:交接孤儿回收→登记流→复制(取消检查在
     *  每轮 read 返回后生效)→半成品异常即删。返回后调用方必须
     *  完成赋值并 claim;成功移交前文件始终在登记表内。
     *  maxBytes 参数供 JVM 测试注入小值触发超限路径 */
    suspend fun copyIn(
        input: InputStream,
        tmpDir: File,
        maxBytes: Long = IMPORT_MAX_BYTES,
    ): File = mutex.withLock {
        /* 上次任务的交接窗口孤儿(返回后赋值前被取消):串行保证
         *  此刻无并发持有者,直接回收 */
        inFlightSnap?.let { it.delete() }
        inFlightSnap = null
        activeStream = input
        try {
            val f = File.createTempFile("swxin", ".tmp", tmpDir)
            inFlightSnap = f
            try {
                f.outputStream().use { o ->
                    input.use { i ->
                        var total = 0L
                        val buf = ByteArray(1 shl 16)
                        while (true) {
                            currentCoroutineContext().ensureActive()
                            val n = i.read(buf)
                            if (n < 0) break
                            /* 零返回防御(三方审计四十二轮):契约外
                             *  provider 反复返 0 令循环空转;退回单
                             *  字节读取消歧义 */
                            if (n == 0) {
                                val one = i.read()
                                if (one < 0) break
                                o.write(one)
                                if (++total > maxBytes) {
                                    error("SWX_E_LEN")    /* 超限中止(三十三轮) */
                                }
                                continue
                            }
                            total += n
                            if (total > maxBytes) {
                                error("SWX_E_LEN")    /* 超限中止(三十三轮) */
                            }
                            o.write(buf, 0, n)
                        }
                    }
                }
            } catch (e: Exception) {
                f.delete()
                if (inFlightSnap === f) inFlightSnap = null
                throw e
            }
            f
        } finally {
            if (activeStream === input) activeStream = null
        }
    }

    /** 调用方成功接收(返回值已赋给局部)后移交所有权:清在途登记;
     *  claim 前在挂起点被取消的文件由下次 copyIn 回收 */
    fun claim(f: File) {
        if (inFlightSnap === f) inFlightSnap = null
    }
}
