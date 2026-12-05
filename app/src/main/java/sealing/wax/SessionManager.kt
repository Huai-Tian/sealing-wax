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
package sealing.wax

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import sealing.wax.bridge.WaxNative
import sealing.wax.store.DIR_RECEIVED
import sealing.wax.store.DIR_SENT
import sealing.wax.store.GATE_SEED_LEN
import sealing.wax.store.HistoryEntry
import sealing.wax.store.LedgerEntry
import sealing.wax.store.Persistence
import sealing.wax.store.PublicSession
import sealing.wax.store.SavedSession
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.security.SecureRandom
import java.util.UUID
import org.json.JSONObject

/** One decrypted view item (memory only). [fileHash] non-null = a file
 *  entry rendered from the ledger (§7): not a ciphertext message, never
 *  persisted into history — saveLiveAs routes it through the ledger. */
data class UiMessage(
    val dir: Int,
    val text: String,
    val ts: Long,
    val pieces: List<String>,
    val fileHash: ByteArray? = null,
)

sealed interface OpenResult {
    data class Complete(val text: String) : OpenResult
    data class Partial(val got: Int, val total: Int) : OpenResult
    /** code: the SWX error name (e.g. "SWX_E_FORMAT") so callers can tell
     *  "not ciphertext at all" (normal typing, silent) from honest errors. */
    data class Failure(val message: String, val code: String? = null) : OpenResult
}

/** 文件元数据(首片加密载荷内,经 AEAD 认证)。size 非负是容器
 *  合约前提(三方审计二十五轮):持密钥的恶意对端构造负数尺寸,
 *  接收侧 remaining=负 → 负写入量 → 导入异常终止;构造点统一
 *  拒(peekSwxMeta/decryptSwx 两处解析全覆盖)。 */
data class FileMeta(val name: String, val size: Long) {
    init {
        require(size >= 0) { "SWX_E_META" }
    }
}

/**
 * Runtime hub: one live conversation (saved or unsaved), the pairing state
 * machine, counter prepayment, history walking and file streaming. All
 * crypto goes through [WaxNative]; this class never touches key bytes.
 */
object SessionManager {

    private const val PREPAY = 128L
    private const val PREPAY_MARGIN = 16L

    /** 会话串行调度器(三方审计十五轮 SWX-AUDIT-37):触碰 native
     *  handle 的文件任务(sealFile/decryptSwx/peekSwxMeta)与后台同步
     *  点(onStop 的 syncNow)收敛到单线程队列——此前文件任务走
     *  Dispatchers.IO 与主线程 syncNow 并发触碰同一 handle(saved.
     *  ledger/dirty 非并发安全,native 计数器为普通结构体字段)。
     *  syncNow 异步化的安全前提由本轮 38/36 修复兜底(每消息先落盘
     *  高水位+循环预支)。
     *  **纪律修正(二十二轮审计注记)**:所有触碰 native handle/
     *  会话状态的会话操作(openSaved/exitConversation/renameCurrent/
     *  配对与武装/语言包重载)必须经 sessionDispatcher 串行——
     *  十七轮 AUDIT-44 起的调用点收口已全部完成,历轮审计复核确认
     *  无漏网挂载;此前"完整互斥列为下轮专项"的表述是历史状态,
     *  新增调用点时照此纪律接入。 */
    internal val sessionDispatcher = Dispatchers.IO.limitedParallelism(1)

    /** 进程级会话作用域(三方审计十六轮 onStop 生命周期修正):
     *  onStop 的同步若挂在 Activity lifecycleScope,旋转/重建销毁
     *  Activity 即取消排队中的 syncNow,dirty 历史/账本/改名/填充
     *  设置丢失落盘时机;本作用域进程存活期不取消,同步任务必然
     *  执行(或随进程死亡一起消失=与崩溃同级残余)。 */
    internal val sessionScope =
        kotlinx.coroutines.CoroutineScope(
            kotlinx.coroutines.SupervisorJob() + sessionDispatcher
        )

    /* 配对码族载荷长度(§4: 无头 SPAKE2 份额;邀请 32B / 回复 64B) */
    private const val PAIR_MSG_LEN = 32
    private const val PAIR_REPLY_LEN = 64

    /* 伪装出站(§16.8)的分片明文目标: T×H/8−86(H = 包头毫位密度
     *  bit/字,批A' v3 按包读取——zh 校准值 4710 = 批G-3 重校准
     *  (批B' words 终止机制下 5880 旧口径片长超 T 25%,审计实证),
     *  词表逐字节不变仅改头部,复测比 1.000)。86 = 帧固定开销 66 +
     *  伪装流自身 20(盐 8 + 数据片流头 4 + 终止余量 PIN_SLACK 8,三十三
     *  轮审计修正:此前漏计 20,JNI 冒烟实测偶发 piece fill 4038 > 4000,
     *  非确定性命中正是充盈尾巴的随机盐抖动)。T = 长度混淆阈值(线上
     *  密文片字符长);关闭混淆时 0 = 默认分片。 */
    private fun disguisePtCap(hMb: Long, paddingOn: Boolean, threshold: Int): Int =
        if (paddingOn) ((threshold * hMb / 8000 - 86).coerceAtLeast(1L)).toInt() else 0

    private fun b64e(b: ByteArray): String =
        android.util.Base64.encodeToString(b, android.util.Base64.NO_WRAP)

    private fun b64d(s: String): ByteArray =
        android.util.Base64.decode(s, android.util.Base64.NO_WRAP)

    /** Set once from MainActivity; application context (outlives rotation). */
    var appContext: Context? = null

    private fun ctx(): Context = appContext ?: error("SessionManager not attached")

    /** 双语铁律(§9):非组合层的用户可见文案统一从资源解析。 */
    private fun str(id: Int, vararg args: Any): String = ctx().getString(id, *args)

    /** 稳定错误码上屏(§9):SWX_E_* 代码随本地化前缀附出;其余异常
     *  只出前缀,绝不上屏。细节也不落任何日志(反持久化:logcat 本身
     *  是落盘,三方六轮已清理全部日志调用)。 */
    fun stableError(prefix: String, e: Throwable): String =
        e.message?.takeIf { it.startsWith("SWX_E_") }?.let { "$prefix($it)" } ?: prefix

    /** Live conversation handle; 0 = no conversation. */
    var handle: Long = 0
        private set

    /** Non-null when the live conversation belongs to a saved session. */
    var saved: SavedSession? = null
        private set

    /** End of the prepaid send-number segment (saved sessions, §4). */
    private var prepaidEnd: Long = 0

    /** Envelope needs a rewrite at the next sync point. */
    private var dirty: Boolean = false

    /** Pieces of a not-yet-complete inbound message (memory only). */
    private val pendingPieces = mutableListOf<String>()

    /** 待重组消息的 fingerprint(三方审计十六轮 AUDIT-40:字段化,
     *  跨 openPasted 调用存活):逐片分次粘贴时,指纹比较不能只在
     *  单次调用内(局部变量每次归零)——A0 与 B0 分两次粘贴,B0
     *  到来须弃 A 的待组片,否则 B 的历史分片表会卷入 A 的旧
     *  token。与 native 重组器"新指纹弃旧"同生命周期。 */
    private var pendingFp: ByteArray? = null

    /** In-memory transcript of the live conversation (both directions). */
    val messages = androidx.compose.runtime.mutableStateListOf<UiMessage>()

    /** Ledger of an unsaved conversation (memory only, dies with the chat;
     *  §3-safe). Migrated into the envelope's ledger by saveLiveAs, so file
     *  history survives the save decision and drives re-import dedup. */
    private val liveLedger = mutableListOf<LedgerEntry>()

    /** True between createSession and SAS confirmation. */
    var pairing: Boolean = false
        private set

    /** Current conversation's SAS (9 digits) — live pairing value or the
     *  persisted value of a saved session; null when unknown (old saves). */
    var sas: String? = null
        private set

    /** 公共门武装标记(三方审计六轮 SWX-AUDIT-11):非 null 表示当前
     *  配对 ctx 属于某扇公共门(armPublicSession 置位,成功 finish 与
     *  freeConversation 清除),是门级回复码台账的键。普通配对流程
     *  (startInvite/startJoin)恒为 null,不受台账影响。 */
    private var armedGateId: String? = null

    /* ---- pairing (§5; PAKE 暗号认证; 语种外衣 §16.5/16.6) ---- */

    /* 出站配对码族:选中语种时载荷穿伪装外衣,否则 base64 现状。同一
     * 份额在任何外衣下都是有效邀请码,义不变则外衣任意(§16.5)。 */
    fun startInvite(secret: ByteArray): String {
        freeConversation()
        handle = WaxNative.createSession(true)
        pairing = true
        sas = null
        val wire = b64d(WaxNative.invite(handle, secret))
        return LangPacks.dressPair(ctx(), wire)
    }

    fun startJoin(inviteText: String, secret: ByteArray): String {
        freeConversation()
        handle = WaxNative.createSession(false)
        pairing = true
        sas = null
        /* 入站:base64 严格形态先行,不过则首字选路(§16.3) */
        val invWire = LangPacks.undressPair(ctx(), inviteText.trim(), PAIR_MSG_LEN)
            ?: throw IllegalStateException("SWX_E_FORMAT")
        val repWire = b64d(WaxNative.reply(handle, b64e(invWire), secret))
        return LangPacks.dressPair(ctx(), repWire)
    }

    fun completeInvite(replyText: String) {
        check(pairing && handle != 0L) { "配对流程状态错误" }
        val repWire = LangPacks.undressPair(ctx(), replyText.trim(), PAIR_REPLY_LEN)
            ?: throw IllegalStateException("SWX_E_FORMAT")
        /* 门级回复码台账(SWX-AUDIT-11):公共门 finish 前查指纹、见过
         *  即拒、记账消费。静态门码恒等复现旧邀请份额,录下的旧回复
         *  码本可重放通过 finish 重新导出旧会话密钥;能重放的码必然
         *  配对成功过(台账里有)。预记账(十二轮 AUDIT-22):记账先于
         *  finish,语义"记账即消费",三个崩溃点全闭合——查后死(码
         *  未记、配对未发生,无损失)/记后 finish 前死(码已烧、配对
         *  未成,客户重新生成回复码:审计背书的取舍,宁可要求重新
         *  生成,不重新接受旧码)/finish 后死(码已记,配对完成,即
         *  原崩溃窗口本体)。附带语义:错码同样烧——错码 confirm 必
         *  败、重试必败,拒之无损失;同一错码文本重贴的错误提示从
         *  E_CRYPTO(暗号不一致)变为 SWX_E_REPLAY,指向同为"此码
         *  不可用"。记账失败策略(十三轮审计建议A,修订六轮"写
         *  失败照常配对"裁决):字节未上盘拒绝配对(SWX_E_IO),目录
         *  fsync 失败照常,见下方代码注释。拒旧不误新:客户回复码
         *  每次 32B CSPRNG 新份额,不同码载荷互异;台账比较 16B
         *  截断指纹,新码撞上旧指纹单对概率 2^-128,n 条已消费时
         *  误拒不超过 n·2^-128(七轮 SWX-AUDIT-12 口径,百万客户
         *  约 2^-108)。 */
        val gate = armedGateId
        if (gate != null) {
            val fp = replyFingerprint(repWire)
            /* 台账查询三态(五轮批L,翻案 SWX-AUDIT-13"不可读=放行";
             *  批M 起读取语义勘误,九轮审计 SWX-03 注释同步):重放
             *  防线故障即拒不静默降级——UNREADABLE(文件不存在/
             *  读不出/头不匹配/超限)一律拒绝新配对,删门重建即恢复。
             *  建门即落头后"不存在"只剩外部删除与旧格式两态,皆故障
             *  (批L 注释的"不存在=新门常态"语义已废止,新门迎客由
             *  建门时的头文件保证)。不变量:不存在合法账本的已创建
             *  公共门,永远不能通过正常配对流程。 */
            when (Persistence.replySeen(ctx(), gate, fp)) {
                Persistence.LedgerRead.SEEN ->
                    throw IllegalStateException("SWX_E_REPLAY")
                Persistence.LedgerRead.UNREADABLE ->
                    throw IllegalStateException("SWX_E_LEDGER")
                Persistence.LedgerRead.UNSEEN -> {}
            }
            /* 记账失败拒配对(十三轮审计建议A,所有者裁决):字节未
             *  上盘(磁盘满/IO 错)即拒绝 finish——"记账即消费"自洽:
             *  记不上就不消费。码此时已进内存台账(烧,重贴按
             *  E_REPLAY 拒);磁盘清理后客户重新生成回复码即可重试
             *  (静态码不变,客户端 reply 零成本);进程重启后内存
             *  清零,磁盘修复后旧码仍可用,无死锁。目录 fsync 失败
             *  (字节已上盘)不在此列:recordReplyAt 返回 true,
             *  配对照常,标记链+内存兜底双保险。 */
            /* 记账结果分流(十三轮审计建议A;四十二轮 CAPPED 细分):
             *  FULL/CONTENT_ONLY=已上盘,配对继续;FAILED=字节未
             *  上盘(磁盘满/IO 错)拒绝 finish,"记账即消费"自洽:
             *  记不上就不消费,码此时已进内存台账(烧,重贴按
             *  E_REPLAY 拒),磁盘清理后客户重新生成回复码即可重试;
             *  CAPPED=台账达容量上限(65536 条=1MiB,四十二轮
             *  NEXT-01),拒绝新配对且码未烧,删门重建即恢复 */
            when (Persistence.recordReply(ctx(), gate, fp)) {
                Persistence.LedgerWrite.FULL, Persistence.LedgerWrite.CONTENT_ONLY -> {}
                Persistence.LedgerWrite.FAILED -> throw IllegalStateException("SWX_E_IO")
                Persistence.LedgerWrite.CAPPED -> throw IllegalStateException("SWX_E_LIMIT")
            }
            WaxNative.finish(handle, b64e(repWire))
            armedGateId = null    /* 门禁运行时零驻留(§15) */
        } else {
            WaxNative.finish(handle, b64e(repWire))
        }
        sas = WaxNative.sas(handle)
    }

    /** 回复码载荷指纹(BLAKE2b-256 取前 16B,与 inspectSwx 同款流式
     *  散列):台账键。对 undress 出的 64B 载荷计算,同一码在任何
     *  伪装外衣下指纹恒同(外衣是层皮,载荷是体)。hash 释放统一
     *  异常安全(二十五轮,输入固定 64B 风险低,纪律一致)。 */
    private fun replyFingerprint(wire: ByteArray): ByteArray {
        val hh = WaxNative.hashCreate()
        return try {
            WaxNative.hashUpdate(hh, wire, 0, wire.size)
            WaxNative.hashFinal(hh).copyOf(16)
        } finally {
            WaxNative.hashFree(hh)
        }
    }

    fun sas(): String = WaxNative.sas(handle)

    /** After pairing: the live unsaved conversation starts here. The SAS is
     *  captured from the live session (responder side pairs at reply time
     *  and reaches this entry without completeInvite). */
    fun beginConversation() {
        pairing = false
        if (sas == null && handle != 0L) {
            sas = runCatching { WaxNative.sas(handle) }.getOrNull()
        }
        messages.clear()
    }

    fun abortPairing() {
        freeConversation()
    }

    /* ---- 公共会话 (§5/§15): 静态邀请码门禁 ---- */

    /** 创建即显式保存(§6 例外族:创建持久对象的动作本身就是保存)。
     *  种子 64B 一次性 CSPRNG,绝不从暗号派生(§8:暗号派生标量 =
     *  泄露即冒充本端)。此后 (种子, 暗号) 恒等复现同一静态邀请码。 */
    fun createPublicSession(name: String, secret: ByteArray) {
        /* 暗号字节长度预检(三方审计三十二轮):核心层 SWX_PAIR_SECRET_MAX
         *  =256 在武装时才校验,此前可创建一个永远无法武装的已保存门;
         *  普通配对走 secret_check 同限,创建路径对齐(调用方传入的即
         *  UTF-8 字节,非字符数) */
        require(secret.isNotEmpty() && secret.size <= 256) { "SWX_E_LEN" }
        val seed = ByteArray(GATE_SEED_LEN).also { SecureRandom().nextBytes(it) }
        val now = System.currentTimeMillis()
        val p = PublicSession(
            /* 完整 UUID 无连字符(九轮审计 P3:截 16 hex 仅 60 位随机
             *  熵——v4 版本字段占 4 位;全量 32 hex=122 位,目录碰撞
             *  概率可忽略;无旧用户,格式自由改) */
            id = UUID.randomUUID().toString().replace("-", ""),
            name = name.ifBlank { str(R.string.public_unnamed) },
            gateSeed = seed,
            gateSecret = secret.copyOf(),
            createdMs = now,
            lastUsedMs = now,
        )
        try {
            Persistence.savePublicSession(ctx(), p)
        } finally {
            /* 密钥数组用毕即清(二十一轮 AUDIT-61):新生成的长期种子
             *  与暗号副本(调用方 secret 本体是外部所有权,不动);
             *  持久化在清零前完成,与武装路径(AUDIT-59)对齐 */
            p.gateSeed.fill(0)
            p.gateSecret.fill(0)
        }
    }

    /** 打开即武装:种子派生的标准 inviter 会话 + 恒等静态邀请码(44 字符,
     *  与核心层 swx_session_invite_seeded 对应)。已有 live(对话或配对)
     *  先释放——门禁屏与其他屏互斥,同既有配对入口的语义。
     *  粘贴客户回复码走 completeInvite(finish),先过门级回复码台账
     *  (SWX-AUDIT-11):旧码拒之门外,新码照常;成功后 armed ctx 直接
     *  毕业为普通客户会话(beginConversation 照常),再武装由下次打开
     *  完成——退出屏即焚毁,门禁运行时零驻留状态。错误的回复码被
     *  3ee0222 回滚,武装原地再战。 */
    fun armPublicSession(context: Context, id: String): String {
        val p = Persistence.readPublicSession(context, id) ?: error("会话不存在")
        var armed = false
        try {
            freeConversation()
            handle = WaxNative.createSession(true)
            pairing = true
            sas = null
            armedGateId = id
            /* 种子直传字节数组(三十九轮发现五):此前 b64() 把 64B 长期
             *  门种子转不可变 String,无法原地清零、GC 前留不可控副本;
             *  JNI 改收原始字节后,种子自读盘到 native 拷贝全程无
             *  String 形态 */
            val code = WaxNative.inviteSeeded(handle, p.gateSecret, p.gateSeed)
            p.lastUsedMs = System.currentTimeMillis()
            Persistence.savePublicSession(context, p)
            /* 渲染先行(二十二轮审计建议):门码渲染抛异常时 armed
             *  未置位,finally 回滚不留"已武装却没拿到码"的会话;
             *  渲染成功才构成完整武装 */
            val rendered = LangPacks.dressPair(ctx(), b64d(code))
            armed = true
            return rendered
        } finally {
            /* 密钥数组用毕即清(二十轮 AUDIT-59):p 是局部对象,两
             *  数组方法退出后本等 GC 回收,主动清把窗口收窄到不可
             *  控副本(JVM 层仍存的不可清面:String 与 GC 期留存的
             *  数组本体,如实声明;§12 JVM 层清零纪律尽力而为)。
             *  持久化在清零前完成,两数组此后无人引用,清零无副作用 */
            p.gateSecret.fill(0)
            p.gateSeed.fill(0)
            /* 武装失败回滚(二十一轮 AUDIT-62):inviteSeeded 或保存
             *  失败时 handle 已建(配对态),留在原地=半武装会话
             *  (pairing 置位、armedGateId 指向本门);释放本次
             *  handle 并复位运行时状态(此刻 saved 为空,无落盘
             *  副作用;串行队列内无并发触碰者) */
            if (!armed) freeConversation()
        }
    }

    /* ---- conversation entry / exit ---- */

    fun openSaved(context: Context, id: String) {
        /* 切换前显式同步(十三轮批U SWX-05):已保存会话的 dirty 内存
         *  态(sealText/openPasted 追加的历史与账本)不随
         *  freeConversation 静默丢弃——exitConversation 自带
         *  syncNow,DecryptPick 等入口绕过它即丢;统一收在 openSaved
         *  内部,未来新入口自动受保护。同步失败则本函数整体失败、
         *  freeConversation 不执行、原会话保留;无活会话/未保存时
         *  syncNow 自身 no-op,零开销 */
        syncNow(context)
        freeConversation()
        val s = Persistence.readSession(context, id) ?: error("会话不存在")
        /* 计数器 fail-closed(三方审计五轮 SWX-AUDIT-07):缺失/损坏的
         * 计数器拒绝打开——静默初始化成 [1,0] 会把防重放高水位清零,
         * 旧密文重放全过 AEAD;保存顺序已倒置(计数器先于信封落盘),
         * "信封存在而计数器缺失"只可能是损坏态 */
        val c = Persistence.readCounters(context, id) ?: run {
            /* 信封已解开=stateBlob 持密钥,fail-closed 拒开前先清
             *  (二十七轮,对齐 freeConversation 纪律) */
            s.stateBlob.fill(0)
            error("计数器状态缺失或损坏")
        }
        /* 导入失败亦清(三十一轮审计):importState 抛异常(计数器
         *  范围非法/状态损坏)时 s 仍是局部对象,其 stateBlob 含
         *  会话密钥只等 GC——失败就地清零再重抛;成功路径 blob 由
         *  saved 持有(freeConversation 时清) */
        handle = try {
            WaxNative.importState(s.stateBlob, c[0], c[1])
        } catch (t: Throwable) {
            s.stateBlob.fill(0)
            throw t
        }
        saved = s
        /* 事务式打开(三方审计三十四轮 NEW-03):导入成功后的任一步
         *  (计数器预支写盘/setPadding/历史装载)失败,须回滚释放——
         *  此前 writeCounters 抛异常时 handle/saved 半初始化留在原地,
         *  随后 onStop 的 syncNow 会把 prepaidEnd(此时仍为 0)写进
         *  计数器文件,正确的持久化状态被 0 覆盖,会话从此无法打开 */
        try {
            openSavedTail(context, id, s, c)
        } catch (t: Throwable) {
            freeConversation()    /* 释放本次 handle 并清 saved.stateBlob */
            throw t
        }
    }

    /** openSaved 的后半段(计数器预支/混淆恢复/历史装载),
     *  由 [openSaved] 事务式调用:任一步失败即回滚整个打开。 */
    private fun openSavedTail(context: Context, id: String, s: SavedSession, c: LongArray) {
        /* 摘要打开即自愈(十七轮 AUDIT-47):打开必解完整信封,顺手以
         *  其为权威回填 summary——改名后断电停在旧摘要(写 envelope 与
         *  写 summary 之间)的漂移至此修复,残余=断电后到首次打开之间
         *  首页显示旧名(安全方向错误,入册);回填尽力而为(十八轮
         *  AUDIT-50),写失败不阻断打开,下次打开/保存自然重试;公共门
         *  侧 armPublicSession 本就更新 lastUsed 并保存,同款自愈已在 */
        Persistence.backfillSummary(context, s)
        sas = s.sas.ifBlank { null }    /* §6: persisted identity fingerprint */
        /* 恢复长度混淆要两端同置(2026-11 真机反馈修复):native 侧经
         * setPadding(handle,...),Kotlin 侧内存态(paddingEnabled/Threshold,
         * 菜单显示与伪装充盈判据)此前未恢复——进程内"回主页再进"能用
         * 纯属 freeConversation 不清字段的全局变量残留假象,重启即丢 */
        paddingEnabled = s.padOn
        paddingThreshold = s.padThreshold
        WaxNative.setPadding(handle, s.padOn, s.padThreshold)
        /* prepay a send-number segment; skipping numbers is harmless (§4).
         *  饱和加法(四十轮):c[0] 可达导入钳位上限 INT64_MAX,朴素 +PREPAY
         *  回绕成负数写盘,下次 import fail-closed 拒 → 会话无法恢复 */
        val next = satAdd(c[0], PREPAY)
        Persistence.writeCounters(context, id, next, c[1])
        prepaidEnd = next
        messages.clear()
        /* 历史后台化(批NN 真机反馈 2026-12-05,低端机日语长会话进入卡
         *  2s):旧实现在打开路径同步解密整段历史(每条 openToken 含伪
         *  装解码,日语包 H=1.9 bit/字外衣长+低端机算术解码慢)——打开
         *  即进的代价是历史异步浮现;所有者裁决倒序分批(不做滚动懒加
         *  载:快速翻历史时滚动触发解密=卡顿,用户体验差)。
         *  顺序先按 ts 排(纯内存零解密)→倒序逐条解密逐条插列表头:
         *  打开后第一个气泡即最近消息(进会话通常为看最新),更远历史
         *  从下往上逐条浮现;ledger 文件气泡与文本历史合并排序后同批
         *  处理。代检查 epoch:填充协程每批校验仍是同一会话且期间未
         *  重开——中途切会话/重开不把旧会话解出的历史串进新会话
         *  (批MM 自我取消教训的镜像防线);重开时 openSavedTail 再次
         *  进入先 ++epoch,旧协程的批次全部作废 */
        historyEpoch++
        val epoch = historyEpoch
        val entries = (s.history.map { it to null } +
                s.ledger.map { null to it })
            .sortedBy { (h, l) -> h?.ts ?: l!!.ts }
        sessionScope.launch {
            try {
                for (i in entries.indices.reversed()) {
                    /* 批前检查(先检查再解密):中途切会话/退出后旧协程
                     * 不再触碰解密路径(scratch 已被释放,解密会炸) */
                    if (epoch != historyEpoch) return@launch
                    val (h, l) = entries[i]
                    val m = l?.let { fileUi(it) } ?: h?.let { decryptHistoryEntry(it) }
                    /* add 前再查(批内窗口防串台):解密跑的时候会话被
                     * 释放,messages 已清空——旧会话气泡不得加进去 */
                    if (epoch != historyEpoch) return@launch
                    if (m != null) {
                        messages.add(0, m)
                    }
                }
                /* 仅正常完成且 epoch 仍匹配时收 scratch(作废路径不动
                 * ——新会话的填充协程可能正用新 scratch,reset 会误杀) */
                if (epoch == historyEpoch) {
                    resetHistoryScratch()
                }
            } catch (_: Throwable) {
                /* 批内窗口兜底:解密进行中会话被释放(scratch 重建的
                 * checkNotNull 炸)——填充尽力而为,中止即可下次打开
                 * 重试;吞掉防未捕获协程异常炸 app(SupervisorJob 只隔
                 * 离兄弟任务,不吞 launch 体内的未捕获异常) */
            }
        }
    }

    /** Saved conversation: extend the prepaid segment when it runs low.
     *  推进语义(三方审计十五轮 SWX-AUDIT-36):单条文本最长 256 片,
     *  屏蔽词重掷逐轮全量消耗计数器,大文件每片一计数器——单次操作
     *  消耗可远超单份预支(128);原"只加一次"的实现会让实际 sendNext
     *  越过 prepaidEnd,崩溃在 onStop 落盘之前则重开从预支上界恢复,
     *  重用已消耗的计数器(违反 §4 绝不重号)。
     *  O(1) 直达(三十九轮):原 while 每次 +128,循环次数随缺口线性
     *  膨胀;一次计算直达 need,128 粒度无任何下游依赖(盘上只是
     *  数值),语义只要求 prepaidEnd > 实际消耗+余量 */
    private fun ensurePrepaid() {
        val s = saved ?: return
        val c = WaxNative.counters(handle)
        val need = satAdd(c[0], PREPAY_MARGIN)
        if (need >= prepaidEnd) {
            prepaidEnd = if (need == Long.MAX_VALUE) need else need + 1
        }
        Persistence.writeCounters(ctx(), s.id, prepaidEnd, c[1])
    }

    /** 饱和加法(三十九轮;c[0] 可近 INT64_MAX(C 层钳位上限),
     *  朴素 + 回绕成小值会令预支判定失效(回绕值小于实际消耗);
     *  饱和到 Long.MAX_VALUE,C 层 send_next 超 SWX_COUNTER_MAX 的
     *  seal 自拒,不产生虚假可发假象。b 须非负(调用方保证);
     *  internal 供 JVM 边界回归(四十轮发现一的钉死断言) */
    internal fun satAdd(a: Long, b: Long): Long =
        if (a > Long.MAX_VALUE - b) Long.MAX_VALUE else a + b

    /** 操作前按最坏情况预支(三方审计三十四轮 NEW-01):此前预支只在
     *  操作完成后扩展——单次文本(256 片×9 次重掷=2304 号)或大文件
     *  可在操作中途把实际计数器推过磁盘预支上界,中途崩溃则重开从
     *  上界恢复,上界之内的已耗号被重号。操作开始前先把 prepaidEnd
     *  推过本操作最坏消耗并落盘,§6"预支区间覆盖单次消耗"自此成立
     *  (ensurePrepaid 仍留作兜底)。 */
    private fun prepayReserve(count: Long) {
        val s = saved ?: return
        val c = WaxNative.counters(handle)
        /* O(1) 直达 + 饱和(三十九轮发现三):原 while 每次 +128,缺口
         *  来自 sealFile 的帧数(文件越大缺口越大,恶意 SAF provider
         *  虚报尺寸可造百万级循环);一次计算直达,饱和防回绕 */
        val need = satAdd(satAdd(c[0], count), PREPAY_MARGIN)
        if (need > prepaidEnd) {
            prepaidEnd = need
        }
        Persistence.writeCounters(ctx(), s.id, prepaidEnd, c[1])
    }

    /** §4 sync moments: entering background / leaving the conversation.
     *  发送侧写预支上界(三十三轮,同 openPasted 接收路径):写实际
     *  c[0] 曾把磁盘预支段降回实际,恢复后发送中途崩溃=已耗计数器
     *  重号;prepaidEnd 恒 ≥ 实际值且保住崩溃窗口 */
    fun syncNow(context: Context = ctx()) {
        if (handle == 0L) return
        val s = saved ?: return
        val c = WaxNative.counters(handle)
        Persistence.writeCounters(context, s.id, prepaidEnd, c[1])
        if (dirty) {
            Persistence.saveSession(context, s)
            dirty = false
        }
    }

    /** Exit flow (§5): wipes the live session; the saved copy stays on disk. */
    fun exitConversation(context: Context = ctx()) {
        syncNow(context)
        freeConversation()
    }

    /** Renames the live saved conversation (§5: 会话内点顶栏名称). Writes
     *  the envelope immediately through the §4 sync path so a crash after
     *  the rename keeps the new name. Returns false when nothing is saved. */
    fun renameCurrent(name: String, context: Context = ctx()): Boolean {
        val s = saved ?: return false
        s.name = name
        dirty = true
        syncNow(context)
        return true
    }

    /** Save-or-discard dialog outcome for an unsaved conversation. */
    fun saveLiveAs(name: String, context: Context = ctx()) {
        require(handle != 0L) { "没有活跃会话" }
        val blob = WaxNative.exportState(handle)
        val c: LongArray
        val s: SavedSession
        /* 导出即入保护域(三方审计三十四轮 NEW-07):构造段(计数器/
         *  会话对象/历史遍历/账本复制)任一步异常,blob 含会话密钥
         *  而无人清——构造完成前失败就地清零;成功后所有权随
         *  stateBlob 进 s,由写盘失败清理与 freeConversation 接管 */
        try {
            c = WaxNative.counters(handle)
            s = SavedSession(
                /* 完整 UUID(九轮审计 P3,同 createPublicSession 勘误:
                 *  截 16 hex 仅 60 位熵,全量 32 hex=122 位) */
                id = UUID.randomUUID().toString().replace("-", ""),
                name = name,
                role = WaxNative.sessionRole(handle),
                sas = sas ?: "",
                padOn = paddingEnabled,
                padThreshold = paddingThreshold,
                createdMs = System.currentTimeMillis(),
                lastUsedMs = System.currentTimeMillis(),
                stateBlob = blob,
            )
            messages.forEach { m ->
                /* file entries ride in the ledger, not in the ciphertext history */
                if (m.fileHash == null) {
                    s.history.add(HistoryEntry(m.dir, m.ts, ByteArray(16), m.pieces))
                }
            }
            s.ledger.addAll(liveLedger)
        } catch (t: Throwable) {
            blob.fill(0)
            throw t
        }
        /* 账本事务(三方审计二十七轮):清空移到保存成功后——此前
         *  clear() 在计数器/信封写入之前,写失败后重试保存=文件
         *  气泡被跳过(fileHash!=null 不进 history)+账本已空=
         *  保存出缺失文件账本的会话;移后则失败重试账本原样可再存 */
        /* 事务式保存(三方审计五轮 SWX-AUDIT-07):计数器先于信封落盘——
         * 崩溃在两写之间只可能留下"有计数器无信封"的孤儿目录(会话
         * 列表按信封枚举,不可见,无害);反向顺序会留下"信封在而计数
         * 器缺"的窗口,重开即静默重置高水位(saveSession 前一行都不行)。
         * 落盘预支号段而非当前值(对齐 openSaved 语义,第九批):中途保存
         * 后会话继续,若只写 c[0],首条消息的 counter 消耗与 ensurePrepaid
         * 落盘之间存在崩溃窗口——重开会从 c[0] 重来,重号违反 §4"绝不
         * 重号"。预支段把该窗口封死;syncNow/接收路径同写 prepaidEnd
         * (三十三轮:写实际值会把窗口重新打开) */
        try {
            /* 饱和加法(四十轮):同 openSaved 尾部,c[0] 近 INT64_MAX 时
             *  朴素 +PREPAY 回绕负数写盘=会话不可恢复 */
            val next = satAdd(c[0], PREPAY)
            Persistence.writeCounters(context, s.id, next, c[1])
            Persistence.saveSession(context, s)
        } catch (t: Throwable) {
            /* 保存失败的局部密钥副本清理(二十九轮审计):s 无人持有,
             *  stateBlob 含会话密钥,只等 GC——失败就地清零再重抛;
             *  成功路径 blob 由 saved 持有(freeConversation 时清) */
            s.stateBlob.fill(0)
            throw t
        }
        liveLedger.clear()    /* 保存成功才清空(二十七轮账本事务) */
        prepaidEnd = satAdd(c[0], PREPAY)    /* 饱和同上(四十轮) */
        saved = s
        dirty = false
    }

    private fun freeConversation() {
        resetHistoryScratch()
        /* 作废在途历史填充(批NN):退出会话后旧填充协程不得再解密/
         * 上屏(批前检查拦住;批内窗口由填充协程的 try-catch 兜底) */
        historyEpoch++
        if (handle != 0L) {
            WaxNative.freeSession(handle)
        }
        handle = 0
        /* 保存态密钥副本用毕即清(三方审计二十七轮):stateBlob 含会话
         *  密钥,只丢引用等 GC 与 renameSession 的 finally 纪律不一致 */
        saved?.stateBlob?.fill(0)
        saved = null
        prepaidEnd = 0
        dirty = false
        pairing = false
        sas = null
        armedGateId = null
        /* 混淆内存态随会话焚毁复位(新会话 native 侧本就默认关):不清会让
         * 上一场的值泄漏进下一场,与 native 两端错位;openSaved 会从信封
         * 重新恢复持久值(2026-11 真机反馈修复) */
        paddingEnabled = false
        paddingThreshold = 1000
        pendingPieces.clear()
        pendingFp = null    /* 与 pendingPieces 同生命周期(AUDIT-40) */
        messages.clear()
        liveLedger.clear()
    }

    /* ---- padding (per-session, sender side only; §4) ---- */

    var paddingEnabled: Boolean = false
        private set
    var paddingThreshold: Int = 1000
        private set

    fun setPadding(enabled: Boolean, threshold: Int) {
        if (handle != 0L) {
            WaxNative.setPadding(handle, enabled, threshold)
        }
        paddingEnabled = enabled
        paddingThreshold = threshold
        saved?.let {
            it.padOn = enabled
            it.padThreshold = threshold
            dirty = true
        }
    }

    /* ---- text channel ---- */

    /* 重掷上限(2026-11 屏蔽词裁决):屏蔽词过多时防指数卡死——8 次后
     * 命中屏蔽词仍照发(伪装不中断),lastSealBlockedLimited 供 UI 提示 */
    private const val REROLL_MAX = 8

    /* 粘贴重组的未完成片上限(三方审计十五轮 SWX-AUDIT-40):对齐
     * native 分片上限 SWX_TEXT_MAX_PIECES(256),超限如实按待组片
     * 提示——防恶意输入无界累积(内存与信封体积) */
    private const val MAX_PENDING_PIECES = 256

    /** 最近一次 sealText 是否触及重掷上限(屏蔽词仍可能出现在输出)。 */
    var lastSealBlockedLimited: Boolean = false
        private set

    /** KPI path: one button, all pieces copied at once (newline-joined).
     *  伪装出站(§16.6):选中语种时数据片经 sealTextDisguised 渲染成
     *  伪装文本(片形态 = 线上密文片,持久化与多片徽标照旧)。
     *  重掷法(收录不变量修订):片文本命中屏蔽词 → 换 nonce 重新
     *  seal(新 nonce = 新帧字节 = 新词序;跳号无害 §4,接收端零感知),
     *  最多 [REROLL_MAX] 次。 */
    fun sealText(text: String): List<String> {
        require(handle != 0L) { "没有活跃会话" }
        /* 最坏情况预支(三十四轮 NEW-01):256 片×(1+8 重掷)=2304 号,
         *  操作前先落盘覆盖 */
        prepayReserve(MAX_PENDING_PIECES * (REROLL_MAX + 1).toLong())
        val pack = LangPacks.current(ctx())
        val pt = text.toByteArray(Charsets.UTF_8)
        var pieces: List<String> = emptyList()
        var rerolls = 0
        lastSealBlockedLimited = false
        try {
            while (true) {
                pieces = if (pack != null) {
                    WaxNative.sealTextDisguised(
                        handle, pt, pack.handle,
                        if (paddingEnabled) paddingThreshold else 0,
                        disguisePtCap(pack.densityH, paddingEnabled, paddingThreshold),
                    ).toList()
                } else {
                    WaxNative.sealText(handle, pt).toList()
                }
                /* base64 片不含中文屏蔽词,天然不触发;伪装片做子串检查 */
                if (pack == null || !LangPacks.hitsBlocked(pieces.joinToString(""))) {
                    break
                }
                rerolls++
                if (rerolls >= REROLL_MAX) {
                    lastSealBlockedLimited = true
                    break
                }
            }
        } finally {
            /* 待发送明文字节用毕即清(清账批+二十九轮 NEW-03:循环内
             *  JNI 抛异常曾跳过清理);窗口收窄到 text 的不可变 String
             *  副本(§12 JVM 层既有边界) */
            pt.fill(0)
        }
        val fp = WaxNative.lastFp(handle)
        val ts = System.currentTimeMillis()
        /* 历史存规范形态(批OO):外衣片归一为 wire 的 base64——发送时
         * 语言包必在场(衣是它织的,自己脱),disguiseFrame 逐片转码;
         * UiMessage.pieces 同存 b64(N 片徽标数量不变,saveLiveAs 的
         * 转存 L609 天然继承)。失败兜底存原外衣片:发送本身已成功,
         * 不因存储形态归一失败而废一条已发出的消息 */
        val storedPieces = if (pack != null) {
            pieces.map { p ->
                runCatching {
                    b64e(WaxNative.disguiseFrame(pack.handle, p))
                }.getOrDefault(p)
            }
        } else {
            pieces
        }
        messages.add(UiMessage(DIR_SENT, text, ts, storedPieces))
        saved?.let {
            it.history.add(HistoryEntry(DIR_SENT, ts, fp, storedPieces))
            it.lastUsedMs = ts
            dirty = true
        }
        ensurePrepaid()
        return pieces
    }

    /** 单 token 入站路由开片(§16.3):base64 严格形态先行,不过则首字
     *  选路逐包试解(全串校验即硬判据)。返回明文(逻辑消息完整)或
     *  null(片已收、消息未完 = SWX_E_PARTIAL);无法解出任何形式抛
     *  IllegalStateException("SWX_E_FORMAT")。真实错误(REPLAY/CRYPTO
     *  等)照常抛出,由调用方如实上屏。
     *  路由 wall 时限(批GG 二十五轮 NEW-01):与 LangPacks.undressPair
     *  同闸——重叠认领包逐包试解各获一份 native 预算,deadline 在
     *  循环外共享,超时停止试剩余候选(走 E_FORMAT 路径)。 */
    private fun openToken(target: Long, token: String,
                          wireOut: ((ByteArray) -> Unit)? = null): ByteArray? {
        if (LangPacks.isBase64(token)) {
            return WaxNative.openText(target, token)    /* null = PARTIAL */
        }
        val deadline = System.nanoTime() + LangPacks.ROUTE_WALL_NANOS
        for (p in LangPacks.route(ctx(), token)) {
            val wire = runCatching {
                WaxNative.disguiseFrame(p.handle, token)
            }.getOrNull()
            if (wire == null) {
                if (System.nanoTime() > deadline) {
                    /* 超时:停止试剩余候选,与穷尽同走 E_FORMAT 路径 */
                    break
                }
                continue    /* E_FORMAT: 试下一候选包 */
            }
            /* 惯例输出(批OO):伪装片解出的 wire 帧——调用方(收件存
             * 历史)以 base64 规范形态存储,历史不再依赖语言包在场;
             * b64 片不经此参数(token 本身已是规范形态) */
            wireOut?.invoke(wire)
            return WaxNative.openFrame(target, wire)    /* null = PARTIAL */
        }
        throw IllegalStateException("SWX_E_FORMAT")    /* 普通输入,静默 */
    }

    /** Paste path: 逐行取片喂入(2026-12 真机回归修正)——片与片以换行
     *  分隔;**行内空白属于同一片**(批C' 空格显示层后 en/ru 伪装片的
     *  词间空格是密文的一部分,旧 \s+ 切分会把整片碎成单词,逐词 E_FORMAT
     *  静默=真机"粘贴不解密也不报错")。整行试解 E_FORMAT 且含空白时
     *  回退 \s+ 细切兜底旧形态(base64 多片粘成一行/IM 多选复制换行
     *  折叠成空格),碎片按序重新入列;碎片无空白,回退至多一层。
     *
     *  重组状态同步(三方审计十五轮 SWX-AUDIT-32/40):Kotlin 的
     *  pendingPieces 与 native 重组器同生命周期——指纹变化即新逻辑
     *  消息,旧未完成片立即弃(否则旧片会被卷入下一条完整消息的
     *  HistoryEntry,长期积累无界);单片消息同样以指纹变化清除,
     *  与 native 单片清 reasm(十五轮 C 层修复)保持两侧一致。
     *  片数上限对齐 native 的分片上限,超限如实报错。 */
    fun openPasted(text: String): OpenResult {
        require(handle != 0L) { "没有活跃会话" }
        val lines = text.split(Regex("\\r?\\n|\\r"))
            .map { it.trim() }.filter { it.isNotEmpty() }
        if (lines.isEmpty()) return OpenResult.Failure(str(R.string.clipboard_empty))
        val queue = ArrayDeque(lines)
        while (queue.isNotEmpty()) {
            val t = queue.removeFirst()
            /* 存储形态片(批OO 2026-12-05 用户发现"删语言包后历史解不开"
             * 的根治):外衣片归一为 wire 的 base64——历史/徽标/转存
             * (saveLiveAs L609)永久自包含,删包/换包不影响已收消息;
             * §16 层次纪律"伪装是传输层外衣"本不该进持久化层。b64 片
             * 本身即规范形态存原 token */
            var stored: String? = null
            val pt = try {
                openToken(handle, t) { w -> stored = b64e(w) }
            } catch (e: IllegalStateException) {
                if (e.message != "SWX_E_FORMAT" || !t.any { it.isWhitespace() }) {
                    return OpenResult.Failure(friendlyError(e.message, saved != null), e.message)
                }
                /* 整行非密文但含空白:回退细切兜底(base64 多片一行),
                 * 碎片按序入列;碎片自身无空白,不会再触发本回退 */
                queue.addAll(0, t.split(Regex("\\s+")).filter { it.isNotEmpty() })
                continue
            }
            val fpNow = runCatching { WaxNative.lastFp(handle) }.getOrNull()
            if (pendingFp != null && fpNow != null &&
                !fpNow.contentEquals(pendingFp)
            ) {
                pendingPieces.clear()    /* 新逻辑消息:弃旧未完成片(AUDIT-40,跨调用) */
            }
            if (fpNow != null) pendingFp = fpNow
            pendingPieces.add(stored ?: t)    /* b64 归一片(批OO);兜底=原 token(解码失败等极端) */
            if (pendingPieces.size > MAX_PENDING_PIECES) {
                pendingPieces.clear()
                pendingFp = null
                return OpenResult.Failure(str(R.string.pieces_pending))
            }
            if (pt != null) {
                val msg = String(pt, Charsets.UTF_8)
                pt.fill(0)    /* 解密明文字节用毕即清(清账批) */
                val ts = System.currentTimeMillis()
                val all = pendingPieces.toList()
                /* 交付顺序(三方审计十六轮 AUDIT-38 复核修正):完整
                 * 解密 → 高水位落盘 → 历史入册 → 加入 messages 交付
                 * UI——十五轮实现把 messages.add 放在 writeCounters
                 * 之前,落盘失败/异常时明文已进可观察 UI 状态,窗口
                 * 未真正关死;先落盘后交付失败=消息本次不显示但
                 * 重放被拒,安全优先于可用 */
                saved?.let {
                    val c = WaxNative.counters(handle)
                    /* 发送侧写预支上界(三方审计三十三轮):此前写 c[0]
                     *  实际值,把磁盘预支段降回实际——随后发送中途崩溃
                     *  (native 已耗号、ensurePrepaid 未落盘)则重开从实际值
                     *  恢复,已耗计数器被重号(§4 核心不变量破)。prepaidEnd
                     *  ≥ c[0]+1 恒成立(saved 会话),写它同时保住预支段;
                     *  接收侧照写实际 hwm(AUDIT-38 交付顺序不变) */
                    Persistence.writeCounters(ctx(), it.id, prepaidEnd, c[1])
                    it.history.add(HistoryEntry(DIR_RECEIVED, ts, WaxNative.lastFp(handle), all))
                    it.lastUsedMs = ts
                    dirty = true
                }
                messages.add(UiMessage(DIR_RECEIVED, msg, ts, all))
                pendingPieces.clear()
                pendingFp = null
                return OpenResult.Complete(msg)
            }
        }
        /* 重组进度如实化(乱序感知):用重组器的已收片数而非 lastFrame
         * 片序(乱序粘贴时后者虚报——收 1,2,4 显示"4/4"实则缺第 3 片) */
        val rs = runCatching { WaxNative.reasmState(handle) }.getOrNull()
        return if (rs != null && rs[1] > 1 && rs[0] < rs[1]) {
            OpenResult.Partial(rs[0].toInt(), rs[1].toInt())
        } else {
            OpenResult.Failure(str(R.string.pieces_pending))
        }
    }

    /* ---- history (§7: decrypt on the spot, view then discard) ---- */

    private class HistoryScratch(val peer: Long, val own: Long)

    private var historyScratch: HistoryScratch? = null

    /* 历史填充代(批NN):每次 openSavedTail 进入 ++,后台填充协程
     *  每批校验——重开/切会话后旧协程作废,防旧会话历史串进新会话 */
    private var historyEpoch = 0

    private fun createHistoryScratch(): HistoryScratch {
        val s = checkNotNull(saved)
        /* direction-bound keys: our own frames need the role-flipped mirror.
         *  翻转副本用毕即清+失败清理(三十一轮审计):flipStateRole 的
         *  返回含会话密钥,此前不清等 GC;第二次导入失败时已建的
         *  peer 句柄也无人释放 */
        val flipped = WaxNative.flipStateRole(s.stateBlob)
        val peer = try {
            WaxNative.importState(s.stateBlob, 1, 0)
        } catch (t: Throwable) {
            flipped.fill(0)
            throw t
        }
        val own = try {
            WaxNative.importState(flipped, 1, 0)
        } catch (t: Throwable) {
            flipped.fill(0)
            WaxNative.freeSession(peer)
            throw t
        }
        flipped.fill(0)
        return HistoryScratch(peer, own)
    }

    private fun resetHistoryScratch() {
        historyScratch?.let {
            WaxNative.freeSession(it.peer)
            WaxNative.freeSession(it.own)
        }
        historyScratch = null
    }

    private fun decryptHistoryEntry(e: HistoryEntry): UiMessage? {
        val scratch = historyScratch ?: createHistoryScratch().also { historyScratch = it }
        val target = if (e.dir == DIR_SENT) scratch.own else scratch.peer
        for (p in e.pieces) {
            val pt = try {
                openToken(target, p)    /* 历史片自动识别(§16.7): base64 或伪装 */
            } catch (err: IllegalStateException) {
                return UiMessage(
                    e.dir,
                    str(R.string.history_undecryptable, friendlyError(err.message, true)),
                    e.ts, emptyList(),
                )
            }
            if (pt != null) {
                val msg = String(pt, Charsets.UTF_8)
                pt.fill(0)    /* 历史明文字节用毕即清(清账批) */
                return UiMessage(e.dir, msg, e.ts, e.pieces)
            }
        }
        return null    /* incomplete stored message */
    }

    /* ---- file channel (§7) ---- */

    /** Ledger sink for the live conversation: the envelope's ledger for a
     *  saved session (marks the envelope dirty), the in-memory ledger for
     *  an unsaved one (dies with the chat, §3-safe). */
    private fun recordLedger(entry: LedgerEntry) {
        val s = saved
        if (s != null) {
            s.ledger.add(entry)
            s.lastUsedMs = entry.ts
            dirty = true
        } else {
            liveLedger.add(entry)
        }
    }

    /** 解密交付结果(三方审计四十三轮,携带式):气泡与待提交账本
     *  条目一体返回——commit=false 时 entry 由导出事务持有,交付
     *  成功后 [commitFile] 提交;替代四十一轮的全局暂存
     *  pendingFileEntry(全局可变状态曾在"导出失败→切换会话→
     *  重导已见文件"链上跨会话串线,四十三轮发现一废除之)。
     *  bubble=null 且 pending=null=re-import(账本已见,导出
     *  照旧、无新历史);bubble 非空而 pending 空=交付遍当场已入账 */
    internal class FileDeliver(val bubble: UiMessage?, val pending: LedgerEntry?)

    /** 交付提交(四十一轮发现二语义,四十三轮改携带式):写用户目标
     *  成功后由导出事务调用,该解密事务的 entry 入账 */
    internal fun commitFile(e: LedgerEntry) {
        recordLedger(e)
    }

    /** 发送提交(三方审计四十六轮发现一,与接收侧 [commitFile] 对称):
     *  sealFile 只加密并返回待提交 entry,调用方待输入/输出流全部
     *  关闭后才调用本函数——计数器持久化检查成功 + 账本入账同点,
     *  此前 recordLedger 在 use 块内执行,外层 close() 失败会删
     *  .swx 而历史已入账 */
    internal fun commitSentFile(e: LedgerEntry) {
        ensurePrepaid()
        recordLedger(e)
    }

    /** True when this exact .swx byte stream was already received (either
     *  ledger) — a re-import then decrypts and exports again but adds no
     *  second history entry. */
    private fun fileSeen(hash: ByteArray): Boolean =
        (saved?.ledger ?: liveLedger).any { e ->
            e.dir == DIR_RECEIVED && e.hash.contentEquals(hash)
        }

    /** "[文件] name (size)" bubble for a ledger entry (§7; 收发对称,
     *  双语铁律走资源)。 */
    fun fileUi(e: LedgerEntry): UiMessage = UiMessage(
        e.dir, str(R.string.file_bubble, e.name, formatSize(e.size)),
        e.ts, emptyList(), e.hash,
    )

    /** Human-readable byte size for the file bubble. */
    private fun formatSize(n: Long): String = when {
        n < 1024 -> "$n B"
        n < 1024L * 1024 -> String.format(java.util.Locale.ROOT, "%.1f KB", n / 1024.0)
        n < 1024L * 1024 * 1024 -> String.format(java.util.Locale.ROOT, "%.1f MB", n / 1048576.0)
        else -> String.format(java.util.Locale.ROOT, "%.1f GB", n / 1073741824.0)
    }

    /** Staging dir for .swx shares; cleared on app start. */
    fun shareDir(context: Context = ctx()): File =
        File(context.cacheDir, "share").apply { mkdirs() }

    fun clearShareStaging(context: Context = ctx()) {
        shareDir(context).listFiles()?.forEach { it.delete() }
    }

    /** 解密暂存残留清扫(三方审计十五轮 SWX-AUDIT-35;十六轮后续
     *  C 项根治后仅收旧残留;二十七轮扩展收件快照):明文暂存已由
     *  "核验与交付分离"根治,新代码不再产生 swxout*.tmp(保留清扫
     *  收老版本升级残留);swxin*.tmp 是收件第一步复制的密文快照
     *  (二十七轮补清扫:进程被杀/重启后残留,是密文非明文泄漏,
     *  但长期保留用户导入的密文与大小元数据、积占缓存,启动收
     *  之)。不写任何日志(反持久化)。 */
    fun clearDecryptStaging(context: Context = ctx()) {
        context.cacheDir.listFiles { f ->
            f.isFile && f.name.endsWith(".tmp") &&
                (f.name.startsWith("swxout") || f.name.startsWith("swxin"))
        }?.forEach { it.delete() }
    }

    /** 收件容器尺寸上限与快照复制(五轮 SWX-AUDIT-09 起)已迁入
     *  进程级导入协调器(十四轮批V SWX-08/09/10):ACTION_VIEW 与
     *  SAF 收件同锁串行,快照创建即登记在途表,交接窗口孤儿由
     *  下次回收——见 ImportCoord */

    /**
     * Streams [input] into a sealed .swx at [out], hashing the container as
     * it is written. Returns the pending ledger entry to commit AFTER both
     * streams have been closed by the caller (via [commitSentFile]); does
     * NOT record the ledger itself.
     */
    fun sealFile(
        input: InputStream,
        meta: FileMeta,
        out: OutputStream,
        onProgress: (Long) -> Unit = {},
    ): LedgerEntry {
        require(handle != 0L) { "没有活跃会话" }
        /* 尺寸前置上限(三十九轮发现三):对齐 C 层 file_seal_begin 的
         *  UINT32_MAX×chunk 上限(total_chunks 是 uint32),在 frames
         *  公式与预支之前拒——恶意/损坏的 SAF provider 虚报 size 可
         *  令公式 Long 溢出、把天文数字推给预支;C 层 begin 本会拒,
         *  但预支先跑,前置对齐两道门 */
        require(meta.size in 0..4_294_967_295L * (8L shl 20)) { "SWX_E_LEN" }
        /* 最坏情况预支(三十四轮 NEW-01):帧数 = ceil((4+元数据+文件
         *  字节)/8MiB),+1 容错;操作前先落盘覆盖,大文件中途崩溃
         *  不再重号 */
        val frames = (4L + FILE_META_MAX + meta.size + (8L shl 20) - 1) / (8L shl 20) + 1
        prepayReserve(frames)
        val metaJson = JSONObject()
            .put("name", meta.name)
            .put("size", meta.size)
            .toString().toByteArray(Charsets.UTF_8)
        /* hash 先建(三十一轮审计:hashCreate 原在 se 之后、保护域外,
         *  native 分配失败会令 se 泄漏——先建 hh,se 的创建与释放
         *  全部进入 hh 的保护域);元数据明文(文件名+大小)native
         *  已拷贝进 sealer,副本即清(文件名会进加密元数据,明文
         *  副本不驻留) */
        val hh = WaxNative.hashCreate()
        val prefix = ByteArray(4)
        /* hash 上下文在一切路径释放(三方审计十六轮复核修正:十五轮
         * 的新增 EOF 检查抛异常时,原结构只 finally 释放 fileSeal,
         * hh 漏放——尺寸不匹配的失败源可反复泄漏 Native 上下文) */
        val hash: ByteArray
        try {
            /* sealer 创建即入保护域(NEW-04+三十一轮:先建 hh 后建
             *  se,begin 失败由 hh 的外层 finally 收尾) */
            val se = try {
                val s = WaxNative.fileSealBegin(handle, metaJson, meta.size)
                metaJson.fill(0)
                s
            } catch (t: Throwable) {
                metaJson.fill(0)
                throw t
            }
            try {
                var done = 0L
                while (!WaxNative.fileSealDone(se)) {
                    val room = WaxNative.fileChunkRoom(se)
                    /* 文件块明文异常路径亦清(二十九轮 NEW-03:读取/
                     *  加密/写入失败曾令本块残留等 GC) */
                    val buf = ByteArray(room)
                    try {
                        readFully(input, buf, room)
                        val frame = WaxNative.fileSealChunk(se, buf)
                        val len = frame.size
                        prefix[0] = (len ushr 24).toByte()
                        prefix[1] = (len ushr 16).toByte()
                        prefix[2] = (len ushr 8).toByte()
                        prefix[3] = len.toByte()
                        out.write(prefix)
                        out.write(frame)
                        WaxNative.hashUpdate(hh, prefix, 0, 4)
                        WaxNative.hashUpdate(hh, frame, 0, len)
                        done += room
                        onProgress(done)
                    } finally {
                        buf.fill(0)
                    }
                }
                /* 发送端合约(三方审计十五轮 SWX-AUDIT-30):声明的 size
                 * 与实际输入流严格一致——读完声明长度后流必须恰 EOF,
                 * 残留字节即拒绝(DocumentProvider 报告尺寸小于实际流长
                 * 时,此前会把前半段当完整文件静默发出,多余数据丢弃);
                 * 与接收端 decryptSwx 合约②构成双向一致性 */
                if (input.read() != -1) {
                    error("SWX_E_META")
                }
                out.flush()
            } finally {
                WaxNative.fileSealFree(se)
            }
            hash = WaxNative.hashFinal(hh)
        } finally {
            WaxNative.hashFree(hh)
        }
        val fp = WaxNative.lastFp(handle)
        val counter = WaxNative.lastFrame(handle)[0]
        val entry = LedgerEntry(meta.name, hash, fp, meta.size, DIR_SENT, counter,
                                System.currentTimeMillis())
        /* 待提交返回(三方审计四十六轮发现一):不再在此入账——
         * recordLedger/ensurePrepaid 移交 commitSentFile,由调用方
         * 在两个流都安全关闭后调用,提交点与 decryptSwx 的
         * FileDeliver 携带式同一事务语义 */
        return entry
    }

    /** Pass 1 (§7): BLAKE2b over the whole .swx — no key needed.
     *  hash 上下文异常安全(三方审计二十五轮):finalize 入 try,
     *  free 入 finally——此前 finally 是空块(注释"稍后释放"),
     *  读取失败时 native 上下文永泄,与 sealFile 的双层 finally
     *  纪律不一致。 */
    fun inspectSwx(input: InputStream): ByteArray {
        val hh = WaxNative.hashCreate()
        try {
            val buf = ByteArray(1 shl 16)
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                if (n > 0) WaxNative.hashUpdate(hh, buf, 0, n)
            }
            return WaxNative.hashFinal(hh)
        } finally {
            WaxNative.hashFree(hh)
        }
    }

    /**
     * Reads the encrypted metadata of the first chunk WITHOUT touching the
     * live session's high-water: a throwaway import does the decrypt and is
     * freed immediately (the state blob exists in memory only).
     */
    fun peekSwxMeta(input: InputStream): FileMeta {
        require(handle != 0L) { "没有活跃会话" }
        val frame = SwxReader(input).nextFrame() ?: error("SWX_E_EMPTY")
        val blob = WaxNative.exportState(handle)
        /* 导入失败亦清 blob(二十九轮 NEW-03:importState 曾在
         *  finally 保护域之外,抛异常时密钥副本残留) */
        val scratch = try {
            WaxNative.importState(blob, 1, 0)
        } catch (t: Throwable) {
            blob.fill(0)
            throw t
        }
        val meta = try {
            val pt = WaxNative.openFileFrame(scratch, frame)
            /* 首帧明文用毕即清(三方审计三十二轮):pt 不止元数据,
             *  还含首块文件内容,解析成功/失败双路清零(decryptSwx 的
             *  每帧 finally 同款,本入口此前遗漏) */
            try {
                /* 首片前置长度检查(三方审计二十六轮 AUDIT-17):恶意认证
                 *  对端可构造解密后不足 4B 的首帧,先读 pt[0..3] 会数组
                 *  越界而非干净的 SWX_E_META;两入口统一前置拒 */
                require(pt.size >= 4) { "SWX_E_META" }
                val metaLen = ((pt[0].toInt() and 0xff) shl 24) or
                    ((pt[1].toInt() and 0xff) shl 16) or
                    ((pt[2].toInt() and 0xff) shl 8) or
                    (pt[3].toInt() and 0xff)
                /* 协议上限对齐(二十七轮):发送端限 SWX_FILE_META_MAX,
                 *  接收端同限,防恶意认证对端超大元数据 */
                require(metaLen in 1..minOf(pt.size - 4, FILE_META_MAX)) { "SWX_E_META" }
                runCatching {
                    val mo = JSONObject(String(pt, 4, metaLen, Charsets.UTF_8))
                    FileMeta(mo.getString("name"), mo.getLong("size"))
                }.getOrElse { error("SWX_E_META") }
            } finally {
                pt.fill(0)
            }
        } finally {
            WaxNative.freeSession(scratch)
            /* 导出 blob 含会话密钥,用毕即清(二十七轮) */
            blob.fill(0)
        }
        return meta
    }

    /**
     * Pass 2: decrypt the .swx stream, trim by the encrypted size metadata,
     * write plaintext to [out], and record the inbound ledger entry using
     * the pass-1 [hash]. Decrypts on a throwaway mirror of the session state
     * (counters pinned at 1/0 — the peek/history pattern): the live session's
     * high-water is never touched by file imports, so re-importing the same
     * .swx any number of times succeeds (the old live-handle path replayed
     * consumed counters and failed with SWX_E_REPLAY). The ledger entry is
     * deduped by hash — re-exports of the same byte stream are not new
     * events. Returns a [FileDeliver]: the "[文件] name (size)" bubble on
     * first import (null bubble on a re-import — history already has it),
     * plus the pending entry when commit=false (carried by the export
     * transaction, 四十三轮; committed in-place when commit=true).
     * Plaintext exists only in the stream.
     *
     * 容器合约(三方审计十五轮,SWX-AUDIT-25/33;十六轮 AUDIT-43
     * 填充兼容修正):接收端按"信任最小化"强制容器级不变量——
     * ①fingerprint 全帧一致(首帧记录,后续每帧比对,不一致拒整个
     * 容器:否则同会话两个文件的密文帧可拼接成混合文件,单帧 AEAD
     * 有效不等于容器组合关系可信);②数据量与声明 size 严格一致,
     * **但末片允许 §9 文件填充**[真实数据][0x80][0x00⁺](发送端
     * sodium_memzero 后写 0x80 补零,仅含文件末字节的片填充)——
     * 填充起点=meta.size 边界(文件是任意二进制,真实数据可含
     * 0x00,不能从尾部倒找标记),标记/全零校验失败即拒;十五轮
     * 的"超出即拒"未虑及填充曾拒绝合法容器(AUDIT-43 跨层回归:
     * Kotlin 单看更严、Native 单看合规、合在一起不兼容);③片序/
     * 总数字段自洽(既有 expectedIdx/total 检查)。
     */
    internal fun decryptSwx(
        input: InputStream,
        out: OutputStream,
        hash: ByteArray,
        onProgress: (Long) -> Unit = {},
        /* 验证与提交分离(四十一轮发现二;四十三轮改携带式):commit=false
         *  只验证,待提交 entry 装进 FileDeliver 由导出事务持有,交付
         *  成功后 commitFile() 入账。默认 true=交付完成即入账(交付遍
         *  即最终遍的形态) */
        commit: Boolean = true,
    ): FileDeliver {
        require(handle != 0L) { "没有活跃会话" }
        val blob = WaxNative.exportState(handle)
        /* 导入失败亦清 blob(二十九轮 NEW-03,与 peekSwxMeta 同款) */
        val scratch = try {
            WaxNative.importState(blob, 1, 0)
        } catch (t: Throwable) {
            blob.fill(0)
            throw t
        }
        val reader = SwxReader(input)
        var meta: FileMeta? = null
        var remaining = 0L
        var written = 0L
        var expectedIdx = 0L
        var total = -1L
        var counter = 0L
        var fp = ByteArray(16)
        try {
            while (true) {
                val frame = reader.nextFrame() ?: break
                val pt = WaxNative.openFileFrame(scratch, frame)
                /* 每帧明文异常路径亦清(二十九轮 NEW-03):校验/输出
                 *  失败曾令本帧明文残留等 GC */
                try {
                    val info = WaxNative.lastFrame(scratch)
                    if (total < 0) {
                        total = info[2]
                        require(total >= 1) { "SWX_E_ORDER" }
                    } else if (info[2] != total) {
                        error("SWX_E_ORDER")
                    }
                    if (info[1] != expectedIdx) error("SWX_E_ORDER")
                    if (meta == null) {
                        /* 首片前置长度检查(二十六轮 AUDIT-17,与
                         *  peekSwxMeta 统一):不足 4B 先拒再读 */
                        require(pt.size >= 4) { "SWX_E_META" }
                        val metaLen = ((pt[0].toInt() and 0xff) shl 24) or
                            ((pt[1].toInt() and 0xff) shl 16) or
                            ((pt[2].toInt() and 0xff) shl 8) or
                            (pt[3].toInt() and 0xff)
                        /* 协议上限对齐(二十七轮):与 peekSwxMeta 同限 */
                        require(metaLen in 1..minOf(pt.size - 4, FILE_META_MAX)) { "SWX_E_META" }
                        val m = runCatching {
                            val mo = JSONObject(String(pt, 4, metaLen, Charsets.UTF_8))
                            FileMeta(mo.getString("name"), mo.getLong("size"))
                        }.getOrElse { error("SWX_E_META") }
                        /* 合约④(三方审计三十四轮 NEW-04):分片数与声明
                         *  尺寸严格一致——发送端 total=ceil((4+metaLen+
                         *  size)/8MiB)(swx_file_chunks),total≠N 即拒:
                         *  恶意认证对端此前可追加零长帧(片序/总量/指纹
                         *  全过,remaining 归零不触发填充检查),片数无界
                         *  (解密资源消耗)+同文件多形态绕过账本 hash 去重 */
                        val expectTotal =
                            (4L + metaLen + m.size + (8L shl 20) - 1) / (8L shl 20)
                        require(total == expectTotal) { "SWX_E_ORDER" }
                        /* 合约④纵深:非末片必须满块(发送端 file_room 保证,
                         *  首片 head+数据、后续片数据,非末片 pt.size 恒
                         *  =8MiB)——短块+后续补齐的畸形组合一并拒 */
                        if (info[1] < total - 1) {
                            require(pt.size == (8L shl 20).toInt()) { "SWX_E_ORDER" }
                        }
                        val start = 4 + metaLen
                        remaining = m.size
                        /* 合约②:真实数据边界后的余量必须是合法填充(仅末片,
                         * AUDIT-43)——超出即拒曾拒掉合法填充容器 */
                        val avail = minOf((pt.size - start).toLong(), remaining)
                        out.write(pt, start, avail.toInt())
                        if ((pt.size - start).toLong() > remaining) {
                            padFrameMustBeLast(info[1], total)    /* 填充仅容末片(AUDIT-48) */
                            checkFilePad(pt, start + remaining.toInt())
                        }
                        remaining -= avail
                        written += avail
                        meta = m
                        counter = info[0]
                        fp = WaxNative.lastFp(scratch)
                    } else {
                        /* 合约①:fingerprint 全帧一致——跨文件拼接防线 */
                        if (!WaxNative.lastFp(scratch).contentEquals(fp)) {
                            error("SWX_E_ORDER")
                        }
                        /* 合约②:真实数据后的余量必须是合法填充(仅末片) */
                        val take = minOf(pt.size.toLong(), remaining)
                        out.write(pt, 0, take.toInt())
                        if (pt.size.toLong() > remaining) {
                            padFrameMustBeLast(info[1], total)    /* 填充仅容末片(AUDIT-48) */
                            checkFilePad(pt, remaining.toInt())
                        }
                        remaining -= take
                        written += take
                    }
                } finally {
                    pt.fill(0)
                }
                expectedIdx++
                onProgress(written)
            }
            out.flush()
            /* 尾部记账并入 try(二十七轮):finally 的 blob 清零覆盖
             *  全部退出路径(记账失败亦清),return 经 finally 照常 */
            val m = meta ?: error("SWX_E_EMPTY")
            require(expectedIdx == total) { "SWX_E_TRUNCATED" }
            require(remaining == 0L) { "SWX_E_TRUNCATED" }
            if (fileSeen(hash)) {
                /* re-import: export again, no new entry(四十三轮:
                 *  返回不含 pending,不携带任何待提交状态) */
                return FileDeliver(null, null)
            }
            val entry = LedgerEntry(m.name, hash, fp, m.size, DIR_RECEIVED, counter,
                                    System.currentTimeMillis())
            if (commit) {
                /* 交付遍即最终遍(大文件):交付完成当场入账,气泡
                 *  随结果返回,pending 为空(四十一轮+四十三轮) */
                recordLedger(entry)
                return FileDeliver(fileUi(entry), null)
            }
            /* 验证未提交(四十一轮发现二):核验遍/快路解密完成时
             *  交付尚未发生——此前核验遍即记账,交付失败(写用户
             *  目标出错)时账本已提交而无气泡,fileSeen 去重令
             *  重导永无新条目。四十三轮改携带式:待提交 entry 装进
             *  返回值由导出事务持有,写目标成功后 commitFile
             *  提交;不再用全局暂存(pendingFileEntry 曾在
             *  导出失败→切换会话→重导已见文件的链上跨会话
             *  串线,freeConversation/fileSeen 均不清它,旧
             *  entry 会误入新会话账本——全局可变状态自根上消除,
             *  事务边界=导出协程的局部变量作用域) */
            return FileDeliver(fileUi(entry), entry)
        } finally {
            WaxNative.freeSession(scratch)
            /* 导出 blob 含会话密钥,用毕即清(二十七轮) */
            blob.fill(0)
        }
    }

    /** 文件元数据长度上限(对齐 swx_common.h SWX_FILE_META_MAX,三方
     *  审计二十七轮):发送端 C 层拒绝超限,接收端两入口此前只查
     *  pt.size 边界,持密钥恶意对端可造超大元数据(异常大 JSON 与
     *  文件名传给系统创建界面);两端同限。 */
    internal const val FILE_META_MAX = 4096

    /** 文件末片填充校验(三方审计十六轮 AUDIT-43,internal 供 JVM
     *  单测直调):发送端把含文件末字节的片补齐到 8MiB 桶,形态
     *  [真实数据][0x80][0x00⁺](§9;缓冲 sodium_memzero 后写标记,
     *  余位保证为零)。[padStart]=真实数据结束位置(=meta.size 边
     *  累计),文件是任意二进制、真实数据可含 0x00,故填充起点由
     *  size 推算而非从尾部倒找。标记缺失或填充区非零=容器非法,
     *  拒(十五轮"超出即拒"未虑及此格式曾误拒合法容器)。 */
    internal fun checkFilePad(pt: ByteArray, padStart: Int) {
        require(padStart < pt.size) { "SWX_E_META" }    /* 无填充却超长=非法 */
        require(pt[padStart] == 0x80.toByte()) { "SWX_E_META" }
        for (i in padStart + 1 until pt.size) {
            require(pt[i] == 0.toByte()) { "SWX_E_META" }
        }
    }

    /** 填充仅容末片(三方审计十七轮 AUDIT-48,internal 供 JVM 直测):
     *  带填充的帧必须恰为最后一帧(idx=total-1,0 基)。接收端容器
     *  合约不依赖发送端守规:伪造"多帧全填充凑总数"的容器(remaining
     *  归零后继续追加 0x80 00⁺ 帧)若不绑定末帧即可通过总数校验,
     *  正常发送端不会构造,接收端不该放行。 */
    internal fun padFrameMustBeLast(idx: Long, total: Long) {
        require(idx == total - 1) { "SWX_E_ORDER" }
    }

    /* ---- 解密交付快路(三方审计十五轮 AUDIT-35 根治,十六轮后续
     *  C 项,所有者裁决:混合式+自适应阈值) ---- */

    /** 内存快路阈值的安全夹区间:下限 16MiB 保证低端机(堆 64MB)也
     *  有可用的快路;上限 128MiB 防旗舰大堆上缓冲过大带来的 GC 复
     *  制压力。 */
    private const val MEM_FAST_MIN = 16_777_216L
    private const val MEM_FAST_MAX = 134_217_728L

    /** 声明尺寸≤阈值的收件走单遍解密进内存(比明文暂存时代还快:那时
     *  明文要在盘上写两趟);超阈值走先核后写两遍。取堆的四分之一并
     *  夹安全区间:OOM 是 Error 非 Exception,现有 catch 接不住会直接
     *  崩,低端堆必须留足余量(进程内算一次)。JVM 层明文驻留是 §12
     *  既有现状(聊天消息明文常驻内存),快路只是同层一个短命缓冲,
     *  如实入册。 */
    internal val memFastLimit: Long by lazy {
        (Runtime.getRuntime().maxMemory() / 4L).coerceIn(MEM_FAST_MIN, MEM_FAST_MAX)
    }

    /** 大文件核验遍的明文去处:解出来即扔。decryptSwx 的容器合约
     *  核验(片序/总量/末片填充/指纹)与解密同遍完成,扔掉明文不损
     *  失任何核验结论;明文不落盘、不驻内存。 */
    internal object DiscardSink : OutputStream() {
        override fun write(b: Int) {}
        override fun write(b: ByteArray, off: Int, len: Int) {}
    }

    /** 小文件快路的定长内存池:预分配正好等于声明尺寸(容器合约要
     *  求数据量与 size 严格一致,多出的只能是末片填充,故定长即够),
     *  不经 ByteArrayOutputStream 的 toByteArray 复制,内存峰值=文件
     *  本身大小。核验全过后由调用方一次性发布到用户目标。 */
    internal class MemSink(size: Int) : OutputStream() {
        val buf = ByteArray(size)
        var pos = 0
        override fun write(b: Int) {
            buf[pos++] = b.toByte()
        }
        override fun write(b: ByteArray, off: Int, len: Int) {
            b.copyInto(buf, pos, off, off + len)
            pos += len
        }
    }

    /* ---- helpers ---- */

    private fun readFully(input: InputStream, buf: ByteArray, want: Int) {
        var got = 0
        while (got < want) {
            val n = input.read(buf, got, want - got)
            if (n < 0) error("SWX_E_SRC_SHORT")
            /* 零返回防御(三方审计四十二轮):契约外 provider 反复
             *  返 0 令循环空转;退回单字节读取——单字节 read 契约
             *  返回 -1(EOF)或字节值,0 只能是数据字节 0x00,
             *  歧义消除,空转终止 */
            if (n == 0) {
                val one = input.read()
                if (one < 0) error("SWX_E_SRC_SHORT")
                buf[got] = one.toByte()
                got++
                continue
            }
            got += n
        }
    }

    private fun friendlyError(code: String?, isSaved: Boolean): String = when (code) {
        "SWX_E_FORMAT" -> str(R.string.swx_e_format)
        "SWX_E_TYPE" -> str(R.string.swx_e_type)
        "SWX_E_UNSUPPORTED" -> str(R.string.swx_e_unsupported)
        "SWX_E_REPLAY" -> str(R.string.swx_e_replay)
        "SWX_E_CRYPTO" -> if (isSaved) str(R.string.swx_e_crypto_saved)
        else str(R.string.swx_e_crypto_live)
        else -> str(R.string.swx_decrypt_failed_code, code ?: "unknown")
    }
}

/**
 * .swx container reader: a sequence of [4B BE length][frame] records.
 * Truncation and corrupted lengths are rejected.
 */
private class SwxReader(private val input: InputStream) {

    fun nextFrame(): ByteArray? {
        val p = ByteArray(4)
        val got = readFully(p, 4)
        /* 尾部字节区分(三方审计五轮 SWX-AUDIT-10):0 字节 = 干净 EOF;
         * 1~3 字节 = 残缺记录头,按截断如实报错——放行会让容器接受
         * 拼接垃圾尾的文件且账本 hash 对应的字节与接受结构不一致 */
        if (got == 0) return null
        if (got < 4) error("SWX_E_TRUNCATED")
        val len = ((p[0].toInt() and 0xff) shl 24) or
            ((p[1].toInt() and 0xff) shl 16) or
            ((p[2].toInt() and 0xff) shl 8) or
            (p[3].toInt() and 0xff)
        if (len < 66 || len > 8 * 1024 * 1024 + 82) error("SWX_E_TRUNCATED")
        val frame = ByteArray(len)
        if (readFully(frame, len) < len) error("SWX_E_TRUNCATED")
        return frame
    }

    /** 读满 [want] 字节;返回实际读到的字节数(0 = 干净 EOF)。
     *  零返回防御(三方审计四十二轮):契约外 provider 反复返 0 令
     *  循环空转;退回单字节读取消除歧义,同 [readFully]。 */
    private fun readFully(buf: ByteArray, want: Int): Int {
        var got = 0
        while (got < want) {
            val n = input.read(buf, got, want - got)
            if (n < 0) break
            if (n == 0) {
                val one = input.read()
                if (one < 0) break
                buf[got] = one.toByte()
                got++
                continue
            }
            got += n
        }
        return got
    }
}
