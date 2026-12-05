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
package sealing.wax.ui

import android.content.Intent
import android.net.Uri
import android.provider.OpenableColumns
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.filled.Attachment
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Menu
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.core.content.FileProvider
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import sealing.wax.FileMeta
import sealing.wax.ImportCoord
import sealing.wax.OpenResult
import sealing.wax.R
import sealing.wax.SessionManager
import sealing.wax.UiMessage
import sealing.wax.store.DIR_SENT
import java.io.File
import java.text.DateFormat
import java.util.Date

/** 长度混淆阈值档位(第六批,所有者定夺):等比数列,r = 20^(1/5) ≈ 1.82,
 *  精确命中核心区间端点 [200, 4000];单片明文容量公式见
 *  SessionManager.disguisePtCap(三十三轮修正:伪装流自身开销 20B
 *  计入,曾漏计致偶发片长超档如 4038 > 4000)。无默认档——开启必从
 *  列表选档,关闭时分割 = 单片上限(非混淆,不受本表影响)。须为 4
 *  的倍数。 */
private val PAD_THRESHOLDS = intArrayOf(200, 364, 664, 1208, 2200, 4000)

/** 输入字数上限 = autofill 物理边界护栏(2026-11 所有者裁决,详见 §15):
 *  Compose 语义树每次文本变化都把输入框全文经 Binder 上报系统
 *  autofill 服务(updateSession),parcel 随文本线性膨胀,超 512KB 即
 *  TransactionTooLargeException 闪退(真机 logcat:parcel 535200B 崩,
 *  Parcel.writeString 为 UTF-16 ≈2B/字符,ROM 结构开销最坏按 3B 估)。
 *  100,000 字符 → 最坏模型 parcel ~300KB,余量 1.7×;覆盖接收侧一切
 *  现实场景(主流 IM 单条 ≤12K,逐条粘贴的输入峰值远低于此)。超出
 *  截断保留前段,触顶提示一次,回落后复位。 */
private const val INPUT_CHAR_LIMIT = 100_000

/** 对话屏:五个动作全部一键化(§5),KPI = 平文 + 1 步。 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ChatScreen(
    title: String,
    isSaved: Boolean,
    onExit: () -> Unit,
    /** ACTION_VIEW 注入解密(批S):DecryptPick 选定会话后传入暂存
     *  快照路径,复用收件 pass1 的 inspect+peek+目标选择流程;消费
     *  (含失败)后回调清除,避免重组重复发起 */
    injectSwx: String? = null,
    onInjectDone: () -> Unit = {},
    onRenameTitle: ((String) -> Unit)? = null,
    /** 未保存会话点顶栏标题 → 命名并立即保存后回调(第九批):
     *  宿主借此翻转 title/isSaved,此后点题走改名 */
    onLiveSaved: ((String) -> Unit)? = null,
) {
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    val scope = rememberCoroutineScope()

    /* 页面销毁显式关流(批X 二版 SWX-14):旋转/离开组合时终结活跃
     *  导入——阻塞 read 由 close 解除,导入协程以异常退出、半成品
     *  由 copyIn 内部 catch 删除、锁释放,全部走批W 既有机制;SAF
     *  协程取消本身不打断同步 read(教训入册:Job 完成钩子只在最终
     *  完成时回调,卡阻塞 read 的协程永不到完成态即循环死锁,取消
     *  关流必须由调用方显式发起);supersede 全局单槽语义=同时刻至
     *  多一个导入,无误关对象;正常交付完成后 onDispose 时无活动流
     *  no-op;ACTION_VIEW 路径 cancel+supersede 已有(批W),此接线
     *  只补 SAF 页面销毁路径。接线属 Compose 生命周期,JVM 不可直测,
     *  协调器语义由 ImportCoordTest 覆盖,归真机清单 */
    DisposableEffect(Unit) {
        onDispose { ImportCoord.supersedeTag(ImportCoord.CHAIN_SAF) }
    }

    var renameOpen by remember { mutableStateOf(false) }
    var input by remember { mutableStateOf("") }
    var openNote by remember { mutableStateOf<String?>(null) }
    var panelOpen by remember { mutableStateOf(false) }
    var sasOpen by remember { mutableStateOf(false) }
    var saveDialog by remember { mutableStateOf(false) }
    var saveNowOpen by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf<String?>(null) }
    var limitNotified by remember { mutableStateOf(false) }
    /* 本屏启动选择器时的交付代际(批Y SWX-15):openDeliver 返回的
     *  session.gen 记录于此(saveable 抗旋转),pickTarget 回调取走
     *  会话后校验匹配——旧选择器回调在后到导入覆盖后返回时识别出
     *  事务已终结,防御清理不交付,输出 URI 与内容错配不可能 */
    var myPickGen by rememberSaveable { mutableStateOf(0L) }

    val sas = SessionManager.sas

    val listState = rememberLazyListState()
    LaunchedEffect(SessionManager.messages.size) {
        if (SessionManager.messages.isNotEmpty()) {
            listState.animateScrollToItem(SessionManager.messages.size - 1)
        }
    }

    /* 粘贴即解密(§5/§15):防抖后在活会话上直接试解——成功即收文,
     * [解密]按钮不存在;E_FORMAT = 普通输入,静默;其余如实提示 */
    val keyboard = LocalSoftwareKeyboardController.current
    LaunchedEffect(input) {
        if (input.isBlank()) return@LaunchedEffect
        delay(150)    /* 防抖:打字停顿后才试解;每次 input 变化重启本协程 */
        val r = try {
            /* 会话串行调度器(AUDIT-37 完整版):粘贴解密与文件任务/
             * 后台同步同队列互斥 */
            withContext(SessionManager.sessionDispatcher) {
                SessionManager.openPasted(input)
            }
        } catch (e: IllegalStateException) {
            return@LaunchedEffect    /* 无活跃会话等边缘,静默 */
        }
        when (r) {
            is OpenResult.Complete -> {
                input = ""
                openNote = null
            }
            is OpenResult.Partial -> {
                input = ""
                openNote = context.getString(R.string.chat_partial_note, r.got, r.total)
            }
            /* 提示是当前内容的纯函数:普通输入(E_FORMAT)清除旧提示,
             * 不残留上一次的报错;其余错误如实显示(真机反馈 2026-11) */
            is OpenResult.Failure ->
                openNote = if (r.code == "SWX_E_FORMAT") null else r.message
        }
    }

    /* 发文件:SAF 选源文件 → 加密成 .swx 暂存 → 分享到 IM */
    val pickSource = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) scope.launch {
            try {
                busy = context.getString(R.string.busy_encrypting)
                val resolver = context.contentResolver
                var name = "file"
                var size = -1L
                resolver.query(uri, null, null, null, null)?.use { c ->
                    val ni = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    val si = c.getColumnIndex(OpenableColumns.SIZE)
                    if (c.moveToFirst()) {
                        if (ni >= 0) c.getString(ni)?.let { name = it }
                        if (si >= 0 && !c.isNull(si)) size = c.getLong(si)
                    }
                }
                if (size < 0) {
                    size = resolver.openAssetFileDescriptor(uri, "r")?.use { it.length } ?: -1L
                }
                require(size >= 0) { "SWX_E_META" }
                /* 暂存名随机化(三方审计十五轮 SWX-AUDIT-31):外部
                 * DISPLAY_NAME 直接拼路径可被恶意提供器用 ../ 逃逸
                 * cache/share;展示名走加密元数据,暂存文件名与应用
                 * 文件名解耦,FileProvider 分享照常 */
                val outFile = File.createTempFile("send-", ".swx", SessionManager.shareDir(context))
                /* 事务状态(三方审计四十六轮发现二):提交后即使协程
                 * 在 withContext 回程被取消,已成立的交付也不再按
                 * 失败清理 */
                var committed = false
                val sentEntry = try {
                    withContext(SessionManager.sessionDispatcher) {
                        val entry = resolver.openInputStream(uri)!!.use { i ->
                            outFile.outputStream().use { o ->
                                SessionManager.sealFile(i, FileMeta(name, size), o)
                            }
                        }
                        /* 提交点(三方审计四十六轮发现一):输入/输出流
                         * 全部关闭+计数器持久化检查成功后才入账,与
                         * 接收侧 FileDeliver 携带式同一事务语义——
                         * 此前 recordLedger 在 use 块内执行,外层
                         * close() 失败会删 .swx 而历史已入账 */
                        SessionManager.commitSentFile(entry)
                        committed = true
                        entry
                    }
                } catch (e: Exception) {
                    /* 未提交才清理半成品 .swx(十六轮 AUDIT-36 伴随
                     * 建议语义保留):已提交的交付不可撤销 */
                    if (!committed) outFile.delete()
                    throw e
                }
                /* [文件] 气泡(§7,收发对称):封缄完成即记录——一个 .swx 一条,
                 * 与内部分帧数无关;分享被取消也保留(counter 已消耗,如实) */
                SessionManager.messages.add(SessionManager.fileUi(sentEntry))
                busy = null
                val shareUri = FileProvider.getUriForFile(
                    context, "${context.packageName}.fileprovider", outFile,
                )
                val intent = Intent(Intent.ACTION_SEND).apply {
                    type = "application/octet-stream"
                    putExtra(Intent.EXTRA_STREAM, shareUri)
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                }
                context.startActivity(
                    Intent.createChooser(intent, context.getString(R.string.share_chooser))
                )
            } catch (e: CancellationException) {
                busy = null
                /* 取消非失败(三方审计四十六轮发现二):页面销毁/旋转
                 * 的取消如实传播,已提交的交付保持一致,不弹失败提示 */
                throw e
            } catch (e: Exception) {
                busy = null
                Toast.makeText(
                    context,
                    SessionManager.stableError(context.getString(R.string.err_seal_failed), e),
                    Toast.LENGTH_LONG,
                ).show()
            }
        }
    }

    /* 收文件 pass 2:核验与交付分离(三方审计十五轮 SWX-AUDIT-35
     *  根治,所有者裁决混合式方案):容器合约的结论(片序/总量/末片
     *  填充/指纹)只有整读完才成立,直写用户目标会在核验失败时留下
     *  半截明文,故核验必须先于交付——小文件(声明尺寸≤自适应阈值,
     *  堆的四分之一夹 16..128MiB)单遍解密进定长内存池,核验全过即
     *  从内存发布;大文件先核后写两遍(核验遍明文即扔,交付遍直写
     *  目标)。明文在应用目录零落盘;核验失败用户目标零触碰(五轮
     *  AUDIT-08 语义保留);交付中途 IO 错的半截处理姿态与原复制失败
     *  一致(REC-02 尽力删目标)。两遍都读 pass 1 的私有快照(09:三
     *  读同源不变)。账本时序(四十一轮发现二):验证与提交分离,
     *  核验遍只验证,待提交 entry 装进 FileDeliver 随返回值走(四十三
     *  发现一改携带式:全局暂存曾在"导出失败→切换会话→重导已见
     *  文件"链上跨会话串线,现由导出协程局部持有);两路(快路/
     *  大文件交付遍)的提交点统一在**流全部安全关闭之后**——
     *  flush≠close(四十四轮发现二),use 块的 close() 抛异常时
     *  未提交的 pending 随协程消亡,历史与交付一致;同 hash 重复
     *  导入去重返回空气泡(重复解密不产生新历史,账本层既有裁决)。 */
    val pickTarget = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        /* 交付会话原子取走+代际校验(批X 二版取走语义+批Y SWX-15):
         *  取走即清槽(双回调双消费不可能);取走的会话必须与启动本
         *  选择器时记录的代际匹配——不匹配=事务已被后到导入终结,
         *  防御清理用户目标不交付(错配写入不可能);收尾身份化挡旧
         *  协程清新事务的槽 */
        val session = ImportCoord.takePendingPick()
        if (uri != null && session != null && session.gen == myPickGen) scope.launch {
            val src = session.file
            val hash = session.hash
            val size = session.size
            /* 事务状态(三方审计四十六轮发现二):交付完成(目标写毕+
             * 账本提交)后,失败/取消回程都不得再按失败清理用户目标 */
            var delivered = false
            try {
                busy = context.getString(R.string.busy_decrypting)
                val deliver = withContext(SessionManager.sessionDispatcher) {
                    if (size <= SessionManager.memFastLimit) {
                        /* 小文件快路:单遍解密进内存,核验全过即发布;
                         *  明文缓冲用毕即清(十七轮 AUDIT-45):成功/异常
                         *  双路 fill(0),应用持有的这块明文不等 GC 回收
                         *  (GC 内部副本无法保证,§12 JVM 层既有边界) */
                        val sink = SessionManager.MemSink(size.toInt())
                        try {
                            /* 携带式待提交(四十三轮发现一):entry 随
                             *  FileDeliver 返回、由本导出协程局部持有,
                             *  写用户目标成功才 commitFile 入账;写
                             *  失败则随协程消亡——全局暂存曾在切换
                             *  会话后串线,自根上消除 */
                            val d = src.inputStream().use { i ->
                                SessionManager.decryptSwx(i, sink, hash, commit = false)
                            }
                            context.contentResolver.openOutputStream(uri)!!.use { o ->
                                o.write(sink.buf, 0, sink.pos)
                            }
                            d.pending?.let { SessionManager.commitFile(it) }
                            delivered = true
                            d
                        } finally {
                            sink.buf.fill(0)
                        }
                    } else {
                        /* 大文件:先核后写两遍。核验遍明文即扔(丢弃池),
                         * 只验证不记账(四十一轮发现二;核验遍的
                         * FileDeliver 连同 pending 一并丢弃,气泡由
                         * 交付遍产出) */
                        src.inputStream().use { i ->
                            SessionManager.decryptSwx(i, SessionManager.DiscardSink, hash,
                                                      commit = false)
                        }
                        /* 交付遍同样携带式(四十四轮发现二):commit=false
                         *  + 两个 use 块都成功退出后才提交——此前默认
                         *  commit=true 令 recordLedger 在 decryptSwx 返回
                         *  点执行,而 flush≠close:内层输入流/外层 SAF
                         *  输出流的 close() 抛 IOException 时账本已提交,
                         *  UI 报失败并删目标文件,历史与交付不一致
                         *  (与小文件路径同款事务语义,提交点=流全部
                         *  安全关闭之后) */
                        val d = context.contentResolver.openOutputStream(uri)!!.use { o ->
                            src.inputStream().use { i ->
                                SessionManager.decryptSwx(i, o, hash, commit = false)
                            }
                        }
                        d.pending?.let { SessionManager.commitFile(it) }
                        delivered = true
                        d
                    }
                }
                deliver.bubble?.let { SessionManager.messages.add(it) }
                busy = null
                Toast.makeText(
                    context, context.getString(R.string.decrypted_exported), Toast.LENGTH_SHORT,
                ).show()
            } catch (e: CancellationException) {
                busy = null
                /* 取消非失败(三方审计四十六轮发现二):交付已完成的
                 * 目标不删,取消如实传播;未交付才清半成品 */
                if (!delivered) {
                    runCatching { context.contentResolver.delete(uri, null, null) }
                }
                throw e
            } catch (e: Exception) {
                busy = null
                /* 发布失败清理目标(SWX-REC-02,未交付守卫=四十六轮
                 * 发现二):CreateDocument 已在目标位置造出文件,解密
                 * 或交付任一失败都删掉,不给用户留下空/半成品;交付
                 * 完成的目标不在此列;SAF delete 对自建文档有效,
                 * 失败静默(尽力而为) */
                if (!delivered) {
                    runCatching { context.contentResolver.delete(uri, null, null) }
                }
                Toast.makeText(
                    context,
                    SessionManager.stableError(context.getString(R.string.err_decrypt_failed), e),
                    Toast.LENGTH_LONG,
                ).show()
            } finally {
                /* 交付收尾三路统一(批W);批X 二版:身份化清槽,槽仍属
                 *  本事务才动作,旧协程清新事务被结构挡死 */
                src.delete()
                ImportCoord.closeDeliver(session)
            }
        } else {
            /* 取消目标选择(SWX-REC-03):删快照终结事务(身份化,旋转
             *  重建后同样可达);槽缺失(已消费/被覆盖终结)而 uri 非空
             *  =防御分支,清理已创建的空目标不给用户留半成品(批W
             *  SWX-13) */
            if (uri != null) {
                runCatching { context.contentResolver.delete(uri, null, null) }
            }
            /* 用户取消选择且事务仍属我(gen 匹配):删快照终结
             *  (cancelDeliver 无条件删文件,批Y SWX-17——取走后
             *  槽已空,靠槽匹配删是泄漏路径);gen 不匹配=取错的
             *  是新事务会话(旧的已被覆盖终结)——放回槽令新事务
             *  回调照常消费交付(批AA SWX-24 终态:取出的会话必
             *  进终态,交付/取消/放回) */
            if (uri == null && session != null && session.gen == myPickGen) {
                ImportCoord.cancelDeliver(session)
            } else if (session != null && session.gen != myPickGen) {
                ImportCoord.restorePick(session)
            }
        }
    }

    /* 收文件 pass 1:SAF 选 .swx → 复制进私有快照 → 整流 hash(记账依据,
     * 三方审计五轮 09:hash/元数据/解密全读快照,杜绝提供器多次打开
     * 返回不同内容的 TOCTOU)→ 读文件名 → 直接进入导出目标选择。
     * 确认弹窗已移除(所有者指示):用户既然导入就是要解密,"账上没有"
     * 是首次收文件的常态,提示与二次确认都无意义 */
    val pickSwx = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) scope.launch {
            var snap: File? = null
            /* 已登记交付会话的持有(批AA SWX-23):launch 失败的
             *  catch 必须清槽,槽不被失败事务永久锁死 */
            var pending: ImportCoord.DeliverSession? = null
            try {
                busy = context.getString(R.string.busy_reading_name)
                /* SAF 收件与 ACTION_VIEW 同一套导入状态机(批V
                 *  SWX-09 起同锁串行;批W SWX-11/12):复制全链
                 *  IO,开流回调锁内执行,流生命周期由协调器 use
                 *  收口 */
                val s = ImportCoord.copyIn(
                    /* Provider 打开真取消(批AA SWX-21):Cancellation
                     *  Signal 注册给协调器,接管/销毁路径取消信号
                     *  解除 open 阻塞;openAssetFileDescriptor 是
                     *  openInputStream 的底层实现,等价替换带信号 */
                    open = { register ->
                        val signal = android.os.CancellationSignal()
                        register { signal.cancel() }
                        context.contentResolver.openAssetFileDescriptor(
                            uri, "r", signal,
                        )?.createInputStream() ?: error("SWX_E_META")
                    },
                    tmpDir = context.cacheDir,
                    /* 链身份(批Y SWX-19):SAF 链,页面销毁只终结本链 */
                    tag = ImportCoord.CHAIN_SAF,
                    /* 容器结构预检(批II,批DD 魔数前置勘误):SAF 链同享
                     *  "非火漆文件不整文件复制"——.swx 头 4B 是长度前
                     *  线,帧内 magic 传输掩码不可解(见 ImportCoord) */
                    expectSwx = true,
                )
                ImportCoord.claim(s)
                snap = s
                val hash = withContext(Dispatchers.IO) {
                    s.inputStream().use { SessionManager.inspectSwx(it) }
                }
                /* peekSwxMeta 触碰 handle 的 throwaway 导入,走会话串行
                 * 调度器(AUDIT-37);copyIn/inspect 不碰 handle,
                 * 留通用 IO */
                val meta = withContext(SessionManager.sessionDispatcher) {
                    s.inputStream().use { SessionManager.peekSwxMeta(it) }
                }
                /* 单请求纪律(批Z SWX-20):上一事务的选择器未返回
                 *  时挂起排队而非覆盖接管——回调只对应唯一 pending
                 *  事务,myPickGen 校验由此绑定启动事务 */
                ImportCoord.awaitDeliverFree()
                /* 交付会话开槽+代际记录(批W SWX-13;批Y SWX-15):
                 *  hash/peek 全部完成后一次写槽,跨旋转存续;SAF 与
                 *  注入两链共用;gen 记入 myPickGen 供回调校验 */
                val dSession = ImportCoord.openDeliver(s, hash, meta.size, meta.name)
                pending = dSession
                myPickGen = dSession.gen
                busy = null
                pickTarget.launch(meta.name)
            } catch (e: CancellationException) {
                /* 取消不是错误(批U SWX-07):清理半成品,静默重抛;
                 *  已开槽则连槽终结(批AA SWX-23) */
                busy = null
                snap?.delete()
                pending?.let { ImportCoord.cancelDeliver(it) }
                throw e
            } catch (e: Exception) {
                busy = null
                snap?.delete()
                /* launch 失败(选择器启动异常等)清槽(批AA SWX-23):
                 *  槽不被失败事务永久锁死;快照已亡的失效会话由
                 *  awaitDeliverFree 自愈兜底 */
                pending?.let { ImportCoord.cancelDeliver(it) }
                /* 页面已销毁(旋转/离开组合)的取消联动场景:supersede
                 *  令 read 以异常解除,此时 scope 已死,弹"读取失败"
                 *  属取消误报(批X 二版 SWX-14 附带);页面活着才提示;
                 *  结构预检败=不是火漆文件,err_not_swx 文案 */
                if (scope.isActive) {
                    val msg = when (e.message) {
                        "SWX_E_MAGIC" ->
                            context.getString(R.string.err_not_swx)
                        "SWX_E_FORMAT" ->
                            context.getString(R.string.err_no_session)
                        else ->
                            SessionManager.stableError(
                                context.getString(R.string.err_read_failed), e,
                            )
                    }
                    Toast.makeText(context, msg, Toast.LENGTH_LONG).show()
                }
            }
        }
    }

    fun doExit() {
        if (isSaved) {
            /* 退出走会话串行调度器(AUDIT-37 完整版):exitConversation
             * 内含 syncNow,与文件任务/后台同步同队列互斥 */
            scope.launch(SessionManager.sessionDispatcher) {
                SessionManager.exitConversation(context)
                withContext(Dispatchers.Main) { onExit() }
            }
        } else {
            saveDialog = true
        }
    }

    /* system back follows the same save-or-discard flow (§5) */
    androidx.activity.compose.BackHandler { doExit() }

    /* ACTION_VIEW 注入解密(批S):暂存快照(已在 MainActivity 复制+外
     *  层记录结构预检)走收件 pass1 的后半段——hash/元数据/目标选择
     *  与 SAF 收件完全同链;失败或文件缺失响亮报错并清理。一次性;
     *  进程死亡恢复的悬空路径由 exists 兜底自愈(启动清扫已删)。
     *  自我取消修复(真机反馈 2026-12-05,批S 潜伏至今):旧结构链
     *  开头即 onInjectDone()清 injectSwx→LaunchedEffect key 变 null
     *  →重组把在跑协程取消于第一个挂起点(hash 的 IO 转后台)→取
     *  消分支静默+删快照——无选择器/无气泡/无报错三症状同源;修=
     *  onInjectDone 移 finally(成功/失败/取消都清,协程存活期间
     *  key 恒定不再自斩) */
    LaunchedEffect(injectSwx) {
        val path = injectSwx ?: return@LaunchedEffect
        val f = java.io.File(path)
        if (!f.exists()) {
            Toast.makeText(
                context, context.getString(R.string.err_read_failed),
                Toast.LENGTH_LONG,
            ).show()
            onInjectDone()
            return@LaunchedEffect
        }
        /* 已登记交付会话的持有(批AA SWX-23):launch 失败的
         *  catch 必须清槽 */
        var pending: ImportCoord.DeliverSession? = null
        try {
            busy = context.getString(R.string.busy_reading_name)
            val hash = withContext(Dispatchers.IO) {
                f.inputStream().use { SessionManager.inspectSwx(it) }
            }
            /* peekSwxMeta 触碰 handle 的 throwaway 导入,走会话串行
             *  调度器(AUDIT-37),与 SAF 收件同款 */
            val meta = withContext(SessionManager.sessionDispatcher) {
                f.inputStream().use { SessionManager.peekSwxMeta(it) }
            }
            /* 单请求纪律(批Z SWX-20):上一事务的选择器未返回时
             *  挂起排队而非覆盖接管——回调只对应唯一 pending 事务 */
            ImportCoord.awaitDeliverFree()
            /* 交付会话开槽+代际记录(批W SWX-13;批Y SWX-15):SAF 与
             *  注入两链共用,hash/peek 完成后一次写槽,旋转无损 */
            val dSession = ImportCoord.openDeliver(f, hash, meta.size, meta.name)
            pending = dSession
            myPickGen = dSession.gen
            busy = null
            pickTarget.launch(meta.name)
        } catch (e: CancellationException) {
            /* 取消不是错误(批U SWX-07):清理半成品,静默重抛,
             *  不弹"读取失败";已开槽则连槽终结(批AA SWX-23) */
            busy = null
            f.delete()
            pending?.let { ImportCoord.cancelDeliver(it) }
            throw e
        } catch (e: Exception) {
            busy = null
            f.delete()
            /* launch 失败清槽(批AA SWX-23) */
            pending?.let { ImportCoord.cancelDeliver(it) }
            /* 识别四态(批JJ 二十八轮审计五节,同 SAF 链):注入链复
             * 制已在 MainActivity 过预检,到这里的 SWX_E_FORMAT=
             * 结构过了但首帧解密失败(用户没有与发送方配对的会
             * 话,解掩后 magic 是垃圾)=err_no_session,不再误报
             * "读取失败" */
            val msg = when (e.message) {
                "SWX_E_MAGIC" ->
                    context.getString(R.string.err_not_swx)
                "SWX_E_FORMAT" ->
                    context.getString(R.string.err_no_session)
                else ->
                    SessionManager.stableError(
                        context.getString(R.string.err_read_failed), e,
                    )
            }
            Toast.makeText(context, msg, Toast.LENGTH_LONG).show()
        } finally {
            /* 自我取消修复(真机反馈 2026-12-05):消费通知移此——成功
             * launch 选择器/失败/取消三路都清 injectSwx,LaunchedEffect
             * 协程存活期间 key 恒定,不再被自己的消费通知触发重组取消
             * (旧结构:链开头清→key 变 null→在跑协程取消于 IO 挂起点
             * →静默删快照,无选择器无气泡无报错) */
            onInjectDone()
        }
    }

    Scaffold(
        topBar = {
            /* 标题居左(2026-11):紧邻返回;已保存会话点标题改名(§5) */
            TopAppBar(
                title = {
                    Text(
                        title,
                        modifier = when {
                            isSaved && onRenameTitle != null ->
                                Modifier.clickable { renameOpen = true }
                            /* 未保存会话:点题 = 命名并立即保存(第九批);
                             * 保存经 onLiveSaved 翻转 isSaved 后走改名 */
                            !isSaved && onLiveSaved != null ->
                                Modifier.clickable { saveNowOpen = true }
                            else -> Modifier
                        },
                    )
                },
                navigationIcon = {
                    IconButton(onClick = { doExit() }) {
                        Icon(
                            Icons.AutoMirrored.Filled.ArrowBack,
                            contentDescription = stringResource(R.string.chat_exit_cd),
                        )
                    }
                },
                actions = {
                    /* SAS 常驻仪表盘(§9):一直在,不需要点出来;点击放大核对 */
                    if (sas != null && sas.length == 9) {
                        TextButton(onClick = { sasOpen = true }) {
                            Text(
                                "${sas.substring(0, 3)} ${sas.substring(3, 6)} ${sas.substring(6, 9)}",
                                fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace,
                                style = MaterialTheme.typography.labelLarge,
                            )
                        }
                    }
                    /* 通用菜单(三横线):Shizuku 溢出菜单同款几何(第六批同步);
                     * 长度混淆 = 单行,开关与阈值合并为右侧下拉(所有者指示) */
                    Box {
                        var menuOpen by remember { mutableStateOf(false) }
                        var padOpen by remember { mutableStateOf(false) }
                        IconButton(onClick = { menuOpen = true }) {
                            Icon(Icons.Default.Menu, contentDescription = stringResource(R.string.chat_menu_cd))
                        }
                        OverflowMenu(
                            expanded = menuOpen,
                            onDismissRequest = {
                                menuOpen = false
                                padOpen = false
                            },
                        ) {
                            Box {
                                /* 行必须带菜单最小宽:外层菜单仅此一行,宽度跟随
                                 * 行内蕴宽度,不带最小宽会把标签和当前值挤到
                                 * 一起(真机反馈,第六批收尾) */
                                Row(
                                    Modifier
                                        .fillMaxWidth()
                                        .widthIn(min = OverflowMenuRowMinWidth)
                                        .heightIn(min = 48.dp)
                                        .clickable { padOpen = !padOpen }
                                        .padding(horizontal = 16.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Text(
                                        stringResource(R.string.menu_length_padding),
                                        style = MaterialTheme.typography.bodyLarge,
                                        modifier = Modifier.weight(1f),
                                    )
                                    /* 当前值:12sp 蓝色小字,与标签拉开层次
                                     * (所有者指示,第六批收尾) */
                                    Text(
                                        if (SessionManager.paddingEnabled) {
                                            SessionManager.paddingThreshold.toString()
                                        } else {
                                            stringResource(R.string.padding_off)
                                        },
                                        style = MaterialTheme.typography.labelMedium,
                                        color = accentBlue(),
                                    )
                                    Icon(
                                        Icons.Default.ArrowDropDown,
                                        contentDescription = null,
                                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                                /* 嵌套下拉:关闭 + 阈值档位(等比 ×1.82);选档后
                                 * 仅关闭本层——外层菜单留着,让用户看到新当前值
                                 * (真机反馈,第六批收尾) */
                                OverflowMenu(
                                    expanded = padOpen,
                                    onDismissRequest = { padOpen = false },
                                ) {
                                    OverflowMenuItem(stringResource(R.string.padding_off)) {
                                        scope.launch(SessionManager.sessionDispatcher) {
                                            SessionManager.setPadding(false, SessionManager.paddingThreshold)
                                        }
                                        padOpen = false
                                    }
                                    PAD_THRESHOLDS.forEach { t ->
                                        OverflowMenuItem(t.toString()) {
                                            scope.launch(SessionManager.sessionDispatcher) {
                                                SessionManager.setPadding(true, t)
                                            }
                                            padOpen = false
                                        }
                                    }
                                }
                            }
                        }
                    }
                },
            )
        },
    ) { padding ->
        Column(
            Modifier
                .fillMaxSize()
                .padding(padding)
                .imePadding(),
        ) {
            /* transcript */
            /* 点空白清除选择:Compose 无公开的 clearSelection API——
             * SelectionContainer 的选择随组合销毁而清。点列表空白
             * (或气泡卡片非文字区)→ epoch++ → 各气泡的选择容器经
             * key 强制重组,选择自然清空;文本上的 tap 被选择机制
             * 消费,不会冒泡到此处,拖选不受影响。
             * 点空白收面板(用户功能指示 2026-12-05,微信习惯):加号
             * 面板展开时点聊天区空白即收起——同回调叠加,子项(气泡/
             * 磁贴)消费的 tap 不冒泡到此,互不干扰 */
            var selectionEpoch by remember { mutableStateOf(0) }
            LazyColumn(
                state = listState,
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth()
                    .pointerInput(Unit) {
                        detectTapGestures {
                            selectionEpoch++
                            if (panelOpen) panelOpen = false
                        }
                    },
                contentPadding = PaddingValues(12.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                items(SessionManager.messages) { m ->
                    MessageBubble(m, selectionEpoch)
                }
                item { Spacer(Modifier.height(4.dp)) }
            }

            /* 统一输入栏(2026-11):收/发一体,粘贴即解密;解密按钮已删除 */
            Card(
                modifier = Modifier.fillMaxWidth().padding(12.dp),
                colors = CardDefaults.cardColors(
                    containerColor = MaterialTheme.colorScheme.primaryContainer,
                ),
            ) {
                Column(
                    Modifier.padding(10.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Row(
                        verticalAlignment = Alignment.Bottom,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        OutlinedTextField(
                            value = input,
                            onValueChange = { v ->
                                /* 上限截断(autofill parcel 闪退护栏,常量
                                 * 注释):超出保留前段,触顶提示一次,回落后复位 */
                                if (v.length <= INPUT_CHAR_LIMIT) {
                                    input = v
                                    limitNotified = false
                                } else {
                                    input = v.take(INPUT_CHAR_LIMIT)
                                    if (!limitNotified) {
                                        limitNotified = true
                                        Toast.makeText(
                                            context,
                                            context.getString(
                                                R.string.input_limit_toast, INPUT_CHAR_LIMIT,
                                            ),
                                            Toast.LENGTH_SHORT,
                                        ).show()
                                    }
                                }
                            },
                            modifier = Modifier.weight(0.8f),
                            label = { Text(stringResource(R.string.input_label)) },
                            minLines = 1,
                            maxLines = 5,
                            trailingIcon = { ClearFieldIcon(input) { input = "" } },
                        )
                        /* 右槽 0.2:空框 = "+",有字 = [加密并复制](微信式) */
                        if (input.isEmpty()) {
                            Button(
                                onClick = {
                                    keyboard?.hide()
                                    panelOpen = !panelOpen
                                },
                                modifier = Modifier.weight(0.2f),
                                contentPadding = PaddingValues(0.dp),
                            ) {
                                Icon(Icons.Default.Add, contentDescription = stringResource(R.string.plus_cd))
                            }
                        } else {
                            Button(
                                onClick = {
                                    /* 加密走会话串行调度器(审计遗留专项 AUDIT-37
                                     * 完整版):聊天操作与文件任务/后台同步收敛
                                     * 同一单线程队列,互斥从调度结构上成立 */
                                    scope.launch(SessionManager.sessionDispatcher) {
                                        val pieces = SessionManager.sealText(input)
                                        /* 屏蔽词重掷上限:如实提示(消息照发,伪装不中断) */
                                        if (SessionManager.lastSealBlockedLimited) {
                                            withContext(Dispatchers.Main) {
                                                Toast.makeText(
                                                    context,
                                                    context.getString(R.string.blocked_reroll_limited),
                                                    Toast.LENGTH_LONG,
                                                ).show()
                                            }
                                        }
                                        if (pieces.size == 1) {
                                            clipboard.setText(AnnotatedString(pieces[0]))
                                            withContext(Dispatchers.Main) {
                                                Toast.makeText(
                                                    context,
                                                    context.getString(R.string.sealed_toast_one),
                                                    Toast.LENGTH_SHORT,
                                                ).show()
                                            }
                                        } else {
                                            /* 逐片入剪贴板(所有者指示,2026-11,全面替换
                                             * 一次全复制——正常分片与混淆分片统一):
                                             * 先复制定位标记,再逐片写入——剪贴板历史
                                             * 依次积累,聊天软件里从剪贴板历史逐条粘贴
                                             * 发送(每片 ≤4000 字符,落在 IM 单条限制内,
                                             * 根治超长消息被截断)。标记仅供发送者在
                                             * 剪贴板历史中定位分片起点,属本地内容;
                                             * 片间 100ms 间隔稳住剪贴板监听时序 */
                                            clipboard.setText(
                                                AnnotatedString(
                                                    context.getString(R.string.file_pieces_marker),
                                                ),
                                            )
                                            pieces.forEach { p ->
                                                delay(100)
                                                clipboard.setText(AnnotatedString(p))
                                            }
                                            withContext(Dispatchers.Main) {
                                                Toast.makeText(
                                                    context,
                                                    context.getString(R.string.sealed_toast_many, pieces.size),
                                                    Toast.LENGTH_LONG,
                                                ).show()
                                            }
                                        }
                                        input = ""
                                        panelOpen = false
                                    }
                                },
                                modifier = Modifier.weight(0.2f),
                                contentPadding = PaddingValues(0.dp),
                            ) {
                                Icon(
                                    Icons.AutoMirrored.Filled.Send,
                                    contentDescription = stringResource(R.string.seal_cd),
                                )
                            }
                        }
                    }
                    if (openNote != null) {
                        Text(
                            openNote!!,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.tertiary,
                        )
                    }
                    /* "+"面板:可扩展入口磁贴(未来特殊消息往这里加格) */
                    if (panelOpen) {
                        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                            PanelTile(
                                icon = { Icon(Icons.Default.Attachment, contentDescription = null) },
                                label = stringResource(R.string.tile_send),
                                onClick = {
                                    panelOpen = false
                                    pickSource.launch(arrayOf("*/*"))
                                },
                            )
                            PanelTile(
                                icon = { Icon(Icons.Default.Lock, contentDescription = null) },
                                label = stringResource(R.string.tile_receive),
                                onClick = {
                                    panelOpen = false
                                    pickSwx.launch(arrayOf("*/*"))
                                },
                            )
                        }
                    }
                }
            }
        }
    }

    /* 会话内改名(§5:点顶栏名称;仅已保存会话,与首页长按共用弹窗) */
    if (renameOpen) {
        RenameSessionDialog(
            initialName = title,
            onDismiss = { renameOpen = false },
            onConfirm = { n -> onRenameTitle?.invoke(n) },
        )
    }

    /* SAS 放大核对(§9:大号数字点击即复制,二维码扫码;无按钮,
     * 点空白关闭——DismissRequest) */
    if (sasOpen && sas != null) {
        AlertDialog(
            onDismissRequest = { sasOpen = false },
            title = { Text(stringResource(R.string.sas_dialog_title)) },
            text = {
                Column(
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    SasDigits(
                        sas,
                        Modifier.clickable {
                            clipboard.setText(AnnotatedString(sas))
                            Toast.makeText(
                                context,
                                context.getString(R.string.sas_copied_toast),
                                Toast.LENGTH_SHORT,
                            ).show()
                        },
                    )
                    QrCode(content = sas)
                    /* 红字提示在二维码下方(第十批):标准+违约后果;
                     * 收尾:拆两行逐行居中(第一行较长,textAlign 保证
                     * 第二行不随块左对齐)、句号改叹号。核对方法与点击复制
                     * 说明撤除(点击行为保留,Toast 反馈) */
                    Text(
                        stringResource(R.string.sas_dialog_hint),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                        textAlign = TextAlign.Center,
                    )
                }
            },
            /* M3 要求 confirmButton 必传;空槽 = 无按钮,点空白关闭 */
            confirmButton = {},
        )
    }

    /* 未保存会话点顶栏标题:命名并立即保存(第九批,§6 第二保存入口)。
     * 保存后不离开对话继续聊(活会话与信封同钥,后续消息经 saved 路径
     * 记账);isSaved 翻转后退出不再弹保存窗——"已保存过不再打扰" */
    if (saveNowOpen) {
        var name by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { saveNowOpen = false },
            title = { Text(stringResource(R.string.save_now_title)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(stringResource(R.string.save_text))
                    OutlinedTextField(
                        value = name,
                        onValueChange = { name = it },
                        label = { Text(stringResource(R.string.save_name_label)) },
                        singleLine = true,
                    )
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        val finalName =
                            name.ifBlank { context.getString(R.string.unnamed_session) }
                        /* 会话串行调度器(AUDIT-37 完整版)。Toast 必须
                         * 主线程(真机反馈 2026-11:留在 IO 线程无
                         * Looper,保存成功后闪退,Can't toast on a
                         * thread that has not called Looper.prepare) */
                        scope.launch(SessionManager.sessionDispatcher) {
                            SessionManager.saveLiveAs(finalName, context)
                            withContext(Dispatchers.Main) {
                                saveNowOpen = false
                                onLiveSaved?.invoke(finalName)
                                Toast.makeText(
                                    context, context.getString(R.string.saved_toast), Toast.LENGTH_SHORT,
                                ).show()
                            }
                        }
                    },
                ) { Text(stringResource(R.string.save_btn)) }
            },
            dismissButton = {
                TextButton(onClick = { saveNowOpen = false }) {
                    Text(stringResource(R.string.common_cancel))
                }
            },
        )
    }

    /* exit: save-or-discard (unsaved only; §5/§6) */
    if (saveDialog) {
        var name by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { saveDialog = false },
            title = { Text(stringResource(R.string.save_title)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(stringResource(R.string.save_text))
                    OutlinedTextField(
                        value = name,
                        onValueChange = { name = it },
                        label = { Text(stringResource(R.string.save_name_label)) },
                        singleLine = true,
                    )
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        /* 会话串行调度器(AUDIT-37 完整版):保存+退出
                         * 同队列顺序执行。Toast 同回主线程(真机反馈
                         * 2026-11,与点题保存同款闪退) */
                        scope.launch(SessionManager.sessionDispatcher) {
                            SessionManager.saveLiveAs(
                                name.ifBlank { context.getString(R.string.unnamed_session) }, context,
                            )
                            SessionManager.exitConversation(context)
                            withContext(Dispatchers.Main) {
                                saveDialog = false
                                onExit()
                                Toast.makeText(
                                    context, context.getString(R.string.saved_toast), Toast.LENGTH_SHORT,
                                ).show()
                            }
                        }
                    },
                ) { Text(stringResource(R.string.save_btn)) }
            },
            dismissButton = {
                TextButton(onClick = {
                    /* 会话串行调度器(AUDIT-37 完整版) */
                    scope.launch(SessionManager.sessionDispatcher) {
                        SessionManager.exitConversation(context)
                        withContext(Dispatchers.Main) {
                            saveDialog = false
                            onExit()
                        }
                    }
                }) { Text(stringResource(R.string.discard_btn)) }
            },
        )
    }

    busy?.let { b ->
        AlertDialog(
            onDismissRequest = {},
            title = { Text(b) },
            text = { Text(stringResource(R.string.busy_please_wait)) },
            confirmButton = {},
        )
    }
}

@Composable
private fun MessageBubble(m: UiMessage, selectionEpoch: Int) {
    val mine = m.dir == DIR_SENT
    Box(
        Modifier.fillMaxWidth(),
        contentAlignment = if (mine) Alignment.CenterEnd else Alignment.CenterStart,
    ) {
        Card(
            modifier = Modifier.widthIn(max = 320.dp),
            colors = CardDefaults.cardColors(
                containerColor = if (mine) MaterialTheme.colorScheme.primaryContainer
                else MaterialTheme.colorScheme.surfaceVariant,
            ),
        ) {
            Column(Modifier.padding(10.dp)) {
                /* 长按选择/复制正文:SelectionContainer 逐气泡包裹——
                 * 整列合包在 LazyColumn 复用下会丢选择状态;时间戳与
                 * 分片徽标留在容器外,复制不带时间。收发两侧正文均为
                 * 明文(UiMessage.text;密文片 pieces 只作徽标与持久化),
                 * 选择复制走系统剪贴板,与既有"复制到 IM"同一信任边界。 */
                key(selectionEpoch) {
                    SelectionContainer {
                        Text(m.text, style = MaterialTheme.typography.bodyMedium)
                    }
                }
                Text(
                    DateFormat.getTimeInstance(DateFormat.SHORT).format(Date(m.ts)) +
                        if (m.pieces.size > 1) {
                            stringResource(R.string.chat_pieces_badge, m.pieces.size)
                        } else "",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

/** "+"面板入口磁贴(微信式):方形图标 + 标签;未来特殊消息加格即可。 */
@Composable
private fun PanelTile(
    icon: @Composable () -> Unit,
    label: String,
    onClick: () -> Unit,
) {
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        modifier = Modifier
            .clip(RoundedCornerShape(12.dp))
            .clickable(onClick = onClick)
            .padding(4.dp),
    ) {
        Box(
            Modifier
                .size(52.dp)
                .clip(RoundedCornerShape(12.dp))
                .background(MaterialTheme.colorScheme.surface.copy(alpha = 0.45f)),
            contentAlignment = Alignment.Center,
        ) { icon() }
        Spacer(Modifier.height(4.dp))
        Text(label, style = MaterialTheme.typography.labelMedium)
    }
}
