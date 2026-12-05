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

import android.content.ContentResolver
import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import java.io.File
import kotlin.coroutines.cancellation.CancellationException
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import sealing.wax.store.Persistence
import sealing.wax.ui.ChatScreen
import sealing.wax.ui.DecryptPickScreen
import sealing.wax.ui.HomeScreen
import sealing.wax.ui.JoinSessionScreen
import sealing.wax.ui.NewSessionScreen
import sealing.wax.ui.OpenSourceScreen
import sealing.wax.ui.PublicSessionScreen
import sealing.wax.ui.SessionListState
import sealing.wax.ui.SettingsScreen
import sealing.wax.ui.theme.SealingWaxTheme

/** 导航:无导航库,一个密封类 + 返回处理足够。 */
private sealed interface Dest {
    data object Home : Dest
    data object NewSession : Dest
    data object JoinSession : Dest
    data object Chat : Dest
    data object OpenSource : Dest
    data object Settings : Dest
    /* 公共会话运营屏(§5):打开即武装,返回即焚毁 */
    data class Public(val id: String, val name: String) : Dest
    /* 选会话解密页(批S):file = ACTION_VIEW 暂存快照绝对路径 */
    data class DecryptPick(val file: String) : Dest
}

/** dest 的 Bundle 序列化(真机反馈修复 2026-12):横竖屏切换 = Activity
 * 重建,普通 remember 令导航回 Home——会话本体(Singleton + native
 * handle)其实存活,丢的只是 UI 入口;未保存会话从此不可再入(free
 * Conversation 在下次开新会话时销毁它)。rememberSaveable + 本 Saver
 * 令旋转后回到原屏原会话。Public(id,name) 序列化为三元素列表
 * (name 含任意字符无转义歧义)。 */
private val DestSaver: androidx.compose.runtime.saveable.Saver<Dest, Any> =
    androidx.compose.runtime.saveable.Saver(
        save = { d ->
            when (d) {
                Dest.Home -> "home"
                Dest.NewSession -> "new"
                Dest.JoinSession -> "join"
                Dest.Chat -> "chat"
                Dest.OpenSource -> "oss"
                Dest.Settings -> "set"
                is Dest.Public -> listOf("pub", d.id, d.name)
                is Dest.DecryptPick -> listOf("dpk", d.file)
            }
        },
        restore = { v ->
            when (v) {
                "home" -> Dest.Home
                "new" -> Dest.NewSession
                "join" -> Dest.JoinSession
                "chat" -> Dest.Chat
                "oss" -> Dest.OpenSource
                "set" -> Dest.Settings
                else -> (v as? List<*>)?.let { l ->
                    when {
                        l.size == 3 && l[0] == "pub" ->
                            Dest.Public(l[1] as String, l[2] as String)
                        l.size == 2 && l[0] == "dpk" ->
                            Dest.DecryptPick(l[1] as String)
                        else -> null
                    }
                }
            }
        },
    )

/** 屏深(转场方向判定):首页 0 → 二级屏 1 → 对话屏 2。变深 = 前进
 *  (新屏右入、旧屏左出);变浅 = 反向。导航是严格线性层级(无交叉跳转),
 *  深度模型无歧义;同级切换(理论不可达)按返回处理。 */
private fun navDepth(d: Dest): Int = when (d) {
    Dest.Home -> 0
    Dest.Chat -> 2
    else -> 1
}

/** 全局转场(2026-11 所有者指示):进入任何界面 = 下一屏自右向左滑入,
 *  退出相反;位移伴轻淡入淡出,300ms 常规节奏与主流 IM 一致。 */
private const val NAV_TRANSITION_MS = 300

class MainActivity : ComponentActivity() {

    companion object {
        /** 进程级一次性清扫标志(十二轮批T SWX-NEW-02):解密暂存清扫
         *  只在进程真启动执行一次——旋转/配置重建不重复执行,否则
         *  会删掉 DecryptPick/ChatScreen 正引用的 swxin*.tmp(重建
         *  恢复的 Dest 仍指它,选会话/注入时才报错);进程死亡重启
         *  标志归零,残留清扫恢复既有语义 */
        @Volatile
        private var stagedCleanedOnce = false

        /** 进程级导入协调锚点(十三轮批U SWX-02,审计建议 Import
         *  Coordinator 的最小形态):批T 的所有权登记是 Activity
         *  实例字段,旋转重建即清零——新实例 activeSnapPath=null,
         *  恢复的 DecryptPick 所引旧快照失去所有者,新 intent 清理
         *  不到,泄漏在 cache(stagedCleanedOnce 已置位,清扫不补)。
         *  导入全状态升进程级(stagedCleanedOnce 同款先例),不新建
         *  协调类——只搬生命周期不降险,字段+单槽语义即协调器 */

        /** 进程级导入作用域(批U):导入不绑 Activity lifecycleScope
         *  ——旋转/重建销毁 Activity 即取消在途复制;先例=Session
         *  Manager.sessionScope。Main 上下文只写 Compose 状态,
         *  重活全在 withContext(IO) */
        private val importScope = kotlinx.coroutines.CoroutineScope(
            kotlinx.coroutines.SupervisorJob() + Dispatchers.Main
        )

        /** ACTION_VIEW 暂存快照待选信号(批S):静态 Compose 状态,
         *  App 观察并导航 DecryptPick;旋转前完成的导入,重建后的
         *  新实例照常观察到;进程死亡由启动清扫兜底,恢复的
         *  DecryptPick 指向缺失文件时注入流程响亮报错自愈 */
        var pendingViewFile by mutableStateOf<String?>(null)
            private set

        /** 活跃快照所有权登记(十二轮批T SWX-NEW-01):pendingViewFile
         *  被 App 消费后即置 null,路径权威移交 Dest——但新 intent
         *  到达时仍需能清理已移交的旧快照(中心化所有权,不能只依赖
         *  待选态)。覆盖移交中的 DecryptPick 与移交后的任何 Dest */
        @Volatile
        private var activeSnapPath: String? = null

        /** 单任务导入状态机(十二轮批T SWX-NEW-01):同一时刻至多一个
         *  接收任务——新 intent 取消旧 Job+删旧快照;代际号防旧任务
         *  完成晚于新任务时覆盖新导航(所有写状态点带代检查)。
         *  批V(十四轮):串行与流登记移交 ImportCoord(Mutex 结构
         *  封死三连发竞态),Job 字段只管导航代际 */
        private var viewJob: kotlinx.coroutines.Job? = null
        private var viewGen = 0

        /** App 侧消费导航信号(批S):触发态清零,路径权威移交 Dest */
        fun consumePendingView() {
            pendingViewFile = null
        }

        /** 快照所有权登记收口(十二轮批T SWX-NEW-01):DecryptPick
         *  弃单(快照已物理删除)后由 App 侧调用,登记路径匹配时清零
         *  ——悬空登记不携带语义,长存到下个 intent 只是多余的
         *  delete no-op */
        fun clearActiveSnap(path: String) {
            if (activeSnapPath == path) activeSnapPath = null
        }
    }

    /** ACTION_VIEW 接收(批S,所有者裁决全类型匹配):content URI 复制
     *  进私有快照(随机名防路径逃逸既有语义)+ 外层记录结构预检(零句柄)
     *  ——非火漆文件响亮提示并删暂存;成功置位待选会话状态。密钥不
     *  经 intent,产物只写用户手选 SAF 目标。
     *  批T(十二轮):单槽后到覆盖+代际防覆盖+finally 结构清理。
     *  批U(十三轮):scheme 双层拦截;所有权/导入升进程级。
     *  批V(十四轮):①Mutex 互斥(SWX-08)——join 链可被中间取消
     *  断开,三连发竞态结构封死:协调器锁等待可取消,持锁任务
     *  不退出谁都进不了复制段;②copyIn/claim(SWX-09)——快照
     *  创建即登记在途表,交接窗口孤儿必被下次回收;③预检通过
     *  才替换旧快照(SWX-10)——坏文件只删自己,有效导入不受损。
     *  批W(十五轮):复制全链 IO(SWX-11,主线程只剩可取消等待,
     *  onNewIntent/supersede 随时可达,慢速 provider 下取消接管
     *  依然即时)+开流回调化(SWX-12,流生命周期由协调器 use 收
     *  口,等锁取消时开流零执行) */
    private fun handleViewIntent(intent: Intent?) {
        val uri = intent?.data ?: return
        if (intent.action != Intent.ACTION_VIEW) return
        /* 运行时 scheme 边界(SWX-03):Manifest 过滤器只约束隐式
         *  Intent,导出组件可被显式调用,两道墙都要有 */
        if (uri.scheme != ContentResolver.SCHEME_CONTENT) return
        /* 忙时拒绝(批LL 三十轮所有者裁决"认真只做一件事"):导入
         * 进行中=忽略新 ACTION_VIEW 请求——旧"后到覆盖"语义(viewGen++
         * +cancel+supersede)令恶意 intent 可打断正在进行的合法导入
         * (三十轮 P3 点名);导入秒级完成,用户重发即恢复;不打断
         * =快照替换/清理段只在空闲时执行 */
        if (viewJob?.isActive == true) return
        val app = applicationContext
        val gen = ++viewGen
        viewJob?.cancel()
        /* close 当前活动流(SWX-01 语义,批V 移交协调器):阻塞 read
         *  以异常解除,旧任务走异常清理退出后释放协调器锁;
         *  SWX-10:不再先删旧快照——新文件预检通过才替换 */
        ImportCoord.supersede()
        viewJob = importScope.launch {
            if (gen != viewGen) return@launch
            var snap: File? = null
            var transferred = false
            try {
                val s = ImportCoord.copyIn(
                    /* 开流回调(批W SWX-12;批AA SWX-21 真取消):
                     *  CancellationSignal 注册给协调器,接管/销毁路径
                     *  取消信号解除 provider open 阻塞;
                     *  openAssetFileDescriptor 是 openInputStream 的
                     *  底层实现,等价替换带信号 */
                    open = { register ->
                        val signal = android.os.CancellationSignal()
                        register { signal.cancel() }
                        app.contentResolver.openAssetFileDescriptor(uri, "r", signal)
                            ?.createInputStream() ?: error("SWX_E_META")
                    },
                    tmpDir = app.cacheDir,
                    /* 链身份(批Y SWX-19):ACTION_VIEW 链,SAF 页面
                     *  销毁的 supersedeTag 不误伤本链导入 */
                    tag = ImportCoord.CHAIN_ACTION_VIEW,
                    /* 容器结构预检(批II,批DD 魔数前置勘误):复制开始前
                     *  即验首记录长度合法域——.swx 头 4B 是长度前缀,
                     *  帧内 magic 在传输掩码区不可解(详见 ImportCoord
                     *  copyIn 注释);非火漆文件不再复制整文件后才被拒,
                     *  导出组件的"任意大文件都复制"资源面收窄 */
                    expectSwx = true,
                )
                /* 所有权移交本任务局部(SWX-09):copyIn 返回即赋值,
                 *  同步代码无挂起点,取消只可能发生在 copyIn 内部
                 *  ——那里的孤儿由下次 copyIn 锁内回收 */
                ImportCoord.claim(s)
                snap = s
                /* 代检查:晚完成的旧任务不得覆盖新任务的导航(批T) */
                if (gen != viewGen) return@launch
                /* 原子替换(SWX-10):预检通过才接管——替换点顺带删
                 *  旧快照,替换前 DecryptPick/待选信号仍指有效旧文
                 *  件;坏文件只被自己的 finally 删除,旧状态无损 */
                activeSnapPath?.takeIf { it != s.absolutePath }?.let { File(it).delete() }
                activeSnapPath = s.absolutePath
                pendingViewFile = s.absolutePath
                transferred = true
            } catch (e: CancellationException) {
                /* 取消不是错误(批U SWX-07):静默重抛,finally 兜底 */
                throw e
            } catch (e: Exception) {
                if (gen == viewGen) {
                    /* 结构预检败=不是火漆文件(批DD 起),其余按稳定码
                     *  错误呈现 */
                    val msg = if (e.message == "SWX_E_MAGIC") {
                        app.getString(R.string.err_not_swx)
                    } else {
                        SessionManager.stableError(
                            app.getString(R.string.err_read_failed), e,
                        )
                    }
                    Toast.makeText(app, msg, Toast.LENGTH_LONG).show()
                }
            } finally {
                /* NEW-04(批T):预检/读异常/被取代路径,未移交的快照
                 *  一律删除,不依赖下次启动清扫 */
                if (!transferred) snap?.delete()
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        /* singleTask 下已运行实例经此接收后续 VIEW intent;同步
         *  Activity intent(十二轮批T NEW-02):否则重建时 getIntent()
         *  仍返回旧的启动/桌面 Intent,重复消费错误的 URI */
        setIntent(intent)
        handleViewIntent(intent)
    }

    /* 退出清理(批KK 二十九轮 P3-1,审计"ACTION_VIEW 导入任务可能在
     * Activity 结束后继续运行"):importScope 进程级(批U,防旋转取消
     * 在途复制)的代价是用户真实退出时无清理——①后台继续复制最多
     * 1GiB ②静态 pendingViewFile 污染下次启动导航。onDestroy 只对
     * isFinishing(真实退出:返回键/完成)生效——旋转/配置重建
     * isFinishing=false 不触发,批U"旋转不取消复制"语义无损。
     * 清理动作=终结整条链:代际失效(晚完成任务写状态点带代检查,
     * viewGen++ 后其检查必假)+取消 Job+supersedeTag 终结链与在途流
     * (锁内取消信号解除 provider 阻塞)+删活跃快照+清登记与待选 */
    override fun onDestroy() {
        if (isFinishing) {
            viewGen++
            viewJob?.cancel()
            ImportCoord.supersedeTag(ImportCoord.CHAIN_ACTION_VIEW)
            activeSnapPath?.let { java.io.File(it).delete() }
            activeSnapPath = null
            pendingViewFile = null
        }
        super.onDestroy()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        /* 截屏保护:禁截屏与最近任务缩略图 (§9) */
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE,
        )
        enableEdgeToEdge()

        /* 永久隐藏状态栏(根治,所有者决策 2026-11):本机 ROM 的最近任务
         * 缩略图为整屏捕获——FLAG_SECURE 只能挡住应用区域,实况状态栏
         * 属系统层照常入镜,形成顶部黑条(TaskDescription 透明系统栏、
         * setRecentsScreenshotEnabled + 退后台瞬时隐藏两轮缓解均真机
         * 无效,已撤销,调查全程见 README_AGENT §15)。永久隐藏后
         * insets 归零,缩略图全白;从屏幕顶部下滑可临时唤出状态栏
         * (Transient 覆盖,不触发重排版)。 */
        WindowCompat.getInsetsController(window, window.decorView).apply {
            hide(WindowInsetsCompat.Type.statusBars())
            systemBarsBehavior =
                WindowInsetsControllerCompat.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE
        }

        SessionManager.appContext = applicationContext
        /* 上次遗留的分享暂存清掉;密文缓存不该比会话活得更久 */
        SessionManager.clearShareStaging()
        /* 解密暂存与收件快照残留清扫(十五轮 AUDIT-35;十六轮 C 项
         *  根治后收旧残留;二十七轮扩展 swxin*.tmp 收件密文快照)。
         *  进程级一次门(十二轮批T NEW-02):旋转/配置重建不得重复
         *  执行——DecryptPick/ChatScreen 正引用的 swxin*.tmp 会被
         *  删掉,重建恢复的 Dest 指向悬空路径;进程死亡重启标志
         *  归零,清扫恢复既有残留回收语义 */
        if (!stagedCleanedOnce) {
            SessionManager.clearDecryptStaging()
            stagedCleanedOnce = true
        }
        /* 启动孤儿清扫(十三轮审计建议C,十四轮 AUDIT-24 收口):无信封
         *  的 session 目录(崩溃残留/删除清理失败残留)不可见且不会再
         *  变合法,启动时回收。**onCreate 主线程直接调用**——不进
         *  异步 IO 协程:异步清扫与 UI 创建路径交叠时,扫描到"刚
         *  mkdirs 还没写信封"的目录会误判孤儿删除(竞态窗口);
         *  主线程串行调用令清扫在时序上先于一切 UI 操作,竞态结构
         *  不可能存在(合项目主线程串行哲学,openSaved/listSessions
         *  同款先例;量级=几十目录 listFiles+exists,毫秒级) */
        Persistence.clearOrphanSessions(applicationContext)

        /* ACTION_VIEW 冷启动入口(批S):暂存+预检后进选会话页。
         *  重建门控(十二轮批T NEW-02):旋转/配置重建跳过——恢复的
         *  DecryptPick 同进程快照仍可用,重复消费旧 VIEW intent
         *  会重复复制并覆盖用户当前流程 */
        if (savedInstanceState == null) {
            handleViewIntent(intent)
        }

        setContent {
            SealingWaxTheme {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background,
                ) {
                    App()
                }
            }
        }
    }

    override fun onStop() {
        super.onStop()
        /* §4 同步时机:进入后台(切 IM 是常态,后台被杀是常态)。
         * 十五轮 AUDIT-37:改派发会话串行调度器(异步)——此前主线程
         * 直调与 Dispatchers.IO 上的文件任务并发触碰同一 handle;
         * 异步化丢一次同步的安全前提由每消息先落盘高水位(38)+循环
         * 预支(36)兜底,进程被杀则回到未同步残余(预支段覆盖发送
         * 侧,接收侧已即时落盘)。十六轮生命周期修正:挂进程级
         * sessionScope 而非 Activity lifecycleScope——旋转/重建销毁
         * Activity 不得取消排队中的同步,否则 dirty 历史/账本/改名/
         * 填充设置丢失落盘时机 */
        SessionManager.sessionScope.launch {
            SessionManager.syncNow(applicationContext)
        }
    }
}

@Composable
private fun App() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var dest by rememberSaveable(stateSaver = DestSaver) { mutableStateOf<Dest>(Dest.Home) }
    var chatTitle by rememberSaveable { mutableStateOf(context.getString(R.string.chat_default_title)) }
    var chatSaved by rememberSaveable { mutableStateOf(false) }
    /* listState 不入 saveable:重建后回 Loading 态,由下方
     * LaunchedEffect 自动重读;列表数据本就该刷新(后台可能已同步
     * 或改名),恢复旧快照没有意义 */
    var listState by remember { mutableStateOf<SessionListState>(SessionListState.Loading) }
    /* Chat 注入暂存(批S):DecryptPick 选定会话后随 dest=Chat 传入,
     * ChatScreen 消费(注入解密发起)后回调清除,避免重组重复触发 */
    var chatInject by rememberSaveable { mutableStateOf<String?>(null) }
    /* DecryptPick 来源(十二轮批T NEW-03):从 Chat 进入时,弃单返回
     *  原对话而非首页——否则未保存会话失去 UI 入口(首页不展示未
     *  保存会话,下次开新会话即被 freeConversation 释放);saveable
     *  令旋转重建后弃单仍能回到来源对话 */
    var decryptFromChat by rememberSaveable { mutableStateOf(false) }

    /* ACTION_VIEW 暂存就绪(批S):导航进选会话页;路径权威在 Dest 里,
     * companion 触发信号导航后即清。批U(十三轮):状态进程级,不再持
     * activity 引用,旋转前完成的导入重建后照常观察;来源用 when 保留
     * (SWX-04):连续请求在 DecryptPick 之上互相替换时不覆盖最初来源,
     * 取消仍回原对话 */
    LaunchedEffect(MainActivity.pendingViewFile) {
        MainActivity.pendingViewFile?.let { f ->
            MainActivity.consumePendingView()
            decryptFromChat = when (dest) {
                Dest.Chat -> true
                /* 连续外部请求:保留最初来源,只换文件 */
                is Dest.DecryptPick -> decryptFromChat
                else -> false
            }
            dest = Dest.DecryptPick(f)
        }
    }

    /* 读取是一个显式状态机,空列表只在 Ready 里有意义——"还在加载"与
     * "读不出来"不再伪装成"没有会话"(真机反馈 2026-11 的结构性修复)。
     * 加载在 Loading 态内保持耐心:目录在而列表空 = 瞬时失败(冷启动
     * 极早期 Tink/Keystore 首次初始化可能未热),退避重试后才判 Failed */
    fun reload() {
        scope.launch {
            listState = SessionListState.Loading
            var list = withContext(Dispatchers.IO) { Persistence.listSessions(context) }
            var publics = withContext(Dispatchers.IO) { Persistence.listPublicSessions(context) }
            var failed = list.isEmpty() && publics.isEmpty() &&
                    withContext(Dispatchers.IO) { Persistence.sessionDirCount(context) } > 0
            var attempt = 0
            while (failed && attempt < 3) {
                attempt++
                delay(300L * attempt)    /* 300 / 600 / 900ms,加载动画之下 */
                list = withContext(Dispatchers.IO) { Persistence.listSessions(context) }
                publics = withContext(Dispatchers.IO) { Persistence.listPublicSessions(context) }
                failed = list.isEmpty() && publics.isEmpty() &&
                        withContext(Dispatchers.IO) {
                            Persistence.sessionDirCount(context)
                        } > 0
            }
            listState = if (failed) SessionListState.Failed
                       else SessionListState.Ready(list, publics)
        }
    }

    fun goHome() {
        dest = Dest.Home
        reload()
    }

    /* 双触发:首次组合开读;此后每次 ON_RESUME 仅对 Failed 自动重试
     * (Ready 时不刷——切 IM 返回不该闪加载态;Loading 中不重复开读) */
    LaunchedEffect(Unit) { reload() }
    val owner = LocalContext.current as? ComponentActivity
    DisposableEffect(owner) {
        val obs = LifecycleEventObserver { _, e ->
            if (e == Lifecycle.Event.ON_RESUME &&
                listState is SessionListState.Failed
            ) {
                reload()
            }
        }
        owner?.lifecycle?.addObserver(obs)
        onDispose { owner?.lifecycle?.removeObserver(obs) }
    }

    /* 全局转场(2026-11):前进 = 新屏右入旧屏左出;返回反向。方向按屏深
     * 判定(见 navDepth),导航严格线性层级,无歧义。 */
    AnimatedContent(
        targetState = dest,
        transitionSpec = {
            val forward = navDepth(targetState) >= navDepth(initialState)
            val spec = tween<Float>(NAV_TRANSITION_MS)
            val specOff = tween<androidx.compose.ui.unit.IntOffset>(NAV_TRANSITION_MS)
            if (forward) {
                (slideInHorizontally(specOff) { it } + fadeIn(spec)) togetherWith
                    (slideOutHorizontally(specOff) { -it } + fadeOut(spec))
            } else {
                (slideInHorizontally(specOff) { -it } + fadeIn(spec)) togetherWith
                    (slideOutHorizontally(specOff) { it } + fadeOut(spec))
            }
        },
        label = "nav",
    ) { d ->
        when (d) {
        Dest.Home -> {
            /* 退出 App:直接清零,无弹窗 (§5) —— 未保存会话随进程消失。
             * 首页不拦截返回:系统返回直接回桌面,Android 14+ 播放预测性
             * 返回动画(缩回图标);自己 finish() 会吃掉系统动画(第八批) */
            HomeScreen(
                state = listState,
                onRetryLoad = { reload() },
                onNewSession = { dest = Dest.NewSession },
                onJoinSession = { dest = Dest.JoinSession },
                onOpenSession = { id ->
                    /* 会话串行调度器(AUDIT-37 完整版):openSaved 的
                     * freeConversation/importState 必须与排队中的
                     * syncNow 同队列顺序执行——并发释放/使用 handle
                     * 是 native UAF 面 */
                    scope.launch {
                        val opened = runCatching {
                            withContext(SessionManager.sessionDispatcher) {
                                SessionManager.openSaved(context, id)
                            }
                        }
                        opened
                            .onSuccess {
                                chatTitle = SessionManager.saved?.name
                                    ?: context.getString(R.string.chat_default_title)
                                chatSaved = true
                                dest = Dest.Chat
                            }
                            .onFailure {
                                Toast.makeText(
                                    context,
                                    SessionManager.stableError(
                                        context.getString(R.string.err_open_failed), it,
                                    ),
                                    Toast.LENGTH_LONG,
                                ).show()
                            }
                    }
                },
                onRenameSession = { s, name ->
                    /* 首页改删统一进会话队列(十七轮 AUDIT-44 一刀切界定);
                     *  改名收敛到持久化层(二十一轮 AUDIT-68):层内
                     *  finally 清零解密出的 stateBlob,调用方不再
                     *  自觉处理密钥材料 */
                    scope.launch {
                        withContext(SessionManager.sessionDispatcher) {
                            Persistence.renameSession(context, s.id, name)
                        }
                        reload()
                    }
                },
                onDeleteSession = { s ->
                    scope.launch {
                        /* 删除失败如实提示(十二轮 AUDIT-23):门/会话保留可重试;
                         * 删除进会话队列(十七轮 AUDIT-44 统一界定) */
                        val ok = withContext(SessionManager.sessionDispatcher) {
                            Persistence.deleteSession(context, s.id)
                        }
                        if (!ok) {
                            Toast.makeText(
                                context,
                                context.getString(R.string.err_delete_failed),
                                Toast.LENGTH_LONG,
                            ).show()
                        }
                        reload()
                    }
                },
                onOpenPublic = { p ->
                    dest = Dest.Public(p.id, p.name)
                },
                onRenamePublic = { p, name ->
                    /* 同 onRenameSession:队列+改名收敛到层(二十一轮
                     *  AUDIT-68,gateSeed/gateSecret 层内清零);坏账本
                     *  门保存被拒(批N SWX_E_LEDGER)如实提示 */
                    scope.launch {
                        runCatching {
                            withContext(SessionManager.sessionDispatcher) {
                                Persistence.renamePublicSession(context, p.id, name)
                            }
                        }.onFailure { e ->
                            Toast.makeText(
                                context,
                                if (e.message == "SWX_E_LEDGER") {
                                    context.getString(R.string.pair_gate_ledger_bad)
                                } else {
                                    context.getString(R.string.err_rename_failed)
                                },
                                Toast.LENGTH_LONG,
                            ).show()
                        }
                        reload()
                    }
                },
                onDeletePublic = { p ->
                    scope.launch {
                        /* 删除失败如实提示(十二轮 AUDIT-23):门与台账完整保留可重试;
                         * 删除进会话队列(十七轮 AUDIT-44 统一界定) */
                        val ok = withContext(SessionManager.sessionDispatcher) {
                            Persistence.deleteSession(context, p.id)
                        }
                        if (!ok) {
                            Toast.makeText(
                                context,
                                context.getString(R.string.err_delete_failed),
                                Toast.LENGTH_LONG,
                            ).show()
                        }
                        reload()
                    }
                },
                onOpenSource = { dest = Dest.OpenSource },
                onSettings = { dest = Dest.Settings },
            )
        }

        Dest.Settings -> {
            BackHandler { goHome() }
            SettingsScreen(onBack = { goHome() })
        }

        Dest.OpenSource -> {
            BackHandler { goHome() }
            OpenSourceScreen(onBack = { goHome() })
        }

        Dest.NewSession -> {
            BackHandler {
                scope.launch(SessionManager.sessionDispatcher) {
                    SessionManager.abortPairing()
                }
                goHome()
            }
            NewSessionScreen(
                onBack = { goHome() },
                onPaired = {
                    /* PAKE finished and the confirm verified: straight to chat;
                     * SAS rides the top bar (§5: 无确认页) */
                    scope.launch(SessionManager.sessionDispatcher) {
                        SessionManager.beginConversation()
                    }
                    chatTitle = context.getString(R.string.unnamed_session)
                    chatSaved = false
                    dest = Dest.Chat
                },
                /* 公共会话创建即显式保存(§6):回首页见置顶卡,复制静态码
                 *  进简介(所有者定稿流程) */
                onPublicCreated = { goHome() },
            )
        }

        Dest.JoinSession -> {
            BackHandler {
                scope.launch(SessionManager.sessionDispatcher) {
                    SessionManager.abortPairing()
                }
                goHome()
            }
            JoinSessionScreen(
                onBack = { goHome() },
                onJoined = {
                    scope.launch(SessionManager.sessionDispatcher) {
                        SessionManager.beginConversation()
                    }
                    chatTitle = context.getString(R.string.unnamed_session)
                    chatSaved = false
                    dest = Dest.Chat
                },
            )
        }

        is Dest.Public -> {
            /* 转场期间退场屏仍存活 300ms(AnimatedContent 出场组合):分支必须
             * 读 lambda 参数 d——本屏自己的 dest 快照;读外层 dest 状态会在
             * 导航切换时把 Home 强转 Public(真机崩溃 2026-11)。d 是局部参数,
             * 本可 smart-cast,显式取局部保持与旧写法一致 */
            val pub = d as Dest.Public
            /* 返回 = 焚毁武装(§5):ctx 即焚,对象长存,下次打开再武装。
             * 系统返回与顶栏箭头同语义 */
            BackHandler {
                scope.launch(SessionManager.sessionDispatcher) {
                    SessionManager.abortPairing()
                }
                goHome()
            }
            PublicSessionScreen(
                id = pub.id,
                name = pub.name,
                onBack = {
                    scope.launch(SessionManager.sessionDispatcher) {
                        SessionManager.abortPairing()
                    }
                    goHome()
                },
                /* 粘贴即配对成功:armed ctx 毕业为普通客户会话,直接进对话
                 * (SAS 顶栏常驻;退出保存命名走全体会话共同法律) */
                onClientPaired = {
                    scope.launch(SessionManager.sessionDispatcher) {
                        SessionManager.beginConversation()
                    }
                    chatTitle = context.getString(R.string.unnamed_session)
                    chatSaved = false
                    dest = Dest.Chat
                },
                /* 点题改名:直写信封;首页回读拿新名(运营打磨批)。
                 *  队列化+改名收敛到层(二十一轮 AUDIT-68):此处原挂
                 *  Dispatchers.IO,是十七轮 AUDIT-44 收口的漏网挂载点,
                 *  与武装/配对同队列;密钥清零由层统一承担 */
                onRename = { newName ->
                    scope.launch {
                        runCatching {
                            withContext(SessionManager.sessionDispatcher) {
                                Persistence.renamePublicSession(context, pub.id, newName)
                            }
                        }.onFailure { e ->
                            Toast.makeText(
                                context,
                                if (e.message == "SWX_E_LEDGER") {
                                    context.getString(R.string.pair_gate_ledger_bad)
                                } else {
                                    context.getString(R.string.err_rename_failed)
                                },
                                Toast.LENGTH_LONG,
                            ).show()
                        }
                    }
                },
            )
        }

        is Dest.DecryptPick -> {
            val pick = d as Dest.DecryptPick
            /* 弃单(十二轮批T NEW-03 路径A):删快照+所有权登记收口;
             *  归位按来源——从对话进来回原对话,未保存会话的 UI 入口
             *  不丢;从首页进来回首页 */
            val dismissPick = {
                File(pick.file).delete()
                MainActivity.clearActiveSnap(pick.file)
                if (decryptFromChat && SessionManager.handle != 0L) {
                    dest = Dest.Chat
                } else {
                    goHome()
                }
            }
            BackHandler { dismissPick() }
            /* "当前会话"=正在对话(handle 非 0 且非配对/武装态),
             * 无论是否保存;已保存的当前会话由下方列表剔除同 id 项 */
            val hasCurrent =
                SessionManager.handle != 0L && !SessionManager.pairing
            val curSavedId = SessionManager.saved?.id
            /* 列表:全部已保存普通会话(公共门不列:只有种子与暗号,
             * 没有会话密钥,无法解密——所有者裁决 2026-12-04);
             * 当前已保存会话的重复项剔除(置顶项代表它) */
            val savedSessions =
                (listState as? SessionListState.Ready)?.sessions
                    ?.filterNot { it.id == curSavedId }
                    ?: emptyList()
            val curTitle = SessionManager.saved?.name
                ?: context.getString(R.string.unnamed_session)
            DecryptPickScreen(
                sessions = savedSessions,
                hasCurrent = hasCurrent,
                currentTitle = curTitle,
                /* 未保存活会话切换保护(NEW-03 路径B):openSaved 首步
                 *  freeConversation,静默丢会话违反既有退出法;当前
                 *  会话已保存时切换无丢失,不需要确认 */
                confirmSwitch = hasCurrent && SessionManager.saved == null,
                onPickCurrent = {
                    chatTitle = curTitle
                    chatSaved = SessionManager.saved != null
                    chatInject = pick.file
                    dest = Dest.Chat
                },
                onPick = { s ->
                    /* 与首页打开会话同款队列语义;随后注入解密。
                     *  仅当前会话已保存(或无活会话)时可达——未保存
                     *  活会话经屏内三键确认走 onSwitchConfirmed */
                    scope.launch {
                        val opened = runCatching {
                            withContext(SessionManager.sessionDispatcher) {
                                SessionManager.openSaved(context, s.id)
                            }
                        }
                        opened
                            .onSuccess {
                                chatTitle = SessionManager.saved?.name
                                    ?: context.getString(R.string.chat_default_title)
                                chatSaved = true
                                chatInject = pick.file
                                dest = Dest.Chat
                            }
                            .onFailure {
                                Toast.makeText(
                                    context,
                                    SessionManager.stableError(
                                        context.getString(R.string.err_open_failed), it,
                                    ),
                                    Toast.LENGTH_LONG,
                                ).show()
                            }
                    }
                },
                /* 三键确认裁决(NEW-03):保存并切换 = 默认名落盘活会话
                 *  再开目标(保存失败停留本页如实提示,不切);不保存
                 *  切换 = 直接开目标,活会话按放弃处理;同队列串行 */
                onSwitchConfirmed = { s, saveFirst ->
                    scope.launch {
                        if (saveFirst) {
                            val savedLive = runCatching {
                                withContext(SessionManager.sessionDispatcher) {
                                    SessionManager.saveLiveAs(
                                        context.getString(R.string.unnamed_session),
                                        context,
                                    )
                                }
                            }
                            if (savedLive.isFailure) {
                                Toast.makeText(
                                    context,
                                    SessionManager.stableError(
                                        context.getString(R.string.err_save_failed),
                                        savedLive.exceptionOrNull()!!,
                                    ),
                                    Toast.LENGTH_LONG,
                                ).show()
                                return@launch
                            }
                        }
                        val opened = runCatching {
                            withContext(SessionManager.sessionDispatcher) {
                                SessionManager.openSaved(context, s.id)
                            }
                        }
                        opened
                            .onSuccess {
                                chatTitle = SessionManager.saved?.name
                                    ?: context.getString(R.string.chat_default_title)
                                chatSaved = true
                                chatInject = pick.file
                                dest = Dest.Chat
                            }
                            .onFailure {
                                Toast.makeText(
                                    context,
                                    SessionManager.stableError(
                                        context.getString(R.string.err_open_failed), it,
                                    ),
                                    Toast.LENGTH_LONG,
                                ).show()
                            }
                    }
                },
                onBack = { dismissPick() },
            )
        }

        Dest.Chat -> {
            /* 进程被杀后恢复(非旋转):saveable 恢复的 dest 指向已随旧
             * 进程消失的会话(handle=0),不组合 ChatScreen,回 Home
             * (冷启动等价)。旋转=同进程重建,handle 存活照常恢复。
             * 正常进入无竞态:handle 在 pairing/openSaved 阶段即创建,
             * dest=Chat 时必非零 */
            if (SessionManager.handle == 0L) {
                LaunchedEffect(Unit) { dest = Dest.Home }
            } else {
            /* system back follows the same save-or-discard flow as the
             * top-bar back arrow (registered inside ChatScreen) */
            ChatScreen(
                title = chatTitle,
                isSaved = chatSaved,
                /* ACTION_VIEW 注入解密(批S):DecryptPick 选定会话后
                 * 传入暂存快照路径,消费后回调清除 */
                injectSwx = chatInject,
                onInjectDone = { chatInject = null },
                onRenameTitle = { name ->
                    /* 改名走会话串行调度器(十七轮 AUDIT-44):renameCurrent
                     *  内含 syncNow(读 native 计数器+写信封),主线程直调与
                     *  队列中的文件任务/后台同步并发触碰会话状态;标题更新回主线程 */
                    scope.launch {
                        val ok = withContext(SessionManager.sessionDispatcher) {
                            SessionManager.renameCurrent(name)
                        }
                        if (ok) chatTitle = name
                    }
                },
                /* 未保存会话点题保存后(第九批):翻转为已保存态——
                 * 顶栏换名、点题走改名、退出不再弹保存窗 */
                onLiveSaved = { name ->
                    chatTitle = name
                    chatSaved = true
                },
                onExit = { goHome() },
            )
            }
        }
        }
    }
}
