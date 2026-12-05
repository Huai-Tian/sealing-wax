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
import android.util.Base64
import kotlinx.coroutines.withContext
import sealing.wax.bridge.WaxNative
import sealing.wax.store.AppPrefs

/**
 * 语言包注册表与语种路由(§16.3/16.4,批次 C;2026-11 语种扩展定稿:
 * 中文只是第一个语种,后续逐步收录俄文等,并支持导入自定义语言包)。
 *
 * 架构按"包集合"设计,零硬编码单语种假设:
 *  - 内置包 = assets 的 packs 目录;导入包 = filesDir 的 packs 目录
 *    (批D' 导入通道:设置屏 SAF 选 .bin,试载全过才落盘生效)
 *  - 出站:选中的包管辖一切出站渲染(数据片/配对码族);off = base64 现状
 *  - 入站:零配置全自动——base64 严格检查先行,不过则首字选路(认领区段),
 *    选包后全串校验如实 E_FORMAT(§16.3)
 *
 * 包是纯公开数据(零密钥);句柄生命周期 = 进程内常驻,free 不做(语言包
 * 不是密码学对象,§16.0 义与语分工)。
 */
object LangPacks {

    /** 整包字节上限(审计批G-2,导入三层门之一):读取层截断,与
     *  native swx_pack_load 的 SWX_PACK_MAX_BYTES(16MiB)同值双保险;
     *  V=30000/K≤64 合法包理论上界 ≈9.6MB,内置实包 2.4-3.4MB。 */
    const val MAX_PACK_BYTES: Int = 16 * 1024 * 1024

    /** 导入包数量上限(审计批G-2,总量门):全部常驻 native 内存,
     *  8 包封顶,防累积 OOM。 */
    const val MAX_IMPORTED_PACKS: Int = 8

    /** 导入包总字节预算(审计三轮批I-2):数量门只约束文件数乘积,
     *  8×16MiB=128MiB 原始缓冲+解析临时/索引/副本仍可达更高峰值;
     *  48MiB 总预算(3 满包)封顶常驻成本,导入前与启动枚举双处执行。 */
    const val TOTAL_PACK_BUDGET: Long = 48L * 1024 * 1024

    /** 候选路由共享 wall 时限(批GG 二十五轮 NEW-01):native 4M 计算
     *  预算护单次调用,但重叠认领包逐个试解各获一份——审计 8 包对
     *  1003 字符输入累计 9.9s(sessionDispatcher 串行独占);此闸在
     *  **整条路由**上共享计时(非每包重置),超时即停试剩余候选。
     *  尺寸权衡:合法大消息(100k 字符≈1.8M units≈0.55s)允许 3-4
     *  候选;攻击 8 包被压到 ~2-3s 上限,UI 可感知但调度器不被钉死。 */
    const val ROUTE_WALL_NANOS: Long = 2_000_000_000L

    /** 一个已加载的语言包。id = manifest 的 pack= 值(如 "zh-simplified"),
     *  是偏好文件与流头包标识引用的名字。densityH = 包头毫位密度
     *  bit/字(批A' v3,ptCap 字数预算用;0 = 读取失败视为不可用,收录期
     *  即拒——密度是 v3 头必字段,读不出的包连 ptCap 都算不了)。
     *  file = null 为内置 assets 包;非 null 为导入包在 filesDir/packs
     *  的文件名(批D' 删除管理用,内置包不可删)。 */
    class Pack internal constructor(val id: String, val handle: Long,
                                    val densityH: Long,
                                    val file: String?)

    @Volatile
    private var packs: List<Pack>? = null

    @Volatile
    var selectedId: String = AppPrefs.DISGUISE_OFF
        private set

    /** 用户屏蔽词表(收录不变量 2026-11 修订:词表原样,屏蔽权归用户)。
     *  内存缓存;变更经 [updateBlocked] 写偏好。 */
    @Volatile
    private var blocked: List<String> = emptyList()

    /** 进程内首次需要时加载(assets + 导入目录)。收录三分(批GG-4 二十
     *  五轮 NEW-03):格式拒/超限/配额门 = 确定性跳过(注册表只含可用
     *  包);瞬态 IO/OOM 异常传播 = packs 保持 null,下次调用重试——
     *  静默丢有效包(审计场景:重载期暂时性故障令原有包消失)不再发生。 */
    fun ensure(context: Context): List<Pack> =
        packs ?: synchronized(this) {
            packs ?: load(context).also { packs = it }
        }

    private fun load(context: Context): List<Pack> {
        val out = mutableListOf<Pack>()
        /* 部分句柄回收(批GG-4 NEW-03):收录循环中途瞬态故障传播前,
         * 已建 out 句柄统一回收,不泄漏 native 内存 */
        fun recyclePartial() {
            out.forEach { runCatching { WaxNative.packFree(it.handle) } }
        }
        val sources = mutableListOf<String>()
        /* 批HH-3(二十六轮 NEW-02):assets 枚举异常传播——APK 内置
         * 资源读取失败=瞬态故障,吞并会让 reload() 用"缺内置包列表"
         * 替换有效列表;null(目录不存在)走安全调用空处理 */
        context.assets.list("packs")?.forEach { sources.add("assets:packs/$it") }
        /* 批HH-3:外层 runCatching 去掉——FileDirPacks 枚举失败现在
         * 传播(ensure 保 null 重试/reload 保旧列表),数量门逻辑本身
         * 无抛点;批H-2/J-1/I-2 各门语义不变 */
        /* 批H-2 启动路径数量门(审计二轮):超 8 个导入包不再逐个
             *  加载(防 filesDir 残留超量文件启动即内存压力),截断枚举 */
            /* 批J-1(审计四轮 P2):计数独立——sources.size 含内置 3 包,
             *  旧门只容 5 个导入包(导入侧 Full 按 8 过),落盘 8 个重启
             *  后 6-8 号静默消失;超*剩余*预算 continue 跳过(按名序
             *  非按大小序,后面小包可能装得下,旧 break 中断枚举) */
            var packBudget = TOTAL_PACK_BUDGET   /* 批I-2 启动总字节预算 */
            var importedCount = 0
            for (name in FileDirPacks(context)) {
                val pf = java.io.File(context.filesDir, "packs/$name")
                if (pf.length() > packBudget) continue
                packBudget -= pf.length()
                sources.add("files:$name")
                importedCount++
                if (importedCount >= MAX_IMPORTED_PACKS) break
            }
        for (src in sources) {
            /* 批GG-4(二十五轮 NEW-03)收录三分:读取/native 异常传播
             * (瞬态 IO/OOM 不再静默跳过——旧 runCatching 吞并会让
             * reload() 用"缺包列表"替换有效列表,重载期暂时性故障
             * 令原有包静默消失);确定性跳过仅剩格式拒/超限/配额门 */
            val bytes = try {
                if (src.startsWith("assets:")) {
                    context.assets.open(src.removePrefix("assets:")).use { it.readBytes() }
                } else {
                    val f = java.io.File(context.filesDir, "packs/${src.removePrefix("files:")}")
                    /* 批G-2 启动路径大小门:超限导入包静默跳过(不可用包
                     *  纪律),防 filesDir 残留大文件启动即 JVM 堆 OOM */
                    if (f.length() > MAX_PACK_BYTES) null else f.readBytes()
                }
            } catch (t: Throwable) {
                recyclePartial()
                throw t
            } ?: continue
            val handle = try {
                WaxNative.packLoad(bytes)
            } catch (t: Throwable) {
                if (t is Error) {
                    /* 瞬态(OOM/VM 错):回收已建句柄后传播——批HH/批II
                     * 的瞬态传播语义保留 */
                    recyclePartial()
                    throw t
                }
                /* 批JJ(二十八轮 P3)异常分类:其余=确定性格式拒
                 * (IllegalStateException SWX_E_*,JNI throw_swx 抛出)
                 * ——损坏包跳过该包其余照常收录;批HH/批II 的 Throwable
                 * 全传播把格式拒也当瞬态,审计推演:一个损坏导入包
                 * 令 load() 抛异常,整个注册表(含内置包)建立失败,
                 * ensure() 重试永远失败 */
                continue
            }
            if (handle == 0L) continue
            /* 拒收即释放(三方审计发现):取包名失败/同名让位/撞位让位
             *  的包不释放会常驻 native 内存(当前仅内置包+导入通道未开
             *  放,非现实可利用面;导入开放后尤需)。句柄所有权纪律:
             *  收录才转移,拒收一律回收 */
            val id = try {
                /* 批II(二十七轮 NEW-01):JNI NewStringUTF 分配失败(OOM)
                 * 等瞬态异常传播——旧 runCatching 吞并把瞬态当"格式无
                 * 效跳过",load() 返回缺包列表替换有效注册表;批JJ(二十
                 * 八轮)分类修正:仅 Error 瞬态传播,其余=确定性格式拒
                 * (回收句柄跳过);返回值失败(null/blank)仍是确定性格
                 * 式跳过 */
                WaxNative.packName(handle)
            } catch (t: Throwable) {
                if (t is Error) {
                    runCatching { WaxNative.packFree(handle) }
                    recyclePartial()
                    throw t
                }
                WaxNative.packFree(handle)
                continue
            }
            if (id == null || id.isBlank()) {
                WaxNative.packFree(handle)
                continue
            }
            if (out.any { it.id == id }) {    /* 同名包:内置优先 */
                WaxNative.packFree(handle)
                continue
            }
            /* 流头路由位唯一(wire-spec §13.1 收录纪律):包 ID u16 定义,
             * 线上流头只携带低 8 位;两包低 8 位相撞 = 流头校验无法区分
             * 模型,收端错包解码只能靠贪心切分失败兜底。撞位包不收录
             * (内置源先于导入源枚举,故导入包让位)。 */
            val wire = WaxNative.packId(handle)
            if (out.any { WaxNative.packId(it.handle) == wire }) {
                WaxNative.packFree(handle)
                continue
            }
            /* v3 密度毫位对(批A'):收录即缓存 H(bit/字,ptCap 预算用);
             * 读不出的包(理论上加载期值域校验后不可能)拒收,保持
             * 注册表内全部可预算 */
            val dens = try {
                /* 同 packName(批II 二十七轮+批JJ 二十八轮分类):仅
                 * Error(OOM)瞬态传播,其余=确定性格式拒跳过 */
                WaxNative.packDensity(handle)
            } catch (t: Throwable) {
                if (t is Error) {
                    runCatching { WaxNative.packFree(handle) }
                    recyclePartial()
                    throw t
                }
                WaxNative.packFree(handle)
                continue
            }
            if (dens == null || dens.size < 2 || dens[0] <= 0) {
                WaxNative.packFree(handle)
                continue
            }
            out.add(Pack(id, handle, dens[0],
                if (src.startsWith("assets:")) null else src.removePrefix("files:")))
        }
        selectedId = AppPrefs.readDisguise(context) ?: AppPrefs.DISGUISE_OFF
        blocked = AppPrefs.readBlocked(context)
        return out
    }

    /* filesDir/packs 枚举(批I-3,审计三轮 P3:只认 .bin 普通文件+
     * 名字排序稳定化——旧枚举任意文件/顺序不定,损坏残留与无关文件
     * 挤占配额令有效包被跳过;排序另令 Full/预算判定确定可复现)。
     * 批HH-3(二十六轮 NEW-02)+批II(二十七轮 NEW-01)四分:目录不存
     * 在=从未导入,正常空;路径被普通文件占位=异常态,**抛 IOException**
     * (旧三分并进"不存在"当空列表,审计场景:reload 令原有导入包静默
     * 消失);目录存在但 listFiles()==null = 瞬态 IO/权限故障,**传播**
     * ——旧 ?: emptyList() 把枚举失败当空目录,load() 仍"成功"返回缺
     * 导入包列表,reload() 用它替换有效注册表。异常路径统一走
     * ensure 保 null 重试/reload 保旧列表。 */
    private fun FileDirPacks(context: Context): List<String> {
        val dir = java.io.File(context.filesDir, "packs")
        if (!dir.exists()) {
            return emptyList()   /* 未导入过=目录不存在,正常态 */
        }
        if (!dir.isDirectory) {
            /* 批II(二十七轮 NEW-01):路径被普通文件占位=异常态——旧
             * 三分把它并进"不存在"当空列表,load() 返回缺导入包的
             * "成功"列表,reload() 照样替换有效注册表(审计场景:
             * 原有导入包静默消失);响亮传播,与枚举失败同走
             * ensure 保 null 重试/reload 保旧列表 */
            throw java.io.IOException("packs 路径不是目录")
        }
        val names = dir.listFiles { f -> f.isFile && f.name.endsWith(".bin") }
            ?: throw java.io.IOException("packs 目录存在但不可枚举")
        return names.map { it.name }.sorted()
    }

    /** 当前选中包;off 或选中包缺失(被删)时为 null = base64 出站。 */
    fun current(context: Context): Pack? {
        val list = ensure(context)
        if (selectedId == AppPrefs.DISGUISE_OFF) return null
        return list.firstOrNull { it.id == selectedId }
    }

    /** 语种键:id 去掉版本尾("-v数字")作键——"zh-v2" 与 "zh"
     *  同键(同语种最新版进出站选择);无版本尾的包整名作键,
     *  "zh-simplified" 键即 "zh-simplified"(三方审计二十五轮
     *  注释勘误:原例误称两者同键,与代码行为不符)。 */
    private fun langKey(id: String): String = id.replace(Regex("-v\\d+$"), "")

    /** 出站候选(设置屏列表):同语种键只取 id 最大(最新)版;旧版仍全程
     *  参与路由解码(§16.4 包 ID 纪律:历史密文永久可解),仅不进出站
     *  选择,避免同语种多版本在设置屏重复出现。 */
    fun outbound(context: Context): List<Pack> =
        ensure(context).groupBy { langKey(it.id) }
            .mapNotNull { (_, ps) -> ps.maxByOrNull { it.id } }

    /** 设置屏选择:即时生效(内存 + 偏好文件原子落盘)。 */
    fun select(context: Context, id: String) {
        selectedId = id
        AppPrefs.writeDisguise(context, id)
    }

    /* ---- 导入与删除(批D',§16.3"支持导入自定义语言包"落地) ---- */

    /** 导入结果:拒收原因如实上屏(可操作的失败提示)。 */
    sealed interface ImportResult {
        data class Ok(val id: String) : ImportResult
        data object BadFormat : ImportResult    /* 载不动/名空/名非法/密度缺 */
        data object Duplicate : ImportResult    /* 同名包已在(内置优先) */
        data object Clash : ImportResult         /* 流头路由位撞车 */
        data object TooBig : ImportResult        /* 超 16MiB(批G-2) */
        data object Full : ImportResult          /* 导入数超上限(批G-2) */
    }

    /** 导入语言包(统一串行化,审计 P1 修复 2026-12):suspend 化,
     *  内部跳 SessionManager.sessionDispatcher——句柄释放(reload 的
     *  packFree)与全部句柄读取(seal/decode/路由/出场率,经盘点
     *  均已在同一调度器)同队列串行,导入/删除与在途伪装操作结构性
     *  互斥,Native 句柄 UAF 面关闭。拒收规则与 [load] 收录纪律
     *  完全同款(载不动/名空/同名让位/撞位让位/密度缺),另加批G-2
     *  三门:超 16MiB(TooBig)/导入数上限(Full)/包 ID 白名单
     *  ([A-Za-z0-9._-]{1,64},拒绝替代 sanitize,无碰撞无逃逸)。
     *  全部通过才落盘 filesDir/packs 并重载注册表。 */
    suspend fun import(context: Context, bytes: ByteArray): ImportResult =
        withContext(SessionManager.sessionDispatcher) { importLocked(context, bytes) }

    private fun importLocked(context: Context, bytes: ByteArray): ImportResult {
        if (bytes.isEmpty()) return ImportResult.BadFormat
        /* 批G-2 读取层门:SAF 读侧已按 MAX+1 截断,此处精确分类 */
        if (bytes.size > MAX_PACK_BYTES) return ImportResult.TooBig
        /* 批H-2 数量门前移(审计二轮)+批I-2 预算门(审计三轮):
         *  只数有效 .bin(旧 dir.list() 全条目计数,子目录/残留垃圾
         *  挤占配额);总字节预算封顶常驻成本(解析临时+索引+副本的
         *  峰值远超文件字节数,预算按保守 3 满包计)——均在 native
         *  解析之前,第 9 个包/超预算包不再进解析器。
         *  批HH-3(二十六轮 NEW-02):枚举失败传播(同 FileDirPacks
         *  三分)——旧 ?: emptyList() 把 IO 故障当"无历史文件",
         *  数量/预算门在故障下误放行 */
        val dir = java.io.File(context.filesDir, "packs")
        /* 批II(二十七轮 NEW-01)四分(同 FileDirPacks):普通文件占位
         * 路径=异常态抛——旧当空列表,数量/预算门在占位下误放行 */
        val existing =
            if (!dir.exists()) emptyList()   /* 未导入过=正常空 */
            else if (!dir.isDirectory) {
                throw java.io.IOException("packs 路径不是目录")
            } else dir.listFiles { f -> f.isFile && f.name.endsWith(".bin") }
                ?.sortedBy { it.name }
                ?: throw java.io.IOException("packs 目录存在但不可枚举")
        if (existing.size >= MAX_IMPORTED_PACKS) {
            return ImportResult.Full
        }
        if (existing.sumOf { it.length() } + bytes.size > TOTAL_PACK_BUDGET) {
            return ImportResult.TooBig
        }
        /* 批JJ(二十八轮 P3)分类:Error=瞬态传播(不误报 BadFormat,
         * 真实 OOM 曾被 runCatching 吞掉);其余=确定性格式拒转
         * BadFormat(导入验证语义,返回值告知调用方) */
        val h = try {
            WaxNative.packLoad(bytes)
        } catch (t: Error) {
            throw t
        } catch (t: Throwable) {
            return ImportResult.BadFormat
        }
        if (h == 0L) return ImportResult.BadFormat
        try {
            val id = try {
                WaxNative.packName(h)
            } catch (t: Error) {
                throw t
            } catch (t: Throwable) {
                null
            }
            if (id.isNullOrBlank()) return ImportResult.BadFormat
            val live = ensure(context)
            if (live.any { it.id == id }) return ImportResult.Duplicate
            val wire = WaxNative.packId(h)
            if (live.any { WaxNative.packId(it.handle) == wire }) return ImportResult.Clash
            val dens = try {
                WaxNative.packDensity(h)
            } catch (t: Error) {
                throw t
            } catch (t: Throwable) {
                null
            }
            if (dens == null || dens.size < 2 || dens[0] <= 0) {
                return ImportResult.BadFormat
            }
            /* 批G-2 包 ID 白名单(审计 P3#6):拒绝替代 sanitize——替换
             *  生成文件名有碰撞(aa/a 与 aa?a 同落 aa_a.bin,重复检查
             *  按原始 ID 做拦不住,第二个包覆盖第一个);白名单与
             *  native 名门一致,越界 BadFormat,合法 ID 直接作文件名
             *  无碰撞无逃逸 */
            if (!id.matches(Regex("[A-Za-z0-9._-]{1,64}"))) {
                return ImportResult.BadFormat
            }
            /* 原子落盘(批I-2,审计三轮 P3):tmp 写全量 → fsync →
             *  rename——writeBytes 直写中途中断(磁盘满/进程死/掉电)
             *  留残缺文件,占配额且启动静默跳过;rename 原子换名后
             *  reload 只见完整包。失败清理 tmp */
            dir.mkdirs()
            val final = java.io.File(dir, "$id.bin")
            val tmp = java.io.File(dir, "$id.bin.tmp")
            try {
                java.io.FileOutputStream(tmp).use { fos ->
                    fos.write(bytes)
                    fos.fd.sync()
                }
                if (!tmp.renameTo(final)) {
                    return ImportResult.BadFormat    /* rename 失败按导入失败处理,临时文件已清 */
                }
            } finally {
                tmp.delete()
            }
            reload(context)
            /* 批J-2(审计四轮 P2):Ok 前核对注册表——落盘成功但加载被
             *  门截断(预算/撞位让位/计数)时,如实报失败并回滚落盘
             *  文件,不让"导入成功"与"实际可用"脱节(文件留存占配额
             *  却不可见不可删);回滚后注册表回到导入前态 */
            if (packs?.none { it.id == id } != false) {
                final.delete()
                reload(context)
                return ImportResult.Full    /* 落盘可达但加载不可达=配额/预算类拒收 */
            }
            return ImportResult.Ok(id)
        } finally {
            /* 试载句柄使命完成即回收("拒收即释放"同款纪律):成功路径
             *  已落盘,reload 重新收录正式句柄,试载句柄不转移 */
            runCatching { WaxNative.packFree(h) }
        }
    }

    /** 已导入包列表(设置屏管理区;内置 assets 包不在此列,不可删)。 */
    fun imported(context: Context): List<Pack> =
        ensure(context).filter { it.file != null }

    /** 删除导入包(统一串行化,同 [import]):suspend 化内跳会话串行
     *  调度器。删文件 + 重载;删的是当前选中包时回落 off(base64
     *  出站),偏好不残留死 id。 */
    suspend fun remove(context: Context, p: Pack) =
        withContext(SessionManager.sessionDispatcher) { removeLocked(context, p) }

    private fun removeLocked(context: Context, p: Pack) {
        val name = p.file ?: return
        java.io.File(context.filesDir, "packs/$name").delete()
        if (selectedId == p.id) select(context, AppPrefs.DISGUISE_OFF)
        reload(context)
    }

    /** 导入/删除后的注册表重建:先释放全部旧句柄再重载。收录包"进程
     *  内常驻 free 不做"纪律不破——重载是重新收录,旧句柄在替换前
     *  必须回收,否则每次导入泄漏整表 native 内存(词表+双精度表,
     *  MB 级)。
     *
     *  并发不变量(审计 P1 修复 2026-12,原"时间线不可交叠"论证
     *  被审计推翻):packFree 只允许发生在 sessionDispatcher 线程;
     *  全部句柄读取(配对 seal/open、数据片 seal/decode、路由
     *  packClaimsCodepoint、出场率 packWordMass)同样全在
     *  sessionDispatcher(既有 AUDIT-37/44 会话串行调度器纪律,本
     *  批把导入/删除/设置屏查询也收编入列)——释放与读取同队列,
     *  in-flight 使用者天然先于后到的 reload 完成,UAF 结构性不
     *  可达。synchronized 只负责列表替换的原子性与 ensure 首载
     *  去重,不承担生命周期。新增句柄触点必须走同一调度器,这是
     *  硬纪律。
     *
     *  失败安全(批FF 二十四轮 SWX-AUDIT-NEW-03):**先 load 后 free
     *  再发布**——load 抛异常(如 OOM)时旧列表未动(句柄仍有效,
     *  route/current 不触已释放句柄,SettingsScreen 的 runCatching
     *  之后界面刷新继续安全);旧序"先 free 后 load"在 load 失败时
     *  packs 仍持全部已释放句柄,后续 packFree/route 即 UAF 面。
     *  load 自身部分建立句柄的异常清理属 load 函数内务。 */
    private fun reload(context: Context) {
        synchronized(this) {
            /* 批FF-3(二十四轮):先 load 成功再释放旧句柄,load 抛异常
             * 时旧列表原样保留(fail-safe);批GG-4 语义补全(二十五
             * 轮 NEW-03):瞬态 IO/OOM 现在从 load() 传播至此,packs
             * 不会被"缺包列表"替换——缺包只在包数据确定性格式拒时
             * 发生,暂时性故障走保旧列表路径 */
            val fresh = load(context)
            packs?.forEach { runCatching { WaxNative.packFree(it.handle) } }
            packs = fresh
        }
    }

    /* ---- 用户屏蔽词(2026-11 收录不变量修订;发送端重掷法) ---- */

    /** 屏蔽词表快照(录入序)。 */
    fun blockedWords(context: Context): List<String> {
        ensure(context)
        return blocked
    }

    /** 变更屏蔽词表(去重保持录入序),即时生效。 */
    fun updateBlocked(context: Context, words: List<String>) {
        val distinct = words.map { it.trim() }.filter { it.isNotEmpty() }.distinct()
        blocked = distinct
        AppPrefs.writeBlocked(context, distinct)
    }

    /** 屏蔽词在某包中的出场率(0~1;-1 = 词不在表内,恒不出场)。
     *  句柄读取统一串行化(审计 P1 修复 2026-12):suspend 内跳
     *  SessionManager.sessionDispatcher,与句柄释放(导入/删除的
     *  reload packFree)同队列,Native 句柄 UAF 面结构性关闭。 */
    suspend fun wordMass(context: Context, packId: String, word: String): Double =
        withContext(SessionManager.sessionDispatcher) {
            val p = ensure(context).firstOrNull { it.id == packId }
                ?: return@withContext -1.0
            runCatching { WaxNative.packWordMass(p.handle, word) }.getOrDefault(-1.0)
        }

    /** 屏蔽集合在选中包中的总出场率(分档预警标尺:消息干净概率随
     *  (1-q)^词数 衰减;q<0.003 正常 / <0.01 偶发超限 / >=0.01 重掷
     *  大概率失效)。无选中包返回 0。句柄读取同走会话串行调度器。 */
    suspend fun blockedMass(context: Context): Double =
        withContext(SessionManager.sessionDispatcher) {
            val p = current(context) ?: return@withContext 0.0
            var q = 0.0
            for (w in blocked) {
                val m = runCatching { WaxNative.packWordMass(p.handle, w) }.getOrDefault(-1.0)
                if (m > 0) q += m
            }
            q
        }

    /** 片文本是否含屏蔽词(子串匹配,宁重勿漏)。 */
    fun hitsBlocked(piece: String): Boolean {
        for (w in blocked) {
            if (piece.contains(w)) return true
        }
        return false
    }

    /* ---- 入站路由原语(§16.3) ---- */

    /** base64 严格形态检查:字符集 + 4 倍长 + 尾部 = 规则(≤2 个且居尾)。
     *  先行判定:是 = 走既有 base64 路径,否 = 首字选路。 */
    fun isBase64(s: String): Boolean {
        if (s.isEmpty() || s.length % 4 != 0) return false
        var pad = 0
        for (i in s.indices) {
            val c = s[i]
            val ok = c in 'A'..'Z' || c in 'a'..'z' || c in '0'..'9' ||
                c == '+' || c == '/'
            when {
                ok && pad == 0 -> Unit
                c == '=' && i >= s.length - 2 -> pad++
                else -> return false
            }
        }
        return true
    }

    /** 首字选路:token 首码点落在哪个包的认领区段。互斥由收录断言
     *  (§16.4);运行时重叠 = 逐包试解兜底,这里返回全部命中包。 */
    fun route(context: Context, token: String): List<Pack> {
        if (token.isEmpty()) return emptyList()
        val cp = token.codePointAt(0)
        return ensure(context).filter {
            WaxNative.packClaimsCodepoint(it.handle, cp)
        }
    }

    /* ---- 出站配对码族渲染(§16.5) ---- */

    /** wire bytes → 伪装码文本;选中包为 null 时原样返回(base64)。
     *  盐与充盈确定性派生自载荷字节(载荷=份额,本就公开,派生无泄密):
     *  同一份额恒等渲染——静态门码"发布一次永不变形"与 base64 时代字节
     *  恒等复现同一语义(2026-11 真机反馈修复:门码曾随每次武装刷新);
     *  临时配对码份额每会话新鲜,外衣随之新鲜。 */
    fun dressPair(context: Context, wire: ByteArray): String {
        val p = current(context) ?: return Base64.encodeToString(wire, Base64.NO_WRAP)
        return WaxNative.disguiseSealPair(p.handle, wire, 40, wire.copyOf(16))
    }

    /** 伪装码文本 → wire bytes;非伪装形态(base64)原样解出。
     *  候选包逐个试(全串校验即硬判据),全部失败返回 null = E_FORMAT。
     *  输入长度守卫(三方审计三十三轮):合法码上界远低于此(base64
     *  邀请 44 字符/回复 88,伪装外衣含盐与充盈亦仅百余字符),超长
     *  输入先于解码拒收,防恶意超长粘贴进入解码流程。
     *  路由 wall 时限(批GG 二十五轮 NEW-01):重叠认领包各获一份
     *  native 预算(审计 8 包×1003 字符累计 9.9s)——deadline 在
     *  循环外共享,试后即查,超时不再试剩余候选返回 null。 */
    fun undressPair(context: Context, text: String, expectLen: Int): ByteArray? {
        if (text.length > 1024) return null
        if (isBase64(text)) {
            return runCatching {
                Base64.decode(text, Base64.NO_WRAP)
            }.getOrNull()?.takeIf { it.size == expectLen }
        }
        val deadline = System.nanoTime() + ROUTE_WALL_NANOS
        for (p in route(context, text)) {
            val r = runCatching {
                WaxNative.disguiseOpenPair(p.handle, text, expectLen)
            }.getOrNull()
            if (r != null) return r
            if (System.nanoTime() > deadline) return null
        }
        return null
    }
}
