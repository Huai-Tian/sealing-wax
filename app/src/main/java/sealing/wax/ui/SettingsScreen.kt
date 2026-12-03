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

import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material3.CenterAlignedTopAppBar
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import sealing.wax.LangPacks
import sealing.wax.R
import sealing.wax.store.AppPrefs

/** 语言包显示名:内置包走资源(双语铁律 §9);导入的自定义包暂直显
 *  manifest 名(未来注册表扩本地化)。 */
@Composable
fun packDisplayName(id: String): String = when (id) {
    "zh-simplified" -> stringResource(R.string.lang_zh_simplified)
    "en" -> stringResource(R.string.lang_en)
    "ru" -> stringResource(R.string.lang_ru)
    else -> id
}

/** 设置屏(§16.6,批次 C):首页 ⋮ 左侧齿轮进入;单行"密文语种"+当前值
 *  下拉(Shizuku 溢出菜单同款嵌套下拉);选择即时生效,仅管辖出站,
 *  接收端零配置(§16.3 自动路由)。选项 = 关闭(base64 现状)+ 全部已
 *  收录语言包(§16.4:内置 + 导入,多语种架构)。 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    LangPacks.ensure(context)    /* 注册表就绪(含导入目录枚举) */
    /* 导入/删除后计数器变,出站候选随之重读(新包即时进语种下拉) */
    var packVersion by remember { mutableStateOf(0) }
    val packs = remember(packVersion) { LangPacks.outbound(context) }

    BackHandler { onBack() }
    Scaffold(
        topBar = {
            CenterAlignedTopAppBar(
                title = { Text(stringResource(R.string.settings_title)) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(
                            Icons.AutoMirrored.Filled.ArrowBack,
                            contentDescription = stringResource(R.string.common_back),
                        )
                    }
                },
            )
        },
    ) { padding ->
        Column(
            Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Box {
                var menuOpen by remember { mutableStateOf(false) }
                Row(
                    Modifier
                        .fillMaxWidth()
                        .widthIn(min = OverflowMenuRowMinWidth)
                        .heightIn(min = 48.dp)
                        .clickable { menuOpen = true }
                        .padding(horizontal = 16.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        stringResource(R.string.settings_disguise_row),
                        style = MaterialTheme.typography.bodyLarge,
                        modifier = Modifier.weight(1f),
                    )
                    Text(
                        if (LangPacks.selectedId == AppPrefs.DISGUISE_OFF) {
                            stringResource(R.string.padding_off)
                        } else {
                            packDisplayName(LangPacks.selectedId)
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
                OverflowMenu(
                    expanded = menuOpen,
                    onDismissRequest = { menuOpen = false },
                ) {
                    OverflowMenuItem(stringResource(R.string.padding_off)) {
                        LangPacks.select(context, AppPrefs.DISGUISE_OFF)
                        menuOpen = false
                    }
                    packs.forEach { p ->
                        OverflowMenuItem(packDisplayName(p.id)) {
                            LangPacks.select(context, p.id)
                            menuOpen = false
                        }
                    }
                }
            }

            /* ---- 用户屏蔽词(2026-11 收录不变量修订:词表原样收录,
             * 屏蔽权归用户;发送端重掷法,接收端零感知) ---- */
            var blockedList by remember { mutableStateOf(LangPacks.blockedWords(context)) }
            var blockOpen by remember { mutableStateOf(false) }
            var newWord by remember { mutableStateOf("") }
            /* 合计出场率 q = 分档预警标尺(消息干净概率随 (1-q)^词数 衰减)。
             *  查询经 LangPacks.blockedMass 内跳会话串行调度器(审计 P1:
             *  句柄读取与释放同队列),produceState 承接异步结果 */
            val q by produceState(0.0, blockedList) {
                value = LangPacks.blockedMass(context)
            }
            val qColor = when {
                q >= 0.01 -> MaterialTheme.colorScheme.error
                q >= 0.003 -> androidx.compose.ui.graphics.Color(0xFFF57F17)
                else -> androidx.compose.ui.graphics.Color(0xFF2E7D32)
            }

            Box {
                Row(
                    Modifier
                        .fillMaxWidth()
                        .widthIn(min = OverflowMenuRowMinWidth)
                        .heightIn(min = 48.dp)
                        .clickable { blockOpen = !blockOpen }
                        .padding(horizontal = 16.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        stringResource(R.string.blocked_row, blockedList.size),
                        style = MaterialTheme.typography.bodyLarge,
                        modifier = Modifier.weight(1f),
                    )
                    Text(
                        stringResource(R.string.blocked_mass_label, "%.2f".format(q * 100)),
                        style = MaterialTheme.typography.labelMedium,
                        color = qColor,
                    )
                    Icon(
                        Icons.Default.ArrowDropDown,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            if (q >= 0.003 && blockedList.isNotEmpty()) {
                Text(
                    stringResource(if (q >= 0.01) R.string.blocked_warn_red else R.string.blocked_warn_yellow),
                    style = MaterialTheme.typography.bodySmall,
                    color = qColor,
                )
            }
            if (blockOpen) {
                Row(
                    Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    OutlinedTextField(
                        value = newWord,
                        onValueChange = { newWord = it },
                        modifier = Modifier.weight(1f),
                        label = { Text(stringResource(R.string.blocked_add_hint)) },
                        singleLine = true,
                        trailingIcon = { ClearFieldIcon(newWord) { newWord = "" } },
                    )
                    TextButton(
                        onClick = {
                            if (newWord.isNotBlank()) {
                                LangPacks.updateBlocked(context, blockedList + newWord)
                                blockedList = LangPacks.blockedWords(context)
                                newWord = ""
                            }
                        },
                        enabled = newWord.isNotBlank(),
                    ) { Text(stringResource(R.string.blocked_add)) }
                }
                blockedList.forEach { w ->
                    Row(
                        Modifier.fillMaxWidth().padding(horizontal = 16.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(w, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
                        /* 单词出场率(不在词表 = 恒不出场,屏蔽无代价);
                         *  查询经 wordMass 内跳会话串行调度器(审计 P1) */
                        val m by produceState(-1.0, w) {
                            value = LangPacks.wordMass(context, LangPacks.selectedId, w)
                        }
                        Text(
                            if (m < 0) stringResource(R.string.blocked_word_missing)
                            else "%.2f%%".format(m * 100),
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        TextButton(onClick = {
                            LangPacks.updateBlocked(context, blockedList - w)
                            blockedList = LangPacks.blockedWords(context)
                        }) { Text(stringResource(R.string.common_delete)) }
                    }
                }
            }

            /* ---- 导入语言包(批D',§16.3"支持导入自定义语言包"落地):
             *  SAF 选 .bin → 试载(拒收规则与收录纪律同款)全过才落盘
             *  filesDir/packs 并重载生效;拒收原因如实提示。包是纯公开
             *  数据(零密钥),读入的字节无清零需求 ---- */
            var imported by remember { mutableStateOf(LangPacks.imported(context)) }
            val pickPack = rememberLauncherForActivityResult(
                ActivityResultContracts.OpenDocument()
            ) { uri ->
                if (uri != null) scope.launch {
                    /* 批G-2 读取层门:SAF 流式读至上限+1 截断,超限文件
                     *  不整载入内存(importLocked 精确分类 TooBig) */
                    val bytes = runCatching {
                        withContext(Dispatchers.IO) {
                            context.contentResolver.openInputStream(uri)?.use { i ->
                                val cap = LangPacks.MAX_PACK_BYTES + 1
                                val out = java.io.ByteArrayOutputStream(64 * 1024)
                                val chunk = ByteArray(64 * 1024)
                                var total = 0
                                while (total < cap) {
                                    val n = i.read(chunk, 0, minOf(chunk.size, cap - total))
                                    if (n < 0) break
                                    /* 零返回防御(三方五轮 SWX-健壮性,四十二轮
                                     *  SessionManager 同款):契约外 provider
                                     *  反复返 0 令循环空转;退回单字节读取
                                     *  消歧义——单字节 read 只返回 -1(EOF)
                                     *  或字节值,0 只能是数据字节 0x00 */
                                    if (n == 0) {
                                        val one = i.read()
                                        if (one < 0) break
                                        out.write(one)
                                        total++
                                        continue
                                    }
                                    out.write(chunk, 0, n)
                                    total += n
                                }
                                out.toByteArray()
                            }
                        }
                    }.getOrNull()
                    /* 导入本身经 LangPacks.import 内跳会话串行调度器
                     *  (审计 P1:句柄释放与在途读取同队列),此处无需再挂 IO */
                    val r = if (bytes == null) null else
                        runCatching { LangPacks.import(context, bytes) }.getOrNull()
                    val msg = when (r) {
                        is LangPacks.ImportResult.Ok ->
                            context.getString(R.string.settings_import_ok, r.id)
                        LangPacks.ImportResult.BadFormat ->
                            context.getString(R.string.settings_import_bad)
                        LangPacks.ImportResult.Duplicate ->
                            context.getString(R.string.settings_import_dup)
                        LangPacks.ImportResult.Clash ->
                            context.getString(R.string.settings_import_clash)
                        LangPacks.ImportResult.TooBig ->
                            context.getString(R.string.settings_import_too_big)
                        LangPacks.ImportResult.Full ->
                            context.getString(R.string.settings_import_full)
                        null -> context.getString(R.string.settings_import_failed)
                    }
                    imported = LangPacks.imported(context)
                    packVersion++
                    Toast.makeText(context, msg, Toast.LENGTH_LONG).show()
                }
            }
            Row(
                Modifier
                    .fillMaxWidth()
                    .widthIn(min = OverflowMenuRowMinWidth)
                    .heightIn(min = 48.dp)
                    .clickable { pickPack.launch(arrayOf("*/*")) }
                    .padding(horizontal = 16.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    stringResource(R.string.settings_import_row),
                    style = MaterialTheme.typography.bodyLarge,
                    modifier = Modifier.weight(1f),
                )
                Icon(
                    Icons.Filled.Add,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (imported.isNotEmpty()) {
                Text(
                    stringResource(R.string.settings_imported_section),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                imported.forEach { p ->
                    Row(
                        Modifier.fillMaxWidth().padding(horizontal = 16.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            packDisplayName(p.id),
                            style = MaterialTheme.typography.bodyMedium,
                            modifier = Modifier.weight(1f),
                        )
                        TextButton(onClick = {
                            /* remove suspend 内跳会话串行调度器(审计 P1):
                             *  删除触发的 packFree 与在途句柄读取同队列 */
                            scope.launch {
                                LangPacks.remove(context, p)
                                imported = LangPacks.imported(context)
                                packVersion++
                            }
                        }) { Text(stringResource(R.string.common_delete)) }
                    }
                }
            }
        }
    }
}
