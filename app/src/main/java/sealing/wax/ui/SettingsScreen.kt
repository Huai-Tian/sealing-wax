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

import androidx.activity.compose.BackHandler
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
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material3.CenterAlignedTopAppBar
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import sealing.wax.LangPacks
import sealing.wax.R
import sealing.wax.store.AppPrefs

/** 语言包显示名:内置包走资源(双语铁律 §9);导入的自定义包暂直显
 *  manifest 名(未来注册表扩本地化)。 */
@Composable
fun packDisplayName(id: String): String = when (id) {
    "zh-v1" -> stringResource(R.string.lang_zh_v1)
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
    LangPacks.ensure(context)    /* 注册表就绪(含导入目录枚举) */
    val packs = LangPacks.ensure(context)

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
        }
    }
}
