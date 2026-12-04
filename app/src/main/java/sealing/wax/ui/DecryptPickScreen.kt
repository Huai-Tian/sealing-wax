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

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.CenterAlignedTopAppBar
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import sealing.wax.R
import sealing.wax.store.SessionSummary

/** 选会话解密页(批S,2026-12-04 所有者设计裁决):系统"其他应用打开"
 *  唤起后的桥接页。列表结构(所有者裁决原文语义):
 *  ①"当前会话"置顶,仅当火漆里正在对话(handle!=0 且非配对/武装)时
 *  出现——无论是否保存过;已保存的当前会话由宿主在传入列表里剔除
 *  同 id 项,选中置顶即直接用活会话密钥解密,不重新打开;
 *  ②其余为全部已保存普通会话(公共门不列:门对象只有种子与暗号,
 *  没有会话密钥,无法解密,所有者裁决 2026-12-04);
 *  ③两者皆无时空态提示。 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DecryptPickScreen(
    sessions: List<SessionSummary>,
    hasCurrent: Boolean,
    currentTitle: String,
    onPickCurrent: () -> Unit,
    onPick: (SessionSummary) -> Unit,
    onBack: () -> Unit,
) {
    Scaffold(
        topBar = {
            CenterAlignedTopAppBar(
                title = { Text(stringResource(R.string.pick_decrypt_title)) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, null)
                    }
                },
            )
        },
    ) { pad ->
        if (!hasCurrent && sessions.isEmpty()) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(pad),
            ) {
                Text(
                    stringResource(R.string.pick_empty),
                    modifier = Modifier.padding(24.dp),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        } else {
            LazyColumn(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(pad),
            ) {
                if (hasCurrent) {
                    item {
                        /* 置顶当前会话:正在进行的对话直接用它解密 */
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 20.dp, vertical = 4.dp),
                        ) {
                            Text(
                                stringResource(R.string.pick_current_session, currentTitle),
                                modifier = Modifier
                                    .weight(1f)
                                    .clickable(onClick = onPickCurrent)
                                    .padding(vertical = 12.dp),
                                fontWeight = FontWeight.Bold,
                            )
                        }
                    }
                }
                items(sessions.size, key = { sessions[it].id }) { i ->
                    val s = sessions[i]
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 20.dp, vertical = 4.dp),
                    ) {
                        Text(
                            s.name,
                            modifier = Modifier
                                .weight(1f)
                                .clickable { onPick(s) }
                                .padding(vertical = 12.dp),
                        )
                    }
                }
            }
        }
    }
}
