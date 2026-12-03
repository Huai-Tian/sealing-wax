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
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material3.Button
import androidx.compose.material3.CenterAlignedTopAppBar
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import sealing.wax.R
import sealing.wax.LangPacks
import sealing.wax.SessionManager

/** 配对输入前置上限(三方审计三十七轮):Compose 语义树每次文本变化
 *  都把输入框全文经 Binder 上报系统 autofill 服务,超大粘贴在 Kotlin
 *  层即先建大字符串副本,超 parcel 上限 TransactionTooLargeException
 *  (同 ChatScreen INPUT_CHAR_LIMIT 的物理边界);native 层检查
 *  (SWX_PAIR_SECRET_MAX=256、undressPair 1024)都在解码/转换之后,
 *  不能保护输入阶段。暗号按 UTF-8 字节数限(256B ≈ 85 个汉字,与
 *  核心层对齐;按字节而非字符数,防多字节歧义);邀请/回复码 1024
 *  字符(base64 邀请码 44、回复码 88,伪装形态恰为 undressPair 的
 *  1024 上限);门名 64(名称进摘要与信封,短命名足够)。 */
private const val SECRET_MAX_BYTES = 256
private const val CODE_MAX_CHARS = 1024
private const val NAME_MAX_CHARS = 64

/** 暗号输入键盘(三十七轮收密码键盘;真机反馈 2026-11-30 批次 D 逆转):
 *  KeyboardType.Password 令中文 IME 切安全键盘,安全键盘仅 ASCII、
 *  无法输入中文,而暗号可为任意语言——改普通键盘+关联想。代价如实
 *  入册:普通键盘下 IME 侧联想/个性化/日志可触及暗号按键(FLAG_SECURE
 *  挡不住 IME,三十七轮原注释已载明该边界,属已接受残余);密码视觉
 *  变换保留(遮蔽显示与输入法形态无关)。 */
private val SecretKeyboard = KeyboardOptions(
    autoCorrectEnabled = false,
)

/** 配对两屏(§5,PAKE 化):发起方(暗号→邀请码→粘回复→直接进对话)、
 *  接收方(粘邀请→同一暗号→回复码→直接进对话)。SAS 不再有独立确认页:
 *  配对完成即进入对话屏,9 位数字常驻顶栏,随时核对(仪表盘,非关卡)。
 */

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun NewSessionScreen(
    onBack: () -> Unit,
    onPaired: () -> Unit,
    onPublicCreated: () -> Unit,
) {
    val clipboard = LocalClipboardManager.current
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var secret by remember { mutableStateOf("") }
    var invite by remember { mutableStateOf<String?>(null) }
    var reply by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    /* 公共会话(§5,所有者定稿):同一入口的子集模式——开关只改变
     * 第一步的形态与按钮去向;普通配对流程一字不动 */
    var publicMode by remember { mutableStateOf(false) }
    var name by remember { mutableStateOf("") }

    /* 粘贴即配对(运营打磨批2,参考运营屏):[完成配对]按钮移除,第三步
     * 与公共会话同款——150ms 防抖,裁决在 finish;错误文案与运营屏同串
     * (长度不符/暗号不一致)。形态感知(批次 C):长度即格式只对 base64
     * 形态成立;伪装回复码是自然中文文本,放行走 undressPair 路径 */
    LaunchedEffect(reply, invite) {
        val t = reply.trim()
        if (invite == null || t.isEmpty()) return@LaunchedEffect
        kotlinx.coroutines.delay(150)
        if (LangPacks.isBase64(t) && t.length != 88) {
            error = context.getString(R.string.pair_reply_bad_format)
            return@LaunchedEffect
        }
        runCatching {
            withContext(SessionManager.sessionDispatcher) {
                SessionManager.completeInvite(t)
            }
        }
            /* 暗号串及时清空(三十七轮):配对完成即弃,减少明文暗号在
             *  Compose 状态的驻留面;不可变 String 本体待 GC,引用先断 */
            .onSuccess {
                secret = ""
                onPaired()
            }
            .onFailure { e ->
                error = when (e.message) {
                    "SWX_E_CRYPTO" -> context.getString(R.string.pair_reply_mismatch)
                    "SWX_E_STATE" -> context.getString(R.string.pair_state_error_new)
                    /* 台账达限(四十二轮):给出可行动的提示而非泛失败 */
                    "SWX_E_LIMIT" -> context.getString(R.string.pair_gate_full)
                    /* 台账不可读(五轮批L):重放防线故障即拒,删门重建恢复 */
                    "SWX_E_LEDGER" -> context.getString(R.string.pair_gate_ledger_bad)
                    else -> SessionManager.stableError(
                        context.getString(R.string.pair_fail_new), e,
                    )
                }
            }
    }

    Scaffold(
        topBar = {
            CenterAlignedTopAppBar(
                title = { Text(stringResource(R.string.pair_new_title)) },
                navigationIcon = {
                    IconButton(onClick = {
                        /* 会话串行调度器(AUDIT-37 完整版):配对操作与
                         * 文件任务/后台同步同队列互斥 */
                        scope.launch(SessionManager.sessionDispatcher) {
                            SessionManager.abortPairing()
                        }
                        onBack()
                    }) {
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
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            if (invite == null) {
                /* 行头只属普通配对(文案修正:公共态无步骤文案——
                 * 名称/暗号字段与开关自明,行头是多余仪式) */
                if (!publicMode) {
                    Text(
                        stringResource(R.string.pair_step1),
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                    )
                }
                if (publicMode) {
                    OutlinedTextField(
                        value = name,
                        onValueChange = { if (it.length <= NAME_MAX_CHARS) name = it },
                        modifier = Modifier.fillMaxWidth(),
                        label = { Text(stringResource(R.string.public_name_label)) },
                        singleLine = true,
                        trailingIcon = { ClearFieldIcon(name) { name = "" } },
                    )
                }
                OutlinedTextField(
                    value = secret,
                    onValueChange = {
                        if (it.toByteArray(Charsets.UTF_8).size <= SECRET_MAX_BYTES) {
                            secret = it
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text(stringResource(R.string.pair_secret_label)) },
                    /* 公共态提示高熵要求(三十七轮):静态邀请码 + 种子
                     *  泄露可离线验证候选暗号,公共门不适用低熵共同
                     *  记忆(wire-spec §4 已披露,界面对齐明示) */
                    supportingText = {
                        Text(
                            stringResource(
                                if (publicMode) R.string.public_secret_hint
                                else R.string.pair_secret_hint,
                            ),
                        )
                    },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = SecretKeyboard,
                    trailingIcon = { ClearFieldIcon(secret) { secret = "" } },
                )
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        stringResource(R.string.public_switch),
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.weight(1f),
                    )
                    Switch(checked = publicMode, onCheckedChange = { publicMode = it })
                }
                Button(
                    onClick = {
                        if (publicMode) {
                            /* 创建即显式保存(§6);回首页见置顶卡(所有者定稿)。
                             *  暗号字节用毕即清(清账批):createPublicSession
                             *  只清自己的 copyOf 副本,调用方数组此前无人清 */
                            val sec = secret.toByteArray(Charsets.UTF_8)
                            try {
                                SessionManager.createPublicSession(name, sec)
                                secret = ""
                                onPublicCreated()
                            } catch (e: Exception) {
                                error = SessionManager.stableError(
                                    context.getString(R.string.pair_fail_new), e,
                                )
                            } finally {
                                sec.fill(0)
                            }
                        } else {
                            /* 会话串行调度器(AUDIT-37 完整版);暗号字节
                             *  协程内用毕即清(清账批,native 侧已有
                             *  memzero,Java 侧副本此前无人清) */
                            val sec = secret.toByteArray(Charsets.UTF_8)
                            scope.launch(SessionManager.sessionDispatcher) {
                                try {
                                    invite = SessionManager.startInvite(sec)
                                    /* 邀请码生成即弃暗号串(四十轮发现二):
                                     *  SPAKE2 状态已驻 native,Kotlin 侧
                                     *  不再需要;此处到配对完成之间的
                                     *  等待期(等对方回复码)不再留明文
                                     *  暗号于 Compose 状态;异常保留
                                     *  输入方便重试(与三十七轮成功点
                                     *  清空互补:进对话/公共创建处) */
                                    secret = ""
                                } catch (e: IllegalStateException) {
                                    error = SessionManager.stableError(
                                        context.getString(R.string.pair_invite_gen_fail), e,
                                    )
                                } finally {
                                    sec.fill(0)
                                }
                            }
                        }
                    },
                    enabled = secret.isNotBlank(),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        stringResource(
                            if (publicMode) R.string.public_create_btn
                            else R.string.pair_invite_btn,
                        ),
                    )
                }
            } else {
                Text(
                    stringResource(R.string.pair_step2),
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                )
                CodeCard(
                    title = stringResource(R.string.pair_invite_code),
                    code = invite ?: "",
                    action = {
                        TextButton(onClick = {
                            clipboard.setText(AnnotatedString(invite ?: ""))
                        }) {
                            Icon(Icons.Default.ContentCopy, contentDescription = null)
                            Text(stringResource(R.string.common_copy))
                        }
                    },
                )
                Text(
                    stringResource(R.string.pair_step3),
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                )
                OutlinedTextField(
                    value = reply,
                    onValueChange = { if (it.length <= CODE_MAX_CHARS) reply = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text(stringResource(R.string.pair_reply_label)) },
                    singleLine = true,
                    trailingIcon = { ClearFieldIcon(reply) { reply = "" } },
                )
                error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            }
            Spacer(Modifier.height(32.dp))
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun JoinSessionScreen(
    onBack: () -> Unit,
    onJoined: () -> Unit,
) {
    val clipboard = LocalClipboardManager.current
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var invite by remember { mutableStateOf("") }
    var secret by remember { mutableStateOf("") }
    var reply by remember { mutableStateOf<String?>(null) }
    var error by remember { mutableStateOf<String?>(null) }

    /* 回复页返回(第十批收尾3,取代原[重新填写暗号]按钮):焚毁(疑似)
     * 错误暗号派生的会话,回到第一阶段——邀请码与暗号保留,改暗号后
     * 重生成回复码即第九批既有协议路径(同一邀请码+新回复码,§4) */
    fun goBackToForm() {
        scope.launch(SessionManager.sessionDispatcher) {
            SessionManager.abortPairing()
        }
        error = null
        reply = null
    }
    /* 系统返回与顶栏箭头同语义:回复页回表单,表单页(未启用)落到
     * MainActivity 的加入流程 BackHandler = 退出+回首页 */
    BackHandler(enabled = reply != null) { goBackToForm() }

    Scaffold(
        topBar = {
            CenterAlignedTopAppBar(
                title = { Text(stringResource(R.string.pair_join_title)) },
                navigationIcon = {
                    /* 回复页 = 回表单(会话焚毁,邀请码/暗号保留);
                     * 表单页 = 退出流程 + 回首页 */
                    IconButton(onClick = {
                        if (reply != null) {
                            goBackToForm()
                        } else {
                            scope.launch(SessionManager.sessionDispatcher) {
                                SessionManager.abortPairing()
                            }
                            onBack()
                        }
                    }) {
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
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            if (reply == null) {
                Text(
                    stringResource(R.string.pair_paste_invite),
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                )
                OutlinedTextField(
                    value = invite,
                    onValueChange = { if (it.length <= CODE_MAX_CHARS) invite = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text(stringResource(R.string.pair_invite_code)) },
                    singleLine = true,
                    trailingIcon = { ClearFieldIcon(invite) { invite = "" } },
                )
                OutlinedTextField(
                    value = secret,
                    onValueChange = {
                        if (it.toByteArray(Charsets.UTF_8).size <= SECRET_MAX_BYTES) {
                            secret = it
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text(stringResource(R.string.pair_secret_label)) },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = SecretKeyboard,
                    trailingIcon = { ClearFieldIcon(secret) { secret = "" } },
                )
                error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                Button(
                    onClick = {
                        /* 会话串行调度器(AUDIT-37 完整版);暗号字节
                         *  协程内用毕即清(清账批) */
                        val sec = secret.toByteArray(Charsets.UTF_8)
                        scope.launch(SessionManager.sessionDispatcher) {
                            try {
                                reply = SessionManager.startJoin(invite, sec)
                            } catch (e: IllegalStateException) {
                                error = when (e.message) {
                                    "SWX_E_FORMAT" -> context.getString(R.string.pair_invite_bad_format)
                                    "SWX_E_CRYPTO" -> context.getString(R.string.pair_invite_crypto)
                                    "SWX_E_STATE" -> context.getString(R.string.pair_state_error_join)
                                    else -> SessionManager.stableError(
                                        context.getString(R.string.pair_fail_join), e,
                                    )
                                }
                            } finally {
                                sec.fill(0)
                            }
                        }
                    },
                    enabled = invite.isNotBlank() && secret.isNotBlank(),
                    modifier = Modifier.fillMaxWidth(),
                ) { Text(stringResource(R.string.pair_reply_btn)) }
            } else {
                /* 回复页只留:回复码卡 + [进入对话]单按钮(收尾2 删两行
                 * 提示,收尾3 移除[重新填写暗号]按钮——重试闭环改由返回
                 * 操作接管,见 goBackToForm) */
                CodeCard(
                    title = stringResource(R.string.pair_reply_code),
                    code = reply ?: "",
                    action = {
                        TextButton(onClick = {
                            clipboard.setText(AnnotatedString(reply ?: ""))
                        }) {
                            Icon(Icons.Default.ContentCopy, contentDescription = null)
                            Text(stringResource(R.string.common_copy))
                        }
                    },
                )
                /* 暗号串及时清空(三十七轮):进入对话=加入流程定局,
                 *  此后才清;goBackToForm 的"改暗号重新生成回复码"
                 *  重试闭环(暗号保留)不受影响 */
                Button(
                    onClick = {
                        secret = ""
                        onJoined()
                    },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(stringResource(R.string.pair_enter_chat))
                }
            }
            Spacer(Modifier.height(32.dp))
        }
    }
}
