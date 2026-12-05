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
/*
 * Thin JNI bridge (README_AGENT.md §10): wires the pure-C core to
 * sealing.wax.bridge.WaxNative. Only wire bytes (base64 strings / frame
 * bytes / opaque state blobs) cross this boundary; no key material is
 * interpreted here. Failures throw IllegalStateException carrying the
 * SWX error name; openText returns null for an accepted-but-incomplete
 * logical message.
 */
#include <jni.h>

#include <cstdlib>
#include <cstring>

#include <sodium.h>

#include "swx_hash.h"
#include "swx_session.h"
#include "swx_disguise.h"

#define JNI_CLASS_PATH "sealing/wax/bridge/WaxNative"

static void throw_swx(JNIEnv *env, int code)
{
    /* pending 守卫(十轮审计 SWX-01,批P secret_to_buf 补 ExceptionCheck
     * 的收口):异常在场时 FindClass/ThrowNew 属受限调用(CheckJNI 下
     * 可触发使用错误/终止),保留 JVM 原始异常直接返回——所有调用点
     * 统一走本出口,即审计建议的统一清理约定 */
    if (env->ExceptionCheck()) {
        return;
    }
    const char *name = "SWX_E_UNKNOWN";
    switch (code) {
    case SWX_E_ARG:         name = "SWX_E_ARG"; break;
    case SWX_E_FORMAT:      name = "SWX_E_FORMAT"; break;
    case SWX_E_TYPE:        name = "SWX_E_TYPE"; break;
    case SWX_E_LEN:         name = "SWX_E_LEN"; break;
    case SWX_E_CRYPTO:      name = "SWX_E_CRYPTO"; break;
    case SWX_E_STATE:       name = "SWX_E_STATE"; break;
    case SWX_E_REPLAY:      name = "SWX_E_REPLAY"; break;
    case SWX_E_UNSUPPORTED: name = "SWX_E_UNSUPPORTED"; break;
    case SWX_E_IO:          name = "SWX_E_IO"; break;
    case SWX_E_PARTIAL:     name = "SWX_E_PARTIAL"; break;
    default: break;
    }
    jclass cls = env->FindClass("java/lang/IllegalStateException");
    if (cls != NULL) {
        env->ThrowNew(cls, name);
    }
}

static jbyteArray to_bytes(JNIEnv *env, const uint8_t *buf, size_t len)
{
    jbyteArray arr = env->NewByteArray((jsize) len);
    if (arr == NULL) {
        return NULL;
    }
    env->SetByteArrayRegion(arr, 0, (jsize) len, (const jbyte *) buf);
    return arr;
}

/* ---- lifecycle ---- */

extern "C" JNIEXPORT jlong JNICALL
Java_sealing_wax_bridge_WaxNative_createSession(JNIEnv *env, jclass,
                                                jboolean as_inviter)
{
    swx_session *s = NULL;
    int ret = swx_session_create(&s, as_inviter ? SWX_ROLE_INVITER
                                                : SWX_ROLE_RESPONDER);
    if (ret != SWX_OK) {
        throw_swx(env, ret);
        return 0;
    }
    return (jlong) (intptr_t) s;
}

extern "C" JNIEXPORT void JNICALL
Java_sealing_wax_bridge_WaxNative_freeSession(JNIEnv *, jclass, jlong h)
{
    if (h != 0) {
        swx_session_free((swx_session *) (intptr_t) h);
    }
}

extern "C" JNIEXPORT jint JNICALL
Java_sealing_wax_bridge_WaxNative_sessionRole(JNIEnv *, jclass, jlong h)
{
    return swx_session_role((const swx_session *) (intptr_t) h);
}

/* ---- pairing ---- */

/* base64 capacity for pairing codes, including the NUL: invite = 32B
 * share (44 chars), reply = 64B share||confirm (88 chars) */
#define B64_PAIR_CAP (SWX_PAIR_REPLY_LEN * 4 / 3 + 8)

/* copies a jbyteArray into a bounded stack buffer; -1 on bad args.
 * 九轮审计 P3:复制后必须检查 pending exception——不检查则错误码
 * 返回 SWX_OK 路径带着悬挂异常继续跑核心逻辑,末次 throw/return
 * 行为未定义;部分写入的副本就地清零(调用方尾部的全量清零仍在,
 * 双保险)。 */
static int secret_to_buf(JNIEnv *env, jbyteArray secret,
                         uint8_t *buf, size_t cap, size_t *out_len)
{
    jsize n = env->GetArrayLength(secret);
    if (n < 1 || (size_t) n > cap) {
        return SWX_E_ARG;
    }
    env->GetByteArrayRegion(secret, 0, n, (jbyte *) buf);
    if (env->ExceptionCheck()) {
        sodium_memzero(buf, (size_t) n);
        return SWX_E_ARG;
    }
    *out_len = (size_t) n;
    return SWX_OK;
}

extern "C" JNIEXPORT jstring JNICALL
Java_sealing_wax_bridge_WaxNative_invite(JNIEnv *env, jclass, jlong h,
                                         jbyteArray secret)
{
    uint8_t sec[SWX_PAIR_SECRET_MAX];
    uint8_t wire[SWX_PAIR_MSG_LEN];
    char b64[B64_PAIR_CAP];
    size_t sec_len = 0, n = 0;
    int ret;

    if (secret == NULL) {
        throw_swx(env, SWX_E_ARG);
        return NULL;
    }
    ret = secret_to_buf(env, secret, sec, sizeof sec, &sec_len);
    if (ret == SWX_OK) {
        ret = swx_session_invite((swx_session *) (intptr_t) h,
                                 sec, sec_len, wire, sizeof wire, &n);
    }
    if (ret == SWX_OK) {
        ret = swx_b64_encode(b64, sizeof b64, wire, n);
    }
    sodium_memzero(sec, sizeof sec);
    if (ret != SWX_OK) {
        throw_swx(env, ret);
        return NULL;
    }
    return env->NewStringUTF(b64);
}

/* 公共会话 (§5): deterministic inviter share from a persisted gate seed —
 * the same (seed, 暗号) reproduces a byte-identical static invite code
 * every arming. Key material is zeroed after use. The seed arrives as a
 * raw 64B byte array (三十九轮发现五: the former base64 String detour
 * left an immutable, un-wipeable copy of the long-term gate seed on the
 * JVM heap). */
extern "C" JNIEXPORT jstring JNICALL
Java_sealing_wax_bridge_WaxNative_inviteSeeded(JNIEnv *env, jclass, jlong h,
                                               jbyteArray secret, jbyteArray seed_arr)
{
    uint8_t seed[SWX_GATE_SEED_LEN];
    uint8_t sec[SWX_PAIR_SECRET_MAX];
    uint8_t wire[SWX_PAIR_MSG_LEN];
    char b64[B64_PAIR_CAP];
    size_t sec_len = 0, n = 0;
    jstring out = NULL;
    int ret;

    if (seed_arr == NULL ||
        env->GetArrayLength(seed_arr) != (jsize) SWX_GATE_SEED_LEN) {
        throw_swx(env, SWX_E_FORMAT);
        return NULL;
    }
    /* GetByteArrayRegion copies by value into the stack buffer — no
     * pinning, nothing to release; the stack copy is zeroed below.
     * 九轮审计 P3:异常路径提前返回前就地清零(部分复制的种子
     * 副本不留栈上;尾部统一清零管不到这条 return) */
    env->GetByteArrayRegion(seed_arr, 0, SWX_GATE_SEED_LEN, (jbyte *) seed);
    if (env->ExceptionCheck()) {
        sodium_memzero(seed, sizeof seed);
        return NULL;
    }
    if (secret != NULL) {
        ret = secret_to_buf(env, secret, sec, sizeof sec, &sec_len);
    } else {
        ret = SWX_E_ARG;
    }
    if (ret == SWX_OK) {
        ret = swx_session_invite_seeded((swx_session *) (intptr_t) h,
                                        sec, sec_len, seed,
                                        wire, sizeof wire, &n);
    }
    if (ret == SWX_OK) {
        ret = swx_b64_encode(b64, sizeof b64, wire, n);
    }
    if (ret == SWX_OK) {
        out = env->NewStringUTF(b64);
    } else {
        throw_swx(env, ret);
    }
    sodium_memzero(sec, sizeof sec);
    sodium_memzero(seed, sizeof seed);
    return out;
}

extern "C" JNIEXPORT jstring JNICALL
Java_sealing_wax_bridge_WaxNative_reply(JNIEnv *env, jclass, jlong h,
                                        jstring invite_b64, jbyteArray secret)
{
    /* 输入长度前置门(批LL 三十轮 P4):配对码合法上界远低于此(base64
     * 邀请 44/回复 88 字符,伪装外衣百余),超长串在此响亮拒绝——
     * UI 侧 1024 守卫之外的 JNI 边界独立防线,挡住大副本分配面 */
    if (env->GetStringLength(invite_b64) > 4096) {
        throw_swx(env, SWX_E_LEN);
        return NULL;
    }
    const char *inv = env->GetStringUTFChars(invite_b64, NULL);
    if (inv == NULL) {
        return NULL;
    }
    size_t inv_len = strlen(inv);
    uint8_t *wire = (uint8_t *) malloc(inv_len ? inv_len : 1);
    uint8_t sec[SWX_PAIR_SECRET_MAX];
    uint8_t rwire[SWX_PAIR_REPLY_LEN];
    char rb64[B64_PAIR_CAP];
    size_t wire_len = 0, sec_len = 0, rlen = 0;
    jstring out = NULL;
    int ret;

    if (wire == NULL) {
        env->ReleaseStringUTFChars(invite_b64, inv);
        throw_swx(env, SWX_E_LEN);
        return NULL;
    }
    ret = swx_b64_decode(wire, inv_len, &wire_len, inv, inv_len);
    if (ret == SWX_OK && secret != NULL) {
        ret = secret_to_buf(env, secret, sec, sizeof sec, &sec_len);
    } else if (ret == SWX_OK) {
        ret = SWX_E_ARG;
    }
    if (ret == SWX_OK) {
        ret = swx_session_reply((swx_session *) (intptr_t) h,
                                sec, sec_len, wire, wire_len,
                                rwire, sizeof rwire, &rlen);
    }
    if (ret == SWX_OK) {
        ret = swx_b64_encode(rb64, sizeof rb64, rwire, rlen);
    }
    if (ret == SWX_OK) {
        out = env->NewStringUTF(rb64);
    } else {
        throw_swx(env, ret);
    }
    sodium_memzero(sec, sizeof sec);
    free(wire);
    env->ReleaseStringUTFChars(invite_b64, inv);
    return out;
}

extern "C" JNIEXPORT void JNICALL
Java_sealing_wax_bridge_WaxNative_finish(JNIEnv *env, jclass, jlong h,
                                         jstring reply_b64)
{
    /* 输入长度前置门(批LL 三十轮 P4,同 reply):配对码合法上界远低
     * 于此,超长串响亮拒绝,挡住大副本分配面 */
    if (env->GetStringLength(reply_b64) > 4096) {
        throw_swx(env, SWX_E_LEN);
        return;
    }
    const char *rep = env->GetStringUTFChars(reply_b64, NULL);
    if (rep == NULL) {
        return;
    }
    size_t rep_len = strlen(rep);
    uint8_t *wire = (uint8_t *) malloc(rep_len ? rep_len : 1);
    size_t wire_len = 0;
    int ret = SWX_E_LEN;

    if (wire != NULL) {
        ret = swx_b64_decode(wire, rep_len, &wire_len, rep, rep_len);
        if (ret == SWX_OK) {
            ret = swx_session_finish((swx_session *) (intptr_t) h,
                                     wire, wire_len);
        }
        free(wire);
    }
    env->ReleaseStringUTFChars(reply_b64, rep);
    if (ret != SWX_OK) {
        throw_swx(env, ret);
    }
}

extern "C" JNIEXPORT jstring JNICALL
Java_sealing_wax_bridge_WaxNative_sas(JNIEnv *env, jclass, jlong h)
{
    char sas[SWX_SAS_DIGITS + 1];
    int ret = swx_session_sas((const swx_session *) (intptr_t) h, sas);
    if (ret != SWX_OK) {
        throw_swx(env, ret);
        return NULL;
    }
    return env->NewStringUTF(sas);
}

/* ---- padding / counters ---- */

extern "C" JNIEXPORT void JNICALL
Java_sealing_wax_bridge_WaxNative_setPadding(JNIEnv *env, jclass, jlong h,
                                             jboolean enabled, jint threshold)
{
    int ret = swx_session_set_padding((swx_session *) (intptr_t) h,
                                      enabled != JNI_FALSE, (uint32_t) threshold);
    if (ret != SWX_OK) {
        throw_swx(env, ret);
    }
}

extern "C" JNIEXPORT jlongArray JNICALL
Java_sealing_wax_bridge_WaxNative_counters(JNIEnv *env, jclass, jlong h)
{
    uint64_t sn = 0, hwm = 0;
    jlong out[2];
    swx_session_counters((const swx_session *) (intptr_t) h, &sn, &hwm);
    out[0] = (jlong) sn;
    out[1] = (jlong) hwm;
    jlongArray arr = env->NewLongArray(2);
    if (arr != NULL) {
        env->SetLongArrayRegion(arr, 0, 2, out);
    }
    return arr;
}

/* ---- text ---- */

extern "C" JNIEXPORT jobjectArray JNICALL
Java_sealing_wax_bridge_WaxNative_sealText(JNIEnv *env, jclass, jlong h,
                                           jbyteArray pt)
{
    const size_t stride = SWX_MAX_PIECE_B64 + 1;
    jsize pt_len = env->GetArrayLength(pt);
    jbyte *pt_buf = env->GetByteArrayElements(pt, NULL);
    char *pieces = NULL;
    jobjectArray out = NULL;
    uint32_t np = 0;
    int ret;

    if (pt_buf == NULL) {
        return NULL;
    }
    pieces = (char *) malloc(SWX_TEXT_MAX_PIECES * stride);
    if (pieces == NULL) {
        env->ReleaseByteArrayElements(pt, pt_buf, JNI_ABORT);
        throw_swx(env, SWX_E_LEN);
        return NULL;
    }
    ret = swx_session_seal_text((swx_session *) (intptr_t) h,
                                (const uint8_t *) pt_buf, (size_t) pt_len,
                                NULL, pieces, stride, SWX_TEXT_MAX_PIECES, &np);
    env->ReleaseByteArrayElements(pt, pt_buf, JNI_ABORT);
    if (ret != SWX_OK) {
        free(pieces);
        throw_swx(env, ret);
        return NULL;
    }

    jclass str_cls = env->FindClass("java/lang/String");
    if (str_cls == NULL) {
        free(pieces);
        return NULL;
    }
    out = env->NewObjectArray((jsize) np, str_cls, NULL);
    if (out != NULL) {
        for (uint32_t i = 0; i < np; i++) {
            jstring s = env->NewStringUTF(pieces + (size_t) i * stride);
            if (s == NULL) {
                out = NULL;
                break;
            }
            env->SetObjectArrayElement(out, (jsize) i, s);
            env->DeleteLocalRef(s);
        }
    }
    free(pieces);
    return out;
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_sealing_wax_bridge_WaxNative_openText(JNIEnv *env, jclass, jlong h,
                                           jstring piece_b64)
{
    const char *b64 = env->GetStringUTFChars(piece_b64, NULL);
    if (b64 == NULL) {
        return NULL;
    }
    size_t b64_len = strlen(b64);
    /* 协议输入上限(三方审计三十六轮):文本片 base64 物理上限
     *  SWX_MAX_PIECE_B64=4000,超限在 malloc 之前拒——此前缓冲区
     *  按输入长度先行分配,唯一防线是 UI 输入框限制,未来其他调用
     *  入口可绕过;native open_text 的 wire_len 检查仍在,双层 */
    if (b64_len > SWX_MAX_PIECE_B64) {
        env->ReleaseStringUTFChars(piece_b64, b64);
        throw_swx(env, SWX_E_FORMAT);
        return NULL;
    }
    size_t cap = b64_len / 4 * 3 + 4;
    uint8_t *wire = (uint8_t *) malloc(cap);
    uint8_t *pt = NULL;
    size_t wire_len = 0, pt_len = 0;
    jbyteArray out = NULL;
    int ret;

    if (wire == NULL) {
        env->ReleaseStringUTFChars(piece_b64, b64);
        throw_swx(env, SWX_E_LEN);
        return NULL;
    }
    ret = swx_b64_decode(wire, cap, &wire_len, b64, b64_len);
    if (ret == SWX_OK) {
        pt = (uint8_t *) malloc(SWX_TEXT_MAX_PT);
        if (pt == NULL) {
            ret = SWX_E_LEN;
        }
    }
    if (ret == SWX_OK) {
        ret = swx_session_open_text((swx_session *) (intptr_t) h,
                                    wire, wire_len, NULL,
                                    pt, SWX_TEXT_MAX_PT, &pt_len);
        if (ret == SWX_OK) {
            out = to_bytes(env, pt, pt_len);
        } else if (ret == SWX_E_PARTIAL) {
            out = NULL;    /* accepted piece, message incomplete */
        }
    }
    if (ret != SWX_OK && ret != SWX_E_PARTIAL) {
        throw_swx(env, ret);
    }
    /* 解密明文用毕即清(二十七轮将来项,清账批):普通 free 不擦
     *  内容,堆块复用前明文残留 */
    if (pt != NULL) {
        sodium_memzero(pt, SWX_TEXT_MAX_PT);
    }
    free(pt);
    free(wire);
    env->ReleaseStringUTFChars(piece_b64, b64);
    return out;
}

/* ---- state ---- */

extern "C" JNIEXPORT jbyteArray JNICALL
Java_sealing_wax_bridge_WaxNative_exportState(JNIEnv *env, jclass, jlong h)
{
    uint8_t blob[SWX_STATE_BLOB_MAX];
    size_t len = 0;
    int ret = swx_session_export((const swx_session *) (intptr_t) h,
                                 blob, sizeof blob, &len);
    if (ret != SWX_OK) {
        /* 栈上密钥副本:异常路径亦清(三方审计二十七轮) */
        sodium_memzero(blob, sizeof blob);
        throw_swx(env, ret);
        return NULL;
    }
    jbyteArray out = to_bytes(env, blob, len);
    /* 栈上密钥副本复制到 Java 后即清(二十七轮):blob 含会话密钥,
     *  返回后栈帧复用前不清则残留至被覆盖 */
    sodium_memzero(blob, sizeof blob);
    return out;
}

extern "C" JNIEXPORT jlong JNICALL
Java_sealing_wax_bridge_WaxNative_importState(JNIEnv *env, jclass,
                                              jbyteArray blob,
                                              jlong send_next, jlong recv_hwm)
{
    jsize len = env->GetArrayLength(blob);
    jbyte *buf = env->GetByteArrayElements(blob, NULL);
    swx_session *s = NULL;
    int ret;

    if (buf == NULL) {
        return 0;
    }
    /* jlong 有符号转 uint64 前先拒负数(三方审计三轮):-1 会回绕成
     * UINT64_MAX,即号段回滚/损坏,属 fail-closed 拒绝面 */
    if (send_next < 0 || recv_hwm < 0) {
        env->ReleaseByteArrayElements(blob, buf, JNI_ABORT);
        throw_swx(env, SWX_E_ARG);
        return 0;
    }
    ret = swx_session_import(&s, (const uint8_t *) buf, (size_t) len,
                             (uint64_t) send_next, (uint64_t) recv_hwm);    env->ReleaseByteArrayElements(blob, buf, JNI_ABORT);
    if (ret != SWX_OK) {
        throw_swx(env, ret);
        return 0;
    }
    return (jlong) (intptr_t) s;
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_sealing_wax_bridge_WaxNative_flipStateRole(JNIEnv *env, jclass,
                                                jbyteArray blob)
{
    jsize len = env->GetArrayLength(blob);
    uint8_t *copy = (uint8_t *) malloc((size_t) (len > 0 ? len : 1));
    jbyte *buf = NULL;
    jbyteArray out = NULL;
    int ret = SWX_E_LEN;

    if (copy == NULL) {
        throw_swx(env, SWX_E_LEN);
        return NULL;
    }
    buf = env->GetByteArrayElements(blob, NULL);
    if (buf != NULL) {
        memcpy(copy, buf, (size_t) len);
        ret = swx_state_flip_role(copy, (size_t) len);
        env->ReleaseByteArrayElements(blob, buf, JNI_ABORT);
    }
    if (ret != SWX_OK) {
        throw_swx(env, ret);
    } else {
        out = to_bytes(env, copy, (size_t) len);
    }
    /* 含密钥的堆副本释放前清零(三方审计二十七轮):普通 free 不擦
     *  内容,堆块复用前密钥残留 */
    sodium_memzero(copy, (size_t) (len > 0 ? len : 1));
    free(copy);
    return out;
}

/* ---- file channel ---- */

extern "C" JNIEXPORT jlong JNICALL
Java_sealing_wax_bridge_WaxNative_fileSealBegin(JNIEnv *env, jclass, jlong h,
                                                jbyteArray meta,
                                                jlong file_size)
{
    jsize meta_len = env->GetArrayLength(meta);
    jbyte *meta_buf = env->GetByteArrayElements(meta, NULL);
    swx_file_sealer *se = NULL;
    int ret;

    if (meta_buf == NULL) {
        return 0;
    }
    /* jlong 有符号转 uint64 前先拒负数(三方审计三轮):Android 文件
     * 提供器可能对未知大小返回 -1(OpenableColumns.SIZE 或 descriptor
     * length),直接转换回绕成 UINT64_MAX 令 C 层溢出(Kotlin 层
     * require(size>=0) 是第一道,此处第二道,C 层域检查第三道) */
    if (file_size < 0) {
        env->ReleaseByteArrayElements(meta, meta_buf, JNI_ABORT);
        throw_swx(env, SWX_E_ARG);
        return 0;
    }
    ret = swx_file_seal_begin(&se, (swx_session *) (intptr_t) h,
                              (const uint8_t *) meta_buf, (size_t) meta_len,
                              (uint64_t) file_size, 0, NULL);
    env->ReleaseByteArrayElements(meta, meta_buf, JNI_ABORT);
    if (ret != SWX_OK) {
        throw_swx(env, ret);
        return 0;
    }
    return (jlong) (intptr_t) se;
}

extern "C" JNIEXPORT jint JNICALL
Java_sealing_wax_bridge_WaxNative_fileChunkRoom(JNIEnv *, jclass, jlong se)
{
    return (jint) swx_file_chunk_room((const swx_file_sealer *) (intptr_t) se);
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_sealing_wax_bridge_WaxNative_fileSealChunk(JNIEnv *env, jclass, jlong se,
                                                jbyteArray data)
{
    const size_t cap = (size_t) SWX_FILE_PIECE_DEFAULT +
                       SWX_DATA_FIXED_LEN + SWX_TAG_LEN;
    jsize data_len = env->GetArrayLength(data);
    jbyte *data_buf = env->GetByteArrayElements(data, NULL);
    uint8_t *wire = NULL;
    jbyteArray out = NULL;
    size_t wire_len = 0;
    int ret;

    if (data_buf == NULL) {
        return NULL;
    }
    wire = (uint8_t *) malloc(cap);
    if (wire == NULL) {
        env->ReleaseByteArrayElements(data, data_buf, JNI_ABORT);
        throw_swx(env, SWX_E_LEN);
        return NULL;
    }
    ret = swx_file_seal_chunk((swx_file_sealer *) (intptr_t) se,
                              (const uint8_t *) data_buf, (size_t) data_len,
                              wire, cap, &wire_len);
    env->ReleaseByteArrayElements(data, data_buf, JNI_ABORT);
    if (ret != SWX_OK) {
        throw_swx(env, ret);
    } else {
        out = to_bytes(env, wire, wire_len);
    }
    free(wire);
    return out;
}

extern "C" JNIEXPORT jboolean JNICALL
Java_sealing_wax_bridge_WaxNative_fileSealDone(JNIEnv *, jclass, jlong se)
{
    return swx_file_seal_done((const swx_file_sealer *) (intptr_t) se)
               ? JNI_TRUE
               : JNI_FALSE;
}

extern "C" JNIEXPORT void JNICALL
Java_sealing_wax_bridge_WaxNative_fileSealFree(JNIEnv *, jclass, jlong se)
{
    if (se != 0) {
        swx_file_seal_free((swx_file_sealer *) (intptr_t) se);
    }
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_sealing_wax_bridge_WaxNative_openFileFrame(JNIEnv *env, jclass, jlong h,
                                                jbyteArray wire_arr)
{
    jsize wire_len = env->GetArrayLength(wire_arr);
    jbyte *wire = env->GetByteArrayElements(wire_arr, NULL);
    uint8_t *pt = NULL;
    jbyteArray out = NULL;
    size_t pt_len = 0;
    int ret;

    if (wire == NULL) {
        return NULL;
    }
    /* plaintext never exceeds ciphertext, so wire_len is a safe cap */
    pt = (uint8_t *) malloc(wire_len ? (size_t) wire_len : 1);
    if (pt == NULL) {
        env->ReleaseByteArrayElements(wire_arr, wire, JNI_ABORT);
        throw_swx(env, SWX_E_LEN);
        return NULL;
    }
    ret = swx_session_open_file_frame((swx_session *) (intptr_t) h,
                                      (const uint8_t *) wire,
                                      (size_t) wire_len, NULL,
                                      pt, (size_t) wire_len, &pt_len);
    env->ReleaseByteArrayElements(wire_arr, wire, JNI_ABORT);
    if (ret != SWX_OK) {
        throw_swx(env, ret);
    } else {
        out = to_bytes(env, pt, pt_len);
    }
    /* 解密明文用毕即清(清账批) */
    sodium_memzero(pt, (size_t) (wire_len ? wire_len : 1));
    free(pt);
    return out;
}

/* ---- last-frame introspection ---- */

extern "C" JNIEXPORT jbyteArray JNICALL
Java_sealing_wax_bridge_WaxNative_lastFp(JNIEnv *env, jclass, jlong h)
{
    uint8_t fp[SWX_FINGERPRINT_LEN];
    int ret = swx_session_last_frame((const swx_session *) (intptr_t) h,
                                     fp, NULL, NULL, NULL);
    if (ret != SWX_OK) {
        throw_swx(env, ret);
        return NULL;
    }
    return to_bytes(env, fp, sizeof fp);
}

extern "C" JNIEXPORT jlongArray JNICALL
Java_sealing_wax_bridge_WaxNative_lastFrame(JNIEnv *env, jclass, jlong h)
{
    uint64_t counter = 0;
    uint32_t idx = 0, total = 0;
    jlong out[3];
    int ret = swx_session_last_frame((const swx_session *) (intptr_t) h,
                                     NULL, &counter, &idx, &total);
    if (ret != SWX_OK) {
        throw_swx(env, ret);
        return NULL;
    }
    out[0] = (jlong) counter;
    out[1] = (jlong) idx;
    out[2] = (jlong) total;
    jlongArray arr = env->NewLongArray(3);
    if (arr != NULL) {
        env->SetLongArrayRegion(arr, 0, 3, out);
    }
    return arr;
}

extern "C" JNIEXPORT jlongArray JNICALL
Java_sealing_wax_bridge_WaxNative_reasmState(JNIEnv *env, jclass, jlong h)
{
    uint32_t got = 0, total = 0;
    jlong out[2];
    int ret = swx_session_reasm_state((const swx_session *) (intptr_t) h,
                                      &got, &total);
    if (ret != SWX_OK) {
        throw_swx(env, ret);
        return NULL;
    }
    out[0] = (jlong) got;
    out[1] = (jlong) total;
    jlongArray arr = env->NewLongArray(2);
    if (arr != NULL) {
        env->SetLongArrayRegion(arr, 0, 2, out);
    }
    return arr;
}

/* ---- ledger hash ---- */

extern "C" JNIEXPORT jlong JNICALL
Java_sealing_wax_bridge_WaxNative_hashCreate(JNIEnv *env, jclass)
{
    swx_hash *h = NULL;
    int ret = swx_hash_create(&h);
    if (ret != SWX_OK) {
        throw_swx(env, ret);
        return 0;
    }
    return (jlong) (intptr_t) h;
}

extern "C" JNIEXPORT void JNICALL
Java_sealing_wax_bridge_WaxNative_hashUpdate(JNIEnv *env, jclass, jlong h,
                                             jbyteArray data, jint offset,
                                             jint len)
{
    if (len <= 0 || offset < 0) {
        return;
    }
    /* 三方审计十五轮 SWX-AUDIT-41:数组边界显式校验——参数正确性
     * 不能寄托在 Kotlin 调用者身上;len > arrayLength - offset 的
     * 写法防溢出(offset≤len≤arrayLength 三者同一量级,jint 溢出
     * 先于数组长度发生不可能) */
    const jsize arrayLength = env->GetArrayLength(data);
    if (offset > arrayLength || len > arrayLength - offset) {
        return;
    }
    jbyte *buf = env->GetByteArrayElements(data, NULL);
    if (buf == NULL) {
        return;
    }
    int ret = swx_hash_update((swx_hash *) (intptr_t) h,
                              (const uint8_t *) buf + offset, (size_t) len);
    env->ReleaseByteArrayElements(data, buf, JNI_ABORT);
    if (ret != SWX_OK) {
        throw_swx(env, ret);
    }
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_sealing_wax_bridge_WaxNative_hashFinal(JNIEnv *env, jclass, jlong h)
{
    uint8_t digest[SWX_HASH_LEN];
    int ret = swx_hash_final((swx_hash *) (intptr_t) h, digest);
    if (ret != SWX_OK) {
        throw_swx(env, ret);
        return NULL;
    }
    return to_bytes(env, digest, sizeof digest);
}

extern "C" JNIEXPORT void JNICALL
Java_sealing_wax_bridge_WaxNative_hashFree(JNIEnv *, jclass, jlong h)
{
    if (h != 0) {
        swx_hash_free((swx_hash *) (intptr_t) h);
    }
}

/* ---- disguise (§16): 密文语种伪装 ----
 * 语言包句柄是纯公开数据(assets 内置件); seed 为 NULL 时走 CSPRNG 充盈,
 * 非 NULL(16B)时确定性输出(测试与向量用)。文本跨界只传 UTF-8 字符串
 * (词表全部 BMP, 与 modified UTF-8 逐字节等同)。 */

extern "C" JNIEXPORT jlong JNICALL
Java_sealing_wax_bridge_WaxNative_packLoad(JNIEnv *env, jclass,
                                           jbyteArray data)
{
    jsize n = env->GetArrayLength(data);
    jbyte *buf = env->GetByteArrayElements(data, NULL);
    swx_pack *p = NULL;
    int ret;

    if (buf == NULL) {
        return 0;
    }
    ret = swx_pack_load((const uint8_t *) buf, (size_t) n, &p);
    env->ReleaseByteArrayElements(data, buf, JNI_ABORT);
    if (ret != SWX_OK) {
        throw_swx(env, ret);
        return 0;
    }
    return (jlong) (intptr_t) p;
}

extern "C" JNIEXPORT void JNICALL
Java_sealing_wax_bridge_WaxNative_packFree(JNIEnv *, jclass, jlong p)
{
    if (p != 0) {
        swx_pack_free((swx_pack *) (intptr_t) p);
    }
}

extern "C" JNIEXPORT jint JNICALL
Java_sealing_wax_bridge_WaxNative_packId(JNIEnv *, jclass, jlong p)
{
    return swx_pack_id((const swx_pack *) (intptr_t) p);
}

/* 包密度毫位对(批A' v3):[H_mb, HW_mb] = [bit/字, bit/词]×1000。
 * Kotlin 侧 ptCap 字数预算按包读取(替换 5.88 硬编码);加载期值域
 * 校验已拒异常包,读不出的句柄(0)抛 E_ARG。 */
extern "C" JNIEXPORT jlongArray JNICALL
Java_sealing_wax_bridge_WaxNative_packDensity(JNIEnv *env, jclass, jlong p)
{
    uint16_t h_mb = 0, hw_mb = 0;
    if (swx_pack_density((const swx_pack *) (intptr_t) p, &h_mb, &hw_mb) != SWX_OK) {
        throw_swx(env, SWX_E_ARG);
        return NULL;
    }
    jlong vals[2] = { (jlong) h_mb, (jlong) hw_mb };
    jlongArray out = env->NewLongArray(2);
    if (out != NULL) {
        env->SetLongArrayRegion(out, 0, 2, vals);
    }
    return out;
}

/* seed: 16B 或 null(CSPRNG 充盈) */
static const uint8_t *seed_opt(JNIEnv *env, jbyteArray seed, uint8_t *buf)
{
    if (seed == NULL) {
        return NULL;
    }
    if (env->GetArrayLength(seed) != 16) {
        return (const uint8_t *) 1;   /* 长度非 16: 视作非法实参 */
    }
    env->GetByteArrayRegion(seed, 0, 16, (jbyte *) buf);
    return buf;
}

extern "C" JNIEXPORT jstring JNICALL
Java_sealing_wax_bridge_WaxNative_disguiseSeal(JNIEnv *env, jclass, jlong p,
                                               jbyteArray frame,
                                               jint declaredWords,
                                               jbyteArray seed)
{
    jsize flen = env->GetArrayLength(frame);
    jbyte *fb = env->GetByteArrayElements(frame, NULL);
    uint8_t sbuf[16];
    const uint8_t *sd;
    size_t cap, tlen = 0;
    char *text;
    jstring out = NULL;
    int ret = SWX_E_ARG;

    if (fb == NULL) {
        return NULL;
    }
    sd = seed_opt(env, seed, sbuf);
    cap = (size_t) flen * 16 + 8192;
    text = (char *) malloc(cap);
    if (text != NULL && sd != (const uint8_t *) 1) {
        /* 批B' 词数语义:0 = 按包密度预算(流需求+16 词余量;区别于
         * C API 的 0=E_ARG——Java 侧 0 长期作"自然长度"语义,保留);
         * >0 = caller 显式意图值;低估由 seal 自检重试兜底 */
        uint32_t words = (uint32_t) declaredWords;
        if (words == 0) {
            uint16_t h_mb = 0, hw_mb = 0;
            if (swx_pack_density((const swx_pack *) (intptr_t) p,
                                 &h_mb, &hw_mb) == SWX_OK && hw_mb != 0) {
                uint64_t need =
                    (uint64_t) (8 + 6 + flen) * 8 * 1000 / hw_mb + 16;
                words = (uint32_t) (need > 0xFFFF ? 0xFFFF : need);
            }
        }
        if (words != 0) {
            ret = swx_disguise_seal((const swx_pack *) (intptr_t) p,
                                    (const uint8_t *) fb, (size_t) flen,
                                    words, sd,
                                    text, cap, &tlen);
        }
    }
    env->ReleaseByteArrayElements(frame, fb, JNI_ABORT);
    if (ret == SWX_OK) {
        out = env->NewStringUTF(text);
    } else {
        throw_swx(env, ret);
    }
    free(text);
    return out;
}

/* 接收端伪装解码统一走 disguiseFrame:原 disguiseOpen 导出与 disguiseFrame
 * 的实现逐字节相同(malloc(65536)+swx_disguise_open+to_bytes),应用只走
 * disguiseFrame,重复导出面已移除(开发期残留清点,四十七轮后)。 */

extern "C" JNIEXPORT jstring JNICALL
Java_sealing_wax_bridge_WaxNative_disguiseSealPair(JNIEnv *env, jclass,
                                                   jlong p, jbyteArray payload,
                                                   jint extraChars,
                                                   jbyteArray seed)
{
    jsize plen = env->GetArrayLength(payload);
    jbyte *pb = env->GetByteArrayElements(payload, NULL);
    uint8_t sbuf[16];
    const uint8_t *sd;
    size_t tlen = 0;
    char *text;
    jstring out = NULL;
    int ret = SWX_E_ARG;

    if (pb == NULL) {
        return NULL;
    }
    sd = seed_opt(env, seed, sbuf);
    text = (char *) malloc(8192);
    if (text != NULL && sd != (const uint8_t *) 1) {
        ret = swx_disguise_seal_pair((const swx_pack *) (intptr_t) p,
                                     (const uint8_t *) pb, (size_t) plen,
                                     (uint32_t) extraChars, sd,
                                     text, 8192, &tlen);
    }
    env->ReleaseByteArrayElements(payload, pb, JNI_ABORT);
    if (ret == SWX_OK) {
        out = env->NewStringUTF(text);
    } else {
        throw_swx(env, ret);
    }
    free(text);
    return out;
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_sealing_wax_bridge_WaxNative_disguiseOpenPair(JNIEnv *env, jclass,
                                                   jlong p, jstring text,
                                                   jint expectLen)
{
    const char *t = env->GetStringUTFChars(text, NULL);
    uint8_t payload[SWX_PAIR_REPLY_LEN];
    jbyteArray out = NULL;
    int ret;

    if (t == NULL) {
        return NULL;
    }
    if (expectLen < 1 || (size_t) expectLen > sizeof payload) {
        env->ReleaseStringUTFChars(text, t);
        throw_swx(env, SWX_E_ARG);
        return NULL;
    }
    ret = swx_disguise_open_pair((const swx_pack *) (intptr_t) p, t, strlen(t),
                                 payload, (size_t) expectLen);
    if (ret == SWX_OK) {
        out = to_bytes(env, payload, (size_t) expectLen);
    } else {
        throw_swx(env, ret);
    }
    env->ReleaseStringUTFChars(text, t);
    return out;
}

/* ---- disguise 批次 C: 出站数据片渲染 + 入站路由原语 ---- */

/* 伪装出站(§16.8): seal_text_capped 产 base64 片 → b64 还原帧字节 →
 * disguiseSeal 渲染成伪装文本片。targetChars: T=线上密文片字符长
 * (批B': JNI 侧词数预算按 T×H/HW 与流需求取大,Java 侧签名零改动;
 * 产出字数典型 ≈T,精确终止口径见 wire-spec §13.5); ptCap: 显式
 * 分片明文目标 T×H/8−66(0=默认分片)。返回逐片伪装文本(顺序即分片序)。 */
extern "C" JNIEXPORT jobjectArray JNICALL
Java_sealing_wax_bridge_WaxNative_sealTextDisguised(JNIEnv *env, jclass,
                                                     jlong h, jbyteArray pt,
                                                     jlong p, jint targetChars,
                                                     jint ptCap)
{
    const size_t stride = SWX_MAX_PIECE_B64 + 1;
    jsize pt_len = env->GetArrayLength(pt);
    jbyte *pt_buf = env->GetByteArrayElements(pt, NULL);
    char *pieces = NULL;
    char *text = NULL;
    uint8_t *wire = NULL;
    jobjectArray out = NULL;
    uint32_t np = 0;
    int ret = SWX_E_ARG;

    if (pt_buf != NULL) {
        pieces = (char *) malloc(SWX_TEXT_MAX_PIECES * stride);
        text = (char *) malloc(32 * 1024);
        wire = (uint8_t *) malloc(SWX_MAX_FRAME_BIN);
        if (pieces == NULL || text == NULL || wire == NULL) {
            ret = SWX_E_LEN;
        } else {
            ret = swx_session_seal_text_capped(
                (swx_session *) (intptr_t) h,
                (const uint8_t *) pt_buf, (size_t) pt_len, NULL,
                pieces, stride, SWX_TEXT_MAX_PIECES, &np,
                (size_t) (ptCap > 0 ? ptCap : 0));
        }
        env->ReleaseByteArrayElements(pt, pt_buf, JNI_ABORT);
    }
    if (ret != SWX_OK) {
        goto fail;
    }

    {
        jclass str_cls = env->FindClass("java/lang/String");
        if (str_cls == NULL) {
            goto fail;
        }
        out = env->NewObjectArray((jsize) np, str_cls, NULL);
        if (out == NULL) {
            goto fail;
        }
        for (uint32_t i = 0; i < np; i++) {
            const char *b64p = pieces + (size_t) i * stride;
            size_t wire_len = 0, tlen = 0;
            jstring s;
            if (swx_b64_decode(wire, SWX_MAX_FRAME_BIN, &wire_len,
                                b64p, strlen(b64p)) != SWX_OK) {
                ret = SWX_E_FORMAT;
                goto fail;
            }
            /* 词数预算(批B'): 流字节×8/HW(流编完需求)与 T×H/HW(字数
             * 达标需求)取大 + 16 词余量;低估由 seal 自检重试兜底(words++
             * 单调收敛)。密度毫位对从包读(v3 头,JNI 层算让 Java 侧
             * sealTextDisguised 签名零改动)。 */
            {
                uint16_t h_mb = 0, hw_mb = 0;
                uint32_t words;
                if (swx_pack_density((const swx_pack *) (intptr_t) p,
                                     &h_mb, &hw_mb) != SWX_OK || hw_mb == 0) {
                    ret = SWX_E_ARG;
                    goto fail;
                }
                {
                    uint64_t need_stream =
                        (uint64_t) (8 + 6 + wire_len) * 8 * 1000 / hw_mb;
                    uint64_t need_t =
                        (uint64_t) (targetChars > 0 ? targetChars : 0) * h_mb / hw_mb;
                    words = (uint32_t) (need_stream > need_t ? need_stream : need_t) + 16;
                    if (words > 0xFFFF) {
                        words = 0xFFFF;
                    }
                }
                ret = swx_disguise_seal((const swx_pack *) (intptr_t) p,
                                        wire, wire_len, words,
                                        NULL, text, 32 * 1024, &tlen);
            }
            if (ret != SWX_OK) {
                goto fail;
            }
            s = env->NewStringUTF(text);
            if (s == NULL) {
                ret = SWX_E_LEN;
                goto fail;
            }
            env->SetObjectArrayElement(out, (jsize) i, s);
            env->DeleteLocalRef(s);
        }
    }
    free(pieces);
    free(text);
    free(wire);
    return out;

fail:
    free(pieces);
    free(text);
    free(wire);
    throw_swx(env, ret);
    return NULL;
}

/* 入站伪装片解包(§16.3 逆过程后半): 伪装文本 → 帧字节。路由(首字选包)
 * 归 Kotlin 层;本函数只做纯解码。 */
extern "C" JNIEXPORT jbyteArray JNICALL
Java_sealing_wax_bridge_WaxNative_disguiseFrame(JNIEnv *env, jclass, jlong p,
                                                jstring text)
{
    const char *t = env->GetStringUTFChars(text, NULL);
    uint8_t *frame = NULL;
    jbyteArray out = NULL;
    size_t flen = 0;
    int ret;

    if (t == NULL) {
        return NULL;
    }
    frame = (uint8_t *) malloc(65536);
    if (frame == NULL) {
        env->ReleaseStringUTFChars(text, t);
        throw_swx(env, SWX_E_LEN);
        return NULL;
    }
    ret = swx_disguise_open((const swx_pack *) (intptr_t) p, t, strlen(t),
                            frame, 65536, &flen);
    if (ret == SWX_OK) {
        out = to_bytes(env, frame, flen);
    } else {
        throw_swx(env, ret);
    }
    free(frame);
    env->ReleaseStringUTFChars(text, t);
    return out;
}

/* 帧字节直通解密(伪装路径收片: disguiseFrame 产物 → open_text)。
 * SWX_E_PARTIAL = 片已收、逻辑消息未完(返回 null,不抛)。 */
extern "C" JNIEXPORT jbyteArray JNICALL
Java_sealing_wax_bridge_WaxNative_openFrame(JNIEnv *env, jclass, jlong h,
                                            jbyteArray wire_arr)
{
    jsize wire_len = env->GetArrayLength(wire_arr);
    jbyte *wire = env->GetByteArrayElements(wire_arr, NULL);
    uint8_t *pt = NULL;
    jbyteArray out = NULL;
    size_t pt_len = 0;
    int ret;

    if (wire == NULL) {
        return NULL;
    }
    pt = (uint8_t *) malloc(SWX_TEXT_MAX_PT);
    if (pt == NULL) {
        env->ReleaseByteArrayElements(wire_arr, wire, JNI_ABORT);
        throw_swx(env, SWX_E_LEN);
        return NULL;
    }
    ret = swx_session_open_text((swx_session *) (intptr_t) h,
                                (const uint8_t *) wire, (size_t) wire_len,
                                NULL, pt, SWX_TEXT_MAX_PT, &pt_len);
    env->ReleaseByteArrayElements(wire_arr, wire, JNI_ABORT);
    if (ret == SWX_OK) {
        out = to_bytes(env, pt, pt_len);
    } else if (ret == SWX_E_PARTIAL) {
        out = NULL;    /* accepted piece, message incomplete */
    } else {
        throw_swx(env, ret);
    }
    /* 解密明文用毕即清(清账批) */
    sodium_memzero(pt, SWX_TEXT_MAX_PT);
    free(pt);
    return out;
}

/* 多语种路由原语(§16.3): manifest 包名 + 首字认领判定 */
extern "C" JNIEXPORT jstring JNICALL
Java_sealing_wax_bridge_WaxNative_packName(JNIEnv *env, jclass, jlong p)
{
    return env->NewStringUTF(swx_pack_name((const swx_pack *) (intptr_t) p));
}

extern "C" JNIEXPORT jboolean JNICALL
Java_sealing_wax_bridge_WaxNative_packClaimsCodepoint(JNIEnv *, jclass,
                                                       jlong p, jint cp)
{
    return swx_pack_claims_cp((const swx_pack *) (intptr_t) p,
                             (uint32_t) cp) ? JNI_TRUE : JNI_FALSE;
}

/* 词的 unigram 出场率(0~1;-1 = 词不在表内)。屏蔽词分档预警标尺:
 * 屏蔽集合总出场率 q 决定重掷失效性(一条 ~N 词的消息干净概率 ~(1-q)^N)。 */
extern "C" JNIEXPORT jdouble JNICALL
Java_sealing_wax_bridge_WaxNative_packWordMass(JNIEnv *env, jclass, jlong p,
                                               jstring word)
{
    const char *w = env->GetStringUTFChars(word, NULL);
    if (w == NULL) {
        return -1.0;
    }
    double m = swx_pack_word_mass((const swx_pack *) (intptr_t) p, w);
    env->ReleaseStringUTFChars(word, w);
    return m;
}
