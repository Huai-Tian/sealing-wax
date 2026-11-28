#!/usr/bin/env python3
# 火漆 · Sealing Wax — 中文语言包构建工具(批次 B)
# 输入: LCCC-base 训练集(已分词 jsonl.gz, 每行一个对话数组, utterance 内空格分词)
# 输出: zh-v1 语言包二进制(词表字典序 + unigram 权重 + 每上下文 top-K 后继表)
#
# 模型语义(与 core/swx_disguise.c 严格一致):
#   P(w|prev) = topK 后继按存序取 bigram 权重(贪心一致禁用项除外),
#               其余词按 unigram 权重走 backoff 桶;
#               禁用项 = 与 prev 拼接可成词典词的词(贪心切分一致性, 见 swx_disguise.c)
#   totFreq(prev) = SB'(禁用后) + (SU - 禁用词 unigram 质量 - topK 词 unigram 质量)
#
# 词表字典序排序是硬要求: 禁用词在字典序下是连续区间, 收端二分查找即可跳过。
# 敏感语境词清洗: 命中即剔除(防抽词偶然命中平台关键词), 清单可扩展。
#
# 用法: python pack_build.py <lccc_train.jsonl.gz> <out.bin> [max_dialogues]
import sys, gzip, json, struct, hashlib, math

SRC = sys.argv[1]
OUT = sys.argv[2]
MAX_DIA = int(sys.argv[3]) if len(sys.argv) > 3 else 1500000

# 20 个全角/中文区块标点(与 swx_common 及 wire-spec 一致; 硬排除一切半角)
PUNCT = set('，。、；：？！“”‘’（）《》【】—…·')

def keep(w):
    for ch in w:
        cp = ord(ch)
        if not (0x4E00 <= cp <= 0x9FFF or ch in PUNCT):
            return False
    return bool(w)

# 敏感语境词(收录清洗用; 命中或包含即剔除)
SENSITIVE = [
    '微信', '加微', '加我', '微店', '转账', '汇款', '支付宝', '红包', '收款',
    '扣扣', '企鹅', '彩票', '赌博', '色情', '代购', '刷单', '贷款', '网赌',
    '裸聊', '约炮', '枪支', '军火', '洗钱', '银行卡', '毒品', '冰毒', '大麻',
    '嫖娼', '卖淫', '发票', '账号', '密码', '验证码', '返利', '佣金', '刷钱',
]

def sensitive(w):
    return any(s in w for s in SENSITIVE)

def tokens_of(utt):
    out = []
    for w in utt.split():
        w2 = w.strip()
        if not w2:
            continue
        out.append(w2 if keep(w2) else None)
    return out

V = 30000          # 词表规模
K = 32             # 每上下文存档的后继数
MIN_PAIR = 5       # 后继入表最低共现次数(更弱证据走 unigram)
SB_MAX = 0x7FFF    # 每上下文 bigram 权重和上限
WORD_LEN_MAX = 8   # 词长上限(超长罕见, 剔除)

print(f'[1/5] 读取语料(前 {MAX_DIA} 对话)统计 unigram ...', file=sys.stderr)
uni = {}
n_dia = 0
with gzip.open(SRC, 'rt', encoding='utf-8', errors='ignore') as fh:
    for line in fh:
        n_dia += 1
        if MAX_DIA and n_dia > MAX_DIA:
            break
        try:
            dia = json.loads(line)
        except Exception:
            continue
        for utt in dia:
            for w in tokens_of(utt):
                if w is not None:
                    uni[w] = uni.get(w, 0) + 1
total_tokens = sum(uni.values())
print(f'  对话={n_dia} 词型={len(uni)} 词元={total_tokens}', file=sys.stderr)

print('[2/5] 敏感词清洗 + 词表定稿(字典序) ...', file=sys.stderr)
dropped_sensitive = 0
cand = []
for w, c in uni.items():
    if len(w) > WORD_LEN_MAX:
        continue
    if sensitive(w):
        dropped_sensitive += 1
        continue
    cand.append((c, w))
cand.sort(key=lambda t: (-t[0], t[1]))
vocab_words = sorted(w for c, w in cand[:V])  # 字典序
vocab = set(vocab_words)
Vn = len(vocab_words)
in_mass = sum(uni[w] for w in vocab_words)
print(f'  敏感词剔除={dropped_sensitive} 词表={Vn} 覆盖={100*in_mass/total_tokens:.2f}%', file=sys.stderr)

print('[3/5] 统计词表内 bigram ...', file=sys.stderr)
bi = {}
n_pairs = 0
n_dia = 0
with gzip.open(SRC, 'rt', encoding='utf-8', errors='ignore') as fh:
    for line in fh:
        n_dia += 1
        if MAX_DIA and n_dia > MAX_DIA:
            break
        try:
            dia = json.loads(line)
        except Exception:
            continue
        for utt in dia:
            prev = None
            for w in tokens_of(utt):
                if w is None or w not in vocab:
                    prev = None
                    continue
                if prev is not None:
                    key = (prev, w)
                    bi[key] = bi.get(key, 0) + 1
                    n_pairs += 1
                prev = w
print(f'  词表内邻接对={n_pairs} 类型={len(bi)}', file=sys.stderr)

print('[4/5] 量化(unigram 定标 SU=2^22, bigram 每上下文 <= SB_MAX) ...', file=sys.stderr)
SU = 1 << 22
uni_w = {}
scale = SU / in_mass
acc = 0
for w in vocab_words:
    q = max(1, int(uni[w] * scale))
    q = min(q, 0x100000)
    uni_w[w] = q
    acc += q
# 修正定标精确性: 把差额加到最高频词, 保证 SU 精确
top = max(uni_w, key=lambda w: uni_w[w])
uni_w[top] += SU - acc
assert uni_w[top] > 0

ctx_tab = {}
for (p, w), c in bi.items():
    if c < MIN_PAIR:
        continue
    ctx_tab.setdefault(p, []).append((c, w))
n_ctx = len(ctx_tab)
print(f'  上下文(证据 >= {MIN_PAIR})={n_ctx}', file=sys.stderr)

# bigram 条目: 每上下文 top-K 按计数降序; 权重等比缩放到和 <= SB_MAX
ctx_entries = {}
for p, lst in ctx_tab.items():
    lst.sort(key=lambda t: (-t[0], t[1]))
    lst = lst[:K]
    cnt = sum(c for c, w in lst)
    sc = SB_MAX / cnt if cnt > SB_MAX else 1.0
    entries = []
    sb = 0
    for c, w in lst:
        q = max(1, int(c * sc))
        q = min(q, SB_MAX - sb) if q > SB_MAX - sb else q
        if q < 1:
            q = 1
        entries.append((w, q))
        sb += q
    ctx_entries[p] = entries

print('[5/5] 写包 + 模型熵复核 ...', file=sys.stderr)
word_id = {w: i for i, w in enumerate(vocab_words)}

words_blob = b''.join(w.encode('utf-8') for w in vocab_words)
word_off = [0] * (Vn + 1)
for i, w in enumerate(vocab_words):
    word_off[i + 1] = word_off[i] + len(w.encode('utf-8'))

MAGIC = b'SWXP'
PACK_ID = 0x07A1   # zh 包 v1 流头标识(12 位有效)
body = bytearray()
body += MAGIC
body += struct.pack('<BBH', 1, 0, PACK_ID)      # ver, flags, 包 ID
body += struct.pack('<HI', Vn, SU)               # 词表规模, unigram 定标
body += struct.pack('<B', K)
body += struct.pack('<B', WORD_LEN_MAX)
body += struct.pack('<I', n_ctx)
# 词长表(u8) + 偏移表(u32)
for w in vocab_words:
    body += struct.pack('<B', len(w.encode('utf-8')))
for i in range(Vn + 1):
    body += struct.pack('<I', word_off[i])
body += words_blob
for w in vocab_words:
    body += struct.pack('<I', uni_w[w])
ctx_ids = sorted(ctx_entries.keys(), key=lambda p: word_id[p])
for p in ctx_ids:
    entries = ctx_entries[p]
    sb = sum(q for w, q in entries)
    body += struct.pack('<IB', word_id[p], len(entries))
    body += struct.pack('<H', sb)
    for w, q in entries:
        body += struct.pack('<HH', word_id[w], q)

manifest = (
    f'pack=zh-v1 word={Vn} K={K} SU={SU} ctx={n_ctx} '
    f'source=LCCC-base(first {n_dia} dialogues, {total_tokens} tokens) '
    f'sensitive_dropped={dropped_sensitive} '
    f'license-note=derived statistics, attribution: LCCC(NLPCC2020 wang2020chinese)'
).encode('utf-8')
body += struct.pack('<I', len(manifest)) + manifest
digest = hashlib.blake2b(bytes(body), digest_size=16).digest()
body += digest

with open(OUT, 'wb') as f:
    f.write(bytes(body))
print(f'  写出 {OUT}: {len(body)} 字节, blake2b-128 = {digest.hex()}', file=sys.stderr)

# 量化模型的真实熵与密度(工程口径: 直接按整数权重计算条件分布)
H = 0.0
n = 0.0
for p in ctx_ids:
    entries = ctx_entries[p]
    sb = sum(q for w, q in entries)
    tot = sb + SU
    n += tot
    for w, q in entries:
        H -= (q / tot) * math.log2(q / tot)
    # backoff 桶整体按 unigram 展开(近似: 用词表 unigram 熵折算 backoff 桶熵)
H1 = -sum((q / SU) * math.log2(q / SU) for q in uni_w.values())
avg_len = sum(len(w) * uni_w[w] for w in vocab_words) / SU
print(f'  量化 bigram 部分熵贡献 ≈ {H / n:.4f} bit/符号(含 backoff 展开后为上界)', file=sys.stderr)
print(f'  unigram 熵 = {H1:.4f} bit/词, 平均词长 = {avg_len:.4f} 字', file=sys.stderr)
print(f'  密度估计(backoff 熵近似) ≈ {H1 / avg_len:.4f} bit/字', file=sys.stderr)
