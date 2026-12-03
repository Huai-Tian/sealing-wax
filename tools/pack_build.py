#!/usr/bin/env python3
# 火漆 · Sealing Wax — 多语种语言包构建工具(批次 B;批C' 语种参数化 2026-12)
# 输入: LCCC-base 训练集(jsonl.gz,每行一个对话数组,utterance 内空格分词)或
#       OPUS/OpenSubtitles 单语纯文本(每行一个 utterance,自动探测)
# 输出: 语言包二进制(词表字典序 + unigram 权重 + 每上下文 top-K 后继表)
#
# 模型语义(与 core/swx_disguise.c 严格一致):
#   P(w|prev) = topK 后继按存序取 bigram 权重(贪心一致禁用项除外),
#               其余词按 unigram 权重走 backoff 桶;
#               禁用项 = 与 prev 拼接可成词典词的词(贪心切分一致性, 见 swx_disguise.c)
#   totFreq(prev) = SB'(禁用后) + (SU - 禁用词 unigram 质量 - topK 词 unigram 质量)
#
# 词表字典序排序是硬要求: 禁用词在字典序下是连续区间, 收端二分查找即可跳过。
#
# 收录不变量(2026-11 所有者裁决):词表原模原样按频率收录(分布纯度与诚实性);
# "不想要的词"由用户在应用内屏蔽(发送端重掷法,接收端零感知,§16.6 设置屏),
# 不由构表工序替用户预判。翻案论证存档 README_AGENT §16.9。
#
# 语种纪律(批C' 2026-12 所有者裁决,逐语种独立标点规范):
#   - zh: LCCC 全角形态(全角标点体系,与半角 ASCII 天然互斥)
#   - en: 英语标点集(直撇号 ' 词内合法 don't);小写折叠
#   - ru: 俄语标点集(无词内撇号);小写折叠 + ё→е(标准俄语印刷传统,GRAMOTA
#     认定"大多数情况下可选",折叠无损母语感)
#   - 数字一律不录(归 1.2.0 口音批)
#   - 词表纯词小写(全小写定案:母语 IM 既存风格,母语感最强);
#     空格不进词表(空格显示层由 C 核按包 flags bit0 渲染,批C' 定案)
#
# 用法: python pack_build.py <语料> <out.bin> <lang> [max_lines] [h_cal_mb]
#        lang = zh | en | ru;max_lines = 对话数(jsonl)或行数(纯文本);
#        h_cal_mb = 密度毫位校准覆写(zh: 4710 = 批G-3 重校准,批B' words
#        终止机制下 5880 旧口径片长超 T 25%,3000 帧实测复测比 1.000;
#        en/ru 公式值定案——实测偏差仅 2.1%/0.3%;0/缺省 = 公式值)
import sys, gzip, json, struct, hashlib, math, re

LANGS = {
    # zh: LCCC 预分词形态,整词全字符校验(CJK+全角标点),无折叠,flags=0 连写
    'zh': dict(
        pack_id=0x07A1, name='zh-simplified', flags=0,
        punct='，。、；：？！“”‘’（）《》【】—…·',
        inner='',            # zh 词内无附加字符(全角形态自洽)
        descale='，。、；：？！',
        word_len=8, fold=False,
        max_lines=1500000,
    ),
    # en: 撇号/连字符词内合法(don't/well-known);标点剥离成独立 token
    'en': dict(
        pack_id=0x07A2, name='en', flags=1,
        punct=".,!?;:\"'()-[]–—",
        inner="'-",
        descale='.,!?',
        word_len=14, fold=True,
        max_lines=20000000,
        source='OpenSubtitles(v2018 via OPUS)',
    ),
    # ru: 西里尔词(ё 折叠 е);俄语排版标点(无词内撇号)
    'ru': dict(
        pack_id=0x07A3, name='ru', flags=1,
        punct=".,!?;:\"'()-[]«»–—",
        inner='-',
        descale='.,!?',
        word_len=14, fold=True,
        max_lines=20000000,
        source='OpenSubtitles(v2018 via OPUS)',
    ),
    # ja: 无空格连写(flags=0 同 zh 路线,日文书写无词间空格);
    # 词内字符=平假名/片假名/汉字+长音符ー(コーヒー);
    # 引号「」『』开闭异字不丢;直引号按非 zh 统一 DROP 处理;
    # 无大小写概念 fold=False
    # word_len=16(实测裁决,2026-12):连写语种"词"=标点间整段,无空格无
    # 预分词,段长 P50=6/P90=17/P99=28(OpenSubtitles ja 前 26 万行实测);
    # 上限 8 只留质量 29.3%(71% 语料被剔,断链遍布),16 留 70.4%——
    # 与 en/ru 的 14 在"P90 附近"惯例一致,C 核 WLEN_MAX=32 留半余量
    'ja': dict(
        pack_id=0x07A4, name='ja', flags=0,
        punct='、。「」『』〜・？！：；（）()【】…―',
        inner='ー',
        descale='、。？！',
        word_len=16, fold=False,
        max_lines=20000000,
        source='OpenSubtitles(2023-04 dump via HF Nan-Do/OpenSubtitlesJapanese)',
    ),
    # ko: 空格分写(flags=1 同 en/ru 路线,韩文正字法 띄어쓰기,
    # IM 中松散但存在);谚文音节词,无大小写概念 fold=False
    # 语料=en-ko 平行句库 ko 侧(140 万行;官网 mono 8.2MB 下载因续传
    # 拼接损坏弃用——CSC 源 Range 忽略时 robust_dl 无害 append 会写
    # 坏文件,前段仅 32 万行可用)
    'ko': dict(
        pack_id=0x07A5, name='ko', flags=1,
        punct=".,!?;:\"'()–—",
        inner='-',
        descale='.,!?',
        word_len=14, fold=False,
        max_lines=20000000,
        source='OpenSubtitles(en-ko bitext via HF sentence-transformers/parallel-sentences-opensubtitles)',
    ),
}

if len(sys.argv) < 4 or sys.argv[3] not in LANGS:
    print(f'用法: {sys.argv[0]} <语料> <out.bin> <zh|en|ru> [max_lines] [h_cal_mb]',
          file=sys.stderr)
    sys.exit(2)
SRC = sys.argv[1]
OUT = sys.argv[2]
LANG = LANGS[sys.argv[3]]
MAX_DIA = int(sys.argv[4]) if len(sys.argv) > 4 else LANG['max_lines']
H_CAL = int(sys.argv[5]) if len(sys.argv) > 5 else 0

PUNCT = set(LANG['punct'])
INNER = set(LANG['inner'])
FOLD = LANG['fold']
# 引号类(批C' 定案): 剥离即丢弃不进词表——" ' 开闭方向同字符,空格
# 显示层无法两全(开引号贴后词/闭引号贴前词),直接不产出规避两难;
# en 的 ' 词内用法(don't)不受影响(整个词条收录)。zh 全角引号开闭
# 字符不同("“ vs ”),且 zh flags=0 无空格,不受影响。
DROP = set('"\'') if sys.argv[3] != 'zh' else set()

# 核心词字符域(zh: CJK 基本区;en: 拉丁小写;ru: 西里尔小写;
# ja: 平假名+片假名(30FB 中点・除外,那是词间分隔)+汉字;ko: 谚文音节)
if sys.argv[3] == 'zh':
    def core_ok(ch):
        cp = ord(ch)
        return 0x4E00 <= cp <= 0x9FFF
elif sys.argv[3] == 'en':
    def core_ok(ch):
        return 'a' <= ch <= 'z'
elif sys.argv[3] == 'ja':
    def core_ok(ch):
        cp = ord(ch)
        return ((0x3041 <= cp <= 0x309F) or          # 平假名
                (0x30A1 <= cp <= 0x30FA) or          # 片假名(・中点除外)
                cp == 0x30FC or                      # 长音符ー(词内)
                (0x4E00 <= cp <= 0x9FFF))            # 汉字
elif sys.argv[3] == 'ko':
    def core_ok(ch):
        return 0xAC00 <= ord(ch) <= 0xD7AF           # 谚文音节
else:
    def core_ok(ch):
        return 0x0430 <= ord(ch) <= 0x044F    # а..я(ё 已归一为 е)


def fold_core(w):
    """核心词折叠: en/ru 小写 + 字形归一(ru ё→е, en 弯撇号→直撇号)。"""
    if not FOLD:
        return w
    return w.lower().replace('ё', 'е').replace('’', "'")


def tokens_word(w):
    """单 raw token → 词序列。zh: 整词校验(LCCC 已分词);
    en/ru: 前后标点剥离成独立 token,核心词字符域校验+折叠。
    非法核心(数字/混语种)整 token 丢弃 → [None] 断链(与 zh 陌生词同语义)。"""
    if sys.argv[3] == 'zh':
        for ch in w:
            if not (core_ok(ch) or ch in PUNCT):
                return [None]
        return [w] if w else []
    i, j = 0, len(w)
    while i < j and w[i] in PUNCT:
        i += 1
    while j > i and w[j - 1] in PUNCT:
        j -= 1
    mid = w[i:j]
    if mid:
        mid = fold_core(mid)
        for ch in mid:
            if not (core_ok(ch) or ch in INNER):
                return [None]
        if not mid:
            return [None]
    parts = []
    # 剥离段: DROP 字符(引号)丢弃,其余标点保留成独立 token
    if i > 0 and not all(c in DROP for c in w[:i]):
        parts.append(w[:i])
    if mid:
        parts.append(mid)
    if j < len(w) and not all(c in DROP for c in w[j:]):
        parts.append(w[j:])
    return parts


def tokens_of(utt):
    out = []
    if sys.argv[3] == 'ja':
        # 无空格连写语种(ja):空格与标点同为词边界。带捕获 split 令
        # 标点段保留在结果里(与 en/ru 剥离段同款独立 token,词表有
        # 标点词条,伪装输出才有标点);词段=纯假名/汉字串走 tokens_word
        # 常规校验。无此切段则整行成单 token,句中标点致整行丢弃。
        # 超长段切块不剔除(实测裁决):连写语种段长 P90=17/P99=28,
        # 剔除 16 字上限外的段=丢 30% 质量+丢其全部邻接证据(bigram
        # 断链遍布);切块令超长段以 word_len 块进入统计——切点在显示
        # 层不可见(连写无分隔,块相邻拼接显示与原段逐字相同),且保
        # 留切点处的 prev→succ 邻接对(上下文连续性)。贪心切分一致性
        # 由既有禁用项机制保证(与任意词表成员正交,长词不破坏协议)。
        # (punct 先提升再插 f-string:嵌套引号替换域在 3.13 解析器
        # 误判括号配对,提升式两全)
        # 无假名行整行剔除(实测裁决):ja 语料 5.4% 行无假名,主体是英
        # 文/中文混入行——中文行与日文共享 CJK 统一区(4E00-9FFF),
        # core_ok 无法按码点区分,简体字形(应/给/这)会进词表成错字
        # (实测污染 ~0.05%);日语行几乎必含假名(助词/送り仮名),无假
        # 名行剔除以 5.4% 量级(多为噪声)换纯度。ko 无此问题(谚文区
        # 与汉字区码点隔离,混入走 core_ok 断链)。
        if not any((0x3041 <= ord(c) <= 0x309F) or
                   (0x30A1 <= ord(c) <= 0x30FA) or
                   ord(c) == 0x30FC for c in utt):
            return []
        punct_cls = re.escape(LANG['punct'])
        for seg in re.split(f'([{punct_cls}]+)', utt):
            seg = seg.strip()
            for i in range(0, len(seg), WORD_LEN_MAX):
                out.extend(tokens_word(seg[i:i + WORD_LEN_MAX]))
        return out
    for w in utt.split():
        w2 = w.strip()
        if not w2:
            continue
        out.extend(tokens_word(w2))
    return out


def detect_json_mode():
    """首行探测:JSON 数组 → LCCC 对话模式;否则纯文本行模式(每行一 utterance)。"""
    with gzip.open(SRC, 'rt', encoding='utf-8', errors='ignore') as fh:
        for line in fh:
            try:
                v = json.loads(line)
                return isinstance(v, list)
            except Exception:
                return False
    return False


def iter_utt():
    """流式产出 utterance(计数上限内)。jsonl 模式展开对话数组;
    纯文本模式每行一个 utterance(OpenSubtitles 字幕行=对白轮次)。
    n_units 记单元数(jsonl=对话行,纯文本=文本行),manifest 语义
    与 zh 历史包对齐(对话数,非 utterance 数)。"""
    global n_units
    n_units = 0
    json_mode = detect_json_mode()
    n = 0
    with gzip.open(SRC, 'rt', encoding='utf-8', errors='ignore') as fh:
        for line in fh:
            n += 1
            n_units = n    # break 前赋值,上限语义与历史包对齐(1500001)
            if MAX_DIA and n > MAX_DIA:
                break
            if json_mode:
                try:
                    dia = json.loads(line)
                except Exception:
                    continue
                for utt in dia:
                    yield utt
            else:
                yield line


V = 30000          # 词表规模
K = 32             # 每上下文存档的后继数
MIN_PAIR = 5       # 后继入表最低共现次数(更弱证据走 unigram)
SB_MAX = 1 << 23   # 每上下文 bigram 定标(份额制的质量总盘; SB_MAX+SU < 2^24
                   # 保 rc 区间除法不变式; 定标修复 2026-11: 旧 0x7FFF 上限
                   # 使 topK 词绝对权重塌至计数量纲, 相对 unigram 压 ~100 倍,
                   # 实测输出标点率 3.76% vs 自然 ~12%; ver 2 份额制恢复定标)
WORD_LEN_MAX = LANG['word_len']   # 词长上限(字符;超长罕见剔除)

print(f'[1/5] 读取语料({sys.argv[3]},前 {MAX_DIA} 单元)统计 unigram ...', file=sys.stderr)
uni = {}
for utt in iter_utt():
    for w in tokens_of(utt):
        if w is not None:
            uni[w] = uni.get(w, 0) + 1
total_tokens = sum(uni.values())
print(f'  单元={n_units} 词型={len(uni)} 词元={total_tokens}', file=sys.stderr)

print('[2/5] 词表定稿(原样收录,纯频率 top-V,字典序) ...', file=sys.stderr)
cand = []
for w, c in uni.items():
    if len(w) > WORD_LEN_MAX:
        continue
    cand.append((c, w))
cand.sort(key=lambda t: (-t[0], t[1]))
vocab_words = sorted(w for c, w in cand[:V])  # 字典序
vocab = set(vocab_words)
Vn = len(vocab_words)
in_mass = sum(uni[w] for w in vocab_words)
print(f'  词表={Vn} 覆盖={100*in_mass/total_tokens:.2f}%', file=sys.stderr)

print('[3/5] 统计词表内 bigram ...', file=sys.stderr)
# 语料过程拆解(2026-11 深审计三轮定稿, 文献对齐 Jurafsky n-gram 逐句生成
# / Kneser-Ney 边际保持): 对话 = utterance 序列, 每句 = 首词 ~ P_init, 句内
# 按后继条件演化, 句末词按终结概率 f_w 结束本句回到 P_init。
# 忠实建模这个"句结构 token 过程"而不是只看句内邻接对——只看对会把句末
# 词的后继表变成纯句内样本(标点份额畸高 0.6~0.9), 而生成链没有句子边界,
# 会连续过度执行这些行, 实测输出标点率螺旋到 18%(自然 8.8% 字符级);
# 把 f·P_init+(1−f)·句内条件烘焙进组, 平稳分布恒等于语料过程, 分布还原。
bi = {}       # 句内邻接对
fin = {}      # 句末计数(utterance 最后一个保留词)
init = {}     # 句首计数(utterance 第一个保留词)
n_pairs = 0
for utt in iter_utt():
    prev = None
    last = None
    for w in tokens_of(utt):
        if w is None or w not in vocab:
            prev = None   # 陌生字符/词表外词处断链(句内, 非句边界)
            continue
        if prev is None and last is None:
            init[w] = init.get(w, 0) + 1   # 句首: 句的第一个保留词
        if prev is not None:
            key = (prev, w)
            bi[key] = bi.get(key, 0) + 1
            n_pairs += 1
        prev = w
        last = w
    if last is not None:
        fin[last] = fin.get(last, 0) + 1   # 句末: 句的最后一个保留词
print(f'  句内邻接对={n_pairs} 类型={len(bi)}', file=sys.stderr)
n_init = sum(init.values())
print(f'  句子数={n_init}(句首=句末计数自洽={n_init == sum(fin.values())})', file=sys.stderr)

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

# backoff 桶分家(2026-11 深审计四轮): 模型的 rest 桶(词表外后继部分)
# ≠ 语料 unigram。句过程里高频句末标点(en/ru: .,!? / zh: ，。)的质量
# 集中在后继表行内, 它们进 backoff 只会到处超供(实测单步标点率 +5.5pp);
# 而罕见标点本来就活在 rest 里, 保持原值。backoff 表 = 高频句末标点
# 降权 1/16 + 重归一到 SU; unigram 表保留语料真值(供屏蔽词出场率标尺,
# 见 swx_pack_word_mass)。
BACKOFF_DESCALE = 0x10
descale_marks = set(LANG['descale'])
bo_w = {}
bacc = 0
for w in vocab_words:
    q = uni_w[w]
    if w in descale_marks:
        q = max(1, q // BACKOFF_DESCALE)
    bo_w[w] = q
    bacc += q
# 重归一到 SU: 按比例分摊缺口(禁止"差额全给最高频词"——降权挖走的
# 是 12% 量级的总质量, 全给一个词会把 bo 表变成 的 15% 的怪物表,
# 每个 tail 都狂供该词, 实测输出 的 token 率翻倍)
if bacc != SU:
    factor = SU / bacc
    bacc = 0
    for w in vocab_words:
        q = max(1, int(bo_w[w] * factor + 0.5))
        bo_w[w] = q
        bacc += q
btop = max(bo_w, key=lambda w: bo_w[w])
bo_w[btop] += SU - bacc   # 按比例分摊后的整数化残差(个位数量级)才允许垫给最高频词
assert bo_w[btop] > 0

ctx_tab = {}
ctx_C = {}   # 每上下文句内后继总计数(含 c<MIN_PAIR 的弱证据), 烘焙目标用
for (p, w), c in bi.items():
    ctx_C[p] = ctx_C.get(p, 0) + c
    if c < MIN_PAIR:
        continue
    ctx_tab.setdefault(p, []).append((c, w))
print(f'  句内上下文(证据 >= {MIN_PAIR})={len(ctx_tab)}', file=sys.stderr)

# 句首分布 P_init 与终结概率 f_w
Pinit = {w: init.get(w, 0) / n_init for w in vocab_words}
pinit_sorted = sorted(init.items(), key=lambda kv: (-kv[1], kv[0]))
pinit_top = pinit_sorted[:K]          # BOS 哨兵行候选(句首分布自身)
PINJ = 8                               # 注入各上下文行的句首候选数(尾部走 backoff
                                       # 按 unigram 近似, 控制包体; 头 8 词已覆盖
                                       # 句首质量大头)
pinit_inj = [w for w, c in pinit_sorted[:PINJ]]

# 量化: 概率烘焙(份额制 ver 2)。
# 每上下文目标分布 = 语料句过程条件:
#   v(w|prev) = f_prev·Pinit(w) + (1−f_prev)·c(w,prev)/C_int(prev)
# (f_prev = prev 的句末概率; 句末 → 下一词按句首分布走, 否则按句内后继走)
# topK' = v 质量前 K, 存相对份额 share(u16), 收端还原 w_i = (share×SB_p)>>16,
# SB_p 为组头存的**逐上下文定标**(u32) = Σv/(1−Σv)×SU(stage1 混合质量份额
# 精确复现目标分布); 上限 SB_MAX 保 rc 除法不变式, 下限 2^16 保份额 1 的
# 条目还原权重非零, 低于下限的语境整组退回纯 unigram backoff。
# 组 0 为 BOS 哨兵行(cid=V): 目标分布 = Pinit 本身, 流首词按句首分布走。
ctx_entries = {}
ctx_sb = {}

def quantize_shares(weights):
    # 份额 = floor(w×65536/Σ); 单条目 Σ 越界钳 0xFFFF; 零份额抬 1;
    # 越界回扣; floor 损失按权重降序补齐。返回 shares(与输入等长)
    tot = sum(weights)
    if tot <= 0:
        return None
    shares = [min(0xFFFF, int(w * 0x10000 // tot)) if w * 0x10000 >= tot else 1
              for w in weights]
    over = sum(shares) - 0x10000
    if over > 0:
        for i in sorted(range(len(shares)), key=lambda j: -shares[j]):
            if over <= 0:
                break
            cut = min(over, shares[i] - 1)
            shares[i] -= cut
            over -= cut
    rem = 0x10000 - sum(shares)
    for i in sorted(range(len(shares)), key=lambda j: -weights[j]):
        if rem <= 0:
            break
        add = min(rem, 0xFFFF - shares[i])
        shares[i] += add
        rem -= add
    assert 0 < sum(shares) <= 0x10000
    assert max(shares) <= 0xFFFF and min(shares) >= 1
    return shares

MIN_SHARE = 8   # 条目份额下限(剪尾: 相对概率贡献 < 4e-5 的条目不值得 4 字节)

def bake_target(vw):
    # vw = [(v, w)] 目标分布采样点; 排序取前 K, 定标, 返回 (entries, sb) 或 None
    # 定标含洞修正: 收端把 stage1 词从 backoff 剔除(点洞), 运行时
    # tot = sb + SU − h(h = stage1 词的 bo 质量和), 要让 stage1 份额精确
    # 等于目标 vsum, 需 sb = vsum×(SU−h)/(1−vsum) 而非 vsum/(1−vsum)×SU
    # (不含洞的定标会令 stage1 份额系统性放大, 标点重灾行超量供标点)
    vw = sorted(vw, key=lambda t: (-t[0], t[1]))[:K]
    vsum = sum(v for v, w in vw)
    if vsum <= 0 or vsum >= 1.0:
        sb = SB_MAX
    else:
        h = sum(bo_w[w] for v, w in vw)
        sb = min(SB_MAX, int(vsum * (SU - h) / (1.0 - vsum) + 0.5))
    if sb < 0x10000:
        return None   # 证据弱于份额分辨率, 整组退回纯 unigram
    shares = quantize_shares([v for v, w in vw])
    entries = [(w, s) for (v, w), s in zip(vw, shares) if s >= MIN_SHARE]
    if not entries:
        return None   # 全部低于剪尾线, 整组退回纯 unigram
    return entries, sb

# BOS 哨兵行: 目标 = Pinit
bos = bake_target([(Pinit[w], w) for w, c in pinit_top])
assert bos is not None, 'Pinit 质量过平, BOS 行无法定标'
ctx_entries_bos = bos[0]
ctx_sb_bos = bos[1]

# 各上下文: 混合目标 = f·Pinit + (1−f)·句内条件
for p, lst in ctx_tab.items():
    lst.sort(key=lambda t: (-t[0], t[1]))
    lst = lst[:K]
    C = ctx_C[p]
    f = fin.get(p, 0) / uni[p]
    cand = {w for c, w in lst} | set(pinit_inj)
    vw = []
    for w in cand:
        v = f * Pinit[w] + (1.0 - f) * bi.get((p, w), 0) / C
        if v > 0:
            vw.append((v, w))
    r = bake_target(vw)
    if r is None:
        continue
    ctx_entries[p] = r[0]
    ctx_sb[p] = r[1]
print(f'  烘焙组(含 BOS 哨兵行)={len(ctx_entries) + 1}', file=sys.stderr)

print('[5/5] 写包 + 模型熵复核 ...', file=sys.stderr)
word_id = {w: i for i, w in enumerate(vocab_words)}
ctx_ids = sorted(ctx_entries.keys(), key=lambda p: word_id[p])

# 量化模型的真实熵与密度(工程口径: 整数权重直算条件自熵, 质量加权;
# 每上下文 = 桶内熵×桶质量: stage1 桶按还原权重, backoff 桶按 bo 表熵)。
# 前移到写包前(批A' v3): H_mb/HW_mb 毫位对要写进包头。
H1 = -sum((q / SU) * math.log2(q / SU) for q in bo_w.values())
H = 0.0
n = 0.0
all_groups = [(ctx_entries_bos, ctx_sb_bos)] + \
             [(ctx_entries[p], ctx_sb[p]) for p in ctx_ids]
for entries, sbp in all_groups:
    sb = sum((share * sbp) >> 16 for w, share in entries)
    tot = sb + SU
    n += tot
    for w, share in entries:
        qw = (share * sbp) >> 16
        H += qw * math.log2(sb / qw)
    H += (tot - sb) * H1
avg_len = sum(len(w) * uni_w[w] for w in vocab_words) / SU
Hcond = H / n
print(f'  模型条件自熵 ≈ {Hcond:.4f} bit/词; 密度 ≈ {Hcond / avg_len:.4f} bit/字', file=sys.stderr)
print(f'  unigram 熵 = {H1:.4f} bit/词, 平均词长 = {avg_len:.4f} 字', file=sys.stderr)

words_blob = b''.join(w.encode('utf-8') for w in vocab_words)
word_off = [0] * (Vn + 1)
for i, w in enumerate(vocab_words):
    word_off[i + 1] = word_off[i] + len(w.encode('utf-8'))

MAGIC = b'SWXP'
PACK_ID = LANG['pack_id']
# 包 ID 纪律(u16;线上流头携带低 8 位路由位,收录断言低 8 位唯一,见
# wire-spec §13.2 与 README_AGENT §16.4): zh=0x07A1/A1,en=0x07A2/A2,
# ru=0x07A3/A3。语种名不带版本尾——未发布无历史包袱,名字即语种;
# 将来模型迭代时按包 ID 纪律并列新包。
# flags bit0 = 空格显示语种(批C' 定案:空格显示层由 C 核按包渲染,
# zh=0 连写,en/ru=1 词间空格)。
body = bytearray()
body += MAGIC
body += struct.pack('<BBH', 3, LANG['flags'], PACK_ID)   # ver(v3), flags, 包 ID
body += struct.pack('<HI', Vn, SU)               # 词表规模, unigram 定标
body += struct.pack('<B', K)
body += struct.pack('<B', WORD_LEN_MAX)
n_ctx = len(ctx_entries) + 1   # 组 0 = BOS 哨兵行 + 烘焙成功的上下文组
body += struct.pack('<I', n_ctx)
# v3 密度毫位对(批A',1.1.1):H_mb = 密度 bit/字 ×1000(Kotlin disguisePtCap
# 的字数预算,替换 5.88 硬编码);HW_mb = 条件自熵 bit/词 ×1000(流头 words
# 声明链路的词数预算)。公式值=条件自熵/平均词长的期望;实测校准值
# (编码输出统计,含贪心切分/重编码损耗)更可信——zh 的 5880 毫位即
# 2026-11 深审计修复轮实测,经命令行第 5 参覆写(0=用公式值)。
H_mb = H_CAL if H_CAL else int(round(1000 * Hcond / avg_len))
HW_mb = int(round(1000 * Hcond))
assert 500 <= H_mb <= 30000 and 500 <= HW_mb <= 60000, \
    f'密度毫位越界: H={H_mb} HW={HW_mb}(加载器值域校验会拒)'
body += struct.pack('<HH', H_mb, HW_mb)
# 词长表(u8) + 偏移表(u32)
for w in vocab_words:
    body += struct.pack('<B', len(w.encode('utf-8')))
for i in range(Vn + 1):
    body += struct.pack('<I', word_off[i])
body += words_blob
for w in vocab_words:
    body += struct.pack('<I', uni_w[w])
# backoff 权重表(和 = SU; 模型 rest 桶, 高频句末标点降权)
for w in vocab_words:
    body += struct.pack('<I', bo_w[w])

# 组 0 = BOS 哨兵行: ctx_id = V(词表外哨兵), 目标分布 = Pinit(句首)
body += struct.pack('<IBI', Vn, len(ctx_entries_bos), ctx_sb_bos)
for w, share in ctx_entries_bos:
    body += struct.pack('<HH', word_id[w], share)
for p in ctx_ids:
    entries = ctx_entries[p]
    # 组头: ctx_id u32 | n u8 | SB_p u32(逐上下文定标; 条目区起于组头 9 字节处)
    body += struct.pack('<IBI', word_id[p], len(entries), ctx_sb[p])
    # 条目: succ u16 | share u16(收端 w = (share×SB_p)>>16)
    for w, share in entries:
        body += struct.pack('<HH', word_id[w], share)

if sys.argv[3] == 'zh':
    manifest = (
        f'pack=zh-simplified word={Vn} K={K} SU={SU} sb-scale=share-v2 '
        f'sentence-model=baked-f-init-backoff-v2 ctx={n_ctx} '
        f'source=LCCC-base(first {n_units} dialogues, {total_tokens} tokens) '
        f'curation=verbatim-frequency-top-V(收录不变量 2026-11 修订:预过滤撤销) '
        f'license-note=derived statistics, attribution: LCCC(NLPCC2020 wang2020chinese)'
    ).encode('utf-8')
else:
    manifest = (
        f"pack={LANG['name']} word={Vn} K={K} SU={SU} sb-scale=share-v2 "
        f"sentence-model=baked-f-init-backoff-v2 ctx={n_ctx} "
        f"source={LANG['source']}, first {n_units} lines, {total_tokens} tokens "
        f"curation=verbatim-frequency-top-V(收录不变量 2026-11) "
        f"license-note=derived statistics, attribution: OPUS/OpenSubtitles(Tiedemann 2012)"
    ).encode('utf-8')
body += struct.pack('<I', len(manifest)) + manifest
digest = hashlib.blake2b(bytes(body), digest_size=16).digest()
body += digest

with open(OUT, 'wb') as f:
    f.write(bytes(body))
print(f'  写出 {OUT}: {len(body)} 字节, blake2b-128 = {digest.hex()}', file=sys.stderr)
print(f'  包头密度毫位对: H={H_mb}(bit/字×1000) HW={HW_mb}(bit/词×1000)', file=sys.stderr)
