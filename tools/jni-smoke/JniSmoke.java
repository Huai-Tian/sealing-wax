import sealing.wax.bridge.WaxNative;

public class JniSmoke {
    static int failures = 0;
    static void check(boolean c, String what) {
        if (!c) { System.out.println("FAIL: " + what); failures++; }
    }

    static int codepoints(String s) {
        return s.codePointCount(0, s.length());
    }

    /* ---- full .swx container round-trip (on-device file transfer was never
     * host-covered; replays the app's sealFile / inspectSwx / peekSwxMeta /
     * decryptSwx / SwxReader logic 1:1). Fresh pairing, one text message
     * first (counter consumption), then the file: multi-chunk (> 8 MiB) or
     * single-chunk, plain or padded (the padded single chunk blows up to
     * the full 8 MiB bucket). ---- */
    static void containerRoundtrip(byte[] secret, boolean padding, int fileLen,
                                   int expectChunks, String label) throws Exception {
        long sa = WaxNative.createSession(true);
        long sb = WaxNative.createSession(false);
        String inv = WaxNative.invite(sa, secret);
        WaxNative.finish(sa, WaxNative.reply(sb, inv, secret));
        check(WaxNative.sas(sa).equals(WaxNative.sas(sb)), label + ": sas");
        if (padding) WaxNative.setPadding(sa, true, 200);

        /* one text message first: real conversations consume counters
         * before any file goes out */
        WaxNative.sealText(sa, "hi before file".getBytes("UTF-8"));

        /* sealFile: [4B BE len][frame] * n */
        byte[] fileData = new byte[fileLen];
        for (int i = 0; i < fileLen; i++) fileData[i] = (byte) (i * 31 + 7);
        String metaJson = "{\"name\":\"big.bin\",\"size\":" + fileLen + "}";
        java.io.ByteArrayOutputStream swx = new java.io.ByteArrayOutputStream();
        long se = WaxNative.fileSealBegin(sa, metaJson.getBytes("UTF-8"), fileLen);
        check(se != 0, label + ": seal begin");
        int chunks = 0;
        java.io.ByteArrayInputStream fin = new java.io.ByteArrayInputStream(fileData);
        while (!WaxNative.fileSealDone(se)) {
            int room = WaxNative.fileChunkRoom(se);
            byte[] buf = new byte[room];
            for (int got = 0; got < room; ) {
                int n = fin.read(buf, got, room - got);
                if (n < 0) throw new IllegalStateException("source shorter than declared");
                got += n;
            }
            byte[] fr = WaxNative.fileSealChunk(se, buf);
            chunks++;
            swx.write((fr.length >>> 24) & 0xff);
            swx.write((fr.length >>> 16) & 0xff);
            swx.write((fr.length >>> 8) & 0xff);
            swx.write(fr.length & 0xff);
            swx.write(fr);
        }
        WaxNative.fileSealFree(se);
        check(chunks == expectChunks, label + ": chunk count " + chunks);

        /* inspectSwx: BLAKE2b over the whole container */
        byte[] container = swx.toByteArray();
        long hh = WaxNative.hashCreate();
        WaxNative.hashUpdate(hh, container, 0, container.length);
        byte[] hash = WaxNative.hashFinal(hh);
        WaxNative.hashFree(hh);
        check(hash != null && hash.length == 32, label + ": hash len");

        /* peekSwxMeta: scratch #1 reads the first frame only */
        java.io.ByteArrayInputStream cin = new java.io.ByteArrayInputStream(container);
        byte[] hdr = new byte[4];
        check(cin.read(hdr, 0, 4) == 4, label + ": peek prefix");
        int flen = ((hdr[0] & 0xff) << 24) | ((hdr[1] & 0xff) << 16) | ((hdr[2] & 0xff) << 8) | (hdr[3] & 0xff);
        check(flen >= 66 && flen <= 8 * 1024 * 1024 + 82, label + ": peek record len " + flen);
        byte[] first = new byte[flen];
        for (int got = 0; got < flen; ) {
            int n = cin.read(first, got, flen - got);
            if (n < 0) throw new IllegalStateException("peek truncated");
            got += n;
        }
        long peekScratch = WaxNative.importState(WaxNative.exportState(sb), 1, 0);
        byte[] ppt = WaxNative.openFileFrame(peekScratch, first);
        WaxNative.freeSession(peekScratch);
        int pml = ((ppt[0] & 0xff) << 24) | ((ppt[1] & 0xff) << 16) | ((ppt[2] & 0xff) << 8) | (ppt[3] & 0xff);
        check(pml >= 1 && pml <= ppt.length - 4, label + ": peek meta len " + pml);
        String pm = new String(ppt, 4, pml, "UTF-8");
        check(pm.contains("\"big.bin\"") && pm.contains(String.valueOf(fileLen)),
              label + ": peek meta " + pm);

        /* decryptSwx: scratch #2, the SwxReader walk with every Kotlin
         * assertion replayed */
        cin = new java.io.ByteArrayInputStream(container);
        long mirror = WaxNative.importState(WaxNative.exportState(sb), 1, 0);
        java.io.ByteArrayOutputStream plain = new java.io.ByteArrayOutputStream();
        long remaining = -1, written = 0, expectedIdx = 0, total = -1;
        String seenMeta = null;
        try {
            while (cin.read(hdr, 0, 4) == 4) {
                int len = ((hdr[0] & 0xff) << 24) | ((hdr[1] & 0xff) << 16) | ((hdr[2] & 0xff) << 8) | (hdr[3] & 0xff);
                if (len < 66 || len > 8 * 1024 * 1024 + 82)
                    throw new IllegalStateException("record length broken: " + len);
                byte[] fr = new byte[len];
                for (int got = 0; got < len; ) {
                    int n = cin.read(fr, got, len - got);
                    if (n < 0) throw new IllegalStateException("truncated");
                    got += n;
                }
                byte[] pt = WaxNative.openFileFrame(mirror, fr);
                long[] info = WaxNative.lastFrame(mirror);
                if (total < 0) {
                    total = info[2];
                    if (total < 1) throw new IllegalStateException("total broken");
                } else if (info[2] != total) {
                    throw new IllegalStateException("total mismatch");
                }
                if (info[1] != expectedIdx)
                    throw new IllegalStateException("chunk out of order: " + info[1] + " != " + expectedIdx);
                if (seenMeta == null) {
                    int ml = ((pt[0] & 0xff) << 24) | ((pt[1] & 0xff) << 16) | ((pt[2] & 0xff) << 8) | (pt[3] & 0xff);
                    if (ml < 1 || ml > pt.length - 4) throw new IllegalStateException("meta broken");
                    String mj = new String(pt, 4, ml, "UTF-8");
                    int start = 4 + ml;
                    /* name + size out of the JSON, then trim by size */
                    int q1 = mj.indexOf("\"size\":") + 7;
                    int q2 = mj.indexOf('}', q1);
                    remaining = Long.parseLong(mj.substring(q1, q2).trim());
                    long take = Math.min((long) pt.length - start, remaining);
                    /* write(buf, off, LEN) — keep byte-faithful to the
                     * Kotlin decryptSwx source: a diverging "cleanup" here
                     * once hid a real off/len bug from this very test. */
                    plain.write(pt, start, (int) take);
                    remaining -= take;
                    written += take;
                    seenMeta = mj;
                } else {
                    long take = Math.min((long) pt.length, remaining);
                    if (take > 0) plain.write(pt, 0, (int) take);
                    remaining -= take;
                    written += take;
                }
                expectedIdx++;
            }
        } finally {
            WaxNative.freeSession(mirror);
        }
        if (expectedIdx != total) throw new IllegalStateException("missing chunks");
        if (remaining != 0) throw new IllegalStateException("data short by " + remaining);
        check(written == fileLen, label + ": written " + written + " != " + fileLen);
        check(java.util.Arrays.equals(plain.toByteArray(), fileData),
              label + ": roundtrip bytes");

        WaxNative.freeSession(sa);
        WaxNative.freeSession(sb);
        System.out.println("  (" + label + " ok: " + chunks + " chunks, " + container.length + " B container)");
    }

    public static void main(String[] args) throws Exception {
        byte[] secret = "火漆配对暗号".getBytes("UTF-8");

        /* pairing (PAKE): invite = 32B share (44 chars), reply = 64B
         * share||confirm (88 chars) */
        long a = WaxNative.createSession(true);
        long b = WaxNative.createSession(false);
        check(WaxNative.sessionRole(a) == 1, "role a");
        String inv = WaxNative.invite(a, secret);
        check(inv != null && inv.length() == 44, "invite b64 len=" + (inv == null ? -1 : inv.length()));
        String rep = WaxNative.reply(b, inv, secret);
        check(rep != null && rep.length() == 88, "reply b64 len=" + (rep == null ? -1 : rep.length()));
        WaxNative.finish(a, rep);
        String sasA = WaxNative.sas(a), sasB = WaxNative.sas(b);
        check(sasA != null && sasA.equals(sasB) && sasB.length() == 9, "sas equal");

        /* wrong 暗号: B replies fine locally, A's finish must reject */
        long w1 = WaxNative.createSession(true);
        long w2 = WaxNative.createSession(false);
        String wInv = WaxNative.invite(w1, secret);
        byte[] badSecret = "错误的暗号".getBytes("UTF-8");
        String wRep = WaxNative.reply(w2, wInv, badSecret);
        check(wRep != null && wRep.length() == 88, "wrong-secret reply produced");
        try {
            WaxNative.finish(w1, wRep);
            check(false, "wrong secret must throw");
        } catch (IllegalStateException e) {
            check("SWX_E_CRYPTO".equals(e.getMessage()), "wrong secret code " + e.getMessage());
        }
        WaxNative.freeSession(w1);
        WaxNative.freeSession(w2);

        /* length confusion on FRESH sessions: invite pasted as reply and
         * reply pasted as invite (lengths are the only format) */
        long f1 = WaxNative.createSession(true);
        long f2 = WaxNative.createSession(false);
        try {
            WaxNative.finish(f1, inv);
            check(false, "invite-as-reply must throw");
        } catch (IllegalStateException e) {
            check("SWX_E_FORMAT".equals(e.getMessage()), "invite-as-reply code " + e.getMessage());
        }
        try {
            WaxNative.reply(f2, rep, secret);
            check(false, "reply-as-invite must throw");
        } catch (IllegalStateException e) {
            check("SWX_E_FORMAT".equals(e.getMessage()), "reply-as-invite code " + e.getMessage());
        }
        WaxNative.freeSession(f1);
        WaxNative.freeSession(f2);

        /* 公共会话 (§5): a fixed gate seed reproduces a byte-identical
         * static invite across independent armed sessions; a client pairs
         * against it through the ordinary join path, and a second client
         * against a re-armed gate gets an independent key (cross-open
         * dies at the masked header) and a fresh SAS. */
        /* 种子直传字节数组(三十九轮发现五):不再走 Base64 String 中转,
         *  与产品 WaxNative 签名对齐 */
        byte[] seed = new byte[64];
        for (int i = 0; i < 64; i++) seed[i] = (byte) (i * 11 + 3);
        long g1 = WaxNative.createSession(true);
        String code1 = WaxNative.inviteSeeded(g1, secret, seed);
        check(code1 != null && code1.length() == 44, "static invite len");
        long g2 = WaxNative.createSession(true);
        check(code1.equals(WaxNative.inviteSeeded(g2, secret, seed)),
              "static invite reproducible");
        WaxNative.freeSession(g2);
        long c1 = WaxNative.createSession(false);
        String rep1 = WaxNative.reply(c1, code1, secret);
        WaxNative.finish(g1, rep1);
        String sasG1 = WaxNative.sas(g1);
        check(sasG1.equals(WaxNative.sas(c1)), "gate sas equal");
        long g3 = WaxNative.createSession(true);
        check(code1.equals(WaxNative.inviteSeeded(g3, secret, seed)),
              "static invite survives graduation");
        long c2 = WaxNative.createSession(false);
        String rep2 = WaxNative.reply(c2, code1, secret);
        WaxNative.finish(g3, rep2);
        check(!sasG1.equals(WaxNative.sas(g3)), "per-client fresh sas");
        byte[] gm = "仅客户1可见".getBytes("UTF-8");
        String[] gateMsg = WaxNative.sealText(g1, gm);
        try {
            WaxNative.openText(c2, gateMsg[0]);
            check(false, "cross-session open must throw");
        } catch (IllegalStateException e) {
            check("SWX_E_FORMAT".equals(e.getMessage()),
                  "cross-session code " + e.getMessage());
        }
        long gb = WaxNative.createSession(true);
        try {
            /* 签名改字节后的负例:错误长度(63≠64)的种子数组须拒 */
            WaxNative.inviteSeeded(gb, secret, new byte[63]);
            check(false, "bad seed must throw");
        } catch (IllegalStateException e) {
            check(e.getMessage() != null && e.getMessage().startsWith("SWX_E_"),
                  "bad seed code " + e.getMessage());
        }
        WaxNative.freeSession(gb);
        WaxNative.freeSession(g1);
        WaxNative.freeSession(c1);
        WaxNative.freeSession(g3);
        WaxNative.freeSession(c2);

        /* text roundtrip */
        byte[] msg = "hello 火漆 via JNI".getBytes("UTF-8");
        String[] pieces = WaxNative.sealText(a, msg);
        check(pieces != null && pieces.length == 1, "one piece");
        byte[] back = WaxNative.openText(b, pieces[0]);
        check(java.util.Arrays.equals(back, msg), "text roundtrip");

        /* counters */
        long[] ca = WaxNative.counters(a);
        long[] cb = WaxNative.counters(b);
        check(ca[0] == 2 && ca[1] == 0 && cb[0] == 1 && cb[1] == 1, "counters " + ca[0] + "," + ca[1] + " " + cb[0] + "," + cb[1]);

        /* multi-piece + partial */
        byte[] big = new byte[6000];
        for (int i = 0; i < big.length; i++) big[i] = (byte) (i * 7 + 1);
        String[] mp = WaxNative.sealText(a, big);
        check(mp != null && mp.length == 3, "three pieces");
        check(WaxNative.openText(b, mp[0]) == null, "partial -> null");
        check(WaxNative.openText(b, mp[1]) == null, "partial -> null");
        byte[] bigBack = WaxNative.openText(b, mp[2]);
        check(java.util.Arrays.equals(bigBack, big), "multipiece roundtrip");

        /* out-of-order reassembly (对号入座式组装,2026-11): same-fingerprint
         * in-flight pieces fill their slots in any arrival order (arrival
         * 3,1,4,2 here); reasmState reports honest progress; a piece of the
         * completed message REPLAYs (cross-message hwm unchanged) */
        {
            StringBuilder oos = new StringBuilder();
            for (int i = 0; i < 3000; i++) oos.append('序');  /* 9000 B → 4 */
            byte[] ooMsg = oos.toString().getBytes("UTF-8");
            String[] op = WaxNative.sealText(a, ooMsg);
            check(op.length == 4, "oo piece count " + op.length);
            check(WaxNative.openText(b, op[2]) == null, "oo: piece 3 partial");
            long[] rs = WaxNative.reasmState(b);
            check(rs[0] == 1 && rs[1] == 4, "oo reasm 1/4: " + rs[0] + "/" + rs[1]);
            check(WaxNative.openText(b, op[0]) == null, "oo: piece 1 partial");
            rs = WaxNative.reasmState(b);
            check(rs[0] == 2 && rs[1] == 4, "oo reasm 2/4: " + rs[0] + "/" + rs[1]);
            check(WaxNative.openText(b, op[3]) == null, "oo: piece 4 partial");
            rs = WaxNative.reasmState(b);
            check(rs[0] == 3 && rs[1] == 4, "oo reasm 3/4: " + rs[0] + "/" + rs[1]);
            byte[] ooBack = WaxNative.openText(b, op[1]);  /* last slot assembles */
            check(java.util.Arrays.equals(ooBack, ooMsg), "oo assembles byte-exact");
            rs = WaxNative.reasmState(b);
            check(rs[0] == 0 && rs[1] == 0, "oo reasm idle");
            try {
                WaxNative.openText(b, op[2]);
                check(false, "completed-message piece must REPLAY");
            } catch (IllegalStateException e) {
                check("SWX_E_REPLAY".equals(e.getMessage()),
                      "oo replay code " + e.getMessage());
            }
        }

        /* padding on sender */
        WaxNative.setPadding(a, true, 1000);
        String[] padded = WaxNative.sealText(a, "hi".getBytes("UTF-8"));
        check(padded != null && padded.length == 1 && padded[0].length() == 1000, "padded len " + (padded == null ? -1 : padded[0].length()));
        check(new String(WaxNative.openText(b, padded[0]), "UTF-8").equals("hi"), "pad strip");
        WaxNative.setPadding(a, false, 0);

        /* charset stress through the real JNI boundary: the v2 marker
         * class — UTF-8 tails of 0x80 (一 E4B880, 呀 E59180, 😀 F09F9880,
         * 🐀 F09F9080) plus controls (😂, Latin-1, kana); the message
         * ENDS in 呀, the exact owner-reported case */
        String tricky = "😀🐀😂café über のあぱ一好呀";
        byte[] trickyBytes = tricky.getBytes("UTF-8");
        String[] ts = WaxNative.sealText(a, trickyBytes);
        check(ts != null && ts.length == 1, "charset one piece");
        byte[] trickyBack = WaxNative.openText(b, ts[0]);
        check(java.util.Arrays.equals(trickyBack, trickyBytes), "charset bytes exact");
        check(new String(trickyBack, "UTF-8").equals(tricky), "charset string exact");

        /* same with padding on: the marker carries a 0x00 */
        WaxNative.setPadding(a, true, 1000);
        String[] tsp = WaxNative.sealText(a, trickyBytes);
        check(tsp != null && tsp.length == 1 && tsp[0].length() == 1000,
              "charset padded len " + (tsp == null ? -1 : tsp[0].length()));
        check(new String(WaxNative.openText(b, tsp[0]), "UTF-8").equals(tricky),
              "charset padded roundtrip");
        WaxNative.setPadding(a, false, 0);

        /* replay */
        try {
            WaxNative.openText(b, padded[0]);
            check(false, "replay should throw");
        } catch (IllegalStateException e) {
            check("SWX_E_REPLAY".equals(e.getMessage()), "replay code " + e.getMessage());
        }

        /* role flip: mirror session opens our own frames */
        byte[] blob0 = WaxNative.exportState(a);
        byte[] mirrorBlob = WaxNative.flipStateRole(blob0);
        check(mirrorBlob.length == 60 && mirrorBlob[5] != blob0[5], "flip role byte");
        long mirror = WaxNative.importState(mirrorBlob, 1, 0);
        check(WaxNative.sessionRole(mirror) == 2, "mirror role");
        String[] own = WaxNative.sealText(a, "own frame".getBytes("UTF-8"));
        check(java.util.Arrays.equals(WaxNative.openText(mirror, own[0]), "own frame".getBytes("UTF-8")), "mirror opens own frame");
        WaxNative.freeSession(mirror);

        /* state export/import */
        long[] cA = WaxNative.counters(a);
        byte[] blob = WaxNative.exportState(a);
        check(blob != null && blob.length == 60, "blob len");
        WaxNative.freeSession(a);
        a = WaxNative.importState(blob, cA[0], cA[1]);
        check(a != 0, "import");
        String[] cont = WaxNative.sealText(a, "after import".getBytes("UTF-8"));
        check(java.util.Arrays.equals(WaxNative.openText(b, cont[0]), "after import".getBytes("UTF-8")), "continue after import");

        /* file roundtrip: chunk_size default 8MB -> single chunk here; meta inside first pt */
        byte[] meta = "photo.jpg".getBytes("UTF-8");
        byte[] fileData = new byte[1000];
        for (int i = 0; i < fileData.length; i++) fileData[i] = (byte) (i * 13 + 5);
        long se = WaxNative.fileSealBegin(a, meta, fileData.length);
        check(se != 0, "seal begin");
        check(!WaxNative.fileSealDone(se), "not done yet");
        int room = WaxNative.fileChunkRoom(se);
        check(room == fileData.length, "single-chunk room " + room);
        byte[] frame = WaxNative.fileSealChunk(se, fileData);
        check(WaxNative.fileSealDone(se), "done");
        check(frame != null && frame.length > 50 + fileData.length, "frame size");
        WaxNative.fileSealFree(se);

        byte[] pt = WaxNative.openFileFrame(b, frame);
        check(pt != null && pt.length >= 4 + meta.length + fileData.length, "file pt len " + (pt == null ? -1 : pt.length));
        int metaLen = ((pt[0] & 0xff) << 24) | ((pt[1] & 0xff) << 16) | ((pt[2] & 0xff) << 8) | (pt[3] & 0xff);
        check(metaLen == meta.length, "meta len");
        byte[] metaBack = java.util.Arrays.copyOfRange(pt, 4, 4 + metaLen);
        check(java.util.Arrays.equals(metaBack, meta), "meta bytes");
        byte[] dataBack = java.util.Arrays.copyOfRange(pt, 4 + metaLen, 4 + metaLen + fileData.length);
        check(java.util.Arrays.equals(dataBack, fileData), "file data");

        /* last frame introspection */
        byte[] fp = WaxNative.lastFp(a);
        long[] lf = WaxNative.lastFrame(a);
        check(fp != null && fp.length == 16, "fp len");
        check(lf != null && lf.length == 3 && lf[1] == 0 && lf[2] == 1, "last frame " + java.util.Arrays.toString(lf));

        /* ledger hash */
        long hh = WaxNative.hashCreate();
        WaxNative.hashUpdate(hh, frame, 0, frame.length);
        byte[] digest = WaxNative.hashFinal(hh);
        WaxNative.hashFree(hh);
        check(digest != null && digest.length == 32, "digest len");

        /* tamper -> crypto error (fresh frame: received ones hit REPLAY first) */
        long se2 = WaxNative.fileSealBegin(a, meta, 4);
        byte[] fresh = WaxNative.fileSealChunk(se2, new byte[]{1, 2, 3, 4});
        WaxNative.fileSealFree(se2);
        byte[] bad = fresh.clone();
        bad[bad.length - 1] ^= 0x01;
        try {
            WaxNative.openFileFrame(b, bad);
            check(false, "tamper should throw");
        } catch (IllegalStateException e) {
            check("SWX_E_CRYPTO".equals(e.getMessage()), "tamper code " + e.getMessage());
        }

        /* file re-import idempotency (decryptSwx fix): a live open consumed
         * the counter above, so a second live open of the same frame replays
         * (the old in-app bug); decryptSwx now opens on a fresh throwaway
         * mirror per import (exportState -> importState with counters pinned
         * at 1/0), which is idempotent, and the mirrors never touch the
         * live session's high-water — a newer frame still opens live */
        try {
            WaxNative.openFileFrame(b, frame);
            check(false, "second live open should REPLAY");
        } catch (IllegalStateException e) {
            check("SWX_E_REPLAY".equals(e.getMessage()), "live re-open code " + e.getMessage());
        }
        long bMirror = WaxNative.importState(WaxNative.exportState(b), 1, 0);
        check(java.util.Arrays.equals(WaxNative.openFileFrame(bMirror, frame), pt),
              "mirror re-import bytes");
        WaxNative.freeSession(bMirror);
        long bMirror2 = WaxNative.importState(WaxNative.exportState(b), 1, 0);
        check(java.util.Arrays.equals(WaxNative.openFileFrame(bMirror2, frame), pt),
              "mirror re-import again");
        WaxNative.freeSession(bMirror2);
        long se3 = WaxNative.fileSealBegin(a, meta, 3);
        byte[] newer = WaxNative.fileSealChunk(se3, new byte[]{9, 8, 7});
        WaxNative.fileSealFree(se3);
        check(WaxNative.openFileFrame(b, newer).length >= 4 + meta.length + 3,
              "live accepts newer frame");

        WaxNative.freeSession(a);
        WaxNative.freeSession(b);

        /* full .swx container round-trips: multi-chunk (3 frames over the
         * 8 MiB boundary) and single-chunk, plain and padded — the app's
         * exact file path; the padded single-chunk case is where the final
         * chunk blows up to the full 8 MiB bucket */
        containerRoundtrip(secret, false, 20 * 1024 * 1024 + 12345, 3, "container plain");
        containerRoundtrip(secret, true, 20 * 1024 * 1024 + 12345, 3, "container padded");
        containerRoundtrip(secret, false, 12345, 1, "container single plain");
        containerRoundtrip(secret, true, 12345, 1, "container single padded");

        /* ---- 密文伪装 (§16, 批次 B): 公开语言包 + 帧往返 + 配对码族 ----
         * 语言包路径作为首参数传入; 帧的 seal→open 字节精确相等隐式验证
         * 贪心切分一致性(切分若不还原原词序, 重编码不可能复现帧字节)。 */
        if (args.length < 1) {
            System.out.println("FAIL: language pack path expected as argument");
            failures++;
        } else {
            byte[] packData = java.nio.file.Files.readAllBytes(
                    java.nio.file.Paths.get(args[0]));
            long pk = WaxNative.packLoad(packData);
            check(pk != 0, "disguise: pack load");
            check(WaxNative.packId(pk) == 0xA1,
                  "disguise: pack id 0x" + Integer.toHexString(WaxNative.packId(pk)));

            byte[] fr = new byte[1200];
            for (int i = 0; i < fr.length; i++) fr[i] = (byte) (i * 17 + 5);
            String t1 = WaxNative.disguiseSeal(pk, fr, 0, null);
            check(t1 != null && !t1.isEmpty(), "disguise: seal natural");
            check(java.util.Arrays.equals(WaxNative.disguiseFrame(pk, t1), fr),
                  "disguise: frame roundtrip");
            String t2 = WaxNative.disguiseSeal(pk, fr, 2500, null);
            /* 充盈词数口径(批B'):第三参=声明词数,产满即精确停止;
             * 流完整性由 seal 自检重试兜底(words++ 单调收敛,16 次
             * 上限)。产出=词数×词长(均值≈1.43 字/词),下界=声明词数
             * (每词至少 1 字),四倍上界与 test_disguise 充盈段同款 */
            check(codepoints(t2) >= 2500 && codepoints(t2) <= 10000,
                  "disguise: target fill " + codepoints(t2));
            check(java.util.Arrays.equals(WaxNative.disguiseFrame(pk, t2), fr),
                  "disguise: target roundtrip");
            byte[] dseed = new byte[16];
            for (int i = 0; i < 16; i++) dseed[i] = (byte) (i * 3 + 1);
            String s1 = WaxNative.disguiseSeal(pk, fr, 0, dseed);
            String s2 = WaxNative.disguiseSeal(pk, fr, 0, dseed);
            check(s1.equals(s2), "disguise: seeded deterministic");
            String s3 = WaxNative.disguiseSeal(pk, fr, 0, null);
            check(!s1.equals(s3), "disguise: csprng differs");

            byte[] dinv = new byte[32];
            byte[] drep = new byte[64];
            for (int i = 0; i < 64; i++) {
                drep[i] = (byte) (i * 19 + 3);
                if (i < 32) dinv[i] = drep[i];
            }
            String invT = WaxNative.disguiseSealPair(pk, dinv, 40, null);
            String repT = WaxNative.disguiseSealPair(pk, drep, 40, null);
            check(codepoints(invT) >= 71, "disguise: pair invite fill " + codepoints(invT));
            check(java.util.Arrays.equals(WaxNative.disguiseOpenPair(pk, invT, 32), dinv),
                  "disguise: pair invite roundtrip");
            check(java.util.Arrays.equals(WaxNative.disguiseOpenPair(pk, repT, 64), drep),
                  "disguise: pair reply roundtrip");

            /* 错误面: 半角/陌生字符 → 全串校验如实 E_FORMAT */
            try {
                WaxNative.disguiseFrame(pk, "hello");
                check(false, "disguise: garbage must throw");
            } catch (IllegalStateException e) {
                check("SWX_E_FORMAT".equals(e.getMessage()),
                      "disguise: code " + e.getMessage());
            }
            /* ---- disguise 批次 C: 出站数据片渲染 + 入站路由原语 ----
             * 独立配对会话全链路:sealTextDisguised 产伪装片(T=4000 的
             * 分片目标与充盈),首字选路 + disguiseFrame 还原帧字节,
             * openFrame 走接收会话解密,多片拼装逐字节回原文;base64 片
             * 在同一接收会话上照走旧路径(语种切换/混收无损,§16.7) */
            check("zh-simplified".equals(WaxNative.packName(pk)), "disguise: pack name " + WaxNative.packName(pk));
            check(WaxNative.packClaimsCodepoint(pk, 0x4E2D), "disguise: claims zh char");
            check(!WaxNative.packClaimsCodepoint(pk, 'A'), "disguise: not claims 'A'");
            {
                long sa2 = WaxNative.createSession(true);
                long sb2 = WaxNative.createSession(false);
                String inv2 = WaxNative.invite(sa2, secret);
                WaxNative.finish(sa2, WaxNative.reply(sb2, inv2, secret));

                byte[] msg2 = new byte[6000];
                for (int i = 0; i < msg2.length; i++) msg2[i] = (byte) (i * 11 + 9);
                /* 批B' 密度 API(包 v3 毫位对): ptCap 从包读密度预算,
                 * zh 校准值 4710/6577 一并断言锁包(批G-3 重校准:批B'
                 * words 终止机制下 5880 旧口径失准片长超 T 25%,2026-12
                 * 审计 CI 实证后 3000 帧大样本重校准,复测比 1.000) */
                long[] dens = WaxNative.packDensity(pk);
                check(dens != null && dens.length == 2 && dens[0] == 4710 && dens[1] == 6577,
                      "disguise: pack density " + java.util.Arrays.toString(dens));
                String[] dp = WaxNative.sealTextDisguised(sa2, msg2, pk, 4000,
                        (int) (4000 * dens[0] / 8000 - 66));
                check(dp != null && dp.length >= 2, "disguise: multi pieces " + (dp == null ? -1 : dp.length));
                byte[] acc = new byte[msg2.length];
                int got = 0;
                for (String piece : dp) {
                    /* 充盈上界(批B' 词数口径): 词预算=need_stream 与 T×H/HW
                     * 取大+16 词,产满声明词数即精确停止(自检重试最坏 +16 词
                     * ≈ +23 字),典型产出≈T+20;4096 留观测余量,仍足以
                     * 捕获终止逻辑回归的爆炸性尾巴(下限语义才是 §13.5 契约,
                     * 接收端贪心解码任意长度) */
                    check(codepoints(piece) <= 4096, "disguise: piece fill " + codepoints(piece));
                    byte[] wire2 = WaxNative.disguiseFrame(pk, piece);
                    check(wire2 != null && wire2.length > 50, "disguise: frame bytes");
                    byte[] chunk = WaxNative.openFrame(sb2, wire2);
                    if (chunk != null) {
                        System.arraycopy(chunk, 0, acc, got, chunk.length);
                        got += chunk.length;
                    }
                }
                check(got == msg2.length && java.util.Arrays.equals(acc, msg2),
                      "disguise: full-message roundtrip " + got + "/" + msg2.length);

                String[] one = WaxNative.sealTextDisguised(sa2, "hello".getBytes("UTF-8"), pk, 0, 0);
                check(one != null && one.length == 1, "disguise: single piece");
                byte[] wone = WaxNative.disguiseFrame(pk, one[0]);
                check(java.util.Arrays.equals(WaxNative.openFrame(sb2, wone), "hello".getBytes("UTF-8")),
                      "disguise: single roundtrip");

                String b64s = WaxNative.sealText(sa2, "b64 side".getBytes("UTF-8"))[0];
                check(java.util.Arrays.equals(WaxNative.openText(sb2, b64s), "b64 side".getBytes("UTF-8")),
                      "disguise: base64 path intact");

                /* ---- 批PP(三十一轮 SWX-NEW-02): 历史规范化 native 等价链路 ----
                 * OO 的 Kotlin 编排层无法纯 JVM 测试(WaxNative external 无 mock
                 * 基建),此处验证 native 等价链:伪装片 → disguiseFrame 还原
                 * wire → base64 规范形态(=批OO 历史存储形态)→ 副本会话
                 * openText 解密——全程零语言包参与,即"删包后历史可解";
                 * 发送方向用 flipStateRole 翻转副本;倒序填充下共享副本
                 * REPLAY(批NN 勘误根因实证)vs 独立副本无串扰(修复语义);
                 * 多片乱序收完后历史形态在独立副本完整重组 */
                java.util.function.Function<byte[], String> b64e =
                        java.util.Base64.getEncoder()::encodeToString;
                {
                    byte[] blobSb = WaxNative.exportState(sb2);
                    byte[] blobSa = WaxNative.exportState(sa2);

                    /* A+B. 单片历史:接收侧副本(镜像角色)与发送侧翻转副本
                     * 都能零语言包解开 wire 的 base64 形态 */
                    String[] h1 = WaxNative.sealTextDisguised(sa2,
                            "hist one".getBytes("UTF-8"), pk, 0, 0);
                    check(h1 != null && h1.length == 1, "hist: one piece");
                    String hb = b64e.apply(WaxNative.disguiseFrame(pk, h1[0]));
                    long hPeer = WaxNative.importState(blobSb, 1, 0);
                    check(java.util.Arrays.equals(WaxNative.openText(hPeer, hb),
                            "hist one".getBytes("UTF-8")),
                          "hist: peer copy decrypts b64 without pack");
                    byte[] flipped2 = WaxNative.flipStateRole(blobSa);
                    long hOwn = WaxNative.importState(flipped2, 1, 0);
                    check(java.util.Arrays.equals(WaxNative.openText(hOwn, hb),
                            "hist one".getBytes("UTF-8")),
                          "hist: flipped own copy decrypts own frame");

                    /* C. 倒序填充:共享副本先解最新(counter 顶高 hwm),
                     * 更早的片必 REPLAY——批NN 勘误根因的 native 实证;
                     * 独立副本(每条一次 importState)倒序任意序无串扰 */
                    String[] hp1 = WaxNative.sealTextDisguised(sa2,
                            "c1".getBytes("UTF-8"), pk, 0, 0);
                    String[] hp2 = WaxNative.sealTextDisguised(sa2,
                            "c2".getBytes("UTF-8"), pk, 0, 0);
                    String[] hp3 = WaxNative.sealTextDisguised(sa2,
                            "c3".getBytes("UTF-8"), pk, 0, 0);
                    String bC1 = b64e.apply(WaxNative.disguiseFrame(pk, hp1[0]));
                    String bC3 = b64e.apply(WaxNative.disguiseFrame(pk, hp3[0]));
                    long shared = WaxNative.importState(blobSb, 1, 0);
                    check(java.util.Arrays.equals(WaxNative.openText(shared, bC3),
                            "c3".getBytes("UTF-8")),
                          "hist: shared copy opens newest first");
                    try {
                        WaxNative.openText(shared, bC1);
                        check(false, "hist: shared copy older must REPLAY");
                    } catch (IllegalStateException e) {
                        check("SWX_E_REPLAY".equals(e.getMessage()),
                              "hist: shared replay code " + e.getMessage());
                    }
                    long solo = WaxNative.importState(blobSb, 1, 0);
                    check(java.util.Arrays.equals(WaxNative.openText(solo, bC1),
                            "c1".getBytes("UTF-8")),
                          "hist: solo copy decrypts older entry (NN fix)");

                    /* D. 多片历史形态:dp 各片还原 wire b64,独立副本上
                     * 按存储序正序喂入(历史重演的真实语义——乱序接收
                     * 由活会话的 oo 段已覆盖),最后一片解出完整明文 */
                    long multi = WaxNative.importState(blobSb, 1, 0);
                    byte[] accH = new byte[msg2.length];
                    int gotH = 0;
                    for (String piece : dp) {
                        String pieceB = b64e.apply(WaxNative.disguiseFrame(pk, piece));
                        byte[] chunk = WaxNative.openText(multi, pieceB);
                        if (chunk != null) {
                            System.arraycopy(chunk, 0, accH, gotH, chunk.length);
                            gotH += chunk.length;
                        }
                    }
                    check(gotH == msg2.length &&
                          java.util.Arrays.equals(accH, msg2),
                          "hist: multi-piece b64 rebuild " +
                          gotH + "/" + msg2.length);

                    WaxNative.freeSession(hPeer);
                    WaxNative.freeSession(hOwn);
                    WaxNative.freeSession(shared);
                    WaxNative.freeSession(solo);
                    WaxNative.freeSession(multi);
                }

                WaxNative.freeSession(sa2);
                WaxNative.freeSession(sb2);
            }
            /* ---- 出场率 API(屏蔽词分档预警标尺,2026-11 收录不变量修订) ----
             * 实测注记:被预过滤的敏感词在 LCCC 语料中频率极低(低于
             * top30000 门槛),原样收录的词表成员差异 ≈ 0——修订的意义在
             * 构表工序不再预判,而非词表大变;分档预警用真实高频词做标尺。 */
            check(WaxNative.packWordMass(pk, "的") > 0.0 && WaxNative.packWordMass(pk, "的") < 1.0,
                  "disguise: high-freq word mass");
            check(WaxNative.packWordMass(pk, "不存在的词") < 0.0, "disguise: absent word -1");
            WaxNative.packFree(pk);
        }

        /* ---- 批C' 多语种包冒烟(args[1..]: en/ru 包,可选参数) ----
         * 逐包验证:加载/id 路由位/认领互斥/密度值域/词数充盈往返/
         * 空格显示层形态(词间空格、标点贴靠、base64 形态互斥——含
         * 空格永非 base64,路由歧义为零)。zh 特化断言(0xA1)不在此段。
         * ja/ko(1.1.1 语种扩展):0xA4 连写无空格(flags=0 同 zh 路线,
         * 反向断言"必无空格")/0xA5 空格分写(띄어쓰기,同 en/ru 路线);
         * ja 认领与 zh 在汉字区重叠是设计特性(流头包 ID 为硬判据,
         * 多包试解收口),互斥断言只做无歧义区段(假名/谚文/拉丁)。 */
        for (int ai = 1; ai < args.length; ai++) {
            byte[] pkD2 = java.nio.file.Files.readAllBytes(
                    java.nio.file.Paths.get(args[ai]));
            long pk2 = WaxNative.packLoad(pkD2);
            check(pk2 != 0, "pack: load " + args[ai]);
            int pid2 = WaxNative.packId(pk2);
            String nm2 = WaxNative.packName(pk2);
            check((pid2 == 0xA2 && "en".equals(nm2)) ||
                  (pid2 == 0xA3 && "ru".equals(nm2)) ||
                  (pid2 == 0xA4 && "ja".equals(nm2)) ||
                  (pid2 == 0xA5 && "ko".equals(nm2)),
                  "pack: id/name " + pid2 + "/" + nm2);
            long[] d2 = WaxNative.packDensity(pk2);
            check(d2 != null && d2.length == 2 && d2[0] >= 500 && d2[1] >= 500,
                  "pack: density " + java.util.Arrays.toString(d2));
            if ("en".equals(nm2)) {
                check(WaxNative.packClaimsCodepoint(pk2, 'a') &&
                      WaxNative.packClaimsCodepoint(pk2, 'z'),
                      "pack: en claims latin");
                check(!WaxNative.packClaimsCodepoint(pk2, 0x4E2D) &&
                      !WaxNative.packClaimsCodepoint(pk2, 0x0430),
                      "pack: en not claims zh/ru");
            } else if ("ru".equals(nm2)) {
                check(WaxNative.packClaimsCodepoint(pk2, 0x0430) &&
                      WaxNative.packClaimsCodepoint(pk2, 0x044F),
                      "pack: ru claims cyrillic");
                check(!WaxNative.packClaimsCodepoint(pk2, 'a') &&
                      !WaxNative.packClaimsCodepoint(pk2, 0x4E2D),
                      "pack: ru not claims en/zh");
            } else if ("ja".equals(nm2)) {
                /* 假名=日语独有锚(あ/ア);汉字区与 zh 重叠不断言 */
                check(WaxNative.packClaimsCodepoint(pk2, 0x3042) &&
                      WaxNative.packClaimsCodepoint(pk2, 0x30A2),
                      "pack: ja claims kana");
                check(!WaxNative.packClaimsCodepoint(pk2, 'a') &&
                      !WaxNative.packClaimsCodepoint(pk2, 0xAC00) &&
                      !WaxNative.packClaimsCodepoint(pk2, 0x0430),
                      "pack: ja not claims en/ko/ru");
            } else {
                check(WaxNative.packClaimsCodepoint(pk2, 0xAC00) &&
                      WaxNative.packClaimsCodepoint(pk2, 0xD7A3),
                      "pack: ko claims hangul");
                check(!WaxNative.packClaimsCodepoint(pk2, 'a') &&
                      !WaxNative.packClaimsCodepoint(pk2, 0x3042),
                      "pack: ko not claims en/ja");
            }
            byte[] fr2 = new byte[600];
            for (int i = 0; i < fr2.length; i++) fr2[i] = (byte) (i * 13 + 7);
            String t1b = WaxNative.disguiseSeal(pk2, fr2, 0, null);
            check(t1b != null && !t1b.isEmpty(), nm2 + ": seal natural");
            /* 空格显示层形态按包 flags:bit0=1(en/ru/ko)产出必含空格
             * (词间撒入;首词无前空格故单词外衣可无空格,600B 帧产
             * ~百词必有空格);bit0=0(ja)连写无空格——含空格即形态回归 */
            if ("ja".equals(nm2)) {
                check(t1b.indexOf(' ') < 0, nm2 + ": no spaces (flags=0)");
            } else {
                check(t1b.indexOf(' ') > 0, nm2 + ": spaces present");
            }
            check(java.util.Arrays.equals(WaxNative.disguiseFrame(pk2, t1b), fr2),
                  nm2 + ": frame roundtrip");
            /* 词数充盈(批G-3 修正,审计 #4.2):declaredWords 用生产熵式
             * 从包密度派生((SALT+HDR+flen)×8×1000/HW_mb+16,与 JNI
             * sealTextDisguised/wax_jni 同式)——旧拍脑袋值 400 对 600B
             * 帧在全部语种都低于流需求,靠 16 次自检重试硬撑或 E_LEN,
             * CI 首跑即红(从未实跑的死测试);产出码点下界=声明词数
             * (每词至少 1 码点),上界四倍宽界与 test_disguise 同口径 */
            long[] dens2 = WaxNative.packDensity(pk2);
            check(dens2 != null && dens2.length == 2 && dens2[1] > 0,
                  nm2 + ": density read");
            int words2 = (int) ((8 + 6 + 600L) * 8 * 1000 / dens2[1]) + 16;
            String t2b = WaxNative.disguiseSeal(pk2, fr2, words2, null);
            /* 充盈断言(批H-3 修正,审计二轮 #4 实跑红):下界=声明词数
             * (每词至少 1 码点);上界=词数×16——en/ru 词长上限 14 字符
             * +词间空格 1,词均 ~4-5 码点(en 实测 4022/996 词=4.03,
             * ru 3972/917=4.33),旧 4×words 上界低于真实词均长必红;
             * 正确性由随后的 roundtrip 与追加必拒保证 */
            check(codepoints(t2b) >= words2 && codepoints(t2b) <= 16L * words2,
                  nm2 + ": target fill " + codepoints(t2b) + " words " + words2);
            check(java.util.Arrays.equals(WaxNative.disguiseFrame(pk2, t2b), fr2),
                  nm2 + ": target roundtrip");
            /* 追加/截断词照走词数精确校验:贴一个空格+词必拒 */
            try {
                WaxNative.disguiseFrame(pk2, t2b + " x");
                check(false, nm2 + ": appended must throw");
            } catch (IllegalStateException e) {
                check("SWX_E_FORMAT".equals(e.getMessage()),
                      nm2 + ": append code " + e.getMessage());
            }
            byte[] inv2 = new byte[32];
            for (int i = 0; i < 32; i++) inv2[i] = (byte) (i * 23 + 11);
            String invT2 = WaxNative.disguiseSealPair(pk2, inv2, 40, null);
            check(java.util.Arrays.equals(WaxNative.disguiseOpenPair(pk2, invT2, 32), inv2),
                  nm2 + ": pair roundtrip");
            WaxNative.packFree(pk2);
        }

        System.out.println(failures == 0 ? "JNI SMOKE: ALL PASSED" : "JNI SMOKE: " + failures + " failure(s)");
        System.exit(failures == 0 ? 0 : 1);
    }
}
