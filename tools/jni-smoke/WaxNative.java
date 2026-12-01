package sealing.wax.bridge;

/** Host-side mirror of the Kotlin facade: verifies the JNI bridge end-to-end. */
public class WaxNative {
    static { System.loadLibrary("waxhost"); }

    public static native long createSession(boolean asInviter);
    public static native void freeSession(long h);
    public static native int sessionRole(long h);
    public static native String invite(long h, byte[] secret);
    public static native String inviteSeeded(long h, byte[] secret, byte[] seed);
    public static native String reply(long h, String inviteB64, byte[] secret);
    public static native void finish(long h, String replyB64);
    public static native String sas(long h);
    public static native void setPadding(long h, boolean enabled, int thresholdB64);
    public static native long[] counters(long h);
    public static native String[] sealText(long h, byte[] pt);
    public static native byte[] openText(long h, String pieceB64);
    public static native byte[] exportState(long h);
    public static native long importState(byte[] blob, long sendNext, long recvHwm);
    public static native byte[] flipStateRole(byte[] blob);
    public static native long fileSealBegin(long h, byte[] meta, long fileSize);
    public static native int fileChunkRoom(long se);
    public static native byte[] fileSealChunk(long se, byte[] data);
    public static native boolean fileSealDone(long se);
    public static native void fileSealFree(long se);
    public static native byte[] openFileFrame(long h, byte[] wire);
    public static native byte[] lastFp(long h);
    public static native long[] lastFrame(long h);
    public static native long[] reasmState(long h);
    public static native long hashCreate();
    public static native void hashUpdate(long h, byte[] data, int offset, int len);
    public static native byte[] hashFinal(long h);
    public static native void hashFree(long h);

    /* 密文伪装 (§16) */
    public static native long packLoad(byte[] data);
    public static native void packFree(long p);
    public static native int packId(long p);
    public static native long[] packDensity(long p);
    public static native String disguiseSeal(long p, byte[] frame, int declaredWords, byte[] seed);
    /* disguiseOpen 已移除:接收端解码统一走下方 disguiseFrame(实现原本逐字节相同) */
    public static native String disguiseSealPair(long p, byte[] payload, int extraChars, byte[] seed);
    public static native byte[] disguiseOpenPair(long p, String text, int expectLen);

    /* 密文伪装 (§16,批次 C: 出站数据片渲染 + 入站路由原语) */
    public static native String[] sealTextDisguised(long h, byte[] pt, long p, int targetChars, int ptCap);
    public static native byte[] disguiseFrame(long p, String text);
    public static native byte[] openFrame(long h, byte[] wire);
    public static native String packName(long p);
    public static native boolean packClaimsCodepoint(long p, int cp);
    public static native double packWordMass(long p, String word);
}
