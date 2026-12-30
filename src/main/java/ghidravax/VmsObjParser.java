/*
 * Copyright (c) 2026 atsb
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ghidravax;

import java.io.IOException;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.math.MathContext;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * VAX/VMS Object File (.OBJ) binary parser.
 *
 * Handles both RMS variable-length framed .OBJ files (2-byte LE record lengths,
 * word-aligned) and raw concatenated VMS record streams (the kind you get when
 * an old tape dump or FTP transfer strips the RMS framing).
 *
 * Walks the full VMS Object Language:
 *  - OBJ$C_HDR (0x00): module name, version, timestamps, compiler/language ID
 *  - OBJ$C_GSD (0x01): PSECTs, global defs/refs, entry point masks, procedures
 *  - OBJ$C_TIR (0x02): the stack-based VMS linker relocation machine (note: the
 *    TIR stack intentionally persists across TIR record boundaries — classic VMS)
 *  - OBJ$C_EOM / EOMW (0x03 / 0x07): end of module & transfer entry address
 *  - OBJ$C_DBG / TBT / LNK (0x04..0x06): skipped cleanly in RMS mode
 */
public class VmsObjParser {

    // VMS OBJ Record Types
    public static final int OBJ_C_HDR  = 0x00;
    public static final int OBJ_C_GSD  = 0x01;
    public static final int OBJ_C_TIR  = 0x02;
    public static final int OBJ_C_EOM  = 0x03;
    public static final int OBJ_C_DBG  = 0x04;
    public static final int OBJ_C_TBT  = 0x05;
    public static final int OBJ_C_LNK  = 0x06;
    public static final int OBJ_C_EOMW = 0x07;

    // HDR Subrecord Types
    public static final int HDR_C_MHD = 0x00;
    public static final int HDR_C_LNM = 0x01;
    public static final int HDR_C_SRC = 0x02;
    public static final int HDR_C_TTL = 0x03;
    public static final int HDR_C_CPR = 0x04;
    public static final int HDR_C_MTC = 0x05;
    public static final int HDR_C_GTX = 0x06;

    // GSD Subrecord Types
    public static final int GSD_C_PSC  = 0x00;
    public static final int GSD_C_SYM  = 0x01;
    public static final int GSD_C_EPM  = 0x02;
    public static final int GSD_C_PRO  = 0x03;
    public static final int GSD_C_SYMW = 0x04;
    public static final int GSD_C_EPMW = 0x05;
    public static final int GSD_C_PROW = 0x06;
    public static final int GSD_C_IDC  = 0x07;
    public static final int GSD_C_ENV  = 0x08;
    public static final int GSD_C_LSY  = 0x09;
    public static final int GSD_C_LEPM = 0x0a;
    public static final int GSD_C_LPRO = 0x0b;
    public static final int GSD_C_SPSC = 0x0c;

    // PSECT Flags (GPS$M_*)
    public static final int GPS_M_PIC = 0x0001;
    public static final int GPS_M_LIB = 0x0002;
    public static final int GPS_M_OVR = 0x0004;
    public static final int GPS_M_REL = 0x0008;
    public static final int GPS_M_GBL = 0x0010;
    public static final int GPS_M_SHR = 0x0020;
    public static final int GPS_M_EXE = 0x0040;
    public static final int GPS_M_RD  = 0x0080;
    public static final int GPS_M_WRT = 0x0100;
    public static final int GPS_M_VEC = 0x0200;

    // Symbol Flags (GSY$M_*)
    public static final int GSY_M_WEAK = 0x0001;
    public static final int GSY_M_DEF  = 0x0002;
    public static final int GSY_M_UNI  = 0x0004;
    public static final int GSY_M_REL  = 0x0008;

    // TIR Commands
    public static final int TIR_C_STA_GBL  = 0x00;
    public static final int TIR_C_STA_SB   = 0x01;
    public static final int TIR_C_STA_SW   = 0x02;
    public static final int TIR_C_STA_LW   = 0x03;
    public static final int TIR_C_STA_PB   = 0x04;
    public static final int TIR_C_STA_PW   = 0x05;
    public static final int TIR_C_STA_PL   = 0x06;
    public static final int TIR_C_STA_UB   = 0x07;
    public static final int TIR_C_STA_UW   = 0x08;
    public static final int TIR_C_STA_WPB  = 0x0e;
    public static final int TIR_C_STA_WPW  = 0x0f;
    public static final int TIR_C_STA_WPL  = 0x10;

    public static final int TIR_C_STO_SB   = 0x14;
    public static final int TIR_C_STO_SW   = 0x15;
    public static final int TIR_C_STO_L    = 0x16;
    public static final int TIR_C_STO_BD   = 0x17;
    public static final int TIR_C_STO_WD   = 0x18;
    public static final int TIR_C_STO_LD   = 0x19;
    public static final int TIR_C_STO_LI   = 0x1a;
    public static final int TIR_C_STO_PIDR = 0x1b;
    public static final int TIR_C_STO_PICR = 0x1c;
    public static final int TIR_C_STO_RSB  = 0x1d;
    public static final int TIR_C_STO_RSW  = 0x1e;
    public static final int TIR_C_STO_RL   = 0x1f;
    public static final int TIR_C_STO_USB  = 0x21;
    public static final int TIR_C_STO_USW  = 0x22;
    public static final int TIR_C_STO_RUB  = 0x23;
    public static final int TIR_C_STO_RUW  = 0x24;
    public static final int TIR_C_STO_B    = 0x25;
    public static final int TIR_C_STO_W    = 0x26;
    public static final int TIR_C_STO_RB   = 0x27;
    public static final int TIR_C_STO_RW   = 0x28;
    public static final int TIR_C_STO_PIRR = 0x2a;

    public static final int TIR_C_OPR_NOP  = 0x32;
    public static final int TIR_C_OPR_ADD  = 0x33;
    public static final int TIR_C_OPR_SUB  = 0x34;
    public static final int TIR_C_OPR_MUL  = 0x35;
    public static final int TIR_C_OPR_DIV  = 0x36;
    public static final int TIR_C_OPR_AND  = 0x37;
    public static final int TIR_C_OPR_IOR  = 0x38;
    public static final int TIR_C_OPR_EOR  = 0x39;
    public static final int TIR_C_OPR_NEG  = 0x3a;
    public static final int TIR_C_OPR_COM  = 0x3b;
    public static final int TIR_C_OPR_ASH  = 0x3d;
    public static final int TIR_C_OPR_USH  = 0x3e;
    public static final int TIR_C_OPR_ROT  = 0x3f;

    public static final int TIR_C_CTL_SETRB = 0x50;
    public static final int TIR_C_CTL_AUGRB = 0x51;
    public static final int TIR_C_CTL_DFLOC = 0x52;
    public static final int TIR_C_CTL_STLOC = 0x53;
    public static final int TIR_C_CTL_STKDL = 0x54;

    public static class Psect {
        public final int index;
        public final String name;
        public final int align;
        public final int flags;
        public final long allocSize;
        public byte[] data;

        public Psect(int index, String name, int align, int flags, long allocSize) {
            this.index = index;
            this.name = name;
            this.align = align;
            this.flags = flags;
            this.allocSize = allocSize;
            this.data = new byte[(int) Math.max(0, allocSize)];
        }

        public boolean isExecutable() { return (flags & GPS_M_EXE) != 0; }
        public boolean isReadable()   { return (flags & GPS_M_RD)  != 0; }
        public boolean isWritable()   { return (flags & GPS_M_WRT) != 0; }

        public String flagsString() {
            List<String> f = new ArrayList<>();
            if ((flags & GPS_M_PIC) != 0) {
                f.add("PIC");
            }
            if ((flags & GPS_M_LIB) != 0) {
                f.add("LIB");
            }
            if ((flags & GPS_M_OVR) != 0) {
                f.add("OVR");
            }
            if ((flags & GPS_M_REL) != 0) {
                f.add("REL");
            }
            if ((flags & GPS_M_GBL) != 0) {
                f.add("GBL");
            }
            if ((flags & GPS_M_SHR) != 0) {
                f.add("SHR");
            }
            if ((flags & GPS_M_EXE) != 0) {
                f.add("EXE");
            }
            if ((flags & GPS_M_RD)  != 0) {
                f.add("RD");
            }
            if ((flags & GPS_M_WRT) != 0) {
                f.add("WRT");
            }
            if ((flags & GPS_M_VEC) != 0) {
                f.add("VEC");
            }
            return String.join("|", f);
        }
    }

    public static class Symbol {
        public final String name;
        public final int dataType;
        public final int flags;
        public final int psectIndex; // -1 if external reference
        public final long value;
        public final boolean isDefined;
        public final boolean isEntryMask;

        public Symbol(String name, int dataType, int flags, int psectIndex, long value,
                      boolean isDefined, boolean isEntryMask) {
            this.name = name;
            this.dataType = dataType;
            this.flags = flags;
            this.psectIndex = psectIndex;
            this.value = value;
            this.isDefined = isDefined;
            this.isEntryMask = isEntryMask;
        }
    }

    public static class Expr {
        public enum Kind { IMM, PSECT, GBL, BINARY, UNARY }
        public final Kind kind;
        public final long value;
        public final int psectIndex;
        public final String symbolName;
        public final int op;
        public final Expr left;
        public final Expr right;

        private Expr(Kind kind, long value, int psectIndex, String symbolName, int op, Expr left, Expr right) {
            this.kind = kind;
            this.value = value;
            this.psectIndex = psectIndex;
            this.symbolName = symbolName;
            this.op = op;
            this.left = left;
            this.right = right;
        }

        public static Expr imm(long v) { return new Expr(Kind.IMM, v, -1, null, 0, null, null); }
        public static Expr psect(int ps, long off) { return new Expr(Kind.PSECT, off, ps, null, 0, null, null); }
        public static Expr gbl(String name) { return new Expr(Kind.GBL, 0, -1, name, 0, null, null); }
        public static Expr binary(int op, Expr l, Expr r) { return new Expr(Kind.BINARY, 0, -1, null, op, l, r); }
        public static Expr unary(int op, Expr a) { return new Expr(Kind.UNARY, 0, -1, null, op, a, null); }

        public long evaluate(Map<Integer, Long> psectBases, Map<String, Long> symAddrs) {
            switch (kind) {
                case IMM:
                    return value;
                case PSECT:
                    return psectBases.getOrDefault(psectIndex, 0L) + value;
                case GBL:
                    return symAddrs.getOrDefault(symbolName, 0L);
                case UNARY: {
                    long a = left.evaluate(psectBases, symAddrs);
                    if (op == TIR_C_OPR_NEG) {
                        return -a;
                    }
                    if (op == TIR_C_OPR_COM) {
                        return ~a;
                    }
                    return a;
                }
                case BINARY: {
                    long l = left.evaluate(psectBases, symAddrs);
                    long r = right.evaluate(psectBases, symAddrs);
                    switch (op) {
                        case TIR_C_OPR_ADD: return l + r;
                        case TIR_C_OPR_SUB: return l - r;
                        case TIR_C_OPR_MUL: return l * r;
                        case TIR_C_OPR_DIV: return r != 0 ? l / r : 0;
                        case TIR_C_OPR_AND: return l & r;
                        case TIR_C_OPR_IOR: return l | r;
                        case TIR_C_OPR_EOR: return l ^ r;
                        case TIR_C_OPR_ASH: return r >= 0 ? (l << r) : (l >> -r);
                        case TIR_C_OPR_USH: return r >= 0 ? (l << r) : (l >>> -r);
                        default: return l;
                    }
                }
                default:
                    return 0;
            }
        }

        public String describe(List<Psect> psects) {
            switch (kind) {
                case IMM: return String.format("0x%x", value);
                case PSECT: {
                    String pname = (psectIndex >= 0 && psectIndex < psects.size())
                        ? psects.get(psectIndex).name : ("PSECT" + psectIndex);
                    return String.format("%s+0x%x", pname, value);
                }
                case GBL: return symbolName;
                case UNARY: return String.format("OP(0x%02x, %s)", op, left.describe(psects));
                case BINARY: return String.format("(%s %s %s)", left.describe(psects),
                    op == TIR_C_OPR_ADD ? "+" : op == TIR_C_OPR_SUB ? "-" : String.format("op_%02x", op),
                    right.describe(psects));
                default: return "?";
            }
        }
    }

    public static class Relocation {
        public final int psectIndex;
        public final long offset;
        public final int tirCmd;
        public final Expr expr;

        public Relocation(int psectIndex, long offset, int tirCmd, Expr expr) {
            this.psectIndex = psectIndex;
            this.offset = offset;
            this.tirCmd = tirCmd;
            this.expr = expr;
        }

        public String cmdName() {
            switch (tirCmd) {
                case TIR_C_STO_SB:   return "STO_SB";
                case TIR_C_STO_SW:   return "STO_SW";
                case TIR_C_STO_L:    return "STO_L";
                case TIR_C_STO_BD:   return "STO_BD";
                case TIR_C_STO_WD:   return "STO_WD";
                case TIR_C_STO_LD:   return "STO_LD";
                case TIR_C_STO_LI:   return "STO_LI";
                case TIR_C_STO_PIDR: return "STO_PIDR";
                case TIR_C_STO_PICR: return "STO_PICR";
                case TIR_C_STO_RSB:  return "STO_RSB";
                case TIR_C_STO_RSW:  return "STO_RSW";
                case TIR_C_STO_RL:   return "STO_RL";
                case TIR_C_STO_B:    return "STO_B";
                case TIR_C_STO_W:    return "STO_W";
                case TIR_C_STO_RB:   return "STO_RB";
                case TIR_C_STO_RW:   return "STO_RW";
                case TIR_C_STO_PIRR: return "STO_PIRR";
                default:             return String.format("TIR_0x%02x", tirCmd);
            }
        }
    }

    public static class VmsObject {
        public boolean isRmsFramed = false;
        public String moduleName = "";
        public String moduleVersion = "";
        public String creationDate = "";
        public String patchDate = "";
        public String languageProcessor = "";
        public final List<Psect> psects = new ArrayList<>();
        public final List<Symbol> symbols = new ArrayList<>();
        public final Set<String> externalSymbolNames = new LinkedHashSet<>();
        public final List<Relocation> relocations = new ArrayList<>();
        public boolean hasTransferAddress = false;
        public int transferPsectIndex = -1;
        public long transferOffset = 0;
        public int eomSeverity = 0;
    }

    /**
     * Quick check to determine whether a byte buffer looks like a VAX/VMS .OBJ file
     * (either RMS variable-length framed or raw record stream).
     */
    public static boolean isVmsObject(byte[] header) {
        if (header == null || header.length < 16) {
            return false;
        }
        if (isRawMhdAt(header, 0)) {
            return true;
        }
        // Check RMS variable-length framed: first 2 bytes are record length (typically 20..512), followed by MHD at offset 2
        int rlen = u16(header, 0);
        if (rlen >= 12 && rlen <= 2048 && header.length >= 18 && isRawMhdAt(header, 2)) {
            return true;
        }
        return false;
    }

    private static boolean isRawMhdAt(byte[] buf, int off) {
        if (off + 12 > buf.length) {
            return false;
        }
        // OBJ$C_HDR (0x00), HDR$C_MHD (0x00), strlvl (0x00), maxrec (typically 0x0200 = 512 or 0x0100..0x0800)
        if (buf[off] != 0x00 || buf[off + 1] != 0x00) {
            return false;
        }
        int strlvl = buf[off + 2] & 0xff;
        if (strlvl > 2) {
            return false;
        }
        int maxrec = u16(buf, off + 3);
        if (maxrec < 64 || maxrec > 8192) {
            return false;
        }
        int nameLen = buf[off + 5] & 0xff;
        if (nameLen == 0 || nameLen > 39 || off + 6 + nameLen >= buf.length) {
            return false;
        }
        for (int i = 0; i < nameLen; i++) {
            int c = buf[off + 6 + i] & 0xff;
            if (c < 0x20 || c > 0x7e) {
                return false;
            }
        }
        return true;
    }

    public static VmsObject parse(byte[] data) throws IOException {
        if (!isVmsObject(data)) {
            throw new IOException("Not a valid VAX/VMS .OBJ file");
        }
        VmsObject obj = new VmsObject();
        if (isRawMhdAt(data, 0)) {
            obj.isRmsFramed = false;
            parseRawStream(data, obj);
        } else {
            obj.isRmsFramed = true;
            parseRmsFramed(data, obj);
        }
        return obj;
    }

    private static class TirState {
        int currentPsect = 0;
        long currentLoc = 0;
        final Deque<Expr> stack = new ArrayDeque<>();
        final Map<Integer, ByteArrayBuilder> buffers = new TreeMap<>();

        ByteArrayBuilder buf(int ps) {
            return buffers.computeIfAbsent(ps, k -> new ByteArrayBuilder());
        }
    }

    private static class ByteArrayBuilder {
        byte[] arr = new byte[4096];
        int size = 0;

        void ensure(int end) {
            if (end > arr.length) {
                int newCap = Math.max(end, arr.length * 2);
                arr = Arrays.copyOf(arr, newCap);
            }
            if (end > size) {
                size = end;
            }
        }

        void write(int offset, byte[] src, int srcOff, int len) {
            ensure(offset + len);
            System.arraycopy(src, srcOff, arr, offset, len);
        }

        void writeByte(int offset, int b) {
            ensure(offset + 1);
            arr[offset] = (byte) b;
        }

        byte[] toBytes(int minSize) {
            int finalSize = Math.max(size, minSize);
            return Arrays.copyOf(arr, finalSize);
        }
    }

    private static void parseRmsFramed(byte[] data, VmsObject obj) throws IOException {
        TirState tir = new TirState();
        int pos = 0;
        int n = data.length;
        while (pos + 2 <= n) {
            int rlen = u16(data, pos);
            pos += 2;
            if (rlen == 0) {
                continue;
            }
            if (pos + rlen > n) {
                break;
            }
            int recEnd = pos + rlen;
            int rtype = data[pos] & 0xff;
            switch (rtype) {
                case OBJ_C_HDR:
                    parseHdrRecord(data, pos + 1, recEnd, obj);
                    break;
                case OBJ_C_GSD:
                    parseGsdRecord(data, pos + 1, recEnd, obj);
                    break;
                case OBJ_C_TIR:
                    parseTirRecord(data, pos + 1, recEnd, obj, tir);
                    break;
                case OBJ_C_EOM:
                case OBJ_C_EOMW:
                    parseEomRecord(data, pos, recEnd, obj, rtype == OBJ_C_EOMW);
                    pos = n; // Done
                    break;
                case OBJ_C_DBG:
                case OBJ_C_TBT:
                case OBJ_C_LNK:
                default:
                    break;
            }
            pos = recEnd + (rlen & 1); // Word-aligned RMS records
        }
        finalizePsects(obj, tir);
    }

    private static void parseRawStream(byte[] data, VmsObject obj) throws IOException {
        TirState tir = new TirState();
        int n = data.length;
        int pos = 0;

        // Parse initial HDR records (MHD + optional LNM/SRC/TTL/CPR/MTC/GTX)
        while (pos < n && (data[pos] & 0xff) == OBJ_C_HDR) {
            int sub = (pos + 1 < n) ? (data[pos + 1] & 0xff) : -1;
            if (sub == HDR_C_MHD) {
                pos = parseMhdRaw(data, pos + 2, obj);
            } else if (sub >= HDR_C_LNM && sub <= HDR_C_GTX) {
                // In raw unframed stream, LNM/SRC/etc. runs until the next record byte (0x00 HDR, 0x01 GSD, 0x02 TIR)
                int start = pos + 2;
                int p = start;
                while (p < n) {
                    int c = data[p] & 0xff;
                    if (c < 0x20 || c > 0x7e) {
                        break;
                    }
                    p++;
                }
                String text = new String(data, start, p - start, StandardCharsets.US_ASCII).trim();
                if (sub == HDR_C_LNM) {
                    obj.languageProcessor = text;
                }
                pos = p;
            } else {
                break;
            }
        }

        // Main record loop: GSD (0x01), TIR (0x02), EOM (0x03), EOMW (0x07)
        int mode = 0; // 0 = REC, 1 = GSD, 2 = TIR
        while (pos < n) {
            int b = data[pos] & 0xff;
            if (mode == 0) {
                if (b == OBJ_C_GSD) {
                    pos++;
                    mode = 1;
                } else if (b == OBJ_C_TIR) {
                    pos++;
                    mode = 2;
                } else if (b == OBJ_C_EOM || b == OBJ_C_EOMW) {
                    parseEomRecord(data, pos, n, obj, b == OBJ_C_EOMW);
                    break;
                } else {
                    throw new IOException(String.format("Unexpected VMS OBJ record type 0x%02x at 0x%x", b, pos));
                }
            } else if (mode == 1) {
                if (b == OBJ_C_TIR || b == OBJ_C_EOM || b == OBJ_C_EOMW) {
                    mode = 0;
                    continue;
                }
                int nextPos = tryParseGsdSubrecord(data, pos, n, obj);
                if (nextPos < 0) {
                    throw new IOException(String.format("Invalid GSD subrecord 0x%02x at 0x%x", b, pos));
                }
                pos = nextPos;
            } else { // TIR
                if (b >= 0x80) {
                    int cnt = 256 - b;
                    pos++;
                    if (pos + cnt > n) {
                        cnt = n - pos;
                    }
                    tir.buf(tir.currentPsect).write((int) tir.currentLoc, data, pos, cnt);
                    tir.currentLoc += cnt;
                    pos += cnt;
                    continue;
                }
                // Detect record boundaries inside unframed TIR stream
                if (b == OBJ_C_TIR) {
                    mode = 0;
                    continue;
                }
                if (tir.stack.isEmpty() && b == OBJ_C_GSD && looksLikeGsdSubrecord(data, pos + 1, n)) {
                    mode = 0;
                    continue;
                }
                if (tir.stack.isEmpty() && (b == OBJ_C_EOM || b == OBJ_C_EOMW) && (n - pos) <= 10) {
                    mode = 0;
                    continue;
                }
                pos = executeTirCommand(data, pos, n, obj, tir);
            }
        }
        finalizePsects(obj, tir);
    }

    private static int parseMhdRaw(byte[] data, int pos, VmsObject obj) {
        // strlvl(1), maxrec(2), namelen(1), name, verlen(1), ver, [17-byte cdate], [17-byte pdate]
        pos += 3; // skip strlvl + maxrec
        if (pos >= data.length) {
            return pos;
        }
        int nlen = data[pos++] & 0xff;
        if (pos + nlen <= data.length) {
            obj.moduleName = new String(data, pos, nlen, StandardCharsets.US_ASCII);
            pos += nlen;
        }
        if (pos < data.length) {
            int vlen = data[pos++] & 0xff;
            if (pos + vlen <= data.length) {
                obj.moduleVersion = new String(data, pos, vlen, StandardCharsets.US_ASCII);
                pos += vlen;
            }
        }
        if (pos + 17 <= data.length && isAsciiRange(data, pos, 17)) {
            obj.creationDate = new String(data, pos, 17, StandardCharsets.US_ASCII).trim();
            pos += 17;
        }
        if (pos + 17 <= data.length && isAsciiRange(data, pos, 17)) {
            obj.patchDate = new String(data, pos, 17, StandardCharsets.US_ASCII).trim();
            pos += 17;
        }
        return pos;
    }

    private static void parseHdrRecord(byte[] data, int pos, int end, VmsObject obj) {
        if (pos >= end) {
            return;
        }
        int sub = data[pos++] & 0xff;
        if (sub == HDR_C_MHD) {
            parseMhdRaw(data, pos, obj);
        } else if (sub == HDR_C_LNM) {
            obj.languageProcessor = new String(data, pos, end - pos, StandardCharsets.US_ASCII).trim();
        }
    }

    private static void parseGsdRecord(byte[] data, int pos, int end, VmsObject obj) throws IOException {
        while (pos < end) {
            int nextPos = tryParseGsdSubrecord(data, pos, end, obj);
            if (nextPos < 0) {
                break;
            }
            pos = nextPos;
        }
    }

    private static boolean looksLikeGsdSubrecord(byte[] data, int pos, int end) {
        if (pos >= end) {
            return false;
        }
        int sub = data[pos] & 0xff;
        if (sub == GSD_C_PSC) {
            if (pos + 9 > end) {
                return false;
            }
            int nlen = data[pos + 8] & 0xff;
            return nlen > 0 && pos + 9 + nlen <= end && isAsciiRange(data, pos + 9, nlen);
        }
        if (sub == GSD_C_SYM || sub == GSD_C_EPM || sub == GSD_C_PRO) {
            if (pos + 5 > end) {
                return false;
            }
            int flags = u16(data, pos + 2);
            boolean isDef = (flags & GSY_M_DEF) != 0;
            int q = pos + 4 + (isDef ? 5 : 0);
            if (sub == GSD_C_EPM && isDef) {
                q += 2;
            }
            if (q >= end) {
                return false;
            }
            int nlen = data[q] & 0xff;
            return nlen > 0 && q + 1 + nlen <= end && isAsciiRange(data, q + 1, nlen);
        }
        return false;
    }

    private static int tryParseGsdSubrecord(byte[] data, int pos, int end, VmsObject obj) {
        if (pos >= end) {
            return -1;
        }
        int sub = data[pos] & 0xff;
        switch (sub) {
            case GSD_C_PSC: {
                if (pos + 9 > end) {
                    return -1;
                }
                int align = data[pos + 1] & 0xff;
                int flags = u16(data, pos + 2);
                long alloc = u32(data, pos + 4);
                int nlen = data[pos + 8] & 0xff;
                if (nlen == 0 || pos + 9 + nlen > end) {
                    return -1;
                }
                String name = new String(data, pos + 9, nlen, StandardCharsets.US_ASCII);
                obj.psects.add(new Psect(obj.psects.size(), name, align, flags, alloc));
                return pos + 9 + nlen;
            }
            case GSD_C_SYM:
            case GSD_C_EPM:
            case GSD_C_PRO:
            case GSD_C_SYMW:
            case GSD_C_EPMW:
            case GSD_C_PROW: {
                boolean widePsect = (sub == GSD_C_SYMW || sub == GSD_C_EPMW || sub == GSD_C_PROW);
                boolean isEpm = (sub == GSD_C_EPM || sub == GSD_C_EPMW);
                if (pos + 5 > end) {
                    return -1;
                }
                int dtype = data[pos + 1] & 0xff;
                int flags = u16(data, pos + 2);
                boolean isDef = (flags & GSY_M_DEF) != 0;
                int q = pos + 4;
                int psIdx = -1;
                long val = 0;
                if (isDef) {
                    int psBytes = widePsect ? 2 : 1;
                    if (q + psBytes + 4 > end) {
                        return -1;
                    }
                    psIdx = widePsect ? u16(data, q) : (data[q] & 0xff);
                    q += psBytes;
                    val = u32(data, q);
                    q += 4;
                    if (isEpm) {
                        q += 2; // skip entry mask word stored in GSD_C_EPM
                    }
                }
                if (q >= end) {
                    return -1;
                }
                int nlen = data[q++] & 0xff;
                if (nlen == 0 || q + nlen > end) {
                    return -1;
                }
                String name = new String(data, q, nlen, StandardCharsets.US_ASCII);
                obj.symbols.add(new Symbol(name, dtype, flags, psIdx, val, isDef, isEpm));
                if (!isDef) {
                    obj.externalSymbolNames.add(name);
                }
                return q + nlen;
            }
            case GSD_C_LSY:
            case GSD_C_LEPM:
            case GSD_C_LPRO: {
                if (pos + 7 > end) {
                    return -1;
                }
                int flags = u16(data, pos + 2);
                int q = pos + 6; // env(2) + flags(2) + ...
                if ((flags & GSY_M_DEF) != 0) {
                    q += 6;
                }
                if (q >= end) {
                    return -1;
                }
                int nlen = data[q++] & 0xff;
                return (q + nlen <= end) ? (q + nlen) : -1;
            }
            case GSD_C_ENV:
                return (pos + 4 <= end) ? (pos + 4) : -1;
            default:
                return -1;
        }
    }

    private static void parseTirRecord(byte[] data, int pos, int end, VmsObject obj, TirState tir) throws IOException {
        while (pos < end) {
            int b = data[pos] & 0xff;
            if (b >= 0x80) {
                int cnt = 256 - b;
                pos++;
                if (pos + cnt > end) {
                    cnt = end - pos;
                }
                tir.buf(tir.currentPsect).write((int) tir.currentLoc, data, pos, cnt);
                tir.currentLoc += cnt;
                pos += cnt;
            } else {
                pos = executeTirCommand(data, pos, end, obj, tir);
            }
        }
    }

    private static int executeTirCommand(byte[] data, int pos, int end, VmsObject obj, TirState tir) throws IOException {
        int cmd = data[pos++] & 0xff;
        switch (cmd) {
            case TIR_C_STA_GBL: {
                int slen = data[pos++] & 0xff;
                String name = new String(data, pos, slen, StandardCharsets.US_ASCII);
                pos += slen;
                tir.stack.push(Expr.gbl(name));
                obj.externalSymbolNames.add(name);
                return pos;
            }
            case TIR_C_STA_SB:
                tir.stack.push(Expr.imm(data[pos++]));
                return pos;
            case TIR_C_STA_SW:
                tir.stack.push(Expr.imm(s16(data, pos)));
                return pos + 2;
            case TIR_C_STA_LW:
                tir.stack.push(Expr.imm(u32(data, pos)));
                return pos + 4;
            case TIR_C_STA_PB: {
                int ps = data[pos++] & 0xff;
                int off = data[pos++] & 0xff;
                tir.stack.push(Expr.psect(ps, off));
                return pos;
            }
            case TIR_C_STA_PW: {
                int ps = data[pos++] & 0xff;
                int off = u16(data, pos);
                tir.stack.push(Expr.psect(ps, off));
                return pos + 2;
            }
            case TIR_C_STA_PL: {
                int ps = data[pos++] & 0xff;
                long off = u32(data, pos);
                tir.stack.push(Expr.psect(ps, off));
                return pos + 4;
            }
            case TIR_C_STA_UB:
                tir.stack.push(Expr.imm(data[pos++] & 0xff));
                return pos;
            case TIR_C_STA_UW:
                tir.stack.push(Expr.imm(u16(data, pos)));
                return pos + 2;
            case TIR_C_STA_WPB: {
                int ps = u16(data, pos);
                int off = data[pos + 2] & 0xff;
                tir.stack.push(Expr.psect(ps, off));
                return pos + 3;
            }
            case TIR_C_STA_WPW: {
                int ps = u16(data, pos);
                int off = u16(data, pos + 2);
                tir.stack.push(Expr.psect(ps, off));
                return pos + 4;
            }
            case TIR_C_STA_WPL: {
                int ps = u16(data, pos);
                long off = u32(data, pos + 2);
                tir.stack.push(Expr.psect(ps, off));
                return pos + 6;
            }
            // 1-byte stores
            case TIR_C_STO_SB:
            case TIR_C_STO_BD:
            case TIR_C_STO_RSB:
            case TIR_C_STO_USB:
            case TIR_C_STO_RUB:
            case TIR_C_STO_B:
            case TIR_C_STO_RB: {
                Expr top = tir.stack.pop();
                obj.relocations.add(new Relocation(tir.currentPsect, tir.currentLoc, cmd, top));
                tir.buf(tir.currentPsect).ensure((int) tir.currentLoc + 1);
                tir.currentLoc += 1;
                return pos;
            }
            // 2-byte stores
            case TIR_C_STO_SW:
            case TIR_C_STO_WD:
            case TIR_C_STO_RSW:
            case TIR_C_STO_USW:
            case TIR_C_STO_RUW:
            case TIR_C_STO_W:
            case TIR_C_STO_RW: {
                Expr top = tir.stack.pop();
                obj.relocations.add(new Relocation(tir.currentPsect, tir.currentLoc, cmd, top));
                tir.buf(tir.currentPsect).ensure((int) tir.currentLoc + 2);
                tir.currentLoc += 2;
                return pos;
            }
            // 4-byte stores
            case TIR_C_STO_L:
            case TIR_C_STO_LD:
            case TIR_C_STO_LI:
            case TIR_C_STO_RL: {
                Expr top = tir.stack.pop();
                obj.relocations.add(new Relocation(tir.currentPsect, tir.currentLoc, cmd, top));
                tir.buf(tir.currentPsect).ensure((int) tir.currentLoc + 4);
                tir.currentLoc += 4;
                return pos;
            }
            // 5-byte Position-Independent Code/Data References (mode 0xEF / 0xFF + disp32)
            case TIR_C_STO_PIDR:
            case TIR_C_STO_PICR:
            case TIR_C_STO_PIRR: {
                Expr top = tir.stack.pop();
                obj.relocations.add(new Relocation(tir.currentPsect, tir.currentLoc, cmd, top));
                tir.buf(tir.currentPsect).writeByte((int) tir.currentLoc, cmd == TIR_C_STO_PIDR ? 0xff : 0xef);
                tir.buf(tir.currentPsect).ensure((int) tir.currentLoc + 5);
                tir.currentLoc += 5;
                return pos;
            }
            // Operators
            case TIR_C_OPR_NOP:
                return pos;
            case TIR_C_OPR_ADD:
            case TIR_C_OPR_SUB:
            case TIR_C_OPR_MUL:
            case TIR_C_OPR_DIV:
            case TIR_C_OPR_AND:
            case TIR_C_OPR_IOR:
            case TIR_C_OPR_EOR:
            case TIR_C_OPR_ASH:
            case TIR_C_OPR_USH:
            case TIR_C_OPR_ROT: {
                Expr rhs = tir.stack.pop();
                Expr lhs = tir.stack.pop();
                tir.stack.push(Expr.binary(cmd, lhs, rhs));
                return pos;
            }
            case TIR_C_OPR_NEG:
            case TIR_C_OPR_COM: {
                Expr top = tir.stack.pop();
                tir.stack.push(Expr.unary(cmd, top));
                return pos;
            }
            // Control commands
            case TIR_C_CTL_SETRB: {
                Expr top = tir.stack.pop();
                if (top.kind != Expr.Kind.PSECT) {
                    throw new IOException("CTL_SETRB expected PSECT expression, got " + top.kind);
                }
                tir.currentPsect = top.psectIndex;
                tir.currentLoc = top.value;
                return pos;
            }
            case TIR_C_CTL_AUGRB: {
                int delta = s32(data, pos);
                tir.currentLoc += delta;
                return pos + 4;
            }
            case TIR_C_CTL_DFLOC:
            case TIR_C_CTL_STLOC:
                return pos;
            case TIR_C_CTL_STKDL:
                tir.stack.push(Expr.psect(tir.currentPsect, tir.currentLoc));
                return pos;
            default:
                throw new IOException(String.format("Unsupported TIR command 0x%02x at 0x%x", cmd, pos - 1));
        }
    }

    private static void parseEomRecord(byte[] data, int pos, int end, VmsObject obj, boolean widePsect) {
        if (pos + 2 > end) {
            return;
        }
        obj.eomSeverity = data[pos + 1] & 0xff;
        int need = widePsect ? 8 : 7;
        if (pos + need <= end) {
            obj.hasTransferAddress = true;
            if (widePsect) {
                obj.transferPsectIndex = u16(data, pos + 2);
                obj.transferOffset = u32(data, pos + 4);
            } else {
                obj.transferPsectIndex = data[pos + 2] & 0xff;
                obj.transferOffset = u32(data, pos + 3);
            }
        }
    }

    private static void finalizePsects(VmsObject obj, TirState tir) {
        // Ensure any PSECT referenced in TIR exists even if GSD was missing
        for (Map.Entry<Integer, ByteArrayBuilder> e : tir.buffers.entrySet()) {
            int idx = e.getKey();
            while (obj.psects.size() <= idx) {
                int nextIdx = obj.psects.size();
                obj.psects.add(new Psect(nextIdx, nextIdx == 0 ? "$CODE" : ("$PSECT" + nextIdx),
                    2, nextIdx == 0 ? (GPS_M_EXE | GPS_M_RD | GPS_M_REL) : (GPS_M_RD | GPS_M_WRT | GPS_M_REL),
                    e.getValue().size));
            }
        }
        for (Psect ps : obj.psects) {
            ByteArrayBuilder bb = tir.buffers.get(ps.index);
            if (bb != null) {
                ps.data = bb.toBytes((int) ps.allocSize);
            }
        }
        // Remove defined symbols from externalSymbolNames
        for (Symbol s : obj.symbols) {
            if (s.isDefined) {
                obj.externalSymbolNames.remove(s.name);
            }
        }
    }

    /**
     * Decode a VAX 6-bit short floating-point literal (0..63) to exact double.
     * VAX short literal format: exp = bits 5:3 (0..7), frac = bits 2:0 (0..7),
     * value = (0.5 + frac / 16.0) * 2^exp. Identical value across F/D/G/H.
     */
    public static double decodeVaxShortFloat(int litval) {
        int exp = (litval >> 3) & 0x7;
        int frac = litval & 0x7;
        return (0.5 + frac / 16.0) * (1 << exp);
    }

    /**
     * Exact BigDecimal evaluation of any DEC VAX floating-point value:
     *   value = (-1)^sign * (2^fracBits + frac) * 2^(vexp - bias - fracBits - 1)
     * Returns null if the bit pattern is a VAX reserved operand (sign=1, exp=0).
     * Dirty zeros (sign=0, exp=0, frac!=0) evaluate to BigDecimal.ZERO per VAX ARM.
     */
    private static BigDecimal evalVaxFloatExact(boolean sign, int vexp, BigInteger frac,
                                                int bias, int fracBits, MathContext mc) {
        if (vexp == 0) {
            return sign ? null : BigDecimal.ZERO;
        }
        BigInteger sig = frac.setBit(fracBits); // hidden bit at 2^fracBits -> [0.5, 1.0)
        int shift = vexp - bias - fracBits - 1;
        BigDecimal val = new BigDecimal(sig);
        if (shift >= 0) {
            val = val.multiply(BigDecimal.valueOf(2).pow(shift, mc), mc);
        } else {
            // 2^(-k) = 5^k * 10^(-k) -> exact in decimal, rounded only by mc if huge
            int k = -shift;
            if (k <= 200) {
                BigDecimal fivePow = BigDecimal.valueOf(5).pow(k);
                val = val.multiply(fivePow).movePointLeft(k);
            } else {
                val = val.divide(BigDecimal.valueOf(2).pow(k, mc), mc);
            }
        }
        return sign ? val.negate() : val;
    }

    private static long swapVaxWords64(long rawLe64) {
        long w0 = rawLe64 & 0xffffL;
        long w1 = (rawLe64 >>> 16) & 0xffffL;
        long w2 = (rawLe64 >>> 32) & 0xffffL;
        long w3 = (rawLe64 >>> 48) & 0xffffL;
        return (w0 << 48) | (w1 << 32) | (w2 << 16) | w3;
    }

    public static boolean isReservedVaxFFloat(int rawLe32) {
        int w0 = rawLe32 & 0xffff;
        return (w0 & 0xff80) == 0x8000;
    }

    /**
     * Decode a 32-bit DEC VAX F_floating value (little-endian int32, PDP-11 word order)
     * using native VAX excess-128 / [0.5, 1.0) semantics (no IEEE-754 bias subtraction).
     * Returns null on a VAX reserved operand (sign=1, exp=0).
     */
    public static BigDecimal decodeVaxFFloatExact(int rawLe32) {
        int w0 = rawLe32 & 0xffff;
        int w1 = (rawLe32 >>> 16) & 0xffff;
        int sw = (w0 << 16) | w1;
        boolean sign = (sw < 0);
        int vexp = (sw >>> 23) & 0xff;
        long frac = sw & 0x7fffffL;
        return evalVaxFloatExact(sign, vexp, BigInteger.valueOf(frac), 128, 23, MathContext.DECIMAL128);
    }

    /**
     * Decode a 32-bit VAX F_floating value to a host float approximation (handles
     * vexp=1 and vexp=2 without IEEE exponent wraparound; returns Float.NaN on reserved operand).
     */
    public static float decodeVaxFFloat(int rawLe32) {
        int w0 = rawLe32 & 0xffff;
        int w1 = (rawLe32 >>> 16) & 0xffff;
        int sw = (w0 << 16) | w1;
        boolean sign = (sw < 0);
        int vexp = (sw >>> 23) & 0xff;
        if (vexp == 0) {
            return sign ? Float.NaN : 0.0f;
        }
        int frac = sw & 0x7fffff;
        double mag = Math.scalb(0.5 + frac / (double) (1 << 24), vexp - 128);
        return (float) (sign ? -mag : mag);
    }

    public static String formatVaxFFloat(int rawLe32) {
        BigDecimal bd = decodeVaxFFloatExact(rawLe32);
        if (bd == null) {
            return "RESERVED_OPERAND";
        }
        if (bd.signum() == 0) {
            return "0.0";
        }
        return bd.round(new MathContext(8)).stripTrailingZeros().toString();
    }

    /**
     * Decode a 64-bit DEC VAX D_floating value (8-bit excess-128 exponent, 55-bit fraction /
     * 56-bit significand) without IEEE-754 double's 3-bit precision loss.
     * Returns null on a VAX reserved operand (sign=1, exp=0).
     */
    public static BigDecimal decodeVaxDFloatExact(long rawLe64) {
        long sw = swapVaxWords64(rawLe64);
        boolean sign = (sw < 0);
        int vexp = (int) ((sw >>> 55) & 0xffL);
        long frac = sw & 0x007fffffffffffffL;
        return evalVaxFloatExact(sign, vexp, BigInteger.valueOf(frac), 128, 55, MathContext.DECIMAL128);
    }

    public static String formatVaxDFloat(long rawLe64) {
        BigDecimal bd = decodeVaxDFloatExact(rawLe64);
        if (bd == null) {
            return "RESERVED_OPERAND";
        }
        if (bd.signum() == 0) {
            return "0.0";
        }
        return bd.round(new MathContext(18)).stripTrailingZeros().toString();
    }

    /**
     * Decode a 64-bit DEC VAX G_floating value (11-bit excess-1024 exponent, 52-bit fraction /
     * 53-bit significand). Returns null on a VAX reserved operand (sign=1, exp=0).
     */
    public static BigDecimal decodeVaxGFloatExact(long rawLe64) {
        long sw = swapVaxWords64(rawLe64);
        boolean sign = (sw < 0);
        int vexp = (int) ((sw >>> 52) & 0x7ffL);
        long frac = sw & 0x000fffffffffffffL;
        return evalVaxFloatExact(sign, vexp, BigInteger.valueOf(frac), 1024, 52, MathContext.DECIMAL128);
    }

    public static String formatVaxGFloat(long rawLe64) {
        BigDecimal bd = decodeVaxGFloatExact(rawLe64);
        if (bd == null) {
            return "RESERVED_OPERAND";
        }
        if (bd.signum() == 0) {
            return "0.0";
        }
        return bd.round(new MathContext(16)).stripTrailingZeros().toString();
    }

    /**
     * Decode a 128-bit DEC VAX H_floating value (15-bit excess-16384 exponent, 112-bit fraction /
     * 113-bit significand). lo64 is bytes 0..7 (words 0..3), hi64 is bytes 8..15 (words 4..7).
     * Returns null on a VAX reserved operand (sign=1, exp=0).
     */
    public static BigDecimal decodeVaxHFloatExact(long lo64, long hi64) {
        long swHi = swapVaxWords64(lo64); // words 0..3 -> upper 64 bits
        long swLo = swapVaxWords64(hi64); // words 4..7 -> lower 64 bits
        boolean sign = (swHi < 0);
        int vexp = (int) ((swHi >>> 48) & 0x7fffL);
        BigInteger fracHi = BigInteger.valueOf(swHi & 0x0000ffffffffffffL).shiftLeft(64);
        BigInteger fracLo = new BigInteger(1, ByteBuffer.allocate(8).putLong(swLo).array());
        BigInteger frac = fracHi.or(fracLo);
        return evalVaxFloatExact(sign, vexp, frac, 16384, 112, new MathContext(36));
    }

    public static String formatVaxHFloat(long lo64, long hi64) {
        BigDecimal bd = decodeVaxHFloatExact(lo64, hi64);
        if (bd == null) {
            return "RESERVED_OPERAND";
        }
        if (bd.signum() == 0) {
            return "0.0";
        }
        return bd.round(new MathContext(35)).stripTrailingZeros().toString();
    }

    /**
     * Decode a VAX 16-bit procedure entry mask to human-readable register list.
     */
    public static String decodeEntryMask(int mask) {
        List<String> regs = new ArrayList<>();
        for (int i = 0; i <= 11; i++) {
            if ((mask & (1 << i)) != 0) {
                regs.add("R" + i);
            }
        }
        if ((mask & 0x4000) != 0) {
            regs.add("IV");
        }
        if ((mask & 0x8000) != 0) {
            regs.add("DV");
        }
        return regs.isEmpty() ? "none" : String.join(", ", regs);
    }

    private static boolean isAsciiRange(byte[] buf, int off, int len) {
        for (int i = 0; i < len; i++) {
            int c = buf[off + i] & 0xff;
            if (c < 0x20 || c > 0x7e) {
                return false;
            }
        }
        return true;
    }

    private static int u16(byte[] b, int off) {
        return (b[off] & 0xff) | ((b[off + 1] & 0xff) << 8);
    }

    private static short s16(byte[] b, int off) {
        return (short) u16(b, off);
    }

    private static long u32(byte[] b, int off) {
        return ((long) (b[off] & 0xff))
            | (((long) (b[off + 1] & 0xff)) << 8)
            | (((long) (b[off + 2] & 0xff)) << 16)
            | (((long) (b[off + 3] & 0xff)) << 24);
    }

    private static int s32(byte[] b, int off) {
        return (int) u32(b, off);
    }

    public static void putLe32(byte[] buf, int off, long val) {
        ByteBuffer.wrap(buf, off, 4).order(ByteOrder.LITTLE_ENDIAN).putInt((int) val);
    }

    public static void putLe16(byte[] buf, int off, int val) {
        ByteBuffer.wrap(buf, off, 2).order(ByteOrder.LITTLE_ENDIAN).putShort((short) val);
    }
}
